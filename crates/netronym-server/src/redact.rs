//! Removing secrets and identifying details from what leaves the server in a support report or
//! a package: configuration and JSON by key name, free text (log lines, messages) by pattern.
//!
//! [`config`] and [`json`] mask the values of secret-looking keys and credentials in URLs;
//! [`Pseudonymizer`] does the same for text and also replaces IP and MAC addresses by stable
//! labels (`lan4-1`, `pub6-2`, `mac-3`), so a log still shows which lines are about the same
//! device.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::Value;

/// What replaces a secret.
pub const REDACTED: &str = "********";

/// Whether the value under this key name is a secret.
pub fn secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "secret",
        "password",
        "passwd",
        "token",
        "psk",
        "private",
        "credential",
        "api_key",
        "webhook_url",
    ]
    .iter()
    .any(|s| k.contains(s))
}

/// What happens to the value under a key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mask {
    Keep,
    /// The whole value is replaced.
    Secret,
    /// A URL whose path carries a token (a webhook): the path is replaced.
    UrlPath,
}

/// How the value under `key` is masked. `trail` holds the keys above it, `kind` is the `type` of
/// the table it is in (a notification channel's or a runtime client source's).
fn key_mask(trail: &[String], kind: Option<&str>, key: &str) -> Mask {
    let is = |t: &str| kind.is_some_and(|k| k.eq_ignore_ascii_case(t));
    if secret_key(key)
        || key.eq_ignore_ascii_case("headers")
        // On a public ntfy server the topic is the password.
        || (key == "topic" && is("ntfy"))
    {
        return Mask::Secret;
    }
    let log_export = matches!(trail, [.., a, b] if a == "log_export" && b == "http");
    let otlp = matches!(trail, [.., a] if a == "otlp");
    if (key == "url" && (is("webhook") || log_export)) || (key == "endpoint" && otlp) {
        return Mask::UrlPath;
    }
    Mask::Keep
}

/// Settings that hold client data or zone-like content, left out of a configuration copy and
/// counted instead: where (the keys above), the key, and what it is.
const OMITTED: &[(&[&str], &str, &str)] = &[
    (&["filtering"], "client", "[[filtering.client]]"),
    (&["filtering"], "group", "[[filtering.group]]"),
    (&["filtering"], "rules", "filtering rules"),
    (&["filtering"], "rewrites", "filtering rewrites"),
    (&["dhcp", "scope"], "reservations", "DHCP reservations"),
    (
        &["anomalies", "mute"],
        "clients",
        "anomaly mute client names",
    ),
    (&["default_records"], "records", "default records"),
];

fn omitted_label(trail: &[String], key: &str) -> Option<&'static str> {
    OMITTED
        .iter()
        .find(|(at, k, _)| {
            *k == key && at.len() == trail.len() && at.iter().zip(trail).all(|(a, b)| a == b)
        })
        .map(|(_, _, label)| *label)
}

struct Walk {
    secrets: usize,
    omitted: Vec<(&'static str, usize)>,
}

impl Walk {
    fn omit(&mut self, label: &'static str, what: &toml::Value) {
        let count = match what {
            toml::Value::Array(a) => a.len(),
            _ => 1,
        };
        match self.omitted.iter_mut().find(|(l, _)| *l == label) {
            Some((_, c)) => *c += count,
            None => self.omitted.push((label, count)),
        }
    }

    fn table(&mut self, t: &mut toml::Table, trail: &mut Vec<String>, all: bool) {
        let kind = t.get("type").and_then(|v| v.as_str()).map(str::to_string);
        let keys: Vec<String> = t.keys().cloned().collect();
        for k in keys {
            if let Some(label) = omitted_label(trail, &k)
                && let Some(v) = t.remove(&k)
            {
                self.omit(label, &v);
                continue;
            }
            let Some(v) = t.get_mut(&k) else { continue };
            let mask = if all {
                Mask::Secret
            } else {
                key_mask(trail, kind.as_deref(), &k)
            };
            trail.push(k);
            self.value(v, trail, mask);
            trail.pop();
        }
    }

    fn value(&mut self, v: &mut toml::Value, trail: &mut Vec<String>, mask: Mask) {
        match v {
            toml::Value::Table(t) => self.table(t, trail, mask == Mask::Secret),
            toml::Value::Array(a) => a.iter_mut().for_each(|v| self.value(v, trail, mask)),
            toml::Value::String(s) => {
                if let Some(clean) = clean_string(s, mask) {
                    *s = clean;
                    self.secrets += 1;
                }
            }
            _ if mask == Mask::Secret => {
                *v = toml::Value::String(REDACTED.into());
                self.secrets += 1;
            }
            _ => {}
        }
    }
}

/// The replacement for a string value, when it changes: a secret, or a URL without credentials,
/// query string and fragment (and, for [`Mask::UrlPath`], path).
fn clean_string(s: &str, mask: Mask) -> Option<String> {
    match mask {
        Mask::Secret => Some(REDACTED.to_string()),
        // A webhook value that is no URL is not worth guessing about.
        Mask::UrlPath if url_parts(s).is_none() => (s != REDACTED).then(|| REDACTED.to_string()),
        Mask::UrlPath => sanitize_url(s, true),
        Mask::Keep => sanitize_url(s, false),
    }
}

/// A URL's scheme and the rest after `://`; `None` for anything that is not a URL.
fn url_parts(s: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = s.split_once("://")?;
    let scheme_ok = !scheme.is_empty()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    (scheme_ok && !s.contains(char::is_whitespace)).then_some((scheme, rest))
}

/// `https://user:pass@host/x?token=1#f` becomes `https://********@host/x?********`. With
/// `mask_path`, the path goes too: `https://host/********?********`. `None`: not a URL, or
/// nothing to hide.
pub fn sanitize_url(s: &str, mask_path: bool) -> Option<String> {
    let (scheme, rest) = url_parts(s)?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let authority = match authority.rfind('@') {
        Some(at) if authority[..at] != *REDACTED => format!("{REDACTED}{}", &authority[at..]),
        _ => authority.to_string(),
    };
    let (path, extra) = tail.split_at(tail.find(['?', '#']).unwrap_or(tail.len()));
    let path = if mask_path && !path.is_empty() && path != "/" && path != format!("/{REDACTED}") {
        format!("/{REDACTED}")
    } else {
        path.to_string()
    };
    let extra = if extra.is_empty() || extra == format!("?{REDACTED}") {
        extra
    } else if extra.starts_with('?') {
        &format!("?{REDACTED}")
    } else {
        ""
    };
    let clean = format!("{scheme}://{authority}{path}{extra}");
    (clean != s).then_some(clean)
}

/// The configuration with secret values, credentials, query strings and webhook paths in URLs
/// and HTTP header values replaced, and with client data (client and group definitions, DHCP
/// reservations, rules and rewrites, ...) left out and counted in a closing comment. Returns
/// the text and how many values were masked.
pub fn config(text: &str) -> (String, usize) {
    match toml::from_str::<toml::Table>(text) {
        Ok(mut t) => {
            let mut w = Walk {
                secrets: 0,
                omitted: Vec::new(),
            };
            w.table(&mut t, &mut Vec::new(), false);
            let mut out = toml::to_string(&t).unwrap_or_else(|e| format!("cannot show: {e}"));
            if !w.omitted.is_empty() {
                out.push_str("\n# Left out of this copy (client data and DNS content):\n");
                for (label, count) in &w.omitted {
                    out.push_str(&format!("# {count} {label}\n"));
                }
            }
            (out, w.secrets)
        }
        Err(e) => (format!("cannot parse ({e}); not shown"), 0),
    }
}

/// The same rules on JSON (except for the left-out settings): values under secret-looking keys
/// (and `headers`), credentials, query strings and webhook paths in URL strings are replaced.
/// Returns how many values that was.
pub fn json(v: &mut Value) -> usize {
    let mut n = 0;
    json_value(v, &mut Vec::new(), Mask::Keep, &mut n);
    n
}

fn json_value(v: &mut Value, trail: &mut Vec<String>, mask: Mask, n: &mut usize) {
    match v {
        Value::Object(o) => {
            let kind = o.get("type").and_then(|t| t.as_str()).map(str::to_string);
            for (k, v) in o.iter_mut() {
                let m = if mask == Mask::Secret {
                    Mask::Secret
                } else {
                    key_mask(trail, kind.as_deref(), k)
                };
                trail.push(k.clone());
                json_value(v, trail, m, n);
                trail.pop();
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| json_value(v, trail, mask, n)),
        Value::Null => {}
        Value::String(s) if mask != Mask::Secret => {
            if let Some(clean) = clean_string(s, mask) {
                *s = clean;
                *n += 1;
            }
        }
        _ if mask == Mask::Secret => {
            if *v != Value::String(REDACTED.into()) {
                *n += 1;
            }
            *v = Value::String(REDACTED.into());
        }
        _ => {}
    }
}

/// What a [`Pseudonymizer`] has replaced so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RedactionCounts {
    /// Distinct IP addresses given a label.
    pub addresses: usize,
    /// Distinct MAC addresses given a label.
    pub macs: usize,
    /// Secret values masked.
    pub secrets: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Lan4,
    Pub4,
    Lan6,
    Pub6,
    Mac,
}

impl Class {
    const fn prefix(self) -> &'static str {
        match self {
            Class::Lan4 => "lan4",
            Class::Pub4 => "pub4",
            Class::Lan6 => "lan6",
            Class::Pub6 => "pub6",
            Class::Mac => "mac",
        }
    }

    const fn index(self) -> usize {
        match self {
            Class::Lan4 => 0,
            Class::Pub4 => 1,
            Class::Lan6 => 2,
            Class::Pub6 => 3,
            Class::Mac => 4,
        }
    }
}

/// Masks secrets in free text and replaces addresses by labels that stay the same for the same
/// address within one instance.
#[derive(Default)]
pub struct Pseudonymizer {
    keep_addresses: bool,
    labels: HashMap<String, String>,
    issued: [usize; 5],
    secrets: usize,
}

/// Words that mark the value after them (`token=abc`, `"password": "x"`) as a secret.
const SECRET_WORDS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "psk",
    "api_key",
    "credential",
];

impl Pseudonymizer {
    pub fn new(keep_addresses: bool) -> Self {
        Pseudonymizer {
            keep_addresses,
            ..Pseudonymizer::default()
        }
    }

    pub fn counts(&self) -> RedactionCounts {
        RedactionCounts {
            addresses: self.issued[..4].iter().sum(),
            macs: self.issued[Class::Mac.index()],
            secrets: self.secrets,
        }
    }

    /// `s` with secrets masked and (unless addresses are kept) addresses replaced.
    pub fn text(&mut self, s: &str) -> String {
        let masked = self.mask_secrets(s);
        if self.keep_addresses {
            masked
        } else {
            self.replace_addresses(&masked)
        }
    }

    fn mask_secrets(&mut self, s: &str) -> String {
        let s = self.mask_url_credentials(s);
        let lower = s.to_ascii_lowercase();
        let mut out = String::with_capacity(s.len());
        let mut at = 0;
        while at < s.len() {
            let Some((pos, word)) = SECRET_WORDS
                .iter()
                .filter_map(|w| lower[at..].find(w).map(|p| (at + p, *w)))
                .min_by_key(|(p, _)| *p)
            else {
                break;
            };
            let mut i = pos + word.len();
            let b = s.as_bytes();
            // The rest of the key (`cookie_secret`, `api_secret`) and a closing quote.
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'-') {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                i += 1;
            }
            let mut sep = i;
            while sep < b.len() && b[sep] == b' ' {
                sep += 1;
            }
            if sep >= b.len() || (b[sep] != b'=' && b[sep] != b':') {
                out.push_str(&s[at..i]);
                at = i;
                continue;
            }
            i = sep;
            i += 1;
            while i < b.len() && b[i] == b' ' {
                i += 1;
            }
            if i < b.len() && b[i] == b'"' {
                i += 1;
            }
            let start = i;
            while i < b.len() && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b'"') {
                i += 1;
            }
            out.push_str(&s[at..start]);
            if &s[start..i] == REDACTED || start == i {
                out.push_str(&s[start..i]);
            } else {
                out.push_str(REDACTED);
                self.secrets += 1;
            }
            at = i;
        }
        out.push_str(&s[at..]);
        out
    }

    fn mask_url_credentials(&mut self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(p) = rest.find("://") {
            let after = p + 3;
            out.push_str(&rest[..after]);
            rest = &rest[after..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '/' | '"' | '\'' | '?' | '#'))
                .unwrap_or(rest.len());
            match rest[..end].rfind('@') {
                Some(at) if rest[..at] != *REDACTED => {
                    out.push_str(REDACTED);
                    self.secrets += 1;
                    rest = &rest[at..];
                }
                _ => {}
            }
        }
        out.push_str(rest);
        out
    }

    fn replace_addresses(&mut self, s: &str) -> String {
        let b = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut at = 0;
        let mut i = 0;
        while i < b.len() {
            if !token_byte(b[i]) {
                i += 1;
                continue;
            }
            let start = i;
            let mut zone = false;
            while i < b.len() && (token_byte(b[i]) || (zone && zone_byte(b[i]))) {
                zone |= b[i] == b'%';
                i += 1;
            }
            let before_ok = s[..start]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_alphanumeric() || c == '_'));
            if !before_ok || i - start > 80 {
                continue;
            }
            if let Some((used, label)) = self.replace_token(&s[start..i], s[i..].chars().next()) {
                out.push_str(&s[at..start]);
                out.push_str(&label);
                at = start + used;
                i = start + used;
            }
        }
        out.push_str(&s[at..]);
        out
    }

    /// Replaces the longest leading part of `token` that is an address; returns the bytes it
    /// covered and the replacement.
    fn replace_token(&mut self, token: &str, next: Option<char>) -> Option<(usize, String)> {
        let lead = token
            .bytes()
            .take_while(|c| matches!(c, b'.' | b'-' | b'/'))
            .count();
        // The whole token, or without trailing punctuation (a sentence's full stop).
        let mut ends = vec![token.len()];
        let mut end = token.len();
        while end > lead + 1 && matches!(token.as_bytes()[end - 1], b'.' | b':' | b'-' | b'/') {
            end -= 1;
            ends.push(end);
        }
        if next.is_some_and(|c| c.is_alphanumeric() || c == '_') {
            ends.remove(0);
        }
        for end in ends {
            if let Some(found) = parse_address(&token[lead..end]) {
                let label = self.label(&found)?;
                return Some((end, format!("{}{label}{}", &token[..lead], found.suffix())));
            }
        }
        None
    }

    fn label(&mut self, a: &Address) -> Option<String> {
        let class = a.class()?;
        let key = a.key();
        let label = match self.labels.get(&key) {
            Some(l) => l.clone(),
            None => {
                self.issued[class.index()] += 1;
                let l = format!("{}-{}", class.prefix(), self.issued[class.index()]);
                self.labels.insert(key, l.clone());
                l
            }
        };
        Some(if a.bracket {
            format!("[{label}]")
        } else {
            label
        })
    }
}

fn token_byte(c: u8) -> bool {
    c.is_ascii_hexdigit() || matches!(c, b':' | b'.' | b'%' | b'[' | b']' | b'/' | b'-')
}

fn zone_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')
}

enum Kind {
    Ip(IpAddr),
    Mac([u8; 6]),
}

struct Address {
    kind: Kind,
    bracket: bool,
    /// `:port`, `/prefix` or both, kept as written.
    suffix: String,
}

impl Address {
    fn suffix(&self) -> &str {
        &self.suffix
    }

    fn key(&self) -> String {
        match &self.kind {
            Kind::Ip(ip) => ip.to_string(),
            Kind::Mac(m) => m
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        }
    }

    /// `None` for the addresses that are kept: loopback, unspecified, documentation, multicast.
    fn class(&self) -> Option<Class> {
        match &self.kind {
            Kind::Mac(_) => Some(Class::Mac),
            Kind::Ip(IpAddr::V4(a)) => class4(*a),
            Kind::Ip(IpAddr::V6(a)) => match a.to_ipv4_mapped() {
                Some(v4) => class4(v4),
                None => class6(*a),
            },
        }
    }
}

fn class4(a: Ipv4Addr) -> Option<Class> {
    let o = a.octets();
    let documentation = a.is_documentation();
    if a.is_loopback()
        || a.is_unspecified()
        || a.is_multicast()
        || a.is_broadcast()
        || documentation
    {
        return None;
    }
    let cgnat = o[0] == 100 && (64..128).contains(&o[1]);
    Some(if a.is_private() || a.is_link_local() || cgnat {
        Class::Lan4
    } else {
        Class::Pub4
    })
}

fn class6(a: Ipv6Addr) -> Option<Class> {
    let s = a.segments();
    if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
        return None;
    }
    if s[0] == 0x2001 && s[1] == 0x0db8 {
        return None;
    }
    let ula = s[0] & 0xfe00 == 0xfc00;
    let link_local = s[0] & 0xffc0 == 0xfe80;
    Some(if ula || link_local {
        Class::Lan6
    } else {
        Class::Pub6
    })
}

fn digits(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_digit())
}

/// `:port` and/or `/prefix` after an address; the part as written, or `None` when it is neither.
fn tail(rest: &str, allow_port: bool) -> Option<String> {
    if rest.is_empty() {
        return Some(String::new());
    }
    let (port, prefix) = match rest.split_once('/') {
        Some((p, x)) => (p, Some(x)),
        None => (rest, None),
    };
    if let Some(p) = prefix
        && !digits(p, 3)
    {
        return None;
    }
    if !port.is_empty() {
        let p = port.strip_prefix(':')?;
        if !allow_port || !digits(p, 5) {
            return None;
        }
    }
    Some(rest.to_owned())
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let sep = if s.contains(':') { ':' } else { '-' };
    let parts: Vec<&str> = s.split(sep).collect();
    if parts.len() != 6 || parts.iter().any(|p| p.len() != 2) {
        return None;
    }
    let mut m = [0u8; 6];
    for (b, p) in m.iter_mut().zip(parts) {
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

fn parse_v6(s: &str) -> Option<Ipv6Addr> {
    let addr = s.split_once('%').map_or(s, |(a, _)| a);
    if addr.matches(':').count() < 2 {
        return None;
    }
    addr.parse().ok()
}

fn parse_address(c: &str) -> Option<Address> {
    if let Some(rest) = c.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let ip = parse_v6(inner)?;
        return Some(Address {
            kind: Kind::Ip(IpAddr::V6(ip)),
            bracket: true,
            suffix: tail(after, true)?,
        });
    }
    if let Some(mac) = parse_mac(c) {
        return Some(Address {
            kind: Kind::Mac(mac),
            bracket: false,
            suffix: String::new(),
        });
    }
    if c.contains('.') && !c.contains("::") && c.matches(':').count() <= 1 {
        let end = c.find([':', '/']).unwrap_or(c.len());
        let ip: Ipv4Addr = c[..end].parse().ok()?;
        return Some(Address {
            kind: Kind::Ip(IpAddr::V4(ip)),
            bracket: false,
            suffix: tail(&c[end..], true)?,
        });
    }
    let (addr, prefix) = match c.split_once('/') {
        Some((a, p)) if digits(p, 3) => (a, format!("/{p}")),
        Some(_) => return None,
        None => (c, String::new()),
    };
    let ip = parse_v6(addr)?;
    Some(Address {
        kind: Kind::Ip(IpAddr::V6(ip)),
        bracket: false,
        suffix: prefix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets_are_removed() {
        let text = r#"
listen = ["0.0.0.0:53"]
forwarders = ["https://user:hunter2@dns.example/dns-query", "1.1.1.1"]
[http]
cookie_secret = "abc"
[proxy]
address = "proxy.example:1080"
password = "p"
[[tsig_key]]
name = "k"
secret = "c2VjcmV0"
[log_export.http]
url = "https://logs.example/in"
headers = { Authorization = "Bearer xyz" }
[otlp]
endpoint = "https://otel.example/OTLPPATH"
headers = { Authorization = "Bearer otlp-token" }
[cluster]
shared_secret = 12345
[[runtime_clients.source]]
name = "fw"
type = "opnsense"
url = "https://192.0.2.1"
api_key = "opn-key"
api_secret = "opn-secret"
[[runtime_clients.source]]
name = "udm"
type = "unifi"
url = "https://192.0.2.2"
username = "ro"
password = "unifi-pass"
[[runtime_clients.source]]
name = "dns"
type = "technitium"
url = "http://192.0.2.3:5380"
token = "tech-token"
"#;
        let (out, n) = config(text);
        for secret in [
            "hunter2",
            "abc",
            "\"p\"",
            "c2VjcmV0",
            "Bearer xyz",
            "Bearer otlp-token",
            "OTLPPATH",
            "12345",
            "opn-key",
            "opn-secret",
            "unifi-pass",
            "tech-token",
        ] {
            assert!(!out.contains(secret), "{secret} left in:\n{out}");
        }
        assert!(
            out.contains("https://********@dns.example/dns-query"),
            "{out}"
        );
        assert!(
            out.contains("proxy.example:1080") && out.contains("1.1.1.1"),
            "{out}"
        );
        assert!(out.contains("https://logs.example/********"), "{out}");
        assert!(out.contains("https://otel.example/********"), "{out}");
        assert_eq!(n, 13);
        assert!(config("not = [valid").0.contains("cannot parse"));
    }

    #[test]
    fn json_keys_and_urls() {
        let mut v = serde_json::json!({
            "name": "x",
            "cookie_secret": "abc",
            "n": {"token": 5, "list": [{"password": "p"}], "url": "https://u:p@h.example/x"},
            "headers": {"Authorization": "Bearer z"},
            "empty": null
        });
        let n = json(&mut v);
        let text = v.to_string();
        for s in ["abc", "\"p\"", "Bearer z", "u:p@"] {
            assert!(!text.contains(s), "{s} in {text}");
        }
        assert_eq!(n, 5);
        assert_eq!(v["name"], "x");
        assert_eq!(v["n"]["url"], "https://********@h.example/x");
    }

    #[test]
    fn urls_lose_their_query_strings_and_webhook_paths() {
        let text = r#"
[[filtering.filter_list]]
name = "private list"
url = "https://lists.example/hosts.txt?key=LISTKEY&x=1#frag"
[[filtering.filter_list]]
name = "credentialed list"
url = "https://listuser:LISTPASS@lists.example/private.txt"
[[filtering.filter_list]]
name = "public list"
url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
[log_export.http]
url = "https://logs.example/ingest/PATHTOKEN?api=QUERYTOKEN"
[[notifications.channel]]
name = "hook"
type = "webhook"
url = "https://hooks.example/trigger/HOOKTOKEN/with/more?k=HOOKQUERY"
[[notifications.channel]]
name = "chat"
type = "slack"
webhook_url = "https://hooks.slack.com/services/T000/B000/SLACKTOKEN"
[[notifications.channel]]
name = "push"
type = "ntfy"
url = "https://ntfy.example/prefix?auth=NTFYQUERY"
topic = "NTFYTOPIC"
[[notifications.channel]]
name = "gotify"
type = "gotify"
url = "https://gotify.example/path"
token = "GOTIFYTOKEN"
"#;
        let (out, n) = config(text);
        for leaked in [
            "LISTKEY",
            "LISTPASS",
            "listuser",
            "frag",
            "PATHTOKEN",
            "QUERYTOKEN",
            "HOOKTOKEN",
            "HOOKQUERY",
            "SLACKTOKEN",
            "NTFYQUERY",
            "NTFYTOPIC",
            "GOTIFYTOKEN",
            "with/more",
        ] {
            assert!(!out.contains(leaked), "{leaked} left in:\n{out}");
        }
        for kept in [
            "https://lists.example/hosts.txt?********",
            "https://********@lists.example/private.txt",
            "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
            "https://logs.example/********?********",
            "https://hooks.example/********?********",
            "https://ntfy.example/prefix?********",
            "https://gotify.example/path",
        ] {
            assert!(out.contains(kept), "{kept} missing from:\n{out}");
        }
        assert_eq!(n, 8);
        // Masking again changes nothing.
        assert_eq!(config(&out).0, out);
    }

    #[test]
    fn json_urls_follow_the_same_rules() {
        let mut v = serde_json::json!({
            "log_export": {"http": {"url": "https://logs.example/in/TOK?a=B"}},
            "notifications": {"channel": [
                {"type": "webhook", "url": "https://h.example/T1/T2"},
                {"type": "ntfy", "url": "https://ntfy.example/x", "topic": "T3"},
            ]},
            "list": {"url": "https://l.example/a.txt?key=K"},
            "text": "not a url ? with spaces",
        });
        json(&mut v);
        let text = v.to_string();
        for s in ["TOK", "T1", "T2", "T3", "key=K", "a=B"] {
            assert!(!text.contains(s), "{s} in {text}");
        }
        assert_eq!(v["list"]["url"], "https://l.example/a.txt?********");
        assert_eq!(
            v["notifications"]["channel"][1]["url"],
            "https://ntfy.example/x"
        );
        assert_eq!(v["text"], "not a url ? with spaces");
    }

    #[test]
    fn client_data_is_left_out_and_counted() {
        let text = r#"
listen = ["0.0.0.0:53"]
[filtering]
protection = true
rules = ["||ads.example^", "||x.example^$client='kids-tablet'"]
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]
[[filtering.group]]
name = "kids"
networks = ["192.168.50.0/24"]
[[filtering.client]]
name = "kids-tablet"
ids = ["192.168.50.20", "aa:bb:cc:dd:ee:ff"]
[[filtering.client]]
name = "other"
ids = ["host:laptop"]
[dhcp]
enabled = true
[[dhcp.scope]]
name = "lan"
range = ["192.168.1.100", "192.168.1.199"]
reservations = [{ mac = "aa:bb:cc:dd:ee:01", address = "192.168.1.10", host_name = "nas" }, { mac = "aa:bb:cc:dd:ee:02", address = "192.168.1.11" }]
[[anomalies.mute]]
name = "TV"
clients = ["Living room TV"]
[[default_records]]
zones = ["*"]
records = ["www CNAME @"]
"#;
        let (out, _) = config(text);
        for leaked in [
            "kids",
            "192.168.50",
            "aa:bb:cc",
            "nas",
            "laptop",
            "Living room",
            "www CNAME",
            "ads.example",
        ] {
            assert!(!out.contains(leaked), "{leaked} left in:\n{out}");
        }
        for kept in [
            "listen = [\"0.0.0.0:53\"]",
            "protection = true",
            "range = [",
            "name = \"lan\"",
            "# 2 [[filtering.client]]",
            "# 1 [[filtering.group]]",
            "# 2 filtering rules",
            "# 1 filtering rewrites",
            "# 2 DHCP reservations",
            "# 1 anomaly mute client names",
            "# 1 default records",
        ] {
            assert!(out.contains(kept), "{kept} missing from:\n{out}");
        }
        assert!(toml::from_str::<toml::Table>(&out).is_ok(), "{out}");
        assert!(!config("listen = []").0.contains("Left out"));
    }

    fn mask(keep: bool, s: &str) -> String {
        Pseudonymizer::new(keep).text(s)
    }

    #[test]
    fn addresses_get_stable_labels() {
        let mut p = Pseudonymizer::new(false);
        let out = p.text(
            "a 192.168.7.23 b 192.168.7.23:5353 c 8.8.8.8 d [2001:4860::1]:853 e fd00::5/64 \
             f 192.168.7.24/24 g fe80::1%eth0 h 192.168.7.23.",
        );
        assert_eq!(
            out,
            "a lan4-1 b lan4-1:5353 c pub4-1 d [pub6-1]:853 e lan6-1/64 f lan4-2/24 g lan6-2 h lan4-1."
        );
        let c = p.counts();
        assert_eq!((c.addresses, c.macs, c.secrets), (6, 0, 0));
        // Another call keeps the labels.
        assert_eq!(p.text("again 8.8.8.8"), "again pub4-1");
    }

    #[test]
    fn mac_addresses_in_both_forms_share_a_label() {
        let mut p = Pseudonymizer::new(false);
        let out = p.text("aa:bb:cc:dd:ee:01 AA-BB-CC-DD-EE-01 aa:bb:cc:dd:ee:02");
        assert_eq!(out, "mac-1 mac-1 mac-2");
        assert_eq!(p.counts().macs, 2);
        assert_eq!(p.counts().addresses, 0);
    }

    #[test]
    fn some_addresses_are_kept() {
        let s = "127.0.0.1:53 0.0.0.0 ::1 :: 192.0.2.7 2001:db8::9 224.0.0.251 ff02::fb [::1]:853";
        assert_eq!(mask(false, s), s);
    }

    #[test]
    fn keeping_addresses_still_masks_secrets() {
        let s = "client 10.1.2.3 aa:bb:cc:dd:ee:01 token=abc password: hunter2 \"secret\":\"zz\" \
                 url https://u:pw@h.example/x";
        let out = mask(true, s);
        assert!(
            out.contains("10.1.2.3") && out.contains("aa:bb:cc:dd:ee:01"),
            "{out}"
        );
        for gone in ["abc", "hunter2", "zz\"", "u:pw"] {
            assert!(!out.contains(gone), "{gone} in {out}");
        }
        assert!(out.contains("token=********") && out.contains("https://********@h.example/x"));
        let mut p = Pseudonymizer::new(true);
        p.text(s);
        assert_eq!(p.counts().secrets, 4);
    }

    #[test]
    fn secrets_are_masked_in_text() {
        let out = mask(false, "x api_key=KEY1, cookie_secret = S2 end Token: T3");
        assert_eq!(
            out,
            "x api_key=********, cookie_secret = ******** end Token: ********"
        );
        assert_eq!(
            mask(false, "the token was rejected"),
            "the token was rejected"
        );
    }

    #[test]
    fn plain_text_is_left_alone() {
        for s in [
            "12:34:56 started",
            "2026-12-31T13:50:24.511Z INFO netronym 1.2.3 up",
            "deadbeef cafe added face",
            "version v1.2.3.4 build",
            "10.0.0.1x",
        ] {
            assert_eq!(mask(false, s), s);
        }
    }

    #[test]
    fn the_example_line() {
        let mut p = Pseudonymizer::new(false);
        assert_eq!(
            p.text("client 192.168.7.23 aa:bb:cc:dd:ee:01 token=abc"),
            "client lan4-1 mac-1 token=********"
        );
    }
}
