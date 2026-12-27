//! One filtering rule (urlfilter `rules/{rule,host,network,clients}.go`).
//!
//! A line is, in this order: empty or a comment (`!`, `#`), a cosmetic rule (skipped: it only
//! means something to browsers), a hosts-file line (`IP name...`, or a bare domain name, which
//! blocks with `0.0.0.0`), or an adblock-style network rule (`[@@]pattern[$modifiers]`).
//!
//! Only network rules that make sense for a host name are kept ("host-level" rules: no
//! `$domain`, no browser-only modifiers); [`NetworkRule::is_host_level`] tells them apart.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use netronym_proto::Rtype;

use crate::pattern::Matcher;
use crate::rewrite::DnsRewrite;

/// Identifies the rule list a rule came from.
pub type ListId = u32;

/// Why a line is not a valid rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RuleError(String);

impl RuleError {
    pub(crate) fn new(msg: impl Into<String>) -> RuleError {
        RuleError(msg.into())
    }
}

/// A parsed rule.
#[derive(Debug)]
pub enum Rule {
    /// A hosts-file line or a bare domain name.
    Host(HostRule),
    /// An adblock-style rule.
    Network(Box<NetworkRule>),
}

impl Rule {
    /// Parses one line. `Ok(None)` for empty lines, comments and cosmetic rules.
    pub fn parse(line: &str, list: ListId) -> Result<Option<Rule>, RuleError> {
        let line = line.trim();
        if line.is_empty() || is_comment(line) || is_cosmetic(line) {
            return Ok(None);
        }
        if let Some(h) = HostRule::parse(line, list) {
            return Ok(Some(Rule::Host(h)));
        }
        NetworkRule::parse(line, list).map(|r| Some(Rule::Network(Box::new(r))))
    }
}

fn is_comment(line: &str) -> bool {
    match line.as_bytes()[0] {
        b'!' => true,
        b'#' => line.len() == 1 || !COSMETIC_MARKERS.iter().any(|m| line.starts_with(m)),
        _ => false,
    }
}

/// Longest first, as urlfilter tries them.
const COSMETIC_MARKERS: [&str; 12] = [
    "#@$?#", "#@?#", "#@$#", "#$?#", "#@%#", "#@#", "#?#", "#$#", "#%#", "$@$", "##", "$$",
];

/// urlfilter's `isCosmetic`: looks at the first `#` and the first `$` only, and not when a
/// space precedes them (`0.0.0.0 host ## comment` is a hosts line).
fn is_cosmetic(line: &str) -> bool {
    b"#$".iter().any(|&c| {
        let Some(i) = line.bytes().position(|b| b == c) else {
            return false;
        };
        if i > 0 && line.as_bytes()[i - 1] == b' ' {
            return false;
        }
        COSMETIC_MARKERS.iter().any(|m| line[i..].starts_with(m))
    })
}

/// urlfilter's `ufnet.IsDomainName`: LDH labels, a final label of two or more characters that
/// starts and ends with a letter, `xn--` labels at least 8 characters long.
pub(crate) fn is_domain_name(name: &str) -> bool {
    fn label_ok(l: &str) -> bool {
        !l.is_empty()
            && l.len() <= 63
            && !(l.starts_with("xn--") && l.len() < 8)
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    }
    if name.len() > 253 {
        return false;
    }
    let mut labels = name.split('.').peekable();
    while let Some(l) = labels.next() {
        if !label_ok(l) {
            return false;
        }
        if labels.peek().is_none() {
            let b = l.as_bytes();
            return b.len() >= 2
                && b[0].is_ascii_alphabetic()
                && b[b.len() - 1].is_ascii_alphabetic();
        }
    }
    false
}

/// A hosts-file rule: the names resolve to (are blocked with) the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRule {
    /// `0.0.0.0` for a bare domain name.
    pub ip: IpAddr,
    /// The names, lowercased.
    pub hostnames: Vec<String>,
    /// The rule as written.
    pub text: String,
    /// The list it came from.
    pub list: ListId,
}

impl HostRule {
    fn parse(line: &str, list: ListId) -> Option<HostRule> {
        let body = match line.find('#') {
            Some(i) if i > 0 => &line[..i],
            _ => line,
        };
        let mut fields = body.split([' ', '\t']).filter(|f| !f.is_empty());
        let first = fields.next()?;
        let rest: Vec<String> = fields.map(str::to_ascii_lowercase).collect();
        let (ip, hostnames) = if rest.is_empty() {
            if !is_domain_name(first) {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                vec![first.to_ascii_lowercase()],
            )
        } else {
            (first.parse().ok()?, rest)
        };
        Some(HostRule {
            ip,
            hostnames,
            text: line.to_string(),
            list,
        })
    }
}

/// Modifier flags (urlfilter `NetworkRuleOption`).
pub(crate) mod opt {
    pub const THIRD_PARTY: u32 = 1 << 0;
    pub const MATCH_CASE: u32 = 1 << 1;
    pub const IMPORTANT: u32 = 1 << 2;
    pub const BADFILTER: u32 = 1 << 3;
    pub const ELEMHIDE: u32 = 1 << 4;
    pub const GENERICHIDE: u32 = 1 << 5;
    pub const GENERICBLOCK: u32 = 1 << 6;
    pub const JSINJECT: u32 = 1 << 7;
    pub const URLBLOCK: u32 = 1 << 8;
    pub const CONTENT: u32 = 1 << 9;
    pub const EXTENSION: u32 = 1 << 10;
    pub const STEALTH: u32 = 1 << 11;
    pub const EMPTY: u32 = 1 << 12;
    pub const MP4: u32 = 1 << 13;
    pub const POPUP: u32 = 1 << 14;
    pub const BLOCK_ONLY: u32 = EMPTY | MP4 | POPUP;
    pub const ALLOW_ONLY: u32 =
        CONTENT | ELEMHIDE | EXTENSION | GENERICBLOCK | GENERICHIDE | JSINJECT | STEALTH | URLBLOCK;
    pub const HOST_LEVEL: u32 = IMPORTANT | BADFILTER;
}

/// Request types (urlfilter `RequestType`). A DNS query is always a document request.
pub(crate) mod rtypes {
    pub const DOCUMENT: u16 = 1 << 0;
    pub const NAMES: [&str; 12] = [
        "document",
        "subdocument",
        "script",
        "stylesheet",
        "object",
        "image",
        "xmlhttprequest",
        "media",
        "font",
        "websocket",
        "ping",
        "other",
    ];
}

/// `$client` values: names (persistent client names) and networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Clients {
    names: BTreeSet<String>,
    nets: Vec<(IpAddr, u8)>,
}

impl Clients {
    fn add(&mut self, client: &str) {
        let net = match client.parse::<IpAddr>() {
            Ok(ip) => Some((ip, if ip.is_ipv4() { 32 } else { 128 })),
            Err(_) => client.split_once('/').and_then(|(a, l)| {
                let ip: IpAddr = a.parse().ok()?;
                let len: u8 = l
                    .parse()
                    .ok()
                    .filter(|&l| l <= if ip.is_ipv4() { 32 } else { 128 })?;
                Some((ip, len))
            }),
        };
        match net {
            Some((ip, len)) => {
                let n = (mask(ip, len), len);
                if !self.nets.contains(&n) {
                    self.nets.push(n);
                    self.nets.sort_by(cmp_net);
                }
            }
            None => {
                self.names.insert(client.to_string());
            }
        }
    }

    fn matches(&self, name: Option<&str>, ip: Option<IpAddr>) -> bool {
        name.is_some_and(|n| self.names.contains(n))
            || ip.is_some_and(|ip| self.nets.iter().any(|&(net, len)| contains(net, len, ip)))
    }
}

fn cmp_net(a: &(IpAddr, u8), b: &(IpAddr, u8)) -> Ordering {
    (a.0.is_ipv6(), a.1, a.0).cmp(&(b.0.is_ipv6(), b.1, b.0))
}

pub(crate) fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = if len == 0 {
                0
            } else {
                u32::MAX << (32 - len as u32)
            };
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len as u32)
            };
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

pub(crate) fn contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    net.is_ipv4() == ip.is_ipv4() && mask(ip, len) == net
}

/// The modifiers most rules don't have, kept out of line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Modifiers {
    pub has_domains: bool,
    pub permitted_types: u16,
    pub restricted_types: u16,
    pub permitted_dnstypes: Vec<Rtype>,
    pub restricted_dnstypes: Vec<Rtype>,
    pub denyallow: Vec<String>,
    pub permitted_tags: BTreeSet<String>,
    pub restricted_tags: BTreeSet<String>,
    pub permitted_clients: Option<Clients>,
    pub restricted_clients: Option<Clients>,
}

impl Modifiers {
    fn has_restrictions(&self) -> bool {
        self.has_domains
            || self.permitted_clients.is_some()
            || self.restricted_clients.is_some()
            || !self.permitted_tags.is_empty()
            || !self.restricted_tags.is_empty()
            || !self.permitted_dnstypes.is_empty()
            || !self.restricted_dnstypes.is_empty()
            || !self.denyallow.is_empty()
    }
}

/// An adblock-style rule.
#[derive(Debug)]
pub struct NetworkRule {
    /// The rule as written.
    pub text: String,
    /// The list it came from.
    pub list: ListId,
    /// An exception (`@@`).
    pub allow: bool,
    /// The `$dnsrewrite` value, if any.
    pub dnsrewrite: Option<DnsRewrite>,
    pub(crate) pattern: String,
    pub(crate) enabled: u32,
    pub(crate) disabled: u32,
    pub(crate) mods: Modifiers,
    pub(crate) matcher: Matcher,
}

impl NetworkRule {
    fn parse(text: &str, list: ListId) -> Result<NetworkRule, RuleError> {
        if text.is_empty() || text == "@@" {
            return Err(RuleError::new("the rule is too short"));
        }
        let (body, allow) = match text.strip_prefix("@@") {
            Some(b) => (b, true),
            None => (text, false),
        };
        let (pattern, options) = if body.len() > 1
            && body.starts_with('/')
            && body.ends_with('/')
            && !body.contains("replace=")
        {
            (body.to_string(), String::new())
        } else {
            split_options(body)
        };
        let mut rule = NetworkRule {
            text: text.to_string(),
            list,
            allow,
            dnsrewrite: None,
            pattern,
            enabled: 0,
            disabled: 0,
            mods: Modifiers::default(),
            matcher: Matcher::Nothing,
        };
        rule.load_options(&options)?;
        let original = rule.pattern.clone();
        if let Some(p) = rule.pattern.strip_suffix("/*") {
            rule.pattern = format!("{p}^");
        }
        let too_wide = matches!(original.as_str(), "||" | "|" | "*" | "") || original.len() < 3;
        if too_wide && !rule.mods.has_restrictions() {
            return Err(RuleError::new("the rule matches too much"));
        }
        rule.matcher = Matcher::new(&rule.pattern);
        Ok(rule)
    }

    /// Whether the rule applies to host names at all (urlfilter `IsHostLevelNetworkRule`).
    pub fn is_host_level(&self) -> bool {
        !self.mods.has_domains
            && !(self.mods.permitted_types != 0 && self.mods.restricted_types != 0)
            && self.disabled == 0
            && self.enabled & !opt::HOST_LEVEL == 0
    }

    /// `$important`.
    pub fn is_important(&self) -> bool {
        self.enabled & opt::IMPORTANT != 0
    }

    /// `$badfilter`.
    pub fn is_badfilter(&self) -> bool {
        self.enabled & opt::BADFILTER != 0
    }

    fn set_option(&mut self, option: u32, enabled: bool) -> Result<(), RuleError> {
        if self.allow && option & opt::BLOCK_ONLY == option {
            return Err(RuleError::new("the modifier cannot be used in exceptions"));
        }
        if !self.allow && option & opt::ALLOW_ONLY == option {
            return Err(RuleError::new(
                "the modifier can only be used in exceptions",
            ));
        }
        if enabled {
            self.enabled |= option;
        } else {
            self.disabled |= option;
        }
        Ok(())
    }

    fn load_options(&mut self, options: &str) -> Result<(), RuleError> {
        if options.is_empty() {
            return Ok(());
        }
        for o in split_escaped(options, ',') {
            let (name, value) = match o.find('=') {
                Some(i) if i > 0 => (&o[..i], &o[i + 1..]),
                _ => (o.as_str(), ""),
            };
            self.set_modifier(name, value)?;
        }
        let document_only = opt::JSINJECT
            | opt::ELEMHIDE
            | opt::CONTENT
            | opt::URLBLOCK
            | opt::GENERICBLOCK
            | opt::GENERICHIDE
            | opt::EXTENSION
            | opt::POPUP;
        if self.enabled & document_only != 0 {
            self.mods.permitted_types = rtypes::DOCUMENT;
        }
        Ok(())
    }

    fn set_modifier(&mut self, name: &str, value: &str) -> Result<(), RuleError> {
        let flag = |n: &str| -> Option<(u32, bool)> {
            Some(match n {
                "third-party" | "~first-party" => (opt::THIRD_PARTY, true),
                "~third-party" | "first-party" => (opt::THIRD_PARTY, false),
                "match-case" => (opt::MATCH_CASE, true),
                "~match-case" => (opt::MATCH_CASE, false),
                "important" => (opt::IMPORTANT, true),
                "badfilter" => (opt::BADFILTER, true),
                "elemhide" => (opt::ELEMHIDE, true),
                "generichide" => (opt::GENERICHIDE, true),
                "genericblock" => (opt::GENERICBLOCK, true),
                "jsinject" => (opt::JSINJECT, true),
                "urlblock" => (opt::URLBLOCK, true),
                "content" => (opt::CONTENT, true),
                "stealth" => (opt::STEALTH, true),
                "popup" => (opt::POPUP, true),
                "empty" => (opt::EMPTY, true),
                "mp4" => (opt::MP4, true),
                "extension" => (opt::EXTENSION, true),
                _ => return None,
            })
        };
        if let Some((o, enabled)) = flag(name) {
            return self.set_option(o, enabled);
        }
        let (negated, bare) = match name.strip_prefix('~') {
            Some(b) => (true, b),
            None => (false, name),
        };
        if let Some(i) = rtypes::NAMES.iter().skip(1).position(|&n| n == bare) {
            let bit = 1u16 << (i + 1);
            if negated {
                self.mods.restricted_types |= bit;
            } else {
                self.mods.permitted_types |= bit;
            }
            return Ok(());
        }
        match name {
            "~extension" => self.enabled ^= opt::EXTENSION,
            "document" => {
                let r = self.set_option(opt::ELEMHIDE, true);
                for o in [opt::JSINJECT, opt::URLBLOCK, opt::CONTENT, opt::EXTENSION] {
                    let _ = self.set_option(o, true);
                }
                r?;
            }
            "dnstype" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $dnstype"));
                }
                for t in value.split('|') {
                    let (restricted, t) = match t.strip_prefix('~') {
                        Some(t) => (true, t),
                        None => (false, t),
                    };
                    let rt = rtype_from_name(t)?;
                    if restricted {
                        self.mods.restricted_dnstypes.push(rt);
                    } else {
                        self.mods.permitted_dnstypes.push(rt);
                    }
                }
            }
            "dnsrewrite" => self.dnsrewrite = Some(DnsRewrite::parse(value)?),
            "domain" => {
                parse_domains(value)?;
                self.mods.has_domains = true;
            }
            "denyallow" => {
                let (permitted, restricted) = parse_domains(value)?;
                if !restricted.is_empty() || permitted.is_empty() {
                    return Err(RuleError::new(format!(
                        "invalid $denyallow value {value:?}"
                    )));
                }
                if permitted.iter().any(|d| d.ends_with(".*")) {
                    return Err(RuleError::new("$denyallow does not take wildcard TLDs"));
                }
                self.mods.denyallow = permitted;
            }
            "ctag" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $ctag"));
                }
                for t in value.split('|') {
                    let (restricted, t) = match t.strip_prefix('~') {
                        Some(t) => (true, t),
                        None => (false, t),
                    };
                    if !t
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(RuleError::new(format!("invalid $ctag {value:?}")));
                    }
                    if restricted {
                        self.mods.restricted_tags.insert(t.to_string());
                    } else {
                        self.mods.permitted_tags.insert(t.to_string());
                    }
                }
            }
            "client" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $client"));
                }
                for c in split_escaped(value, '|') {
                    let (restricted, c) = parse_client(&c)?;
                    let set = if restricted {
                        &mut self.mods.restricted_clients
                    } else {
                        &mut self.mods.permitted_clients
                    };
                    set.get_or_insert_with(Clients::default).add(&c);
                }
            }
            "respgeo" => return Err(RuleError::new("$respgeo is not supported")),
            _ => return Err(RuleError::new(format!("unknown modifier {name:?}"))),
        }
        Ok(())
    }

    /// urlfilter `calcRuleSpecs`: how specific the rule is, for ties.
    fn specificity(&self) -> u32 {
        let m = &self.mods;
        self.enabled.count_ones()
            + self.disabled.count_ones()
            + m.permitted_types.count_ones()
            + m.restricted_types.count_ones()
            + u32::from(m.has_domains)
            + u32::from(!m.permitted_dnstypes.is_empty() || !m.restricted_dnstypes.is_empty())
            + u32::from(!m.permitted_tags.is_empty() || !m.restricted_tags.is_empty())
            + u32::from(m.permitted_clients.is_some() || m.restricted_clients.is_some())
            + u32::from(!m.denyallow.is_empty())
    }

    /// urlfilter `IsHigherPriority`: important exceptions, then important rules, then exceptions,
    /// then the more specific rule.
    pub(crate) fn outranks(&self, other: &NetworkRule) -> bool {
        let (imp, other_imp) = (self.is_important(), other.is_important());
        if imp && self.allow && !other.allow {
            return true;
        }
        if other_imp && other.allow && !self.allow {
            return false;
        }
        if imp != other_imp {
            return imp;
        }
        if self.allow != other.allow {
            return self.allow;
        }
        if self.mods.has_domains && !other.mods.has_domains {
            return true;
        }
        self.specificity() > other.specificity()
    }

    /// Whether this `$badfilter` rule disables `other`: the same rule apart from `$badfilter`.
    pub(crate) fn negates(&self, other: &NetworkRule) -> bool {
        self.is_badfilter()
            && self.allow == other.allow
            && self.pattern == other.pattern
            && self.enabled ^ opt::BADFILTER == other.enabled
            && self.disabled == other.disabled
            && self.mods == other.mods
            && self.dnsrewrite == other.dnsrewrite
    }

    /// The modifier checks of urlfilter's `NetworkRule.Match` that apply to DNS requests.
    pub(crate) fn matches_modifiers(&self, req: &crate::engine::Request<'_>, host: &str) -> bool {
        let m = &self.mods;
        // Third-party requests never happen for host names.
        if self.enabled & opt::THIRD_PARTY != 0 {
            return false;
        }
        if m.permitted_types != 0 && m.permitted_types & rtypes::DOCUMENT == 0 {
            return false;
        }
        if m.restricted_types & rtypes::DOCUMENT != 0 {
            return false;
        }
        if !m.denyallow.is_empty()
            && (host.parse::<IpAddr>().is_ok()
                || m.denyallow.iter().any(|d| is_same_or_sub(host, d)))
        {
            return false;
        }
        if m.restricted_dnstypes.contains(&req.qtype)
            || (!m.permitted_dnstypes.is_empty() && !m.permitted_dnstypes.contains(&req.qtype))
        {
            return false;
        }
        if !m.permitted_tags.is_empty() || !m.restricted_tags.is_empty() {
            let has = |set: &BTreeSet<String>| req.client_tags.iter().any(|t| set.contains(t));
            if has(&m.restricted_tags) {
                return false;
            }
            if !m.permitted_tags.is_empty() && !has(&m.permitted_tags) {
                return false;
            }
        }
        if let Some(c) = &m.restricted_clients
            && c.matches(req.client_name, req.client_ip)
        {
            return false;
        }
        if let Some(c) = &m.permitted_clients {
            return c.matches(req.client_name, req.client_ip);
        }
        true
    }
}

fn is_same_or_sub(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Splits at the last `$` that isn't escaped; `\$` in the options becomes `$`.
fn split_options(body: &str) -> (String, String) {
    let b = body.as_bytes();
    let mut escaped = false;
    for i in (0..b.len()).rev() {
        if b[i] != b'$' {
            continue;
        }
        if i > 0 && b[i - 1] == b'\\' {
            escaped = true;
            continue;
        }
        let options = &body[i + 1..];
        let options = if escaped {
            options.replace("\\$", "$")
        } else {
            options.to_string()
        };
        return (body[..i].to_string(), options);
    }
    (body.to_string(), String::new())
}

/// urlfilter `splitWithEscapeCharacter` with `\` as the escape: empty parts are dropped.
fn split_escaped(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&sep) {
            cur.push(sep);
            chars.next();
        } else if c == sep {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// `$domain`/`$denyallow` lists: `a.com|~b.com`, wildcard TLDs (`example.*`) allowed.
fn parse_domains(value: &str) -> Result<(Vec<String>, Vec<String>), RuleError> {
    if value.is_empty() {
        return Err(RuleError::new("no domains specified"));
    }
    let (mut permitted, mut restricted) = (Vec::new(), Vec::new());
    for d in value.split('|') {
        let (neg, d) = match d.strip_prefix('~') {
            Some(d) => (true, d),
            None => (false, d),
        };
        if !is_domain_name(d) && !d.ends_with(".*") {
            return Err(RuleError::new(format!("invalid domain in {value:?}")));
        }
        let d = d.to_ascii_lowercase();
        if neg {
            restricted.push(d);
        } else {
            permitted.push(d);
        }
    }
    Ok((permitted, restricted))
}

/// urlfilter `parseClient`: `~` negates; quotes are removed; `\,` and escaped quotes unescaped.
fn parse_client(input: &str) -> Result<(bool, String), RuleError> {
    let (restricted, mut c) = match input.strip_prefix('~') {
        Some(c) => (true, c.to_string()),
        None => (false, input.to_string()),
    };
    let b = c.as_bytes();
    let quote = (b.len() >= 2 && (b[0] == b'\'' || b[0] == b'"') && b[0] == b[b.len() - 1])
        .then(|| b[0] as char);
    if quote.is_some() {
        c = c[1..c.len() - 1].to_string();
    }
    c = c.replace("\\,", ",");
    if let Some(q) = quote {
        c = c.replace(&format!("\\{q}"), &q.to_string());
    }
    if c.is_empty() {
        return Err(RuleError::new(format!("invalid $client value {input:?}")));
    }
    Ok((restricted, c))
}

/// Record types by mnemonic; `NONE` and `RESERVED` are refused (urlfilter `strToRRType`).
pub(crate) fn rtype_from_name(s: &str) -> Result<Rtype, RuleError> {
    if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("reserved") {
        return Err(RuleError::new("the record type is none or reserved"));
    }
    Rtype::from_mnemonic(s)
        .filter(|t| t.0 != 0)
        .ok_or_else(|| RuleError::new(format!("unknown record type {s:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> NetworkRule {
        match Rule::parse(s, 1) {
            Ok(Some(Rule::Network(r))) => *r,
            other => panic!("{s}: {other:?}"),
        }
    }

    #[test]
    fn line_kinds() {
        for skip in [
            "",
            "   ",
            "! comment",
            "#",
            "# comment",
            "example.org##.ad",
            "##.banner",
            "example.org#@#.x",
            "example.org$$script",
        ] {
            assert!(matches!(Rule::parse(skip, 1), Ok(None)), "{skip}");
        }
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 Ads.Example  tracker.example # c", 1)
        else {
            panic!()
        };
        assert_eq!(h.hostnames, ["ads.example", "tracker.example"]);
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 a.example#c", 1) else {
            panic!()
        };
        assert_eq!(h.hostnames, ["a.example"]);
        let Ok(Some(Rule::Host(h))) = Rule::parse("example.org", 1) else {
            panic!()
        };
        assert_eq!(h.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 jackbootedroom.com  ## phishing", 1)
        else {
            panic!()
        };
        assert_eq!(h.hostnames, ["jackbootedroom.com"]);
        assert!(matches!(
            Rule::parse("||example.org^", 1),
            Ok(Some(Rule::Network(_)))
        ));
        assert!(matches!(Rule::parse("example", 1), Ok(Some(Rule::Host(_)))));
        assert!(matches!(Rule::parse("ample", 1), Ok(Some(Rule::Host(_)))));
        assert!(matches!(
            Rule::parse("amp_le", 1),
            Ok(Some(Rule::Network(_)))
        ));
    }

    #[test]
    fn domain_names() {
        assert!(
            is_domain_name("example.org")
                && is_domain_name("localhost")
                && is_domain_name("xn--d1acufc.xn--p1ai")
        );
        assert!(
            !is_domain_name("example.o")
                && !is_domain_name("example.org.")
                && !is_domain_name("ex_ample.org")
        );
        assert!(
            !is_domain_name("xn--a.org") && !is_domain_name("-a.org") && !is_domain_name("a.1org")
        );
    }

    #[test]
    fn modifiers() {
        let r = net(
            "@@||example.org^$important,dnstype=A|~AAAA,client='Frank\\'s laptop'|10.0.0.0/8,ctag=device_pc",
        );
        assert!(r.allow && r.is_important() && r.is_host_level());
        assert_eq!(r.mods.permitted_dnstypes, [Rtype::A]);
        assert_eq!(r.mods.restricted_dnstypes, [Rtype::AAAA]);
        let c = r.mods.permitted_clients.as_ref().unwrap();
        assert!(c.matches(Some("Frank's laptop"), None));
        assert!(c.matches(None, Some("10.1.2.3".parse().unwrap())));
        assert!(!c.matches(Some("frank's laptop"), Some("11.0.0.1".parse().unwrap())));
        assert!(!net("||example.org^$domain=example.com").is_host_level());
        assert!(!net("||example.org^$~third-party").is_host_level());
        assert!(!net("||example.org^$match-case").is_host_level());
        assert!(net("||example.org^$script").is_host_level());
        assert!(!net("||example.org^$script,~image").is_host_level());
        assert_eq!(net("||example.org/*").pattern, "||example.org^");
        assert_eq!(net(r"/ads\$/").pattern, r"/ads\$/");
        assert_eq!(
            net(r"||x.org^$dnsrewrite=NOERROR;TXT;a\$b")
                .dnsrewrite
                .unwrap()
                .value
                .unwrap()
                .to_string(),
            "\"a$b\""
        );
        for bad in [
            "@@",
            "||",
            "*",
            "a_",
            "||example.org^$unknown",
            "||example.org^$respgeo=us",
            "||example.org^$denyallow=~a.com",
            "||example.org^$denyallow=a.*",
            "||example.org^$ctag=Bad",
            "||example.org^$dnstype=NONE",
            "||example.org^$client=",
            "@@||example.org^$popup",
            "||example.org^$elemhide",
            "||example.org^$document",
            "||x.org^$dnsrewrite=a;b",
        ] {
            assert!(Rule::parse(bad, 1).is_err(), "{bad}");
        }
        assert!(Rule::parse("*$client=127.0.0.1", 1).is_ok());
    }

    #[test]
    fn priority() {
        let block = net("||example.org^");
        let allow = net("@@||example.org^");
        let important = net("||example.org^$important");
        let important_allow = net("@@||example.org^$important");
        let specific = net("||example.org^$dnstype=A");
        assert!(allow.outranks(&block) && !block.outranks(&allow));
        assert!(important.outranks(&allow) && !allow.outranks(&important));
        assert!(important_allow.outranks(&important) && !important.outranks(&important_allow));
        assert!(specific.outranks(&block) && !block.outranks(&specific));
        assert!(net("||example.org^$badfilter").negates(&block));
        assert!(!net("||example.org^$badfilter").negates(&specific));
        assert!(!net("@@||example.org^$badfilter").negates(&block));
    }
}
