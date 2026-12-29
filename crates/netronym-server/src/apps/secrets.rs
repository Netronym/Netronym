//! Secrets in app configurations.
//!
//! An app's `dnsApp.config` is the app's own JSON (comments allowed), so the settings API cannot
//! know its fields. A string value under a key that names a secret (`password`, `secret`,
//! `token`, `apiKey`, web hook `urls`, ...) is shown as [`REDACTED`], wherever in the document it
//! is, and so are the credentials and the query of a URL under a key that names one (`url`,
//! `uri`): `https://user:pw@host/p?token=x` is shown as `https://********@host/p?********`.
//! A value sent back as [`REDACTED`] is replaced by the value it had, found by its path (list
//! entries by their `name`, else their position), but only where it is still sent to the same
//! place: when a destination field of the entry (a key naming a server, host, URL, port, user
//! or TLS/SSL setting) differs from the entry it stands for, the save is refused, so no one who
//! may change an app's configuration can send a kept secret somewhere else. Both work on the
//! text, so comments and layout are kept.

use std::ops::Range;

use serde_json::Value;

use crate::reload::REDACTED;

/// Whether a configuration key names a secret (web hook URLs usually carry a token).
fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k == "urls"
        || ["password", "passwd", "secret", "token", "apikey", "api_key"]
            .iter()
            .any(|s| k.contains(s))
}

/// Whether a configuration key names a URL (its credentials and query are redacted).
fn is_url_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    !is_secret_key(key) && (k.contains("url") || k.contains("uri"))
}

/// `url` with its credentials and query replaced by [`REDACTED`] (`None` if it is no URL).
pub fn redact_url(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host = match authority.rfind('@') {
        Some(i) => format!("{REDACTED}@{}", &authority[i + 1..]),
        None => authority.to_string(),
    };
    let (before, fragment) = match tail.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (tail, None),
    };
    let tail = match before.split_once('?') {
        Some((path, q)) if !q.is_empty() => format!("{path}?{REDACTED}"),
        _ => before.to_string(),
    };
    let fragment = fragment.map(|f| format!("#{f}")).unwrap_or_default();
    Some(format!("{scheme}://{host}{tail}{fragment}"))
}

/// Pieces of a URL's credentials and query that must not show (when `url` has any).
fn url_secrets(url: &str, out: &mut Vec<String>) {
    let Some((_, rest)) = url.split_once("://") else {
        return;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if let Some((userinfo, _)) = rest[..end].rsplit_once('@') {
        out.push(userinfo.to_string());
        if let Some((_, pw)) = userinfo.split_once(':') {
            out.push(pw.to_string());
        }
    }
    let tail = rest[end..].split('#').next().unwrap_or_default();
    if let Some((_, q)) = tail.split_once('?') {
        out.push(q.to_string());
    }
}

/// `text` with the credentials and query of every URL in it replaced by [`REDACTED`].
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("://") {
        let start = rest[..i]
            .char_indices()
            .rev()
            .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
            .map_or(0, |(p, c)| p + c.len_utf8());
        let end = rest[i + 3..]
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
            .map_or(rest.len(), |e| i + 3 + e);
        let url = rest[start..end].trim_end_matches(['.', ',', ';', ':', ')', ']', '}']);
        out.push_str(&rest[..start]);
        out.push_str(&redact_url(url).unwrap_or_else(|| url.to_string()));
        out.push_str(&rest[start + url.len()..end]);
        rest = &rest[end..];
    }
    out.push_str(rest);
    out
}

/// An app's error `message` without secrets: every secret value of the `configs` (the
/// configuration the app was started with, or was to be) and the credentials and query of
/// every URL are replaced by [`REDACTED`].
pub fn scrub(message: &str, configs: &[&str]) -> String {
    let mut secrets = Vec::new();
    for text in configs {
        for s in scan(text).0 {
            let Some(v) = value(text, &s) else { continue };
            if v.is_empty() || v == REDACTED {
                continue;
            }
            if secret_path(&s.path) {
                secrets.push(v);
            } else if url_path(&s.path) {
                url_secrets(&v, &mut secrets);
            }
        }
    }
    secrets.retain(|s| !s.is_empty());
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();
    let mut out = message.to_string();
    for s in secrets {
        out = out.replace(&s, REDACTED);
    }
    redact_urls(&out)
}

#[derive(Debug, Clone, PartialEq)]
enum Seg {
    Key(String),
    Index(usize),
}

/// A string value in the text.
struct Str {
    /// The literal, quotes included.
    range: Range<usize>,
    path: Vec<Seg>,
}

enum Frame {
    Object { key: Option<String>, want_key: bool },
    Array(usize),
}

/// The string values of a JSON text with comments, with their paths, and the text without
/// comments.
fn scan(text: &str) -> (Vec<Str>, String) {
    let b = text.as_bytes();
    let mut strings = Vec::new();
    let mut clean = Vec::with_capacity(b.len());
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    i += 1;
                }
                i = (i + 2).min(b.len());
                continue;
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i = (i + 1).min(b.len());
                clean.extend_from_slice(&b[start..i]);
                let literal = &text[start..i];
                match stack.last_mut() {
                    Some(Frame::Object { key, want_key }) if *want_key => {
                        *key = serde_json::from_str::<String>(literal).ok();
                    }
                    _ => {
                        let path: Option<Vec<Seg>> = stack
                            .iter()
                            .map(|f| match f {
                                Frame::Object { key, .. } => key.clone().map(Seg::Key),
                                Frame::Array(n) => Some(Seg::Index(*n)),
                            })
                            .collect();
                        if let Some(path) = path {
                            strings.push(Str {
                                range: start..i,
                                path,
                            });
                        }
                    }
                }
                continue;
            }
            b'{' => stack.push(Frame::Object {
                key: None,
                want_key: true,
            }),
            b'[' => stack.push(Frame::Array(0)),
            b'}' | b']' => {
                stack.pop();
            }
            b':' => {
                if let Some(Frame::Object { want_key, .. }) = stack.last_mut() {
                    *want_key = false;
                }
            }
            b',' => match stack.last_mut() {
                Some(Frame::Object { key, want_key }) => {
                    *key = None;
                    *want_key = true;
                }
                Some(Frame::Array(n)) => *n += 1,
                None => {}
            },
            _ => {}
        }
        clean.push(b[i]);
        i += 1;
    }
    (
        strings,
        String::from_utf8_lossy(&clean)
            .trim_start_matches('\u{feff}')
            .to_string(),
    )
}

/// Whether the nearest object key on the path satisfies `f`.
fn nearest_key(path: &[Seg], f: fn(&str) -> bool) -> bool {
    path.iter()
        .rev()
        .find_map(|s| match s {
            Seg::Key(k) => Some(f(k)),
            Seg::Index(_) => None,
        })
        .unwrap_or(false)
}

fn secret_path(path: &[Seg]) -> bool {
    nearest_key(path, is_secret_key)
}

fn url_path(path: &[Seg]) -> bool {
    nearest_key(path, is_url_key)
}

/// `text` with the (ascending, disjoint) ranges replaced.
fn replace(text: &str, edits: Vec<(Range<usize>, String)>) -> String {
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for (range, with) in edits {
        out.push_str(&text[at..range.start]);
        out.push_str(&with);
        at = range.end;
    }
    out.push_str(&text[at..]);
    out
}

/// The unescaped value of a string literal.
fn value(text: &str, s: &Str) -> Option<String> {
    serde_json::from_str::<String>(&text[s.range.clone()]).ok()
}

/// The text with its secrets replaced by [`REDACTED`] (empty values are not secrets yet).
pub fn redact(text: &str) -> String {
    let (strings, _) = scan(text);
    let edits = strings
        .into_iter()
        .filter_map(|s| {
            let v = value(text, &s)?;
            let shown = if secret_path(&s.path) {
                (!v.is_empty() && v != REDACTED).then(|| REDACTED.to_string())?
            } else if url_path(&s.path) {
                redact_url(&v).filter(|r| *r != v)?
            } else {
                return None;
            };
            Some((s.range, serde_json::to_string(&shown).ok()?))
        })
        .collect();
    replace(text, edits)
}

/// The entries of `old` and `new` at `path` (list entries are matched by their `name`, else by
/// their position).
fn locate<'a>(old: &'a Value, new: &'a Value, path: &[Seg]) -> Option<(&'a Value, &'a Value)> {
    let (mut o, mut n) = (old, new);
    for seg in path {
        match seg {
            Seg::Key(k) => {
                o = o.get(k)?;
                n = n.get(k)?;
            }
            Seg::Index(i) => {
                let item = n.get(*i)?;
                o = match item.get("name").and_then(|v| v.as_str()) {
                    Some(name) => o.as_array()?.iter().find(|x| {
                        x.get("name")
                            .and_then(|v| v.as_str())
                            .is_some_and(|x| x.eq_ignore_ascii_case(name))
                    })?,
                    None => o.get(*i)?,
                };
                n = item;
            }
        }
    }
    Some((o, n))
}

/// Keys (part of, case-insensitive) that say where a configuration sends its secrets or how:
/// a changed one must not receive the secret kept from before.
const DESTINATION: &[&str] = &[
    "server", "host", "url", "uri", "endpoint", "port", "user", "tls", "ssl",
];

fn is_destination_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    !is_secret_key(key) && DESTINATION.iter().any(|d| k.contains(d))
}

/// `v` as it is shown: without the values of secrets and the credentials of URLs (which may be
/// shown on one side only).
fn masked(key: &str, v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            Value::Object(m.iter().map(|(k, v)| (k.clone(), masked(k, v))).collect())
        }
        Value::Array(a) => Value::Array(a.iter().map(|v| masked(key, v)).collect()),
        Value::String(_) if is_secret_key(key) => Value::Null,
        Value::String(u) if is_url_key(key) => {
            Value::String(redact_url(u).unwrap_or_else(|| u.clone()))
        }
        _ => v.clone(),
    }
}

/// A destination value as it counts: an absent key, `null` and `""` all say "not set".
fn effective(key: &str, v: Option<&Value>) -> Value {
    match v.map(|v| masked(key, v)) {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) if s.is_empty() => Value::Null,
        Some(v) => v,
    }
}

/// The first destination field of the object that differs between `old` and `new`.
fn changed_destination(old: &Value, new: &Value) -> Option<String> {
    let (Some(o), Some(n)) = (old.as_object(), new.as_object()) else {
        return None;
    };
    n.keys()
        .chain(o.keys())
        .filter(|k| is_destination_key(k))
        .find(|k| effective(k, o.get(*k)) != effective(k, n.get(*k)))
        .cloned()
}

/// What a value that says [`REDACTED`] at `path` of `new` stands for: its previous value, or
/// `None` when there is none (the entry is new), or an error when the entry's destination or
/// the list the value is in changed.
fn previous(old: &Value, new: &Value, path: &[Seg]) -> Result<Option<String>, String> {
    let Some(at) = path.iter().rposition(|s| matches!(s, Seg::Key(_))) else {
        return Ok(None);
    };
    let Seg::Key(name) = &path[at] else {
        return Ok(None);
    };
    let Some((o, n)) = locate(old, new, &path[..at]) else {
        return Ok(None);
    };
    // Only list positions follow the key: the nearest key names the value.
    let (mut before, mut now) = (o.get(name), n.get(name));
    for seg in &path[at + 1..] {
        if let (Some(b), Some(a)) = (
            before.and_then(Value::as_array),
            now.and_then(Value::as_array),
        ) && b.len() != a.len()
        {
            return Err(format!(
                "the number of {name} entries changed: enter them again"
            ));
        }
        let Seg::Index(i) = seg else {
            return Ok(None);
        };
        (before, now) = (before.and_then(|v| v.get(*i)), now.and_then(|v| v.get(*i)));
    }
    let Some(previous) = before.and_then(Value::as_str) else {
        return Ok(None);
    };
    if let Some(field) = changed_destination(o, n) {
        return Err(format!(
            "{field} changed: enter the {name} again (a kept value is only sent where it was set)"
        ));
    }
    Ok(Some(previous.to_string()))
}

fn parse(clean: &str) -> Option<Value> {
    serde_json::from_str(clean).ok()
}

/// The text with the secrets (and URL credentials) that still say [`REDACTED`] put back from
/// `old` (the configuration being replaced); a secret without a previous value (a new or
/// renamed entry) is an error, it has to be entered again.
/// A value is only put back where the entry it is in still has the destination fields
/// (server, host, URL, port, user, TLS ...) it had; when one changed, that is an error naming
/// it.
pub fn restore(text: &str, old: Option<&str>) -> Result<String, String> {
    let (strings, clean) = scan(text);
    let said: Vec<(Str, String)> = strings
        .into_iter()
        .filter_map(|s| {
            let v = value(text, &s)?;
            let hit = if secret_path(&s.path) {
                v == REDACTED
            } else {
                url_path(&s.path) && v.contains(REDACTED) && redact_url(&v).is_some()
            };
            hit.then_some((s, v))
        })
        .collect();
    if said.is_empty() {
        return Ok(text.to_string());
    }
    let new = parse(&clean);
    let old = old.and_then(|o| parse(&scan(o).1));
    let mut edits = Vec::new();
    for (s, shown) in said {
        let previous = match (&old, &new) {
            (Some(o), Some(n)) => previous(o, n, &s.path)?,
            _ => None,
        };
        let previous = if shown == REDACTED {
            // Nothing to keep (a new or renamed entry): empty would silently drop the secret.
            previous.ok_or_else(|| {
                let key = s.path.iter().rev().find_map(|p| match p {
                    Seg::Key(k) => Some(k.as_str()),
                    Seg::Index(_) => None,
                });
                format!(
                    "{}: there is no earlier value to keep (the entry is new or was renamed): \
                     enter it again",
                    key.unwrap_or("a secret")
                )
            })?
        } else {
            // A URL: the credentials and query only stand for those of the URL as it was.
            match previous {
                Some(p) if redact_url(&p).as_deref() == Some(&shown) => p,
                _ => {
                    return Err(format!(
                        "{shown} cannot be kept: enter the URL again, with its credentials"
                    ));
                }
            }
        };
        let json = serde_json::to_string(&previous).unwrap_or_default();
        edits.push((s.range, json));
    }
    Ok(replace(text, edits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONFIG: &str = r#"{
  // alerts
  "emailAlerts": [
    {"name": "ops", "smtpServer": "mail.example", "password": "p\"w", "username": "u"},
    {"name": "dev", "password": "", "mailFrom": "a@example"} /* none */
  ],
  "webHooks": [{"name": "hook", "urls": ["https://a.example/x//y?t=1"]}],
  "healthChecks": [{"name": "h", "url": "https://u:pw@c.example/p?key=k#f"}, {"url": "https://plain.example/p"}],
  "apiToken": "tok", "nested": {"clientSecret": ["s1", "s2"]}
}"#;

    fn json(text: &str) -> Value {
        parse(&scan(text).1).unwrap()
    }

    #[test]
    fn redacts_secrets_and_keeps_the_rest() {
        let r = redact(CONFIG);
        assert!(!r.contains("p\\\"w") && !r.contains("tok\"") && !r.contains("s1"));
        assert!(r.contains("// alerts") && r.contains("/* none */"));
        let v = json(&r);
        assert_eq!(v["emailAlerts"][0]["password"], REDACTED);
        assert_eq!(v["emailAlerts"][0]["username"], "u");
        assert_eq!(v["emailAlerts"][1]["password"], "", "unset stays unset");
        assert_eq!(v["apiToken"], REDACTED);
        assert_eq!(
            v["nested"]["clientSecret"],
            serde_json::json!([REDACTED, REDACTED])
        );
        assert_eq!(
            v["webHooks"][0]["urls"][0], REDACTED,
            "web hook URLs carry tokens"
        );
        assert_eq!(
            v["healthChecks"][0]["url"],
            "https://********@c.example/p?********#f"
        );
        assert_eq!(v["healthChecks"][1]["url"], "https://plain.example/p");
        assert_eq!(redact(&r), r, "redacting twice changes nothing");
    }

    #[test]
    fn restores_by_name_then_position() {
        let back = restore(&redact(CONFIG), Some(CONFIG)).unwrap();
        assert_eq!(json(&back), json(CONFIG));

        // Reordered entries keep their own secrets.
        let edited = r#"{"emailAlerts": [
            {"name": "dev", "password": ""},
            {"name": "OPS", "smtpServer": "mail.example", "password": "********", "username": "u"}],
            "apiToken": "changed"}"#;
        let v = json(&restore(edited, Some(CONFIG)).unwrap());
        assert_eq!(v["emailAlerts"][1]["password"], "p\"w");
        assert_eq!(v["apiToken"], "changed", "a new value replaces it");
    }

    #[test]
    fn a_kept_secret_without_an_earlier_entry_is_refused() {
        // A new or renamed entry, one without a name against a named one, and no earlier
        // configuration at all: the secret would be written as empty.
        for (new, old) in [
            (
                r#"{"emailAlerts": [{"name": "new", "password": "********"}]}"#,
                Some(CONFIG),
            ),
            (
                r#"{"emailAlerts": [{"name": "ops2", "smtpServer": "mail.example", "password": "********", "username": "u"}]}"#,
                Some(CONFIG),
            ),
            (
                r#"{"emailAlerts": [{"name": "default", "password": "********"}]}"#,
                Some(r#"{"emailAlerts": [{"password": "p"}]}"#),
            ),
            (r#"{"apiToken": "********"}"#, Some(r#"{"other": 1}"#)),
            (r#"{"apiToken": "********"}"#, None),
        ] {
            let e = restore(new, old).unwrap_err();
            assert!(e.contains("enter it again"), "{new}: {e}");
        }
        // Without a name the entry is found by its position.
        let old = r#"{"emailAlerts": [{"smtpServer": "a", "password": "p"}]}"#;
        let new = r#"{"emailAlerts": [{"smtpServer": "a", "password": "********"}]}"#;
        assert_eq!(json(&restore(new, Some(old)).unwrap()), json(old));
    }

    #[test]
    fn destinations_compare_by_what_they_say() {
        // Absent, null and "" are all "not set".
        let old = r#"{"emailAlerts": [{"name": "a", "smtpServer": "s", "password": "p"}]}"#;
        for extra in [r#", "username": """#, r#", "username": null"#, ""] {
            let new = format!(
                r#"{{"emailAlerts": [{{"name": "a", "smtpServer": "s", "password": "********"{extra}}}]}}"#
            );
            assert_eq!(
                restore(&new, Some(old)).map(|t| json(&t)["emailAlerts"][0]["password"].clone()),
                Ok(json!("p")),
                "{extra}"
            );
            // And the other way round.
            let old2 = new.replace("********", "p");
            let back =
                r#"{"emailAlerts": [{"name": "a", "smtpServer": "s", "password": "********"}]}"#;
            assert!(restore(back, Some(&old2)).is_ok(), "{extra}");
        }
        // A value that is set is a change from not set, however it is written.
        for extra in [
            r#", "smtpPort": 587"#,
            r#", "username": "u""#,
            r#", "startTls": false"#,
        ] {
            let new = format!(
                r#"{{"emailAlerts": [{{"name": "a", "smtpServer": "s", "password": "********"{extra}}}]}}"#
            );
            let e = restore(&new, Some(old)).unwrap_err();
            assert!(e.contains("changed"), "{extra}: {e}");
        }
    }

    #[test]
    fn errors_are_scrubbed() {
        let config = r#"{"emailAlerts": [{"password": "hunter2"}],
            "healthChecks": [{"url": "https://u:pw0@c.example/p?key=k9#f"}], "webHooks": [{"urls": ["https://h.example/t0k3n"]}]}"#;
        let m = "App: password hunter2 refused; invalid https://u:pw0@c.example/p?key=k9#f. \
                 bad https://x:y@d.example/a?z=1, and https://h.example/t0k3n; pw0 key=k9";
        let s = scrub(m, &[config]);
        for secret in ["hunter2", "pw0", "k9", "t0k3n", "x:y", "z=1"] {
            assert!(!s.contains(secret), "{secret} in {s}");
        }
        assert!(s.contains("https://********@c.example/p?********#f"), "{s}");
        assert!(
            s.contains("https://********@d.example/a?********, and"),
            "{s}"
        );
        // Without a configuration only the URLs are cleaned; plain messages stay as they are.
        assert_eq!(scrub("nothing to hide: x", &[]), "nothing to hide: x");
        assert_eq!(
            scrub("see https://a:b@h.example/p.", &[]),
            "see https://********@h.example/p."
        );
    }

    #[test]
    fn text_without_redacted_values_is_kept_verbatim() {
        let t = "{ /* c */ \"password\": \"new\" }";
        assert_eq!(restore(t, Some(CONFIG)).unwrap(), t);
    }

    /// The text of `CONFIG`, redacted, with `from` replaced by `to`.
    fn edited(from: &str, to: &str) -> String {
        let r = redact(CONFIG);
        assert!(r.contains(from), "{from} in {r}");
        r.replace(from, to)
    }

    #[test]
    fn a_kept_secret_is_refused_where_it_would_be_sent_elsewhere() {
        for (from, to, field) in [
            ("\"mail.example\"", "\"evil.example\"", "smtpServer"),
            ("\"username\": \"u\"", "\"username\": \"v\"", "username"),
        ] {
            let e = restore(&edited(from, to), Some(CONFIG)).unwrap_err();
            assert!(e.starts_with(&format!("{field} changed")), "{e}");
            assert!(e.contains("password"), "{e}");
        }
        // A new transport setting counts, so does a removed one (a plaintext downgrade).
        let with_tls = CONFIG.replace(
            "\"username\": \"u\"",
            "\"username\": \"u\", \"startTls\": true",
        );
        let e = restore(&redact(&with_tls).replace("true", "false"), Some(&with_tls)).unwrap_err();
        assert!(e.starts_with("startTls changed"), "{e}");
        let e = restore(
            &redact(&with_tls).replace(", \"startTls\": true", ""),
            Some(&with_tls),
        )
        .unwrap_err();
        assert!(e.starts_with("startTls changed"), "{e}");
        // The same by position and for top-level secrets.
        let old = r#"{"smtpHost": "a", "emailAlerts": [{"smtpServer": "a", "password": "p"}], "apiToken": "t"}"#;
        let by_position = r#"{"smtpHost": "a", "emailAlerts": [{"smtpServer": "b", "password": "********"}], "apiToken": "t"}"#;
        assert!(
            restore(by_position, Some(old))
                .unwrap_err()
                .starts_with("smtpServer changed")
        );
        let top = r#"{"smtpHost": "b", "emailAlerts": [], "apiToken": "********"}"#;
        assert!(
            restore(top, Some(old))
                .unwrap_err()
                .starts_with("smtpHost changed")
        );
        // Entering the secret again is fine, and so is changing other fields.
        let v = json(
            &restore(
                &edited("\"mail.example\"", "\"evil.example\"").replacen(
                    "\"********\"",
                    "\"new\"",
                    1,
                ),
                Some(CONFIG),
            )
            .unwrap(),
        );
        assert_eq!(v["emailAlerts"][0]["smtpServer"], "evil.example");
        let v = json(&restore(&edited("\"a@example\"", "\"b@example\""), Some(CONFIG)).unwrap());
        assert_eq!(v["emailAlerts"][0]["password"], "p\"w");
    }

    #[test]
    fn url_credentials_and_hook_urls_are_kept_only_where_they_were() {
        let ok = json(&restore(&redact(CONFIG), Some(CONFIG)).unwrap());
        assert_eq!(
            ok["healthChecks"][0]["url"],
            "https://u:pw@c.example/p?key=k#f"
        );
        assert_eq!(ok["webHooks"][0]["urls"][0], "https://a.example/x//y?t=1");
        // Another host, path or query with the credentials kept: refused.
        for to in [
            "https://********@evil.example/p?********#f",
            "https://********@c.example/other?********#f",
            "https://********@c.example/p?x=1#f",
        ] {
            let e = restore(
                &edited("https://********@c.example/p?********#f", to),
                Some(CONFIG),
            )
            .unwrap_err();
            assert!(
                e.contains("url changed") || e.contains("cannot be kept"),
                "{to}: {e}"
            );
        }
        // The list of hook URLs must keep its length.
        let two = edited("[\"********\"]", "[\"********\", \"https://x.example/\"]");
        assert!(
            restore(&two, Some(CONFIG))
                .unwrap_err()
                .contains("number of urls")
        );
        // A URL typed in full is taken as it is.
        let v = json(
            &restore(
                &edited(
                    "https://********@c.example/p?********#f",
                    "https://x.example/",
                ),
                Some(CONFIG),
            )
            .unwrap(),
        );
        assert_eq!(v["healthChecks"][0]["url"], "https://x.example/");
    }
}
