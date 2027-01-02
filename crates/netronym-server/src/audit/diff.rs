//! Structural differences of JSON documents, secret handling and size caps.

use serde_json::Value;

use super::{Op, UrlKey};

/// What a secret shows as once its fingerprint is dropped.
const MASKED: &str = crate::reload::REDACTED;
/// Marks a secret that still carries its fingerprint (so a change of it can be told).
const FINGERPRINTED: &str = "********#";
/// Separates a redacted URL from the fingerprint of its credentials and query.
const URL_FINGERPRINT: char = '\u{1f}';

const TOTAL_LIMIT: usize = 64 << 10;
const OP_LIMIT: usize = 16 << 10;
const ITEM_LIMIT: usize = 50;
const RECORD_LIMIT: usize = 500;
const TOO_LARGE: &str = "(too large to show)";

/// FNV-1a, for the fingerprints of settings secrets, which only live while a difference is
/// computed. Stored fingerprints (list URLs) are keyed: see [`fingerprint_url`].
fn hash(text: &str) -> String {
    let h = text.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{h:016x}")
}

fn fingerprint(text: &str) -> String {
    format!("{FINGERPRINTED}{}", hash(text))
}

/// `url` with its credentials and query hidden (as `redact_url`), followed by a fingerprint of
/// those, so a change of only a secret can be told. [`mask`] drops the fingerprint. A URL
/// without credentials or query, or one already redacted, is returned as it is.
///
/// The fingerprint is stored in the history's snapshots, so it is an HMAC-SHA256 under `key`
/// (kept outside `audit.db`), cut to 16 hex characters: a leaked `audit.db` does not allow
/// guessing a password offline. Without a key the URL carries no fingerprint.
pub fn fingerprint_url(url: &str, key: &UrlKey) -> String {
    if url.contains(URL_FINGERPRINT) {
        return url.to_string();
    }
    let Some(shown) = crate::recordtypes::redact_url(url).filter(|s| s != url) else {
        return url.to_string();
    };
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let user = authority.rfind('@').map_or("", |i| &authority[..i]);
    let query = rest
        .split('#')
        .next()
        .and_then(|r| r.split_once('?'))
        .map_or("", |(_, q)| q);
    match key.mac(&format!("{user}\n{query}")) {
        Some(mac) => format!("{shown}{URL_FINGERPRINT}{mac}"),
        None => shown,
    }
}

/// Whether `path` is (or holds, or lies under) the filter lists of `[filtering]`.
fn list_path(path: &str) -> bool {
    path == "filtering"
        || path
            .strip_prefix("filtering.filter_list")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['[', '.']))
}

fn redact_strings(v: &mut Value) {
    match v {
        Value::String(s) => *s = crate::recordtypes::redact_urls(s),
        Value::Array(a) => a.iter_mut().for_each(redact_strings),
        Value::Object(o) => o.values_mut().for_each(redact_strings),
        _ => {}
    }
}

/// Hides the credentials and query of the URLs in the operations on filter lists. Entries
/// are immutable, and the first version of the history recorded list URLs in full, so this is
/// done whenever entries are read.
pub fn redact_list_urls(ops: &mut [Op]) {
    for op in ops.iter_mut().filter(|o| list_path(&o.path)) {
        for v in op
            .old
            .iter_mut()
            .chain(op.new.iter_mut())
            .chain(op.added.iter_mut())
            .chain(op.removed.iter_mut())
        {
            redact_strings(v);
        }
    }
}

/// Replaces every secret of a settings document by `********#<fingerprint>`, so a change of a
/// secret can be told from none without keeping its value. [`mask`] drops the fingerprints.
pub fn fingerprint_secrets(v: &mut Value) {
    crate::reload::for_each_secret(v, &mut |s, _| {
        let text = match s.as_str() {
            Some(t) => t.to_string(),
            None => s.to_string(),
        };
        *s = fingerprint(&text).into();
    });
}

/// The differences between two documents, with paths starting at `prefix` (none: at the root).
pub fn diff_at(prefix: &str, old: &Value, new: &Value) -> Vec<Op> {
    let mut out = Vec::new();
    walk(prefix, old, new, &mut out);
    out
}

/// [`diff_at`] from the root.
pub fn diff(old: &Value, new: &Value) -> Vec<Op> {
    diff_at("", old, new)
}

fn join(prefix: &str, key: &str) -> String {
    if prefix.is_empty() {
        key.to_string()
    } else {
        format!("{prefix}.{key}")
    }
}

fn walk(path: &str, old: &Value, new: &Value, out: &mut Vec<Op>) {
    if old == new {
        return;
    }
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
            keys.sort();
            keys.dedup();
            for k in keys {
                let p = join(path, k);
                match (a.get(k), b.get(k)) {
                    (Some(x), Some(y)) => walk(&p, x, y, out),
                    (Some(x), None) => out.push(Op {
                        path: p,
                        old: Some(x.clone()),
                        ..Op::default()
                    }),
                    (None, Some(y)) => out.push(Op {
                        path: p,
                        new: Some(y.clone()),
                        ..Op::default()
                    }),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(a), Value::Array(b)) => array(path, a, b, out),
        _ => out.push(Op {
            path: path.to_string(),
            old: Some(old.clone()),
            new: Some(new.clone()),
            ..Op::default()
        }),
    }
}

/// How an element is named in a path (`client[laptop]`): strings plain unless they hold
/// characters that would make the path ambiguous.
fn key_text(v: &Value) -> String {
    match v {
        Value::String(s) if !s.contains(['[', ']', '.']) => s.clone(),
        other => other.to_string(),
    }
}

/// The first of `id`, `name` and `username` every element has with a unique plain value.
fn identity(a: &[Value], b: &[Value]) -> Option<&'static str> {
    if a.iter().chain(b).any(|v| !v.is_object()) {
        return None;
    }
    ["id", "name", "username"].into_iter().find(|key| {
        [a, b].iter().all(|side| {
            let mut seen = Vec::new();
            side.iter().all(|v| match v.get(*key) {
                Some(k @ (Value::String(_) | Value::Number(_))) if !seen.contains(&k) => {
                    seen.push(k);
                    true
                }
                _ => false,
            })
        })
    })
}

fn array(path: &str, a: &[Value], b: &[Value], out: &mut Vec<Op>) {
    if let Some(key) = identity(a, b) {
        for x in a {
            let k = &x[key];
            let p = format!("{path}[{}]", key_text(k));
            match b.iter().find(|y| &y[key] == k) {
                Some(y) => walk(&p, x, y, out),
                None => out.push(Op {
                    path: p,
                    old: Some(x.clone()),
                    ..Op::default()
                }),
            }
        }
        for y in b {
            let k = &y[key];
            if !a.iter().any(|x| &x[key] == k) {
                out.push(Op {
                    path: format!("{path}[{}]", key_text(k)),
                    new: Some(y.clone()),
                    ..Op::default()
                });
            }
        }
    } else if a.iter().chain(b).all(|v| !v.is_object() && !v.is_array()) {
        let mut added: Vec<Value> = b.to_vec();
        let mut removed = Vec::new();
        for x in a {
            match added.iter().position(|y| y == x) {
                Some(i) => {
                    added.remove(i);
                }
                None => removed.push(x.clone()),
            }
        }
        out.push(Op {
            path: path.to_string(),
            reordered: added.is_empty() && removed.is_empty(),
            added,
            removed,
            ..Op::default()
        });
    } else if a.len() == b.len() {
        for (i, (x, y)) in a.iter().zip(b).enumerate() {
            walk(&format!("{path}[{i}]"), x, y, out);
        }
    } else {
        out.push(Op {
            path: path.to_string(),
            old: Some(Value::Array(a.to_vec())),
            new: Some(Value::Array(b.to_vec())),
            ..Op::default()
        });
    }
}

/// `url` without the fingerprint [`fingerprint_url`] added.
pub fn url_shown(url: &str) -> &str {
    url.split_once(URL_FINGERPRINT)
        .map_or(url, |(shown, _)| shown)
}

/// What a string that carries a fingerprint shows as.
fn without_fingerprint(s: &str) -> Option<String> {
    if s.starts_with(FINGERPRINTED) {
        return Some(MASKED.into());
    }
    s.split_once(URL_FINGERPRINT).map(|(shown, _)| shown.into())
}

fn mask_value(v: &mut Value) {
    match v {
        Value::String(s) if without_fingerprint(s).is_some() => {
            *s = without_fingerprint(s).unwrap_or_default()
        }
        Value::Array(a) => a.iter_mut().for_each(mask_value),
        Value::Object(o) => o.values_mut().for_each(mask_value),
        _ => {}
    }
}

fn shown(v: &Option<Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => without_fingerprint(s),
        _ => None,
    }
}

/// Drops the fingerprints: a secret that changed shows as `********` on both sides with
/// `secret` set (a URL keeps the rest of it, which then is the same on both sides).
pub fn mask(ops: &mut [Op]) {
    for op in ops {
        if let (Some(a), Some(b)) = (shown(&op.old), shown(&op.new))
            && a == b
        {
            op.secret = true;
        }
        for v in op
            .old
            .iter_mut()
            .chain(op.new.iter_mut())
            .chain(op.added.iter_mut())
            .chain(op.removed.iter_mut())
        {
            mask_value(v);
        }
    }
}

fn size(op: &Op) -> usize {
    serde_json::to_string(op).map(|s| s.len()).unwrap_or(0)
}

/// Keeps the operations that fit in 64 KiB; an operation over 16 KiB keeps its path with the
/// values replaced by `(too large to show)`. Returns what was dropped or cut, counted.
pub fn cap(ops: Vec<Op>) -> (Vec<Op>, usize) {
    let mut out = Vec::new();
    let (mut total, mut truncated) = (0usize, 0usize);
    for mut op in ops {
        let mut s = size(&op);
        if s > OP_LIMIT {
            let placeholder = Some(Value::String(TOO_LARGE.into()));
            if op.old.is_some() {
                op.old = placeholder.clone();
            }
            if op.new.is_some() {
                op.new = placeholder.clone();
            }
            for list in [&mut op.added, &mut op.removed] {
                if list.len() > ITEM_LIMIT {
                    truncated += list.len() - ITEM_LIMIT;
                    list.truncate(ITEM_LIMIT);
                }
            }
            s = size(&op);
            if s > OP_LIMIT {
                for list in [&mut op.added, &mut op.removed] {
                    if !list.is_empty() {
                        *list = vec![Value::String(TOO_LARGE.into())];
                    }
                }
                s = size(&op);
            }
        }
        if total + s > TOTAL_LIMIT {
            truncated += 1;
            continue;
        }
        total += s;
        out.push(op);
    }
    (out, truncated)
}

/// At most 500 record lines per side; the third value counts the lines left out.
pub fn records(added: &[String], removed: &[String]) -> (Vec<String>, Vec<String>, usize) {
    let cut = |l: &[String]| l.iter().take(RECORD_LIMIT).cloned().collect::<Vec<_>>();
    let left_out =
        added.len().saturating_sub(RECORD_LIMIT) + removed.len().saturating_sub(RECORD_LIMIT);
    (cut(added), cut(removed), left_out)
}
