//! Structural differences of JSON documents, secret handling and size caps.

use serde_json::Value;

use super::Op;

/// What a secret shows as once its fingerprint is dropped.
const MASKED: &str = crate::reload::REDACTED;
/// Marks a secret that still carries its fingerprint (so a change of it can be told).
const FINGERPRINTED: &str = "********#";

const TOTAL_LIMIT: usize = 64 << 10;
const OP_LIMIT: usize = 16 << 10;
const ITEM_LIMIT: usize = 50;
const RECORD_LIMIT: usize = 500;
const TOO_LARGE: &str = "(too large to show)";

fn fingerprint(text: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::hash::DefaultHasher::new();
    text.hash(&mut h);
    format!("{FINGERPRINTED}{:016x}", h.finish())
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

fn mask_value(v: &mut Value) {
    match v {
        Value::String(s) if s.starts_with(FINGERPRINTED) => *s = MASKED.into(),
        Value::Array(a) => a.iter_mut().for_each(mask_value),
        Value::Object(o) => o.values_mut().for_each(mask_value),
        _ => {}
    }
}

fn is_fingerprint(v: &Option<Value>) -> bool {
    matches!(v, Some(Value::String(s)) if s.starts_with(FINGERPRINTED))
}

/// Drops the fingerprints: a secret that changed shows as `********` on both sides with
/// `secret` set.
pub fn mask(ops: &mut [Op]) {
    for op in ops {
        if is_fingerprint(&op.old) && is_fingerprint(&op.new) {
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
