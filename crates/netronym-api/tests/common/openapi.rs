//! Checks every JSON answer of the test client against the live OpenAPI document
//! (`netronym_api::openapi()`, not the checked-in file, so the check never depends on
//! `UPDATE_OPENAPI` having been run; `openapi_document_is_current` guards the file).
//!
//! The rules, for every answer whatever its `content-type`:
//!
//! - Skipped: `/openapi.json` and `/mcp` (JSON-RPC, covered by `tests/mcp.rs`).
//! - The operation is the path template with the most literal segments that fits the request
//!   (`/zones/{zone}/dnssec/keys/publish` beats `/zones/{zone}/dnssec/keys/{tag}`), plus the method.
//!   A path without a template is allowed only as a 404 or 405 (with an `ErrorBody` when JSON).
//! - A 2xx or 3xx status the operation does not document fails, even for an event stream, CSV,
//!   gzip or text answer. An undocumented 4xx or 5xx is allowed when a JSON body is an `ErrorBody`
//!   (401, 403, 413, 415, 429 and bad bodies are not repeated on every operation).
//! - A status that documents `application/json` must answer with that content type and a body
//!   that matches the schema; an empty body fails. The schema is not checked for a status that
//!   documents no JSON (other media types are documented, not validated), and a status that
//!   documents no content must have an empty body.
//!
//! The validator covers the subset of JSON Schema that utoipa emits: `type` (also an array with
//! `"null"`), `$ref`, `properties`, `required`, `items`, `uniqueItems`, `enum`, `const`,
//! `additionalProperties`, `oneOf`, `allOf`, `propertyNames`, `minimum` and `format` (`int32`,
//! `int64`, the unsigned variants (`u-int32`), `float`, `double` and `date-time`; any other format fails, so a
//! new one has to be taught here). Objects are strict: a property that a schema
//! lists under `properties` but does not allow through `additionalProperties` fails when it is
//! unknown, because an undocumented field is exactly what the generated TypeScript types miss.
//! It is in-tree because the `jsonschema` crate would be a large new dev-dependency (and a licence
//! review) for a subset this small.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use axum::http::{HeaderMap, StatusCode, header};
use serde_json::Value;

static DOC: LazyLock<Value> =
    LazyLock::new(|| serde_json::to_value(netronym_api::openapi()).unwrap());

/// Builds the document now. It is costly, and a first build inside a test would delay the
/// requests after it, which changes how the stats writer batches their log rows.
pub fn warm() {
    LazyLock::force(&DOC);
}

const ERROR_BODY: &str = "#/components/schemas/ErrorBody";

/// Checks a response (`path` is below `/api/v1`, and may carry a query) against the document.
/// Panics on the first mismatch.
pub fn check_response(
    method: &str,
    path: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) {
    check_response_in(&DOC, method, path, status, headers, body);
}

fn check_response_in(
    doc: &Value,
    method: &str,
    path: &str,
    status: StatusCode,
    headers: &HeaderMap,
    body: &[u8],
) {
    let path = path.split('?').next().unwrap_or(path);
    if path == "/openapi.json" || path == "/mcp" {
        return;
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim() == "application/json")
        });
    let method_lc = method.to_ascii_lowercase();
    // Only a JSON answer is parsed; the others are judged by status and content type.
    let value: Value = if body.is_empty() || !json {
        Value::Null
    } else {
        serde_json::from_slice(body)
            .unwrap_or_else(|e| panic!("{method} {path} answered {status} with invalid JSON: {e}"))
    };
    let fail = |template: &str, pointer: &str, schema: &Value, msg: &str| -> ! {
        panic!(
            "{method} {template} answered {status}: {msg} at {}\n  schema: {}\n  value: {}",
            if pointer.is_empty() { "/" } else { pointer },
            truncate(&schema.to_string()),
            truncate(&value.to_string()),
        )
    };
    let error_schema = serde_json::json!({ "$ref": ERROR_BODY });
    let error_body = |template: &str| {
        if json && let Err((p, m)) = check_in(doc, &error_schema, &value, "") {
            fail(template, &p, &error_schema, &m);
        }
    };
    let Some(template) = find_template(doc, path) else {
        let allowed = status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED;
        assert!(
            allowed,
            "undocumented route {method} {path} (answered {status})"
        );
        error_body(path);
        return;
    };
    let item = &doc["paths"][&template];
    let Some(op) = item.get(&method_lc) else {
        // A documented path with another method: the router answers 405.
        assert!(
            status == StatusCode::METHOD_NOT_ALLOWED || status == StatusCode::NOT_FOUND,
            "{method} {template} answered {status}, but the path documents no {method}"
        );
        error_body(&template);
        return;
    };
    let code = status.as_u16().to_string();
    match op["responses"].get(&code) {
        Some(resp) => {
            let schema = &resp["content"]["application/json"]["schema"];
            if !schema.is_null() {
                let content_type = headers
                    .get(header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none");
                assert!(
                    json,
                    "{method} {template} answered {status} as {content_type}, but openapi.json documents application/json"
                );
                assert!(
                    !body.is_empty(),
                    "{method} {template} answered {status} with an empty body, but openapi.json documents a JSON body"
                );
                if let Err((p, m)) = check_in(doc, schema, &value, "") {
                    fail(&template, &p, schema, &m);
                }
            } else if resp
                .get("content")
                .and_then(Value::as_object)
                .is_none_or(|c| c.is_empty())
            {
                assert!(
                    body.is_empty(),
                    "{method} {template} answered {status} with a body, but openapi.json documents none: {}",
                    truncate(&String::from_utf8_lossy(body))
                );
            }
        }
        None if status.is_client_error() || status.is_server_error() => error_body(&template),
        None => {
            panic!("{method} {template} answered {status}, which openapi.json does not document")
        }
    }
}

fn truncate(s: &str) -> String {
    match s.char_indices().nth(300) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s.to_string(),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The path template that fits `path`, preferring the one with the most literal segments.
pub fn find_template(doc: &Value, path: &str) -> Option<String> {
    let segments: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(percent_decode)
        .collect();
    let mut best: Option<(usize, String)> = None;
    for template in doc["paths"].as_object()?.keys() {
        let parts: Vec<&str> = template.trim_start_matches('/').split('/').collect();
        if parts.len() != segments.len() {
            continue;
        }
        let mut literals = 0;
        let fits = parts.iter().zip(&segments).all(|(t, s)| {
            if t.starts_with('{') && t.ends_with('}') {
                true
            } else {
                literals += 1;
                t == s
            }
        });
        if fits && best.as_ref().is_none_or(|(n, _)| literals > *n) {
            best = Some((literals, template.clone()));
        }
    }
    best.map(|(_, t)| t)
}

/// Checks `v` against `schema` in the live document; the error is the JSON pointer of the first
/// mismatch and what is wrong there.
pub fn check(schema: &Value, v: &Value) -> Result<(), (String, String)> {
    check_in(&DOC, schema, v, "")
}

fn check_in(doc: &Value, schema: &Value, v: &Value, ptr: &str) -> Result<(), (String, String)> {
    node(doc, schema, v, ptr, true)
}

fn err<T>(ptr: &str, msg: impl Into<String>) -> Result<T, (String, String)> {
    Err((ptr.to_string(), msg.into()))
}

fn resolve<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    let mut schema = schema;
    while let Some(r) = schema.get("$ref").and_then(Value::as_str) {
        let name = r
            .strip_prefix("#/components/schemas/")
            .unwrap_or_else(|| panic!("unsupported $ref {r}"));
        schema = doc["components"]["schemas"]
            .get(name)
            .unwrap_or_else(|| panic!("$ref {r} is not in the document"));
    }
    schema
}

/// `schema` and, through `allOf`, its members.
fn parts<'a>(doc: &'a Value, schema: &'a Value, out: &mut Vec<&'a Value>) {
    let schema = resolve(doc, schema);
    out.push(schema);
    if let Some(members) = schema.get("allOf").and_then(Value::as_array) {
        for m in members {
            parts(doc, m, out);
        }
    }
}

fn type_matches(t: &str, v: &Value) -> bool {
    match t {
        "string" => v.is_string(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        "array" => v.is_array(),
        "object" => v.is_object(),
        "number" => v.is_number(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some(),
        other => panic!("unsupported type {other}"),
    }
}

/// `strict` is false for `allOf` members: their object rules apply to the union, at the parent.
fn node(
    doc: &Value,
    schema: &Value,
    v: &Value,
    ptr: &str,
    strict: bool,
) -> Result<(), (String, String)> {
    match schema {
        Value::Bool(true) => return Ok(()),
        Value::Bool(false) => return err(ptr, "nothing is allowed here"),
        _ => {}
    }
    let schema = resolve(doc, schema);
    let Some(obj) = schema.as_object() else {
        return Ok(());
    };
    if let Some(t) = obj.get("type") {
        let ok = match t {
            Value::String(t) => type_matches(t, v),
            Value::Array(ts) => ts
                .iter()
                .any(|t| t.as_str().is_some_and(|t| type_matches(t, v))),
            _ => true,
        };
        if !ok {
            return err(ptr, format!("expected type {t}"));
        }
    }
    if let Some(e) = obj.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return err(ptr, format!("not one of {}", Value::Array(e.clone())));
    }
    if let Some(c) = obj.get("const")
        && c != v
    {
        return err(ptr, format!("expected {c}"));
    }
    if let (Some(min), Some(n)) = (obj.get("minimum").and_then(Value::as_f64), v.as_f64())
        && n < min
    {
        return err(ptr, format!("{n} is below the minimum {min}"));
    }
    if let Some(f) = obj.get("format").and_then(Value::as_str) {
        check_format(ptr, f, v)?;
    }
    if obj.get("uniqueItems") == Some(&Value::Bool(true))
        && let Some(arr) = v.as_array()
    {
        for (i, x) in arr.iter().enumerate() {
            if arr[..i].contains(x) {
                return err(
                    &format!("{ptr}/{i}"),
                    "duplicate item in a uniqueItems array",
                );
            }
        }
    }
    if let Some(members) = obj.get("allOf").and_then(Value::as_array) {
        for m in members {
            node(doc, m, v, ptr, false)?;
        }
    }
    if let Some(branches) = obj.get("oneOf").and_then(Value::as_array) {
        let mut errors = Vec::new();
        let mut passed = 0;
        for b in branches {
            match node(doc, b, v, ptr, strict) {
                Ok(()) => passed += 1,
                Err((p, m)) => errors.push(format!("{p}: {m}")),
            }
        }
        match passed {
            1 => {}
            0 => return err(ptr, format!("no oneOf branch fits ({})", errors.join("; "))),
            _ => return err(ptr, "ambiguous oneOf: more than one branch fits"),
        }
    }
    if let (Some(items), Some(arr)) = (obj.get("items"), v.as_array()) {
        for (i, x) in arr.iter().enumerate() {
            node(doc, items, x, &format!("{ptr}/{i}"), true)?;
        }
    }
    if let Some(map) = v.as_object() {
        object(doc, schema, map, ptr, strict)?;
    }
    Ok(())
}

fn object(
    doc: &Value,
    schema: &Value,
    map: &serde_json::Map<String, Value>,
    ptr: &str,
    strict: bool,
) -> Result<(), (String, String)> {
    let mut all = Vec::new();
    parts(doc, schema, &mut all);
    let mut known = BTreeSet::new();
    let mut extra: Option<&Value> = None;
    for p in &all {
        if let Some(req) = p.get("required").and_then(Value::as_array) {
            for name in req.iter().filter_map(Value::as_str) {
                if !map.contains_key(name) {
                    return err(ptr, format!("missing required property \"{name}\""));
                }
            }
        }
        if let Some(props) = p.get("properties").and_then(Value::as_object) {
            for (name, s) in props {
                known.insert(name.as_str());
                if let Some(x) = map.get(name) {
                    node(doc, s, x, &format!("{ptr}/{name}"), true)?;
                }
            }
        }
        if let Some(a) = p.get("additionalProperties") {
            extra = Some(a);
        }
        if let Some(names) = p.get("propertyNames") {
            for k in map.keys() {
                node(
                    doc,
                    names,
                    &Value::String(k.clone()),
                    &format!("{ptr}/{k}"),
                    true,
                )?;
            }
        }
    }
    let has_props = all.iter().any(|p| p.get("properties").is_some());
    for (k, x) in map {
        if known.contains(k.as_str()) {
            continue;
        }
        let at = format!("{ptr}/{k}");
        match extra {
            Some(s) => node(doc, s, x, &at, true)?,
            // Only the schema that owns the union applies the strict rule.
            None if has_props && strict => return err(&at, format!("unexpected property \"{k}\"")),
            None => {}
        }
    }
    Ok(())
}

/// The range of an integer `format`; `None` when `format` is not one. utoipa spells the unsigned
/// ones `u-int32` (feature `non_strict_integers`); `uint32` is accepted as well.
fn int_range(format: &str) -> Option<(i128, i128)> {
    Some(match format.replace("u-int", "uint").as_str() {
        "int8" => (i8::MIN.into(), i8::MAX.into()),
        "int16" => (i16::MIN.into(), i16::MAX.into()),
        "int32" => (i32::MIN.into(), i32::MAX.into()),
        "int64" => (i64::MIN.into(), i64::MAX.into()),
        "uint8" => (0, u8::MAX.into()),
        "uint16" => (0, u16::MAX.into()),
        "uint32" => (0, u32::MAX.into()),
        "uint64" => (0, u64::MAX.into()),
        _ => return None,
    })
}

/// Checks `format` on a value of the matching JSON type (`type` is checked by the caller; a
/// `null` of a nullable field has no format). An unknown `format` fails.
fn check_format(ptr: &str, format: &str, v: &Value) -> Result<(), (String, String)> {
    if let Some((min, max)) = int_range(format) {
        let n = v
            .as_i64()
            .map(i128::from)
            .or_else(|| v.as_u64().map(i128::from));
        return match n {
            Some(n) if n < min || n > max => err(ptr, format!("{n} is out of range for {format}")),
            _ => Ok(()),
        };
    }
    match format {
        "float" | "double" => Ok(()),
        "date-time" => match v.as_str() {
            Some(s) if !is_rfc3339(s) => err(ptr, format!("\"{s}\" is not an RFC 3339 date-time")),
            _ => Ok(()),
        },
        other => err(ptr, format!("unsupported format \"{other}\"")),
    }
}

/// The shape of an RFC 3339 `date-time`: `YYYY-MM-DDTHH:MM:SS[.f+](Z|+HH:MM|-HH:MM)`, with the
/// field ranges but no calendar (month length) check.
fn is_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |from: usize, n: usize| -> Option<u32> {
        let d = b.get(from..from + n)?;
        d.iter()
            .all(u8::is_ascii_digit)
            .then(|| d.iter().fold(0, |acc, c| acc * 10 + u32::from(c - b'0')))
    };
    let sep = |at: usize, ok: &[u8]| b.get(at).is_some_and(|c| ok.contains(c));
    let (Some(_), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        digits(0, 4),
        digits(5, 2),
        digits(8, 2),
        digits(11, 2),
        digits(14, 2),
        digits(17, 2),
    ) else {
        return false;
    };
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b"Tt") && sep(13, b":") && sep(16, b":")) {
        return false;
    }
    if !((1..=12).contains(&month) && (1..=31).contains(&day))
        || hour > 23
        || minute > 59
        || second > 60
    {
        return false;
    }
    let mut at = 19;
    if sep(at, b".") {
        let n = b[at + 1..]
            .iter()
            .take_while(|c| c.is_ascii_digit())
            .count();
        if n == 0 {
            return false;
        }
        at += 1 + n;
    }
    match b.get(at) {
        Some(b'Z' | b'z') => at + 1 == b.len(),
        Some(b'+' | b'-') => {
            at + 6 == b.len()
                && sep(at + 3, b":")
                && digits(at + 1, 2).is_some_and(|h| h < 24)
                && digits(at + 4, 2).is_some_and(|m| m < 60)
        }
        _ => false,
    }
}
