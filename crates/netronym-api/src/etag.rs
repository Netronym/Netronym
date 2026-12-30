//! Entity tags for lost-update protection on filtering objects (RFC 9110 §8.8.3, §13.1.1).

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// A strong tag: the first 32 hex characters of SHA-256 over the object's JSON, quoted.
pub fn of<T: serde::Serialize>(v: &T) -> String {
    let bytes = serde_json::to_vec(v).unwrap_or_default();
    let digest = ring::digest::digest(&ring::digest::SHA256, &bytes);
    format!(
        "\"{}\"",
        &data_encoding::HEXLOWER.encode(digest.as_ref())[..32]
    )
}

/// What an `If-Match` header accepts.
#[derive(Debug, PartialEq, Eq)]
pub enum IfMatch {
    /// `*`: any existing object.
    Any,
    Tags(Vec<String>),
}

/// The request's `If-Match` (all header lines, comma-separated, `W/` ignored); `None` without
/// one.
pub fn if_match(h: &HeaderMap) -> Option<IfMatch> {
    let mut tags = Vec::new();
    for v in h.get_all(header::IF_MATCH) {
        for part in v.to_str().unwrap_or("").split(',') {
            let part = part.trim();
            let part = part.strip_prefix("W/").unwrap_or(part).trim_matches('"');
            if !part.is_empty() {
                tags.push(part.to_string());
            }
        }
    }
    match tags.as_slice() {
        [] => None,
        t if t.iter().any(|t| t == "*") => Some(IfMatch::Any),
        _ => Some(IfMatch::Tags(tags)),
    }
}

impl IfMatch {
    /// Whether the object with tag `etag` satisfies the header.
    pub fn matches(&self, etag: &str) -> bool {
        match self {
            IfMatch::Any => true,
            IfMatch::Tags(t) => {
                let etag = etag.trim_matches('"');
                t.iter().any(|t| t == etag)
            }
        }
    }
}

/// `body` as JSON with an `ETag` header.
pub fn tagged<T: serde::Serialize>(status: StatusCode, etag: &str, body: T) -> Response {
    let mut r = (status, Json(body)).into_response();
    if let Ok(v) = HeaderValue::from_str(etag) {
        r.headers_mut().insert(header::ETAG, v);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append(header::IF_MATCH, HeaderValue::from_str(l).unwrap());
        }
        h
    }

    #[test]
    fn if_match_forms() {
        assert_eq!(if_match(&headers(&[])), None);
        assert_eq!(if_match(&headers(&[""])), None);
        assert_eq!(if_match(&headers(&["*"])), Some(IfMatch::Any));
        assert!(if_match(&headers(&["*"])).unwrap().matches("\"x\""));
        let list = if_match(&headers(&["\"a\", \"b\""])).unwrap();
        assert!(list.matches("\"a\"") && list.matches("\"b\"") && !list.matches("\"c\""));
        let lines = if_match(&headers(&["\"a\"", "\"b\""])).unwrap();
        assert!(lines.matches("\"b\""));
        assert!(if_match(&headers(&["W/\"a\""])).unwrap().matches("\"a\""));
        assert!(if_match(&headers(&["a"])).unwrap().matches("\"a\""));
    }

    #[test]
    fn tags_follow_the_content() {
        let a = serde_json::json!({"name": "x", "ids": [1]});
        assert_eq!(of(&a), of(&a.clone()));
        assert_ne!(of(&a), of(&serde_json::json!({"name": "x", "ids": [2]})));
        let t = of(&a);
        assert!(t.starts_with('"') && t.ends_with('"') && t.len() == 34);
    }
}
