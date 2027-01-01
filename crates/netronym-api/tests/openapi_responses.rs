//! The response validator of `common/openapi.rs`, on hand-written schemas and values.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::{HeaderMap, StatusCode, header};
use common::openapi::{check, check_response, find_template};
use serde_json::json;

#[test]
fn nullable_fields_accept_null_only_with_a_null_type() {
    let schema = json!({
        "type": "object",
        "required": ["name"],
        "properties": { "name": { "type": ["string", "null"] } }
    });
    assert!(check(&schema, &json!({ "name": null })).is_ok());
    assert!(check(&schema, &json!({ "name": "a" })).is_ok());
    let (ptr, _) = check(&schema, &json!({ "name": 3 })).unwrap_err();
    assert_eq!(ptr, "/name");
    assert!(check(&schema, &json!({})).is_err());
}

#[test]
fn objects_are_strict_and_all_of_is_a_union() {
    let strict = json!({ "type": "object", "properties": { "a": { "type": "integer" } } });
    let (ptr, msg) = check(&strict, &json!({ "a": 1, "b": 2 })).unwrap_err();
    assert_eq!((ptr.as_str(), msg.contains("unexpected")), ("/b", true));

    let union = json!({ "allOf": [
        { "type": "object", "properties": { "a": { "type": "integer" } } },
        { "type": "object", "properties": { "b": { "type": "string" } } },
    ] });
    assert!(check(&union, &json!({ "a": 1, "b": "x" })).is_ok());
    assert!(check(&union, &json!({ "a": 1, "c": "x" })).is_err());

    let map = json!({ "type": "object", "additionalProperties": { "type": "string" } });
    assert!(check(&map, &json!({ "k": "v" })).is_ok());
    assert!(check(&map, &json!({ "k": 1 })).is_err());
}

#[test]
fn integers_honour_the_minimum() {
    let schema = json!({ "type": "integer", "minimum": 0 });
    assert!(check(&schema, &json!(0)).is_ok());
    assert!(check(&schema, &json!(-1)).is_err());
    assert!(check(&schema, &json!(1.5)).is_err());
}

#[test]
fn the_literal_template_wins() {
    let doc = serde_json::to_value(netronym_api::openapi()).unwrap();
    assert_eq!(
        find_template(&doc, "/zones/example.com/dnssec/keys/publish").as_deref(),
        Some("/zones/{zone}/dnssec/keys/publish")
    );
    assert_eq!(
        find_template(&doc, "/zones/example.com/dnssec/keys/7").as_deref(),
        Some("/zones/{zone}/dnssec/keys/{tag}")
    );
    assert_eq!(find_template(&doc, "/no/such/route"), None);
}

#[test]
#[should_panic(expected = "does not document")]
fn an_undocumented_success_status_fails() {
    let mut headers = HeaderMap::new();
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    check_response(
        "GET",
        "/admin/roles",
        StatusCode::MULTI_STATUS,
        &headers,
        b"[]",
    );
}

fn headers(content_type: &str) -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, content_type.parse().unwrap());
    h
}

#[test]
#[should_panic(expected = "does not document")]
fn an_undocumented_success_status_fails_whatever_the_content_type() {
    check_response(
        "GET",
        "/admin/roles",
        StatusCode::MULTI_STATUS,
        &headers("text/csv"),
        b"a,b",
    );
}

#[test]
#[should_panic(expected = "documents application/json")]
fn a_documented_json_answer_in_another_content_type_fails() {
    check_response(
        "GET",
        "/admin/roles",
        StatusCode::OK,
        &headers("text/plain"),
        b"[]",
    );
}

#[test]
#[should_panic(expected = "empty body")]
fn a_documented_json_answer_without_a_body_fails() {
    check_response(
        "GET",
        "/admin/roles",
        StatusCode::OK,
        &headers("application/json"),
        b"",
    );
}

#[test]
fn integer_formats_have_ranges() {
    let i32s = json!({ "type": "integer", "format": "int32" });
    assert!(check(&i32s, &json!(i32::MAX)).is_ok());
    assert!(check(&i32s, &json!(i64::from(i32::MAX) + 1)).is_err());
    let u32s = json!({ "type": "integer", "format": "u-int32", "minimum": 0 });
    assert!(check(&u32s, &json!(u32::MAX)).is_ok());
    assert!(check(&u32s, &json!(i64::from(u32::MAX) + 1)).is_err());
    assert!(check(&u32s, &json!(-1)).is_err());
    let u64s = json!({ "type": "integer", "format": "u-int64" });
    assert!(check(&u64s, &json!(u64::MAX)).is_ok());
    let i64s = json!({ "type": "integer", "format": "int64" });
    assert!(check(&i64s, &json!(u64::MAX)).is_err());
    let nullable = json!({ "type": ["integer", "null"], "format": "int32" });
    assert!(check(&nullable, &json!(null)).is_ok());
}

#[test]
fn date_times_have_the_rfc_3339_shape() {
    let schema = json!({ "type": "string", "format": "date-time" });
    for ok in [
        "2026-05-17T10:20:30Z",
        "2026-05-17T10:20:30.123456+02:00",
        "2026-05-17t10:20:30-05:30",
    ] {
        assert!(check(&schema, &json!(ok)).is_ok(), "{ok}");
    }
    for bad in [
        "2026-05-17",
        "2026-05-17 10:20:30Z",
        "2026-05-17T10:20:30",
        "2026-05-17T10:20:30.Z",
        "2026-13-17T10:20:30Z",
        "2026-05-17T24:20:30Z",
        "2026-05-17T10:20:30+0200",
        "yesterday",
    ] {
        assert!(check(&schema, &json!(bad)).is_err(), "{bad}");
    }
}

#[test]
fn an_unknown_format_fails_and_unique_items_are_unique() {
    let (_, msg) = check(&json!({ "type": "string", "format": "uuid" }), &json!("x")).unwrap_err();
    assert!(msg.contains("unsupported format"), "{msg}");
    assert!(
        check(
            &json!({ "type": "number", "format": "double" }),
            &json!(1.5)
        )
        .is_ok()
    );

    let set = json!({ "type": "array", "uniqueItems": true, "items": { "type": "string" } });
    assert!(check(&set, &json!(["a", "b"])).is_ok());
    let (ptr, _) = check(&set, &json!(["a", "b", "a"])).unwrap_err();
    assert_eq!(ptr, "/2");
}
