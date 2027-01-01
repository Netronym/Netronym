//! The resolver cache through the API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::Env;
use netronym_proto::{Header, Message, Name, Question, Rcode, ResourceRecord, Rtype};
use serde_json::json;

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
"#;

fn answer(q: &str, rr: &str) -> Message {
    Message {
        header: Header {
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        rcode: Rcode::NOERROR,
        questions: vec![Question::new(Name::parse(q).unwrap(), Rtype::A)],
        answers: vec![ResourceRecord::parse(rr, &Name::root(), 0).unwrap()],
        authority: Vec::new(),
        additional: Vec::new(),
        edns: None,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn browse_delete_and_flush() {
    let e = Env::new(CONFIG).await;
    let cache = e.pipeline.recursor().cache().clone();
    for (q, rr) in [
        ("www.example.", "www.example. 300 IN A 192.0.2.1"),
        ("api.example.", "api.example. 300 IN A 192.0.2.2"),
        ("mail.other.", "mail.other. 300 IN A 192.0.2.3"),
    ] {
        cache.cache_response(&answer(q, rr), None, None, &[]);
    }

    let (status, v) = e.call("GET", "/cache", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["name"], ".");
    assert_eq!(v["total_entries"], 3);
    assert_eq!(v["children"], json!(["example.", "other."]));
    let (_, v) = e.call("GET", "/cache?name=www.example", None).await;
    assert_eq!(v["records"][0]["type"], "A");
    assert_eq!(v["records"][0]["rdata"], "192.0.2.1");
    assert!(v["records"][0]["ttl"].as_u64().unwrap() <= 300);
    let (status, _) = e.call("GET", "/cache?name=bad..name", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, _) = e.call("DELETE", "/cache/example.", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = e.call("DELETE", "/cache/example", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, v) = e.call("GET", "/cache", None).await;
    assert_eq!(v["children"], json!(["other."]));

    let (status, v) = e.call("DELETE", "/cache", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["removed"], 1);
    let (_, v) = e.call("GET", "/cache", None).await;
    assert_eq!(
        (v["total_entries"].clone(), v["children"].clone()),
        (json!(0), json!([]))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn listing_carries_the_size_advice() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("GET", "/cache", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let s = &v["sizing"];
    assert_eq!(s["verdict"], "learning", "{v}");
    let sizes: Vec<_> = s["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["size_percent"].as_u64().unwrap())
        .collect();
    assert_eq!(sizes, [125, 150, 200]);
    assert_eq!(s["maximum_entries"], 10_000);
    assert_eq!(s["steps"][0]["entries"], 12_500);

    let off = Env::new(&format!("{CONFIG}[cache]\nsizing_advice = false\n")).await;
    let (_, v) = off.call("GET", "/cache", None).await;
    assert!(v.get("sizing").is_none(), "{v}");
}
