//! The apps endpoints: catalog, install, configuration, uninstall, and an APP record answered
//! by an installed app.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use netronym_proto::{Rcode, Rdata, Rtype};
use serde_json::json;

const CONFIG: &str = r#"
listen = ["127.0.0.1:5300"]
data_dir = "data"
server_domain = "ns1.netronym.test"

[recursion]
mode = "deny"

[authoritative]
responsible_person = "hostmaster@netronym.test"

[filtering]
hosts_files = []
"#;

#[tokio::test(flavor = "multi_thread")]
async fn install_configure_and_answer() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e.call("GET", "/apps", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let wimd = r
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "What Is My Dns")
        .cloned()
        .unwrap();
    assert_eq!(
        (wimd["installed"].clone(), wimd["available"].clone()),
        (json!(false), json!(true))
    );
    assert_eq!(wimd["classes"][0]["class_path"], "WhatIsMyDns.App");

    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "example.test", "kind": "primary"})),
    )
    .await;
    // The record names the app and class; the data is base64 ("-" for none).
    let (s, r) = e
        .call("POST", "/zones/example.test/records", Some(json!({"name": "whoami", "type": "APP", "ttl": 60, "rdata": "\"What Is My Dns\" \"WhatIsMyDns.App\" -"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let m = e.query("whoami.example.test.", Rtype::A, ADDR).await;
    assert_eq!(m.rcode, Rcode::SERVFAIL, "the app is not installed yet");

    let (s, r) = e.call("PUT", "/apps/what%20is%20my%20dns", None).await;
    assert_eq!(
        (s, r["installed"].clone()),
        (StatusCode::OK, json!(true)),
        "{r}"
    );
    let (s, _) = e.call("PUT", "/apps/What%20Is%20My%20Dns", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "installed already");
    let m = e.query("whoami.example.test.", Rtype::A, ADDR).await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(matches!(&m.answers[0].rdata, Rdata::A(a) if a.to_string() == ADDR));
    assert!(
        e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns")
            .is_dir()
    );

    // Adding another APP record at the name replaces it.
    let (s, _) = e
        .call("POST", "/zones/example.test/records", Some(json!({"name": "whoami", "type": "APP", "ttl": 30, "rdata": "\"What Is My Dns\" \"WhatIsMyDns.App\" -"})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, r) = e
        .call(
            "GET",
            "/zones/example.test/records?name=whoami&type=APP",
            None,
        )
        .await;
    assert_eq!(r.as_array().unwrap().len(), 1, "{r}");

    let (s, r) = e
        .call("GET", "/apps/What%20Is%20My%20Dns/config", None)
        .await;
    assert_eq!((s, r["config"].clone()), (StatusCode::OK, json!(null)));
    let (s, _) = e
        .call(
            "PUT",
            "/apps/What%20Is%20My%20Dns/config",
            Some(json!({"config": "{}"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (_, r) = e
        .call("GET", "/apps/What%20Is%20My%20Dns/config", None)
        .await;
    assert_eq!(r["config"], "{}");

    let (s, _) = e.call("GET", "/apps/Nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = e.call("DELETE", "/apps/What%20Is%20My%20Dns", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        e.query("whoami.example.test.", Rtype::A, ADDR).await.rcode,
        Rcode::SERVFAIL
    );
    let (s, _) = e.call("DELETE", "/apps/What%20Is%20My%20Dns", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn app_files() {
    let e = Env::new(CONFIG).await;
    // Geo Country needs a MaxMind database: installed, but not running until one is added.
    let (s, r) = e.call("PUT", "/apps/Geo%20Country", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("GeoLite2-Country.mmdb"),
        "{r}"
    );
    let (status, _, body) = e
        .client
        .raw(
            "PUT",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            &e.token,
            "application/octet-stream",
            b"not a database".to_vec(),
        )
        .await;
    let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("GeoLite2-Country.mmdb"),
        "a bad file is reported: {r}"
    );
    let (_, r) = e.call("GET", "/apps/Geo%20Country/files", None).await;
    assert_eq!(r, json!([{"name": "GeoLite2-Country.mmdb", "size": 14}]));
    for bad in ["dnsApp.config", ".hidden", "a%2Fb"] {
        let (status, _, _) = e
            .client
            .raw(
                "PUT",
                &format!("/apps/Geo%20Country/files/{bad}"),
                &e.token,
                "application/octet-stream",
                b"x".to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, _) = e
        .call(
            "DELETE",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = e
        .call(
            "DELETE",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
