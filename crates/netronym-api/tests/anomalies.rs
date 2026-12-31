//! Unusual activity through the API: findings, acknowledging, mutes, relearning, settings.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::Env;
use netronym_proto::Rtype;
use serde_json::{Value, json};

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []

[[filtering.client]]
name = "private"
ids = ["192.0.2.10"]
query_log = false
"#;

/// A storm needs 30 answers in one calendar minute: not when the minute turns meanwhile.
async fn calm_minute() {
    let second = jiff::Zoned::now().second();
    if second > 45 {
        tokio::time::sleep(std::time::Duration::from_secs(
            u64::try_from(61 - second).unwrap(),
        ))
        .await;
    }
}

async fn storm(e: &Env, from: &str) {
    for i in 0..40 {
        e.query(&format!("n{i}.invalid."), Rtype::A, from).await;
    }
    e.pipeline.anomalies().unwrap().flush();
}

async fn list(e: &Env, query: &str) -> Value {
    let (status, v) = e.call("GET", &format!("/anomalies{query}"), None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn a_storm_is_listed_and_can_be_acknowledged() {
    let e = Env::new(CONFIG).await;
    calm_minute().await;
    storm(&e, "192.0.2.9").await;
    let v = list(&e, "").await;
    assert_eq!(v["enabled"], true);
    assert_eq!(v["open"], 1, "{v}");
    let found = v["findings"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{v}");
    let f = &found[0];
    assert_eq!(f["kind"], "nxdomain_storm");
    assert_eq!(f["device"], "192.0.2.9");
    assert_eq!(f["title"], "Many failed lookups (NXDOMAIN storm)");
    assert!(f["detail"].as_str().unwrap().contains("NXDOMAIN answers"));
    assert!(f["samples"][0].as_str().unwrap().ends_with(".invalid"));
    assert_eq!(f["count"], 1);
    assert!(f["acknowledged"].is_null() && f["muted_by"].is_null());
    assert_eq!(v["devices"], 1);
    let id = f["id"].as_str().unwrap().to_owned();

    // Filters.
    assert!(
        list(&e, "?state=acknowledged").await["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        list(&e, "?state=open&kind=nxdomain_storm&device=192.0.2").await["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        list(&e, "?kind=dga").await["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        list(&e, "?device=198.51.100").await["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (status, _) = e.call("GET", "/anomalies?state=nonsense", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Acknowledge, and take it back.
    let (status, r) = e
        .call(
            "POST",
            "/anomalies/acknowledge",
            Some(json!({"ids": [id, "nothing"]})),
        )
        .await;
    assert_eq!((status, &r["changed"]), (StatusCode::OK, &json!(1)), "{r}");
    let v = list(&e, "").await;
    assert_eq!(v["open"], 0);
    assert_eq!(v["findings"][0]["acknowledged"]["by"], "admin");
    assert_eq!(
        list(&e, "?state=acknowledged").await["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        list(&e, "?state=open").await["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let (_, r) = e
        .call(
            "POST",
            "/anomalies/acknowledge",
            Some(json!({"ids": [id], "acknowledged": false})),
        )
        .await;
    assert_eq!(r["changed"], 1);
    assert_eq!(list(&e, "").await["open"], 1);
    let (status, _) = e
        .call("POST", "/anomalies/acknowledge", Some(json!({"ids": []})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_that_are_not_logged_are_not_watched() {
    let e = Env::new(CONFIG).await;
    calm_minute().await;
    storm(&e, "192.0.2.10").await;
    let v = list(&e, "").await;
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["devices"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn mutes_are_settings() {
    let e = Env::new(CONFIG).await;
    let mute =
        json!({"name": "TV sweeps", "networks": ["192.0.2.0/24"], "kinds": ["nxdomain_storm"]});
    let (status, v) = e.call("POST", "/anomalies/mutes", Some(mute.clone())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v[0]["name"], "TV sweeps");
    assert_eq!(v[0]["expired"], false);
    let (_, settings) = e.call("GET", "/settings", None).await;
    assert_eq!(
        settings["anomalies"]["mute"][0]["networks"][0], "192.0.2.0/24",
        "{settings}"
    );
    assert!(e.file().contains("[[anomalies.mute]]"), "{}", e.file());
    assert_eq!(list(&e, "").await["mutes"][0]["kinds"][0], "nxdomain_storm");

    let (status, _) = e.call("POST", "/anomalies/mutes", Some(mute)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    for bad in [
        json!({"name": "x", "networks": ["192.0.2.0/33"]}),
        json!({"name": "x"}),
        json!({"name": "x", "clients": ["a"], "until": "someday"}),
    ] {
        let (status, v) = e.call("POST", "/anomalies/mutes", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    }

    // The mute covers what happens next: the finding is kept, listed as muted, not open.
    calm_minute().await;
    storm(&e, "192.0.2.9").await;
    let v = list(&e, "").await;
    assert_eq!(v["open"], 0, "{v}");
    assert_eq!(v["findings"][0]["muted_by"], "TV sweeps");
    assert_eq!(
        list(&e, "?state=muted").await["findings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        list(&e, "?state=open").await["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let (status, _) = e.call("DELETE", "/anomalies/mutes/tv%20sweeps", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = e.call("DELETE", "/anomalies/mutes/TV%20sweeps", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(list(&e, "").await["mutes"].as_array().unwrap().is_empty());
    assert!(!e.file().contains("anomalies.mute"), "{}", e.file());
}

#[tokio::test(flavor = "multi_thread")]
async fn relearn_needs_a_known_device() {
    let e = Env::new(CONFIG).await;
    e.query("a.example.", Rtype::A, "192.0.2.9").await;
    e.pipeline.anomalies().unwrap().flush();
    let (status, v) = e
        .call(
            "POST",
            "/anomalies/relearn",
            Some(json!({"device": "192.0.2.9"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v, json!({"hours": 0, "domains": 0, "daily": 0}));
    let (status, _) = e
        .call(
            "POST",
            "/anomalies/relearn",
            Some(json!({"device": "198.51.100.1"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = e
        .call(
            "POST",
            "/anomalies/relearn",
            Some(json!({"device": "nonsense"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_apply_live_and_are_checked() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"anomalies": {"learning_days": 0}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("learning_days"),
        "{v}"
    );
    let (status, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"anomalies": {"disabled_kinds": ["bogus"]}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");

    let (status, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"anomalies": {"enabled": false}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], json!(["anomalies"]));
    assert_eq!(v["restart_needed"], json!([]));
    assert_eq!(list(&e, "").await["enabled"], false);
    // Nothing is observed while it is off.
    storm(&e, "192.0.2.9").await;
    assert_eq!(list(&e, "").await["devices"], 0);
    let (_, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"anomalies": {"enabled": true, "sensitivity": "high"}})),
        )
        .await;
    assert_eq!(v["applied"], json!(["anomalies"]));
    let v = list(&e, "").await;
    assert_eq!(
        (v["enabled"].clone(), v["sensitivity"].clone()),
        (json!(true), json!("high"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_needs_logs_view_and_changing_needs_more() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "Watchers", "permissions": {"dashboard": ["view"], "logs": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "watcher", "password": "watcher password", "groups": ["Watchers"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/watcher/tokens",
            Some(json!({"name": "t"})),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();
    let send = |method: &'static str, path: &'static str, body: Option<Value>| {
        let (client, token) = (&e.client, token.clone());
        async move {
            client
                .send(common::ADDR, method, path, Some(&token), body)
                .await
                .status
        }
    };
    assert_eq!(send("GET", "/anomalies", None).await, StatusCode::OK);
    assert_eq!(
        send(
            "POST",
            "/anomalies/acknowledge",
            Some(json!({"ids": ["x"]}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            "POST",
            "/anomalies/relearn",
            Some(json!({"device": "192.0.2.9"}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            "POST",
            "/anomalies/mutes",
            Some(json!({"name": "x", "clients": ["a"]}))
        )
        .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send("DELETE", "/anomalies/mutes/x", None).await,
        StatusCode::FORBIDDEN
    );
}
