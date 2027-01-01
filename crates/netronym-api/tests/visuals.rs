//! The dashboard visuals through the API: heatmap, flow, traffic map and device timeline.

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
rules = ["||ads.test^"]
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]

[[filtering.group]]
name = "kids"

[[filtering.client]]
name = "Tablet"
ids = ["192.0.2.60"]
group = "kids"
"#;

/// The last two hours added up: a test may run across an hour boundary.
fn last(v: &Value, field: &str) -> Value {
    let cells = v[field].as_array().unwrap();
    let n: u64 = cells[cells.len() - 2..]
        .iter()
        .map(|c| c.as_u64().unwrap_or(0))
        .sum();
    json!(n)
}

fn sum(v: &Value) -> u64 {
    v.as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_u64().unwrap())
        .sum()
}

async fn flushed(e: &Env) {
    e.pipeline.stats().unwrap().flush();
}

#[tokio::test(flavor = "multi_thread")]
async fn flow_counts_group_decision_rcode() {
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.60").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.50").await;
    e.query("ads.test.", Rtype::A, "192.0.2.51").await;
    flushed(&e).await;

    let (status, v) = e.call("GET", "/stats/flow?span=hour", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (v["enabled"].clone(), v["total"].clone()),
        (json!(true), json!(3))
    );
    let count = |group: Value, kind: &str| -> u64 {
        v["flows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["group"] == group && f["kind"] == kind)
            .map(|f| f["count"].as_u64().unwrap())
            .sum()
    };
    assert_eq!(count(json!("kids"), "blocked"), 1, "{v}");
    assert_eq!(count(Value::Null, "blocked"), 1, "{v}");
    assert_eq!(count(Value::Null, "rewritten"), 1, "{v}");
    assert!(v["flows"][0]["rcode"].is_string());
    let (status, v) = e.call("GET", "/stats/flow?span=month", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let (status, _) = e.call("GET", "/stats/flow", None).await;
    assert_eq!(status, StatusCode::OK, "day by default");
}

#[tokio::test(flavor = "multi_thread")]
async fn heatmap_scopes() {
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("ads.test.", Rtype::AAAA, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    flushed(&e).await;

    let (status, v) = e.call("GET", "/stats/heatmap", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["hours"], 168);
    assert_eq!(v["queries"].as_array().unwrap().len(), 168);
    assert_eq!(
        (last(&v, "queries"), last(&v, "blocked")),
        (json!(3), json!(2))
    );
    assert_eq!(v["queries"][0], Value::Null, "nothing recorded");

    let (_, v) = e
        .call(
            "GET",
            "/stats/heatmap?scope=client&key=192.0.2.50&days=1",
            None,
        )
        .await;
    assert_eq!(v["hours"], 24);
    assert_eq!(
        (last(&v, "queries"), last(&v, "blocked")),
        (json!(2), json!(2))
    );
    assert_eq!(v["key"], "192.0.2.50");
    assert_eq!(v["anonymized"], false);
    let (_, v) = e
        .call(
            "GET",
            "/stats/heatmap?scope=name&key=ADS.test.&days=1",
            None,
        )
        .await;
    assert_eq!(v["key"], "ads.test");
    assert_eq!(
        (last(&v, "queries"), last(&v, "blocked")),
        (json!(2), json!(2))
    );

    for bad in [
        "/stats/heatmap?scope=client",
        "/stats/heatmap?scope=name&key=",
        "/stats/heatmap?days=40",
        "/stats/heatmap?days=0",
    ] {
        assert_eq!(
            e.call("GET", bad, None).await.0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn heatmap_resolves_a_persistent_clients_address_to_its_name() {
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.60").await;
    flushed(&e).await;
    let (_, v) = e
        .call(
            "GET",
            "/stats/heatmap?scope=client&key=192.0.2.60&days=1",
            None,
        )
        .await;
    assert_eq!(v["key"], "Tablet");
    assert_eq!(last(&v, "queries"), json!(1), "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn traffic_by_name_site_and_service() {
    let e = Env::new(CONFIG).await;
    e.query("a.ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("b.ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("www.youtube.com.", Rtype::A, "192.0.2.50").await;
    flushed(&e).await;
    let tiles = |v: &Value| -> Vec<(String, u64, u64)> {
        v["tiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| {
                (
                    t["key"].as_str().unwrap().to_string(),
                    t["queries"].as_u64().unwrap(),
                    t["blocked"].as_u64().unwrap(),
                )
            })
            .collect()
    };

    let (status, v) = e.call("GET", "/stats/traffic", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (v["total"].clone(), v["blocked"].clone()),
        (json!(3), json!(2))
    );
    assert_eq!(
        tiles(&v),
        [
            ("a.ads.test".to_string(), 1, 1),
            ("b.ads.test".to_string(), 1, 1),
            ("www.youtube.com".to_string(), 1, 0)
        ]
    );
    let (_, v) = e.call("GET", "/stats/traffic?by=site&span=day", None).await;
    assert_eq!(
        tiles(&v),
        [
            ("ads.test".to_string(), 2, 2),
            ("youtube.com".to_string(), 1, 0)
        ]
    );
    let (_, v) = e
        .call("GET", "/stats/traffic?by=service&limit=5", None)
        .await;
    assert_eq!(tiles(&v), [("youtube".to_string(), 1, 0)], "{v}");
    assert_eq!(v["other"], json!({"queries": 2, "blocked": 2}));
    let (_, v) = e.call("GET", "/stats/traffic?limit=1", None).await;
    assert_eq!(v["tiles"].as_array().unwrap().len(), 1);
    assert_eq!(v["other"]["queries"], 2);
    for bad in ["span=week", "limit=0", "limit=201"] {
        assert_eq!(
            e.call("GET", &format!("/stats/traffic?{bad}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn timeline_for_an_address() {
    let e = Env::new(CONFIG).await;
    e.query("a.ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("b.ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("www.example.", Rtype::A, "192.0.2.51").await;
    flushed(&e).await;

    let (status, v) = e
        .call("GET", "/querylog/timeline?client=192.0.2.50", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (v["bins"].clone(), v["bin_ms"].clone()),
        (json!(96), json!(900_000))
    );
    assert_eq!(v["log_enabled"], true);
    assert_eq!(v["truncated"], false);
    assert_eq!(v["lanes"].as_array().unwrap().len(), 1);
    let lane = &v["lanes"][0];
    assert_eq!(lane["domain"], "ads.test");
    assert_eq!(
        (lane["total"].clone(), sum(&lane["blocked"])),
        (json!(2), 2)
    );
    assert_eq!(sum(&lane["queries"]), 2);
    assert_eq!(v["totals"]["total"], 2);
    assert!(v["oldest_ms"].is_i64());
    assert_eq!(v["other"], Value::Null);

    let (_, v) = e
        .call("GET", "/querylog/timeline?client=192.0.2.50&days=3", None)
        .await;
    assert_eq!(
        (v["bins"].clone(), v["bin_ms"].clone()),
        (json!(72), json!(3_600_000))
    );
    assert_eq!(v["lanes"][0]["total"], 2);

    for bad in [
        "client=foo",
        "",
        "client=192.0.2.50&days=8",
        "client=192.0.2.50&days=0",
        "client=192.0.2.50&node=cluster",
    ] {
        assert_eq!(
            e.call("GET", &format!("/querylog/timeline?{bad}"), None)
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }
    let (_, v) = e
        .call("GET", "/querylog/timeline?client=192.0.2.99", None)
        .await;
    assert!(v["lanes"].as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn timeline_respects_privacy_and_log_off() {
    let e = Env::new(CONFIG).await;
    let patch = |body: Value| e.call("PATCH", "/settings", Some(body));
    let (status, v) = patch(json!({"query_log": {"anonymize_client_ip": true}})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    e.query("a.ads.test.", Rtype::A, "192.0.2.50").await;
    flushed(&e).await;

    let (_, v) = e
        .call("GET", "/querylog/timeline?client=192.0.2.50", None)
        .await;
    assert_eq!(
        (v["client"].clone(), v["anonymized"].clone()),
        (json!("192.0.2.0"), json!(true))
    );
    assert_eq!(v["lanes"][0]["total"], 1);
    let (_, v) = e
        .call(
            "GET",
            "/stats/heatmap?scope=client&key=192.0.2.50&days=1",
            None,
        )
        .await;
    assert_eq!(
        (v["key"].clone(), v["anonymized"].clone()),
        (json!("192.0.2.0"), json!(true))
    );
    assert_eq!(last(&v, "queries"), 1);

    let (status, v) = patch(json!({"query_log": {"enabled": false}})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (status, v) = e
        .call("GET", "/querylog/timeline?client=192.0.2.50", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["log_enabled"], false);
    assert!(v["lanes"].as_array().unwrap().is_empty());

    let (status, v) = patch(json!({"statistics": {"enabled": false}})).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, v) = e.call("GET", "/stats/flow", None).await;
    assert_eq!(
        (v["enabled"].clone(), v["total"].clone()),
        (json!(false), json!(0))
    );
    let (_, v) = e.call("GET", "/stats/traffic", None).await;
    assert_eq!(v["enabled"], false);
    assert!(v["tiles"].as_array().unwrap().is_empty());
    let (_, v) = e.call("GET", "/stats/heatmap", None).await;
    assert_eq!(v["enabled"], false);
    assert!(v["queries"].as_array().unwrap().iter().all(Value::is_null));
}

#[tokio::test(flavor = "multi_thread")]
async fn visuals_permissions() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "viewer", "password": "viewer password", "groups": ["Everyone"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/viewer/tokens",
            Some(json!({"name": "t"})),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();
    for (path, want) in [
        ("/stats/heatmap", StatusCode::OK),
        ("/stats/flow", StatusCode::OK),
        ("/stats/traffic", StatusCode::OK),
        (
            "/querylog/timeline?client=192.0.2.50",
            StatusCode::FORBIDDEN,
        ),
    ] {
        let r = e
            .client
            .send(common::ADDR, "GET", path, Some(&token), None)
            .await;
        assert_eq!(r.status, want, "{path}: {:?}", r.body);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cache_cleared_by_deletes() {
    let e = Env::new(CONFIG).await;
    e.query("a.ads.test.", Rtype::A, "192.0.2.50").await;
    flushed(&e).await;
    let total = |path: &'static str| {
        let e = &e;
        async move { e.call("GET", path, None).await.1 }
    };
    assert_eq!(total("/stats/flow?span=hour").await["total"], 1);
    assert_eq!(total("/stats/traffic").await["total"], 1);
    assert_eq!(total("/stats/heatmap?days=1").await["queries"][23], 1);
    assert_eq!(
        total("/querylog/timeline?client=192.0.2.50").await["totals"]["total"],
        1
    );
    assert_eq!(
        e.call("DELETE", "/stats", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(total("/stats/flow?span=hour").await["total"], 0);
    assert_eq!(total("/stats/traffic").await["total"], 0);
    assert_eq!(
        total("/stats/heatmap?days=1").await["queries"][23],
        Value::Null
    );
    assert_eq!(
        total("/querylog/timeline?client=192.0.2.50").await["totals"]["total"],
        1,
        "the query log is not the statistics"
    );
    assert_eq!(
        e.call("DELETE", "/querylog", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        total("/querylog/timeline?client=192.0.2.50").await["totals"]["total"],
        0
    );
}
