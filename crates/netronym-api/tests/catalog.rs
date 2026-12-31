//! The list and service catalogs through the API. One test, in steps: it installs a service
//! catalog into the process-wide state, which other tests in a binary would share.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use serde_json::{Value, json};

const ICON: &str = r#"<svg viewBox="0 0 1 1"><path fill="currentColor" d="M0 0h1v1z"/></svg>"#;

fn write(dir: &std::path::Path, name: &str, v: &Value) {
    std::fs::write(dir.join(name), serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

fn index(source: &str, url: &str) -> Value {
    json!({"version": 1, "sources": [{"id": source, "name": source, "url": url}]})
}

async fn refresh(e: &Env) -> Value {
    let (s, v) = e.call("POST", "/filtering/catalog/refresh", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v
}

async fn services(e: &Env) -> Vec<Value> {
    let (s, v) = e.call("GET", "/filtering/services", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v.as_array().unwrap().clone()
}

fn service<'a>(all: &'a [Value], id: &str) -> Option<&'a Value> {
    all.iter().find(|s| s["id"] == id)
}

#[tokio::test(flavor = "multi_thread")]
async fn catalogs_download_layer_and_never_break_filtering() {
    let fixtures = tempfile::tempdir().unwrap();
    let dir = fixtures.path();
    write(dir, "lists.json", &index("own", "own-lists.json"));
    write(
        dir,
        "own-lists.json",
        &json!({"filters": [
            {"filterKey": "my_list", "filterId": 1, "name": "My List", "groupId": 1, "tags": [1],
             "downloadUrl": "https://example.org/my.txt", "description": "Mine"},
            {"filterKey": "old_list", "filterId": 2, "name": "Old List", "groupId": 1, "tags": [],
             "downloadUrl": "https://example.org/old.txt", "deprecated": true},
        ], "groups": [{"groupId": 1, "groupName": "Mine", "displayNumber": 1}],
           "tags": [{"tagId": 1, "keyword": "lang:de"}]}),
    );
    write(dir, "services.json", &index("own", "own-services.json"));
    let own_services = json!({"blocked_services": [
        {"id": "catalog_test_service", "name": "Catalog Test", "group": "other",
         "rules": ["||catalog-test.example^"], "icon_svg": ICON},
        {"id": "evil_icon_service", "name": "Evil Icon", "group": "other",
         "rules": ["||evil-icon.example^"], "icon_svg": "<svg onload=\"alert(1)\"></svg>"},
    ], "groups": []});
    write(dir, "own-services.json", &own_services);

    let config = format!(
        r#"
listen = ["127.0.0.1:5300"]
data_dir = "data"
server_domain = "ns1.netronym.test"
locally_served_zones = false

[recursion]
mode = "allow"
client_timeout_ms = 300

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
rules = ["||ads.test^"]

[catalog]
lists_url = "{0}/lists.json"
services_url = "{0}/services.json"
"#,
        dir.display()
    );
    let e = Env::new(&config).await;

    // 1. Before a download only the built-in copy is in use.
    let (s, v) = e.call("GET", "/filtering/catalog", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["lists"]["origin"], "built_in");
    let built_in_lists = v["lists"]["entries"].as_u64().unwrap();
    let r = refresh(&e).await;
    assert_eq!(r["lists"]["origin"], "downloaded", "{r}");
    assert!(
        r["lists"]["entries"].as_u64().unwrap() > built_in_lists,
        "{r}"
    );
    assert_eq!(r["lists"]["error"], Value::Null);
    assert_eq!(r["missing_services"], json!([]));

    // 2. The lists: ours and the built-in base.
    let (s, v) = e.call("GET", "/filtering/catalog/lists", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let lists = v["lists"].as_array().unwrap();
    let mine = lists.iter().find(|l| l["key"] == "own:my_list").unwrap();
    assert_eq!(mine["languages"], json!(["de"]));
    assert_eq!(mine["group"], "Mine");
    assert!(
        lists
            .iter()
            .any(|l| l["key"] == "adguard:adguard_dns_filter")
    );
    let old = lists.iter().find(|l| l["key"] == "own:old_list").unwrap();
    assert_eq!(old["deprecated"], true);
    assert!(v["languages"].as_array().unwrap().contains(&json!("de")));

    // 3. The services: ours with a safe icon, the evil icon dropped, the built-in base kept.
    let all = services(&e).await;
    let ours = service(&all, "catalog_test_service").unwrap();
    assert_eq!(ours["source"], "own");
    assert_eq!(ours["icon_svg"], ICON);
    assert_eq!(service(&all, "evil_icon_service").unwrap()["icon_svg"], "");
    assert!(service(&all, "youtube").is_some());

    // 4. A catalog service can be blocked; an unknown id is refused.
    let patch = |ids: Value| json!({"blocked_services": {"ids": ids}});
    let (s, v) = e
        .call(
            "PATCH",
            "/filtering/global",
            Some(patch(json!(["catalog_test_service"]))),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = e
        .call("PATCH", "/filtering/global", Some(patch(json!(["nope"]))))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unknown blocked service"),
        "{v}"
    );

    // 5. A broken download keeps the previous copy, the file and the service.
    let stored = e.data_dir.join("catalog/services.json");
    let before = std::fs::read(&stored).unwrap();
    std::fs::write(dir.join("own-services.json"), "{").unwrap();
    let r = refresh(&e).await;
    assert!(
        r["services"]["error"]
            .as_str()
            .is_some_and(|m| m.contains("invalid JSON")),
        "{r}"
    );
    assert_eq!(r["services"]["origin"], "downloaded");
    assert_eq!(std::fs::read(&stored).unwrap(), before);
    assert!(service(&services(&e).await, "catalog_test_service").is_some());

    // 6. A catalog without the service: it disappears, filtering carries on and says so.
    write(dir, "services.json", &index("other", "other-services.json"));
    write(
        dir,
        "other-services.json",
        &json!({"blocked_services": [{"id": "other_service", "name": "Other", "group": "other",
            "rules": ["||other-service.example^"]}], "groups": []}),
    );
    let r = refresh(&e).await;
    assert_eq!(r["services"]["error"], Value::Null, "{r}");
    assert_eq!(r["missing_services"], json!(["catalog_test_service"]));
    let all = services(&e).await;
    assert!(service(&all, "catalog_test_service").is_none());
    assert!(service(&all, "other_service").is_some() && service(&all, "youtube").is_some());
    assert_eq!(e.resolve("ads.test.", ADDR).await, ["0.0.0.0"]);
    let (s, v) = e.call("GET", "/messages", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let messages = v.as_array().unwrap();
    assert!(
        messages
            .iter()
            .any(|m| m["code"] == "blocked_service_missing"),
        "{v}"
    );

    // 7. Turned off: nothing to refresh.
    let (s, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"catalog": {"enabled": false}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = e.call("POST", "/filtering/catalog/refresh", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"]
            .as_str()
            .unwrap()
            .contains("turned off"),
        "{v}"
    );
}
