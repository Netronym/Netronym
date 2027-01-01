//! The operations endpoints: probes, the watchdog's status and the support package.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::Read;

use axum::http::{StatusCode, header};
use common::Env;
use serde_json::{Value, json};

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"
cookie_secret = "0123456789abcdef0123456789abcdef"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]

[[filtering.group]]
name = "kids-group"
networks = ["192.168.50.0/24"]

[[filtering.client]]
name = "kids-tablet"
ids = ["192.168.50.20", "aa:bb:cc:dd:ee:ff"]
group = "kids-group"

[[tsig_key]]
name = "transfer"
algorithm = "hmac-sha256"
secret = "dHNpZy1zZWNyZXQtdmFsdWU="
"#;

const LOG_LINE: &str = "client 192.168.7.23 aa:bb:cc:dd:ee:01 token=abc";

async fn env() -> Env {
    Env::new(CONFIG).await
}

/// The package a request returns: the name of the top folder and its files.
fn unpack(bytes: &[u8]) -> (String, Vec<(String, String)>) {
    assert_eq!(&bytes[..2], [0x1f, 0x8b], "gzip");
    let mut ar = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    let mut top = String::new();
    let files = ar
        .entries()
        .unwrap()
        .map(|e| {
            let mut e = e.unwrap();
            let path = e.path().unwrap().to_string_lossy().into_owned();
            let (dir, file) = path.split_once('/').unwrap();
            top = dir.to_string();
            let mut text = String::new();
            e.read_to_string(&mut text).unwrap();
            (file.to_string(), text)
        })
        .collect();
    (top, files)
}

async fn package(
    e: &Env,
    token: &str,
    query: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    e.client
        .raw(
            "POST",
            &format!("/system/support-package{query}"),
            token,
            "application/json",
            Vec::new(),
        )
        .await
}

fn file<'a>(files: &'a [(String, String)], name: &str) -> &'a str {
    files
        .iter()
        .find(|(n, _)| n == name)
        .unwrap_or_else(|| {
            panic!(
                "{name} missing from {:?}",
                files.iter().map(|f| &f.0).collect::<Vec<_>>()
            )
        })
        .1
        .as_str()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_support_package_hides_secrets_and_pseudonymizes_addresses() {
    let e = env().await;
    netronym_server::logring::push(LOG_LINE);
    let (status, headers, bytes) = package(&e, &e.token, "").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/gzip");
    let disposition = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"netronym-support-")
            && disposition.ends_with(".tar.gz\""),
        "{disposition}"
    );
    let (top, files) = unpack(&bytes);
    assert!(top.starts_with("netronym-support-"));
    for name in [
        "MANIFEST.txt",
        "config.toml",
        "metrics.txt",
        "messages.json",
        "probes.json",
        "log.txt",
        "version.txt",
        "checks.txt",
        "system.json",
        "listeners.json",
        "counts.json",
        "certificates.json",
        "watchdog.json",
        "upstreams.json",
        "cluster.json",
        "data-dir.txt",
    ] {
        file(&files, name);
    }
    let config = file(&files, "config.toml");
    assert!(
        !config.contains("0123456789abcdef") && !config.contains("dHNpZy1z"),
        "{config}"
    );
    // Client and group definitions and rewrites are counted, not shown.
    assert!(
        config.contains("# 1 [[filtering.client]]")
            && config.contains("# 1 [[filtering.group]]")
            && config.contains("# 1 filtering rewrites"),
        "{config}"
    );
    let counts = file(&files, "counts.json");
    assert!(counts.contains("\"clients\": 1"), "{counts}");
    let all: String = files.iter().map(|f| f.1.as_str()).collect();
    assert!(!all.contains("0123456789abcdef") && !all.contains("dHNpZy1z"));
    for client_data in [
        "kids-tablet",
        "kids-group",
        "192.168.50",
        "aa:bb:cc:dd:ee:ff",
        "nas.lan",
    ] {
        assert!(!all.contains(client_data), "{client_data} in the package");
    }
    let log = file(&files, "log.txt");
    assert!(log.contains("client lan4-1 mac-1 token=********"), "{log}");
    assert!(
        !log.contains("192.168.7.23") && !log.contains("aa:bb:cc:dd:ee:01") && !log.contains("abc"),
        "{log}"
    );
    let manifest = file(&files, "MANIFEST.txt");
    assert!(manifest.contains("mode: live"), "{manifest}");
    assert!(
        manifest.contains("Never included: the query log"),
        "{manifest}"
    );
    assert!(manifest.contains("Review this package"), "{manifest}");
    assert!(
        manifest.contains("Left out of config.toml and replaced by counts: client and group"),
        "{manifest}"
    );
    assert!(manifest.contains("log.txt ("), "{manifest}");
    assert!(
        manifest.contains("1 distinct IP addresses and 1 MAC addresses replaced"),
        "{manifest}"
    );

    // The same address and MAC are kept on request; the secret is masked either way.
    let (status, _, bytes) = package(&e, &e.token, "?addresses=keep").await;
    assert_eq!(status, StatusCode::OK);
    let (_, files) = unpack(&bytes);
    let log = file(&files, "log.txt");
    assert!(
        log.contains("client 192.168.7.23 aa:bb:cc:dd:ee:01 token=********"),
        "{log}"
    );

    // Without the log.
    let (status, _, bytes) = package(&e, &e.token, "?logs=false").await;
    assert_eq!(status, StatusCode::OK);
    let (_, files) = unpack(&bytes);
    assert!(
        files
            .iter()
            .all(|f| f.0 != "log.txt" && f.0 != "log-file.txt")
    );
    assert!(file(&files, "MANIFEST.txt").contains("log.txt: not asked for"));

    // The change history records it.
    let (status, v) = e
        .call("GET", "/audit?action=system.support_package", None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["entries"].as_array().map_or(0, Vec::len) >= 3, "{v}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_log_needs_its_own_permission_and_the_cluster_needs_administration() {
    let e = env().await;
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "Operators", "permissions": {"settings": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "ops", "password": "operator password", "groups": ["Operators"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/ops/tokens",
            Some(json!({"name": "ops"})),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();

    let (status, _, _) = package(&e, &token, "").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "logs=true needs Logs access");
    let (status, _, bytes) = package(&e, &token, "?logs=false").await;
    assert_eq!(status, StatusCode::OK);
    let (_, files) = unpack(&bytes);
    let names: Vec<&str> = files.iter().map(|f| f.0.as_str()).collect();
    // Everyone may view the dashboard, so its files are in; the cluster needs Administration.
    assert!(!names.contains(&"cluster.json"), "{names:?}");
    for kept in [
        "probes.json",
        "config.toml",
        "metrics.txt",
        "messages.json",
        "upstreams.json",
    ] {
        assert!(names.contains(&kept), "{kept} not in {names:?}");
    }
    let manifest = file(&files, "MANIFEST.txt");
    assert!(
        manifest.contains("cluster.json: needs Administration access"),
        "{manifest}"
    );
    assert!(manifest.contains("log.txt: not asked for"), "{manifest}");

    // Not even settings access: refused.
    let (status, _, _) = package(&e, "nrm_wrong", "?logs=false").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn operations_and_the_new_settings() {
    let e = env().await;
    let (status, v) = e.call("GET", "/system/operations", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["probes"]["results"], json!([]));
    assert_eq!(v["probes"]["enabled"], true);
    assert_eq!(v["cert_warn_days"], 14);
    assert!(v["certificates"].is_array());
    assert_eq!(v["watchdog"]["action"], "restart");
    assert_eq!(v["watchdog"]["stall_secs"], 60);
    let (status, v) = e.call("POST", "/system/probes/run", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["probes"]["results"].as_array().unwrap().is_empty());

    // The probes apply live; the watchdog needs a restart; a stall below the minimum is refused.
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"probes": {"interval_secs": 30}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], json!(["probes"]));
    assert_eq!(r["settings"]["probes"]["interval_secs"], 30);
    let (_, v) = e.call("GET", "/system/operations", None).await;
    assert_eq!(v["probes"]["interval_secs"], 30);
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"watchdog": {"stall_secs": 120}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["restart_needed"], json!(["watchdog"]));
    let before = e.file();
    for bad in [
        json!({"watchdog": {"stall_secs": 5}}),
        json!({"watchdog": {"action": "dump"}}),
        json!({"probes": {"timeout_ms": 5}}),
        json!({"probes": {"cert_warn_days": 0}}),
    ] {
        let (status, body) = e.call("PATCH", "/settings", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    assert_eq!(e.file(), before);
    let (_, v) = e.call("GET", "/settings", None).await;
    assert_eq!(v["watchdog"]["stall_secs"], 120);

    // The new message codes are known events (a notification can be set up for each).
    for code in [
        "listener_probe_failed",
        "watchdog_restarted",
        "watchdog_stalled",
        "upstream_disagrees",
    ] {
        let (status, r) = e
            .call(
                "PATCH",
                "/settings",
                Some(json!({"notifications": {"events": {code: {"channels": []}}}})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{code}: {r}");
    }
    let _: Value = e.call("GET", "/messages", None).await.1;
}
