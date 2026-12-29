//! Settings, backup and restore, and the tools, against a real server environment.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::{StatusCode, header};
use common::Env;
use serde_json::json;

const CONFIG: &str = r#"# My server
listen = ["127.0.0.1:5300"]   # local only
data_dir = "data"
cookie_secret = "0123456789abcdef0123456789abcdef"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []

[[zone]]
name = "file.test"
file = "file.zone"
"#;

const FILE_ZONE: &str =
    "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\n";

async fn env() -> Env {
    Env::with_files(CONFIG, &[("file.zone", FILE_ZONE)]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn read_and_patch_settings() {
    let e = env().await;
    let (status, v) = e.call("GET", "/settings", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["cookie_secret"], "********");
    assert_eq!(v["listen"], json!(["127.0.0.1:5300"]));
    assert!(v.get("filtering").is_none());

    // Live and restart-only changes; the redacted secret stays.
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({
                "cookie_secret": "********",
                "locally_served_zones": false,
                "cache": {"maximum_entries": 1234},
                "rate_limit": {"ipv4": [{"prefix": 32, "udp": 600, "tcp": 600}], "ipv6": []}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], json!(["rate_limit", "locally_served_zones"]));
    assert_eq!(r["restart_needed"], json!(["cache"]));
    assert!(e.pipeline.rate_limiter().enabled());
    let text = e.file();
    assert!(
        text.contains("listen = [\"127.0.0.1:5300\"]   # local only"),
        "{text}"
    );
    assert!(
        text.contains("cookie_secret = \"0123456789abcdef0123456789abcdef\""),
        "{text}"
    );
    assert!(text.contains("maximum_entries = 1234"), "{text}");
    assert!(
        text.contains("[recursion]\nmode = \"allow\""),
        "tables stay tables: {text}"
    );
    assert!(text.contains("[[zone]]\nname = \"file.test\""), "{text}");

    // Refused: invalid values, unknown keys, filtering, broken JSON.
    for bad in [
        json!({"udp_payload_size": 10}),
        json!({"bogus": true}),
        json!({"filtering": {"rules": []}}),
        json!({"recursion": {"mode": "sometimes"}}),
    ] {
        let (status, body) = e.call("PATCH", "/settings", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, _, _) = e
        .client
        .raw(
            "PATCH",
            "/settings",
            &e.token,
            "application/merge-patch+json",
            b"{nope".to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(e.file(), text, "nothing written by refused patches");

    // null removes a key.
    let (_, r) = e
        .call("PATCH", "/settings", Some(json!({"rate_limit": null})))
        .await;
    assert!(r["settings"].get("rate_limit").is_none());
    // The default limits apply again.
    assert!(!e.file().contains("[rate_limit]"));
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_restore_and_restart() {
    let e = env().await;
    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "kept.test", "kind": "primary"})),
    )
    .await;
    let (status, headers, archive) = e
        .client
        .raw(
            "GET",
            "/settings/backup",
            &e.token,
            "application/json",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/gzip");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("netronym-backup-")
    );
    assert_eq!(&archive[..2], &[0x1f, 0x8b], "gzip");

    let (status, _, body) = e
        .client
        .raw(
            "POST",
            "/settings/restore",
            &e.token,
            "application/gzip",
            archive,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(r["staged"]["zones"], 1);
    assert_eq!(r["staged"]["users"], true);
    assert_eq!(
        r["restart_needed"], true,
        "the test server offers no restart"
    );
    assert!(
        e.client
            .dir
            .path()
            .join("data/restore-pending/manifest.json")
            .exists()
    );

    let (status, _, _) = e
        .client
        .raw(
            "POST",
            "/settings/restore",
            &e.token,
            "application/gzip",
            b"junk".to_vec(),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, body) = e.call("POST", "/server/restart", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn dns_client_and_tsig_keys() {
    let e = env().await;
    let (status, r) = e
        .call(
            "POST",
            "/tools/dns-query",
            Some(json!({"server": "this", "name": "ns.file.test", "type": "a"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["rcode"], "NOERROR");
    assert!(r["flags"].as_array().unwrap().contains(&json!("aa")));
    assert_eq!(r["answer"][0]["rdata"], "192.0.2.53");
    assert_eq!(r["protocol"], "internal");
    let (_, r) = e
        .call(
            "POST",
            "/tools/dns-query",
            Some(json!({"server": "this", "name": "nothing.file.test", "type": "TXT"})),
        )
        .await;
    assert_eq!(r["rcode"], "NXDOMAIN");
    assert_eq!(r["authority"][0]["type"], "SOA");
    for bad in [
        json!({"server": "this", "name": "x.test", "type": "BOGUS"}),
        json!({"server": "192.0.2.1:notaport", "name": "x.test"}),
        json!({"server": "1.1.1.1", "name": "x.test", "protocol": "carrier-pigeon"}),
    ] {
        assert_eq!(
            e.call("POST", "/tools/dns-query", Some(bad.clone()))
                .await
                .0,
            StatusCode::BAD_REQUEST,
            "{bad}"
        );
    }

    // Client subnet, and importing the answer into a zone.
    let (status, r) = e
        .call(
            "POST",
            "/tools/dns-query",
            Some(json!({"server": "this", "name": "ns.file.test", "ecs": "198.51.100.7/24"})),
        )
        .await;
    assert_eq!(
        (status, r["rcode"].clone()),
        (StatusCode::OK, json!("NOERROR")),
        "{r}"
    );
    for ecs in ["198.51.100.7/33", "nope", "2001:db8::/129"] {
        let (status, _) = e
            .call(
                "POST",
                "/tools/dns-query",
                Some(json!({"server": "this", "name": "ns.file.test", "ecs": ecs})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{ecs}");
    }
    for zone in ["a.test", "b.test"] {
        let (status, z) = e
            .call(
                "POST",
                "/zones",
                Some(json!({"name": zone, "kind": "primary"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{z}");
    }
    let (status, _) = e
        .call(
            "POST",
            "/zones/a.test/records",
            Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.7"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let q = |zone: &str| json!({"server": "this", "name": "www.a.test", "import_zone": zone});
    let (status, r) = e.call("POST", "/tools/dns-query", Some(q("a.test"))).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        (r["imported"].clone(), r.get("import_errors")),
        (json!(0), None),
        "already there"
    );
    let (_, r) = e.call("POST", "/tools/dns-query", Some(q("b.test"))).await;
    assert_eq!(r["imported"], 0);
    assert!(
        r["import_errors"][0]
            .as_str()
            .unwrap()
            .contains("www.a.test"),
        "{r}"
    );
    assert_eq!(
        e.call("POST", "/tools/dns-query", Some(q("none.test")))
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        e.call("POST", "/tools/dns-query", Some(q("file.test")))
            .await
            .0,
        StatusCode::CONFLICT
    );
    // A plain query shows neither field.
    let (_, r) = e
        .call(
            "POST",
            "/tools/dns-query",
            Some(json!({"server": "this", "name": "www.a.test"})),
        )
        .await;
    assert!(r.get("imported").is_none());

    let (status, k) = e
        .call(
            "POST",
            "/tools/tsig-key",
            Some(json!({"name": "xfr.example.com", "algorithm": "hmac-sha512"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (k["name"].clone(), k["algorithm"].clone()),
        (json!("xfr.example.com"), json!("hmac-sha512"))
    );
    assert_eq!(
        k["secret"].as_str().unwrap().len(),
        88,
        "64 bytes in base64"
    );
    // It can be added through the settings.
    let (status, r) = e
        .call("PATCH", "/settings", Some(json!({"tsig_key": [{"name": "xfr.example.com", "algorithm": "hmac-sha512", "secret": k["secret"]}]})))
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["settings"]["tsig_key"][0]["secret"], "********");
    let text = e.file();
    let entry = &text[text.find("[[tsig_key]]").expect("a [[tsig_key]] table")..];
    assert!(entry.contains("name = \"xfr.example.com\""), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn test_upstreams_button() {
    let e = env().await;
    let (status, v) = e
        .call(
            "POST",
            "/tools/test-upstreams",
            Some(serde_json::json!({"servers": ["127.0.0.1:9", "[/lan/]not a server"], "name": "example.com"})),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::OK, "{v}");
    let list = v.as_array().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0]["server"], "127.0.0.1:9");
    assert_eq!(list[0]["ok"], false);
    assert_eq!(
        list[1]["server"], "not a server",
        "the [/domain/] prefix is dropped"
    );
    assert_eq!(list[1]["ok"], false);
    let many: Vec<String> = (0..21).map(|i| format!("127.0.0.{i}")).collect();
    let (status, _) = e
        .call(
            "POST",
            "/tools/test-upstreams",
            Some(serde_json::json!({ "servers": many })),
        )
        .await;
    assert_eq!(status, axum::http::StatusCode::BAD_REQUEST);
}

/// Answers each HTTP request with 200 and passes on its body.
async fn hook_server() -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = sock.read(&mut buf).await.unwrap();
                    req.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&req).to_string();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        if body.len() >= len || n == 0 {
                            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await
                                .unwrap();
                            let _ = tx.send(text);
                            break;
                        }
                    }
                }
            });
        }
    });
    (format!("http://{addr}"), rx)
}

#[tokio::test(flavor = "multi_thread")]
async fn notification_channels() {
    let e = env().await;
    let (url, mut rx) = hook_server().await;
    let channels = json!([
        {"name": "Hook", "type": "webhook", "url": format!("{url}/h"), "headers": {"Authorization": "Bearer hook-secret"}},
        {"name": "Chat", "type": "telegram", "bot_token": "123:SECRET", "chat_id": "42", "enabled": false},
    ]);
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"notifications": {"channel": channels, "events": {"low_disk": {"enabled": true, "channels": ["Hook"]}}}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["applied"], json!(["notifications"]));
    let file = e.file();
    assert!(
        file.contains("[[notifications.channel]]") && file.contains("name = \"Hook\""),
        "{file}"
    );
    assert!(file.contains("bot_token = \"123:SECRET\""), "{file}");

    // Secrets are hidden, and come back by channel name when sent back hidden.
    let (_, v) = e.call("GET", "/settings", None).await;
    let mut ch = v["notifications"]["channel"].clone();
    assert_eq!(ch[0]["headers"]["Authorization"], "********");
    assert_eq!(ch[1]["bot_token"], "********");
    assert!(!v.to_string().contains("SECRET") && !v.to_string().contains("hook-secret"));
    // Reordered, with a change: the secrets follow the names.
    let chat = ch[1].clone();
    ch[1] = ch[0].clone();
    ch[0] = chat;
    ch[0]["chat_id"] = "43".into();
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"notifications": {"channel": ch}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let file = e.file();
    assert!(
        file.contains("bot_token = \"123:SECRET\"") && file.contains("chat_id = \"43\""),
        "{file}"
    );
    assert!(
        file.contains("Authorization = \"Bearer hook-secret\""),
        "{file}"
    );
    // A new channel can't borrow another's secret.
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"notifications": {"channel": [{"name": "Other", "type": "discord", "webhook_url": "********"}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
    assert!(r.to_string().contains("webhook_url is missing"), "{r}");

    // Test messages: a saved channel, with its hidden header.
    let (status, r) = e
        .call(
            "POST",
            "/settings/notifications/test",
            Some(json!({"channel": "hook"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["ok"], true, "{r}");
    let got = rx.recv().await.unwrap();
    assert!(got.starts_with("POST /h HTTP/1.1"), "{got}");
    assert!(
        got.to_ascii_lowercase()
            .contains("authorization: bearer hook-secret"),
        "{got}"
    );
    assert!(got.contains("\"event\":\"test\""), "{got}");
    // An edited channel, not saved: nothing listens there.
    let (_, r) = e
        .call(
            "POST",
            "/settings/notifications/test",
            Some(json!({"config": {"name": "Hook", "type": "webhook", "url": "http://127.0.0.1:9/x", "headers": {"Authorization": "********"}}})),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(!r["detail"].as_str().unwrap().is_empty(), "{r}");
    assert!(!r.to_string().contains("hook-secret"), "{r}");
    let (_, r) = e
        .call(
            "POST",
            "/settings/notifications/test",
            Some(json!({"config": {"name": "New", "type": "webhook", "url": "not a url"}})),
        )
        .await;
    assert_eq!(r["ok"], false, "{r}");
    assert!(
        r["detail"].as_str().unwrap().contains("not an http(s) URL"),
        "{r}"
    );
    let (status, _) = e
        .call(
            "POST",
            "/settings/notifications/test",
            Some(json!({"channel": "nope"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
