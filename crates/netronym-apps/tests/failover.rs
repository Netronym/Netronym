//! Failover with real health checks against local servers: TCP and HTTP checks, failover to
//! the secondary set, maintenance, TXT status, web hook alerts, and the CNAME class.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rtype};
use netronym_server::apps::AppManager;
use netronym_server::recursion::RecursionMode;
use netronym_server::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn b64(s: &str) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                T[((n >> (18 - 6 * i)) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// An HTTP server answering every request with `status`, recording the request texts.
async fn http_server(status: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            let seen = s2.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                // Read the head and any body the Content-Length announces.
                loop {
                    let Ok(n) = c.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    if let Some(head_end) = text.find("\r\n\r\n") {
                        let len = text
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if got.len() >= head_end + 4 + len {
                            break;
                        }
                    }
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&got).to_string());
                let _ = c
                    .write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                        )
                        .as_bytes(),
                    )
                    .await;
            });
        }
    });
    (port, seen)
}

async fn ask(p: &Pipeline, name: &str, qtype: Rtype) -> Message {
    let mut m = Message::query(3, Question::new(Name::parse(name).unwrap(), qtype));
    m.edns = Some(Edns::default());
    m.header.rd = true;
    let ctx = RequestContext {
        remote: "192.0.2.200:5353".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    };
    Message::from_wire(&p.handle(&ctx, &m.to_wire().unwrap()).await.expect("answer")).unwrap()
}

fn data(m: &Message) -> Vec<String> {
    let mut v: Vec<String> = m
        .answers
        .iter()
        .map(|r| format!("{} {} {}", r.rtype, r.ttl, r.rdata))
        .collect();
    v.sort();
    v
}

#[tokio::test(flavor = "multi_thread")]
async fn health_checks_and_failover() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move { while tcp.accept().await.is_ok() {} });
    let (web_port, web_seen) = http_server(200).await;
    let (bad_port, _) = http_server(503).await;
    let (hook_port, hooks) = http_server(200).await;

    let config = format!(
        r#"{{
  "healthChecks": [
    {{ "name": "tcp", "type": "tcp", "interval": 1, "retries": 1, "timeout": 2, "port": {tcp_port}, "webHook": "default" }},
    {{ "name": "web", "type": "http", "interval": 1, "retries": 1, "timeout": 2, "url": null }}
  ],
  "emailAlerts": [ {{ "name": "default", "enabled": false }} ],
  "webHooks": [ {{ "name": "default", "enabled": true, "urls": ["http://127.0.0.1:{hook_port}/hook"] }} ],
  "underMaintenance": [ {{ "network": "127.0.0.3/32", "enabled": true }} ]
}}"#
    );
    let rec = |name: &str, class: &str, d: &str| {
        format!("{name} 60 APP \"Failover\" \"{class}\" {}\n", b64(d))
    };
    let mut text = String::from(
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\nup A 127.0.0.1\ndown A 127.0.0.2\n",
    );
    text += &rec(
        "www",
        "Failover.Address",
        r#"{"primary": ["127.0.0.2"], "secondary": ["127.0.0.1"], "serverDown": ["192.0.2.99"], "healthCheck": "tcp", "allowTxtStatus": true}"#,
    );
    text += &rec(
        "maint",
        "Failover.Address",
        r#"{"primary": ["127.0.0.3"], "secondary": ["127.0.0.2"], "serverDown": ["192.0.2.99"], "healthCheck": "tcp"}"#,
    );
    text += &rec(
        "web",
        "Failover.Address",
        &format!(
            r#"{{"primary": ["127.0.0.1"], "healthCheck": "web", "healthCheckUrl": "http://site.test:{web_port}/health"}}"#
        ),
    );
    text += &rec(
        "badweb",
        "Failover.Address",
        &format!(
            r#"{{"primary": ["127.0.0.1"], "serverDown": ["192.0.2.98"], "healthCheck": "web", "healthCheckUrl": "http://site.test:{bad_port}/"}}"#
        ),
    );
    text += &rec(
        "alias",
        "Failover.CNAME",
        r#"{"primary": "down.example", "secondary": ["up.example"], "serverDown": "ns.example", "healthCheck": "tcp", "allowTxtStatus": true}"#,
    );
    let mut zones = AuthZones::new();
    let o = Name::parse("example.").unwrap();
    zones
        .load_primary(
            &o,
            parse_str(
                &text,
                &ParseOptions {
                    origin: Some(o.clone()),
                    default_ttl: 300,
                },
            )
            .unwrap(),
        )
        .unwrap();
    let mut s = PipelineSettings::default();
    s.recursion.mode = RecursionMode::Deny;
    s.dnssec_validation = false;
    let p = Arc::new(Pipeline::new(zones, s));
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("apps/Failover")).unwrap();
    std::fs::write(dir.path().join("apps/Failover/dnsApp.config"), &config).unwrap();
    let apps = AppManager::new(
        dir.path(),
        netronym_apps::CATALOG,
        &p,
        Name::parse("ns.example.").unwrap(),
    );
    apps.load_all().await.unwrap();
    assert!(apps.get("Failover").await.unwrap().error.is_none());

    // Not checked yet: the primary answers with a 10 s TTL.
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A).await),
        ["A 10 127.0.0.2"]
    );
    assert_eq!(
        data(&ask(&p, "maint.example.", Rtype::A).await),
        ["A 10 127.0.0.3"]
    );
    ask(&p, "web.example.", Rtype::A).await;
    ask(&p, "badweb.example.", Rtype::A).await;
    ask(&p, "alias.example.", Rtype::A).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    // The primary failed: the secondary is asked about now, and is not checked yet either (its
    // monitor starts with that question).
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A).await),
        ["A 10 127.0.0.1"]
    );
    for name in ["maint.example.", "alias.example."] {
        ask(&p, name, Rtype::A).await;
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;

    // The primary refuses connections: the secondary answers with the record's TTL.
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A).await),
        ["A 60 127.0.0.1"]
    );
    // Under maintenance and a failed secondary: the server-down set (30 s).
    assert_eq!(
        data(&ask(&p, "maint.example.", Rtype::A).await),
        ["A 30 192.0.2.99"]
    );
    // HTTP: 200 is healthy (sent to the address with the URL's host); 503 is not.
    assert_eq!(
        data(&ask(&p, "web.example.", Rtype::A).await),
        ["A 60 127.0.0.1"]
    );
    let req = web_seen
        .lock()
        .unwrap()
        .first()
        .cloned()
        .unwrap_or_default();
    assert!(req.starts_with("GET /health HTTP/1.1"), "{req}");
    assert!(
        req.to_ascii_lowercase()
            .contains(&format!("host: site.test:{web_port}")),
        "{req}"
    );
    assert_eq!(
        data(&ask(&p, "badweb.example.", Rtype::A).await),
        ["A 30 192.0.2.98"]
    );
    // CNAME: the first healthy domain.
    let r = ask(&p, "alias.example.", Rtype::A).await;
    assert_eq!(data(&r), ["A 300 127.0.0.1", "CNAME 60 up.example."]);

    // TXT status.
    let r = ask(&p, "www.example.", Rtype::TXT).await;
    let t = data(&r).join("\n");
    assert!(t.contains("addressType=Primary; address=127.0.0.2; healthCheck=tcp; healthStatus=Failed; failureReason="), "{t}");
    assert!(
        t.contains(
            "addressType=Secondary; address=127.0.0.1; healthCheck=tcp; healthStatus=Healthy;"
        ),
        "{t}"
    );
    let t = data(&ask(&p, "alias.example.", Rtype::TXT).await).join("\n");
    assert!(t.contains("cnameType=Secondary; domain=up.example; qType: A; healthCheck=tcp; healthStatus=Healthy;"), "{t}");

    // The failure was posted to the web hook.
    let posts = hooks.lock().unwrap().clone();
    let p127 = posts
        .iter()
        .find(|p| p.contains("\"address\":\"127.0.0.2\""))
        .cloned()
        .unwrap_or_default();
    assert!(p127.starts_with("POST /hook"), "{posts:?}");
    assert!(
        p127.contains("\"status\":\"Failed\"") && p127.contains("\"healthCheck\":\"tcp\""),
        "{p127}"
    );

    // A reconfiguration keeps the monitors' results.
    apps.set_config("Failover", &config).await.unwrap();
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A).await),
        ["A 60 127.0.0.1"]
    );
}
