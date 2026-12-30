//! Failover with real health checks against local servers: TCP and HTTP checks, failover to
//! the secondary set, maintenance, TXT status, alerts through notifications, and the CNAME
//! class.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rtype};
use netronym_server::notifications::{
    ChannelConfig, ChannelType, EventConfig, NotificationsConfig, Notifier,
};
use netronym_server::recordtypes::{
    FeatureSettings, HealthCheckConfig, HealthCheckType, HealthChecksConfig, MaintenanceConfig,
    RecordTypes,
};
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
async fn leaving_maintenance_while_down_alerts() {
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let (hook_port, hooks) = http_server(200).await;
    let text = format!(
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\nwww 60 APP \"Failover\" \"Failover.Address\" {}\n",
        b64(r#"{"primary": ["127.0.0.1"], "serverDown": ["192.0.2.99"], "healthCheck": "tcp"}"#)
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
    let mut hook = ChannelConfig::new("hook", ChannelType::Webhook);
    hook.url = Some(format!("http://127.0.0.1:{hook_port}/hook"));
    let event = EventConfig {
        enabled: true,
        channels: Vec::new(),
    };
    let notifier = Notifier::new(
        NotificationsConfig {
            channels: vec![hook],
            events: [
                ("health_check_down".to_string(), event.clone()),
                ("health_check_up".to_string(), event),
            ]
            .into(),
            ..NotificationsConfig::default()
        },
        "ns.example.",
        p.recursor().http_settings(64 << 10),
    );
    let settings = |maintenance: bool| FeatureSettings {
        health_checks: HealthChecksConfig {
            checks: Some(vec![HealthCheckConfig {
                name: "tcp".into(),
                kind: HealthCheckType::Tcp,
                interval: 1,
                retries: 1,
                timeout: 1,
                port: Some(port),
                url: None,
                alerts: true,
            }]),
            maintenance: maintenance
                .then(|| MaintenanceConfig {
                    network: "127.0.0.1/32".into(),
                    enabled: true,
                })
                .into_iter()
                .collect(),
        },
        ..FeatureSettings::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let types = RecordTypes::new(
        dir.path(),
        netronym_recordtypes::FEATURES,
        &p,
        Name::parse("ns.example.").unwrap(),
        settings(true),
    );
    types.set_notifier(notifier);
    types.load_all().await;

    // Under maintenance (the port is closed): nothing is sent.
    ask(&p, "www.example.", Rtype::A).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(hooks.lock().unwrap().is_empty());

    // Out of maintenance and still down: the next check reports it.
    assert_eq!(types.reconfigure(settings(false)), ["health_checks"]);
    types.settle().await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let posts = hooks.lock().unwrap().clone();
    assert_eq!(posts.len(), 1, "{posts:?}");
    assert!(
        posts[0].contains("health_check_down") && posts[0].contains("FAILED"),
        "{}",
        posts[0]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn health_checks_and_failover() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move { while tcp.accept().await.is_ok() {} });
    let (web_port, web_seen) = http_server(200).await;
    let (bad_port, _) = http_server(503).await;

    let check = |name: &str, kind, port, url: Option<&str>| HealthCheckConfig {
        name: name.into(),
        kind,
        interval: 1,
        retries: 1,
        timeout: 2,
        port,
        url: url.map(str::to_string),
        alerts: true,
    };
    let settings = FeatureSettings {
        health_checks: HealthChecksConfig {
            checks: Some(vec![
                check("tcp", HealthCheckType::Tcp, Some(tcp_port), None),
                check("web", HealthCheckType::Http, None, None),
            ]),
            maintenance: vec![MaintenanceConfig {
                network: "127.0.0.3/32".into(),
                enabled: true,
            }],
        },
        ..FeatureSettings::default()
    };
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
    let types = RecordTypes::new(
        dir.path(),
        netronym_recordtypes::FEATURES,
        &p,
        Name::parse("ns.example.").unwrap(),
        settings.clone(),
    );
    types.load_all().await;
    assert!(
        types
            .kinds()
            .await
            .iter()
            .filter(|k| k.kind.technitium_app == "Failover")
            .all(|k| k.error.is_none())
    );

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

    // New settings restart the feature but keep the monitors' results.
    let mut changed = settings;
    changed.health_checks.checks.as_mut().unwrap().push(check(
        "extra",
        HealthCheckType::Ping,
        None,
        None,
    ));
    assert_eq!(types.reconfigure(changed), ["health_checks"]);
    types.settle().await;
    assert_eq!(
        data(&ask(&p, "www.example.", Rtype::A).await),
        ["A 60 127.0.0.1"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn alerts_go_through_notifications() {
    // A port nothing listens on, until the test opens it.
    let port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let (hook_port, hooks) = http_server(200).await;
    let check = |name: &str, alerts| HealthCheckConfig {
        name: name.into(),
        kind: HealthCheckType::Tcp,
        interval: 1,
        retries: 1,
        timeout: 1,
        port: Some(port),
        url: None,
        alerts,
    };
    let rec = |name: &str, check: &str| {
        format!(
            "{name} 60 APP \"Failover\" \"Failover.Address\" {}\n",
            b64(&format!(
                r#"{{"primary": ["127.0.0.1"], "serverDown": ["192.0.2.99"], "healthCheck": "{check}"}}"#
            ))
        )
    };
    let text = format!(
        "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\n{}{}",
        rec("loud", "loud"),
        rec("quiet", "quiet")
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
    let mut hook = ChannelConfig::new("hook", ChannelType::Webhook);
    hook.url = Some(format!("http://127.0.0.1:{hook_port}/hook"));
    let event = EventConfig {
        enabled: true,
        channels: Vec::new(),
    };
    let notifier = Notifier::new(
        NotificationsConfig {
            channels: vec![hook],
            events: [
                ("health_check_down".to_string(), event.clone()),
                ("health_check_up".to_string(), event),
            ]
            .into(),
            ..NotificationsConfig::default()
        },
        "ns.example.",
        p.recursor().http_settings(64 << 10),
    );
    let dir = tempfile::tempdir().unwrap();
    let types = RecordTypes::new(
        dir.path(),
        netronym_recordtypes::FEATURES,
        &p,
        Name::parse("ns.example.").unwrap(),
        FeatureSettings {
            health_checks: HealthChecksConfig {
                checks: Some(vec![check("loud", true), check("quiet", false)]),
                maintenance: Vec::new(),
            },
            ..FeatureSettings::default()
        },
    );
    types.set_notifier(notifier);
    types.load_all().await;

    ask(&p, "loud.example.", Rtype::A).await;
    ask(&p, "quiet.example.", Rtype::A).await;
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let posts = hooks.lock().unwrap().clone();
    assert_eq!(posts.len(), 1, "only the check with alerts: {posts:?}");
    let down = &posts[0];
    assert!(down.starts_with("POST /hook"), "{down}");
    assert!(
        down.contains("health_check_down")
            && down.contains("FAILED based on 'loud' health check")
            && down.contains("127.0.0.1"),
        "{down}"
    );

    // The port opens: the next check passes and the check reports it.
    let l = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
    tokio::spawn(async move { while l.accept().await.is_ok() {} });
    tokio::time::sleep(Duration::from_millis(3000)).await;
    let posts = hooks.lock().unwrap().clone();
    assert_eq!(posts.len(), 2, "{posts:?}");
    assert!(
        posts[1].contains("health_check_up") && posts[1].contains("HEALTHY based on 'loud'"),
        "{}",
        posts[1]
    );
    assert!(posts.iter().all(|p| !p.contains("'quiet'")), "{posts:?}");
}
