//! DHCP scopes and leases through the API.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::Ipv4Addr;
use std::time::Duration;

use axum::http::StatusCode;
use common::Env;
use netronym_dhcp::{DhcpOption, Message, MessageType};
use serde_json::json;

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[filtering]
hosts_files = []
"#;

fn scope() -> serde_json::Value {
    json!({
        "name": "loop",
        "range": ["127.0.0.100", "127.0.0.110"],
        "subnet_mask": "255.255.255.0",
        "domain_name": "lab.test",
        "exclusions": [["127.0.0.105", "127.0.0.106"]]
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn scopes_and_leases() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("GET", "/dhcp", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        (v["enabled"].clone(), v["scopes"].clone()),
        (json!(false), json!([]))
    );

    // Add, check, rename conflicts.
    let (status, v) = e.call("PUT", "/dhcp/scopes/loop", Some(scope())).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["scopes"][0]["name"], "loop");
    // The interface the scope is served on: loopback holds 127.0.0.1/8 (wider than the scope's
    // /24, but the scope's network is inside it).
    let (_, v) = e.call("GET", "/dhcp", None).await;
    assert_eq!(v["interfaces"][0]["scope"], "loop", "{v}");
    assert_eq!(v["interfaces"][0]["interface"], "lo", "{v}");
    assert_eq!(v["interfaces"][0]["address"], "127.0.0.1", "{v}");
    let file = e.file();
    assert!(file.contains("[[dhcp.scope]]\n"), "{file}");
    assert!(
        file.contains("name = \"loop\"") && !file.contains("dns_overwrite"),
        "only what was set: {file}"
    );
    let mut bad = scope();
    bad["subnet_mask"] = json!("255.0.255.0");
    let (status, _) = e.call("PUT", "/dhcp/scopes/loop", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut other = scope();
    other["name"] = json!("other");
    other["range"] = json!(["127.0.0.120", "127.0.0.130"]);
    let (status, _) = e
        .call("PUT", "/dhcp/scopes/other", Some(other.clone()))
        .await;
    assert_eq!(status, StatusCode::OK);
    other["name"] = json!("loop");
    let (status, _) = e.call("PUT", "/dhcp/scopes/other", Some(other)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = e.call("DELETE", "/dhcp/scopes/other", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = e.call("DELETE", "/dhcp/scopes/other", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Enabling needs a restart.
    let (status, v) = e.call("PUT", "/dhcp", Some(json!({"enabled": true}))).await;
    assert_eq!(
        (status, v["enabled"].clone()),
        (StatusCode::OK, json!(true))
    );

    // A lease through a relay agent on loopback.
    let dhcp = e.client.state.server().unwrap().dhcp.clone().unwrap();
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let running = dhcp
        .start(netronym_server::dhcp::Ports {
            bind: Ipv4Addr::LOCALHOST,
            server: 0,
            client: 0,
            relay: relay.local_addr().unwrap().port(),
        })
        .await
        .unwrap();
    let ask = |kind, yiaddr: Option<Ipv4Addr>| {
        let mut m = Message {
            xid: 1,
            chaddr: vec![0, 0x0c, 0x29, 0, 0, 7],
            giaddr: Ipv4Addr::LOCALHOST,
            ..Message::default()
        };
        m.options.set(DhcpOption::MessageType(kind)).unwrap();
        m.options.set(DhcpOption::HostName("box".into())).unwrap();
        if let Some(a) = yiaddr {
            m.options
                .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
                .unwrap();
            m.options.set(DhcpOption::RequestedIp(a)).unwrap();
        }
        m.encode(1500).unwrap()
    };
    let mut buf = [0u8; 1500];
    relay
        .send_to(&ask(MessageType::Discover, None), running.addr)
        .await
        .unwrap();
    let n = tokio::time::timeout(Duration::from_secs(2), relay.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let offer = Message::parse(&buf[..n]).unwrap();
    relay
        .send_to(&ask(MessageType::Request, Some(offer.yiaddr)), running.addr)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), relay.recv(&mut buf))
        .await
        .unwrap()
        .unwrap();

    let (_, leases) = e.call("GET", "/dhcp/leases", None).await;
    assert_eq!(leases[0]["address"], "127.0.0.100");
    assert_eq!(leases[0]["host_name"], "box.lab.test");
    assert_eq!(leases[0]["reserved"], false);
    let id = leases[0]["client_id"].as_str().unwrap().to_string();
    let (_, v) = e.call("GET", "/dhcp", None).await;
    assert_eq!(v["lease_counts"]["loop"], 1);

    // Reserve it: the configuration gains a reservation and the lease is reserved.
    let (status, v) = e
        .call("POST", &format!("/dhcp/leases/loop/{id}/reserve"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["scopes"][0]["reservations"][0]["address"], "127.0.0.100");
    assert_eq!(v["scopes"][0]["reservations"][0]["host_name"], "box");
    let (_, leases) = e.call("GET", "/dhcp/leases", None).await;
    assert_eq!(leases[0]["reserved"], true);
    let (status, _) = e
        .call("POST", &format!("/dhcp/leases/loop/{id}/reserve"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Remove the lease.
    let (status, _) = e
        .call("DELETE", &format!("/dhcp/leases/loop/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, leases) = e.call("GET", "/dhcp/leases", None).await;
    assert_eq!(leases, json!([]));
    let (status, _) = e
        .call("DELETE", &format!("/dhcp/leases/loop/{id}"), None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    running.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_needs_a_known_scope() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("POST", "/dhcp/scopes/nope/probe", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("nope"),
        "{v}"
    );
}
