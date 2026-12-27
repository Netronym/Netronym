//! PROXY protocol listeners: the header names the client, only trusted load balancers are served.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use netronym_proto::{Message, Name, Question, Rdata, Rtype};
use netronym_server::{ListenerSettings, Pipeline, PipelineSettings, Running};
use netronym_zone::auth::AuthZones;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Everyone gets 10.0.0.1 for rw.lan; the client 192.168.9.9 gets 10.9.9.9.
const FILTER: &str = r#"
hosts_files = []
rewrites = [{ domain = "rw.lan", answer = "10.0.0.1" }]
[[client]]
name = "behind-the-balancer"
ids = ["192.168.9.9"]
rewrites = [{ domain = "rw.lan", answer = "10.9.9.9" }]
"#;

async fn server(trusted: &str) -> (Running, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let pipeline = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            trusted_proxies: vec![trusted.parse().unwrap()],
            ..PipelineSettings::default()
        },
    ));
    let section: netronym_server::filterlists::FilteringSection = toml::from_str(FILTER).unwrap();
    let fs = netronym_server::filterlists::FilterService::new(dir.path(), section, Name::root())
        .unwrap();
    pipeline.set_filters(Arc::new(fs));
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let settings = ListenerSettings {
        proxy: vec![any],
        ..ListenerSettings::default()
    };
    (
        netronym_server::start(pipeline, &[], settings)
            .await
            .unwrap(),
        dir,
    )
}

fn v2_header(src: [u8; 4], port: u16, dgram: bool) -> Vec<u8> {
    let mut h = vec![
        0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A, 0x21,
    ];
    h.push(if dgram { 0x12 } else { 0x11 });
    // Address block plus a TLV (type 0x04 NOOP, 3 bytes).
    h.extend_from_slice(&18u16.to_be_bytes());
    h.extend_from_slice(&src);
    h.extend_from_slice(&[127, 0, 0, 1]);
    h.extend_from_slice(&port.to_be_bytes());
    h.extend_from_slice(&538u16.to_be_bytes());
    h.extend_from_slice(&[0x04, 0x00, 0x03, 0, 0, 0]);
    h
}

fn query() -> Vec<u8> {
    Message::query(7, Question::new(Name::parse("rw.lan").unwrap(), Rtype::A))
        .to_wire()
        .unwrap()
}

fn answer(wire: &[u8]) -> String {
    let m = Message::from_wire(wire).unwrap();
    match &m.answers[0].rdata {
        Rdata::A(a) => a.to_string(),
        other => panic!("{other:?}"),
    }
}

async fn udp(addr: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(payload, addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    match tokio::time::timeout(Duration::from_millis(500), sock.recv(&mut buf)).await {
        Ok(Ok(n)) => Some(buf[..n].to_vec()),
        _ => None,
    }
}

async fn tcp(addr: SocketAddr, header: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let q = query();
    let mut out = header.to_vec();
    out.extend_from_slice(&(q.len() as u16).to_be_bytes());
    out.extend_from_slice(&q);
    s.write_all(&out).await.ok()?;
    let read = async {
        let len = s.read_u16().await.ok()?;
        let mut buf = vec![0u8; len as usize];
        s.read_exact(&mut buf).await.ok()?;
        Some(buf)
    };
    tokio::time::timeout(Duration::from_millis(500), read)
        .await
        .ok()
        .flatten()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_header_names_the_client() {
    let (s, _dir) = server("127.0.0.1").await;
    let addr = s.proxy[0];
    let mut dgram = v2_header([192, 168, 9, 9], 5353, true);
    dgram.extend_from_slice(&query());
    assert_eq!(answer(&udp(addr, &dgram).await.unwrap()), "10.9.9.9");
    let mut other = v2_header([192, 168, 9, 10], 5353, true);
    other.extend_from_slice(&query());
    assert_eq!(answer(&udp(addr, &other).await.unwrap()), "10.0.0.1");
    // A datagram without a header is dropped.
    assert!(udp(addr, &query()).await.is_none());

    assert_eq!(
        answer(
            &tcp(addr, &v2_header([192, 168, 9, 9], 40000, false))
                .await
                .unwrap()
        ),
        "10.9.9.9"
    );
    assert_eq!(
        answer(
            &tcp(addr, b"PROXY TCP4 192.168.9.9 127.0.0.1 40000 538\r\n")
                .await
                .unwrap()
        ),
        "10.9.9.9"
    );
    // LOCAL / UNKNOWN: the load balancer itself is the client.
    assert_eq!(
        answer(&tcp(addr, b"PROXY UNKNOWN\r\n").await.unwrap()),
        "10.0.0.1"
    );
    assert!(tcp(addr, b"").await.is_none(), "no header: closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn untrusted_senders_are_ignored() {
    let (s, _dir) = server("10.0.0.0/8").await;
    let mut dgram = v2_header([192, 168, 9, 9], 5353, true);
    dgram.extend_from_slice(&query());
    assert!(udp(s.proxy[0], &dgram).await.is_none());
    assert!(
        tcp(s.proxy[0], &v2_header([192, 168, 9, 9], 40000, false))
            .await
            .is_none()
    );
}
