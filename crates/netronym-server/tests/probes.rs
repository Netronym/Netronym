//! The synthetic probe is answered by a server whose request permits are all taken: a busy
//! server is not a stuck one.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use netronym_proto::{Message, Name, Question, Rcode, Rtype};
use netronym_server::{ListenerSettings, Pipeline, PipelineSettings, probes};
use netronym_zone::auth::AuthZones;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

fn wire(name: &Name) -> Vec<u8> {
    Message::query(7, Question::new(name.clone(), Rtype::A))
        .to_wire()
        .unwrap()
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

async fn tcp(addr: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut out = (payload.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(payload);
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
async fn the_probe_is_answered_when_every_request_permit_is_taken() {
    let pipeline = Arc::new(Pipeline::new(AuthZones::new(), PipelineSettings::default()));
    // No permit at all: every ordinary request is dropped (UDP) or kept waiting (TCP).
    let settings = ListenerSettings {
        max_concurrent_requests: 0,
        ..ListenerSettings::default()
    };
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let running = netronym_server::start(pipeline, &[any], settings)
        .await
        .unwrap();
    let (u, t) = (running.udp[0], running.tcp[0]);

    let ordinary = wire(&Name::parse("example.test.").unwrap());
    assert!(udp(u, &ordinary).await.is_none(), "the limit is in force");
    assert!(tcp(t, &ordinary).await.is_none(), "the limit is in force");

    let probe = wire(&probes::probe_name());
    for answer in [udp(u, &probe).await, tcp(t, &probe).await] {
        let m = Message::from_wire(&answer.expect("the probe is answered")).unwrap();
        assert_eq!(m.rcode, Rcode::NXDOMAIN);
    }
    running.shutdown().await;
}
