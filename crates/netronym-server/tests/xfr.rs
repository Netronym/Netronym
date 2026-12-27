//! Zone transfers (AXFR/IXFR), transfer and query access control, and NOTIFY through the
//! request pipeline.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::tsig::{
    DEFAULT_FUDGE, ResponseVerifier, TsigAlgorithm, TsigKey, TsigKeys, sign_request,
};
use netronym_proto::{Message, Name, Opcode, Question, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_server::notify::NotifySettings;
use netronym_server::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::{AuthZones, PrimaryZoneDefaults};
use netronym_zone::options::{NotifyMode, QueryAccess, TransferAccess};
use netronym_zone::record::{RecordInfo, now_secs};
use tokio::net::UdpSocket;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn zone() -> Name {
    n("example.")
}

/// example. with NS ns1 (primary, SOA MNAME), ns2 (glue 192.0.2.2) and ns3 (A record in the
/// zone, 192.0.2.3), plus `extra` TXT records.
fn zones(extra: usize) -> AuthZones {
    let mut z = AuthZones::new();
    let zone = zone();
    z.create_primary(
        &zone,
        &PrimaryZoneDefaults {
            server_domain: n("ns1.example."),
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    let add = |z: &mut AuthZones, s: &str, info: RecordInfo| {
        z.add_record(&zone, rr(s), info).unwrap();
    };
    add(&mut z, "ns1.example. 300 A 192.0.2.1", RecordInfo::new());
    add(
        &mut z,
        "example. 300 NS ns2.other.",
        RecordInfo {
            glue: vec![rr("ns2.other. 300 A 192.0.2.2")],
            ..RecordInfo::new()
        },
    );
    add(&mut z, "example. 300 NS ns3.example.", RecordInfo::new());
    add(&mut z, "ns3.example. 300 A 192.0.2.3", RecordInfo::new());
    add(&mut z, "www.example. 300 A 192.0.2.80", RecordInfo::new());
    for i in 0..extra {
        add(
            &mut z,
            &format!("t{i}.example. 300 TXT \"{}\"", "x".repeat(100)),
            RecordInfo::new(),
        );
    }
    z
}

fn pipeline_with(z: AuthZones, settings: PipelineSettings) -> Pipeline {
    Pipeline::new(z, settings)
}

fn pipeline(z: AuthZones) -> Pipeline {
    pipeline_with(z, PipelineSettings::default())
}

fn set_options(p: &Pipeline, f: impl FnOnce(&mut netronym_zone::options::ZoneOptions)) {
    let mut zones = p.zones().write().unwrap();
    let mut o = zones.apex(&zone()).unwrap().options.clone();
    f(&mut o);
    zones.set_zone_options(&zone(), o).unwrap();
}

fn ctx(remote: &str, protocol: Protocol) -> RequestContext {
    RequestContext {
        remote: format!("{remote}:5353").parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol,
        client_id: None,
    }
}

fn axfr() -> Message {
    let mut m = Message::query(0x2222, Question::new(zone(), Rtype::AXFR));
    m.header.rd = false;
    m
}

fn ixfr(serial: u32) -> Message {
    let mut m = Message::query(0x3333, Question::new(zone(), Rtype::IXFR));
    m.header.rd = false;
    m.authority.push(rr(&format!(
        "example. 0 SOA ns1.example. hostadmin.example. {serial} 0 0 0 0"
    )));
    m
}

async fn exchange(p: &Pipeline, req: &Message, remote: &str, proto: Protocol) -> Vec<Message> {
    p.handle_all(&ctx(remote, proto), &req.to_wire().unwrap())
        .await
        .expect("response")
        .iter()
        .map(|w| Message::from_wire(w).unwrap())
        .collect()
}

fn answers(msgs: &[Message]) -> Vec<ResourceRecord> {
    msgs.iter().flat_map(|m| m.answers.clone()).collect()
}

fn serial(p: &Pipeline) -> u32 {
    p.zones()
        .read()
        .unwrap()
        .apex(&zone())
        .unwrap()
        .soa_data()
        .unwrap()
        .serial
}

#[tokio::test]
async fn axfr_from_allowed_client() {
    let p = pipeline(zones(0));
    set_options(&p, |o| o.zone_transfer = TransferAccess::Allow);
    let msgs = exchange(&p, &axfr(), "203.0.113.9", Protocol::Tcp).await;
    assert_eq!(msgs.len(), 1);
    let m = &msgs[0];
    assert_eq!(
        (m.header.id, m.rcode, m.header.aa),
        (0x2222, Rcode::NOERROR, true)
    );
    assert_eq!(m.answers.first().unwrap().rtype, Rtype::SOA);
    assert_eq!(m.answers.first(), m.answers.last());
    assert!(
        m.answers
            .iter()
            .any(|r| r == &rr("ns2.other. 300 A 192.0.2.2")),
        "glue included"
    );
    assert_eq!(
        m.answers.len(),
        p.zones()
            .read()
            .unwrap()
            .zone_transfer_records(&zone())
            .unwrap()
            .len()
    );

    // AXFR needs TCP.
    let msgs = exchange(&p, &axfr(), "203.0.113.9", Protocol::Udp).await;
    assert_eq!(msgs[0].rcode, Rcode::FORMERR);
    // Unknown zones are refused.
    let mut other = axfr();
    other.questions[0].name = n("other.");
    assert_eq!(
        exchange(&p, &other, "203.0.113.9", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );
}

#[tokio::test]
async fn default_policy_allows_only_secondaries() {
    let p = pipeline(zones(0));
    let refused = exchange(&p, &axfr(), "203.0.113.9", Protocol::Tcp).await;
    assert_eq!(refused[0].rcode, Rcode::REFUSED);
    assert!(refused[0].answers.is_empty());
    // ns2 by its glue, ns3 by its address in the zone.
    for ip in ["192.0.2.2", "192.0.2.3"] {
        assert_eq!(
            exchange(&p, &axfr(), ip, Protocol::Tcp).await[0].rcode,
            Rcode::NOERROR,
            "{ip}"
        );
    }
    // The primary (SOA MNAME) is not a secondary.
    assert_eq!(
        exchange(&p, &axfr(), "192.0.2.1", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );

    set_options(&p, |o| o.zone_transfer = TransferAccess::Deny);
    assert_eq!(
        exchange(&p, &axfr(), "192.0.2.2", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );
    set_options(&p, |o| {
        o.zone_transfer = TransferAccess::UseSpecifiedNetworkAcl;
        o.zone_transfer_acl = vec![
            "!203.0.113.66".parse().unwrap(),
            "203.0.113.0/24".parse().unwrap(),
        ];
    });
    assert_eq!(
        exchange(&p, &axfr(), "203.0.113.9", Protocol::Tcp).await[0].rcode,
        Rcode::NOERROR
    );
    assert_eq!(
        exchange(&p, &axfr(), "203.0.113.66", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );
    assert_eq!(
        exchange(&p, &axfr(), "192.0.2.2", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );
    set_options(&p, |o| {
        o.zone_transfer = TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl
    });
    assert_eq!(
        exchange(&p, &axfr(), "192.0.2.2", Protocol::Tcp).await[0].rcode,
        Rcode::NOERROR
    );

    // The server-wide list bypasses zone settings.
    let p = pipeline_with(
        zones(0),
        PipelineSettings {
            zone_transfer_allowed_networks: vec!["198.51.100.0/24".parse().unwrap()],
            ..PipelineSettings::default()
        },
    );
    set_options(&p, |o| o.zone_transfer = TransferAccess::Deny);
    assert_eq!(
        exchange(&p, &axfr(), "198.51.100.7", Protocol::Tcp).await[0].rcode,
        Rcode::NOERROR
    );
}

fn key() -> TsigKey {
    TsigKey::from_secret_str(
        n("xfr.key."),
        TsigAlgorithm::HmacSha256,
        "c2VjcmV0LXhmci1rZXk=",
    )
}

#[tokio::test]
async fn large_signed_transfer_is_split_and_chained() {
    let keys: TsigKeys = [key()].into_iter().collect();
    let p = pipeline_with(
        zones(400),
        PipelineSettings {
            tsig_keys: Arc::new(keys),
            ..PipelineSettings::default()
        },
    );
    set_options(&p, |o| {
        o.zone_transfer = TransferAccess::Allow;
        o.zone_transfer_tsig_key_names = ["XFR.key".to_string()].into();
    });
    // Unsigned: refused because the zone requires the key.
    assert_eq!(
        exchange(&p, &axfr(), "203.0.113.9", Protocol::Tcp).await[0].rcode,
        Rcode::REFUSED
    );

    let (raw, mac) = sign_request(
        &axfr().to_wire().unwrap(),
        &key(),
        DEFAULT_FUDGE,
        now_secs(),
    )
    .unwrap();
    let wires = p
        .handle_all(&ctx("203.0.113.9", Protocol::Tcp), &raw)
        .await
        .unwrap();
    assert!(wires.len() >= 3, "{} messages", wires.len());
    let mut v = ResponseVerifier::new(key(), mac);
    let mut msgs = Vec::new();
    for w in &wires {
        assert!(w.len() < 20_000);
        msgs.push(v.verify(w, now_secs()).unwrap().unwrap());
    }
    v.finish().unwrap();
    assert_eq!(msgs[0].questions.len(), 1);
    assert!(
        msgs[1..].iter().all(|m| m.questions.is_empty()),
        "question only in the first message"
    );
    let all = answers(&msgs);
    assert_eq!(
        all,
        p.zones()
            .read()
            .unwrap()
            .zone_transfer_records(&zone())
            .unwrap()
    );

    // Signed with a key the zone does not list: refused (but signed).
    let other = TsigKey::from_secret_str(n("other.key."), TsigAlgorithm::HmacSha256, "eA==");
    let keys: TsigKeys = [key(), other.clone()].into_iter().collect();
    let p2 = pipeline_with(
        zones(0),
        PipelineSettings {
            tsig_keys: Arc::new(keys),
            ..PipelineSettings::default()
        },
    );
    set_options(&p2, |o| {
        o.zone_transfer = TransferAccess::Allow;
        o.zone_transfer_tsig_key_names = ["xfr.key".to_string()].into();
    });
    let (raw, mac) = sign_request(
        &axfr().to_wire().unwrap(),
        &other,
        DEFAULT_FUDGE,
        now_secs(),
    )
    .unwrap();
    let wires = p2
        .handle_all(&ctx("203.0.113.9", Protocol::Tcp), &raw)
        .await
        .unwrap();
    let m = ResponseVerifier::new(other, mac)
        .verify(&wires[0], now_secs())
        .unwrap()
        .unwrap();
    assert_eq!(m.rcode, Rcode::REFUSED);
}

#[tokio::test]
async fn incremental_transfers() {
    let p = pipeline(zones(0));
    set_options(&p, |o| o.zone_transfer = TransferAccess::Allow);
    let start = serial(&p);
    {
        let mut z = p.zones().write().unwrap();
        z.add_record(
            &zone(),
            rr("new.example. 300 A 192.0.2.50"),
            RecordInfo::new(),
        )
        .unwrap();
        z.delete_record(
            &zone(),
            &n("www.example."),
            Rtype::A,
            &rr("x. A 192.0.2.80").rdata,
        )
        .unwrap();
    }
    let now = serial(&p);
    let msgs = exchange(&p, &ixfr(start), "203.0.113.9", Protocol::Tcp).await;
    let all = answers(&msgs);
    let serials: Vec<u32> = all
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Soa(s) => Some(s.serial),
            _ => None,
        })
        .collect();
    assert_eq!(serials, [now, start, now, now]);
    assert_eq!(all[2], rr("www.example. 300 A 192.0.2.80"));
    assert_eq!(all[4], rr("new.example. 300 A 192.0.2.50"));

    // Same over UDP: fits.
    let msgs = exchange(&p, &ixfr(start), "203.0.113.9", Protocol::Udp).await;
    assert_eq!(msgs[0].answers.len(), 6);
    // Current client: one SOA.
    let msgs = exchange(&p, &ixfr(now), "203.0.113.9", Protocol::Udp).await;
    assert_eq!(msgs[0].answers.len(), 1);
    // Unknown serial over UDP: a full transfer does not fit, so just the SOA (client retries TCP).
    let big = pipeline(zones(50));
    set_options(&big, |o| o.zone_transfer = TransferAccess::Allow);
    let msgs = exchange(&big, &ixfr(99_999), "203.0.113.9", Protocol::Udp).await;
    assert_eq!(msgs[0].answers.len(), 1);
    assert_eq!(msgs[0].answers[0].rtype, Rtype::SOA);
    assert!(!msgs[0].header.tc);
    // IXFR without the client's SOA is malformed.
    let mut bad = ixfr(1);
    bad.authority.clear();
    assert_eq!(
        exchange(&p, &bad, "203.0.113.9", Protocol::Tcp).await[0].rcode,
        Rcode::FORMERR
    );
}

#[tokio::test]
async fn expire_option() {
    let p = pipeline(zones(0));
    set_options(&p, |o| o.zone_transfer = TransferAccess::Allow);
    let mut req = axfr();
    req.edns = Some(Edns {
        options: vec![EdnsOption::Expire(None)],
        ..Edns::default()
    });
    let msgs = exchange(&p, &req, "203.0.113.9", Protocol::Tcp).await;
    let opts = &msgs[0].edns.as_ref().unwrap().options;
    assert!(
        opts.contains(&EdnsOption::Expire(Some(604_800))),
        "{opts:?}"
    );
    let plain = exchange(&p, &axfr(), "203.0.113.9", Protocol::Tcp).await;
    assert!(plain[0].edns.is_none());
}

#[tokio::test]
async fn query_access() {
    let p = pipeline(zones(0));
    let q = |name: &str| {
        let mut m = Message::query(7, Question::new(n(name), Rtype::A));
        m.header.rd = false;
        m
    };
    assert_eq!(
        exchange(&p, &q("www.example."), "203.0.113.9", Protocol::Udp).await[0].rcode,
        Rcode::NOERROR
    );
    set_options(&p, |o| o.query_access = QueryAccess::Deny);
    let r = &exchange(&p, &q("www.example."), "203.0.113.9", Protocol::Udp).await[0];
    assert_eq!(
        (r.rcode, r.header.aa, r.answers.len()),
        (Rcode::REFUSED, false, 0)
    );
    assert_eq!(
        exchange(&p, &q("www.example."), "127.0.0.1", Protocol::Udp).await[0].rcode,
        Rcode::NOERROR,
        "loopback is always allowed"
    );
    set_options(&p, |o| {
        o.query_access = QueryAccess::AllowOnlyPrivateNetworks
    });
    assert_eq!(
        exchange(&p, &q("www.example."), "10.1.2.3", Protocol::Udp).await[0].rcode,
        Rcode::NOERROR
    );
    assert_eq!(
        exchange(&p, &q("www.example."), "203.0.113.9", Protocol::Udp).await[0].rcode,
        Rcode::REFUSED
    );
    set_options(&p, |o| {
        o.query_access = QueryAccess::AllowOnlyZoneNameServers
    });
    assert_eq!(
        exchange(&p, &q("www.example."), "192.0.2.1", Protocol::Udp).await[0].rcode,
        Rcode::NOERROR,
        "primary counts here"
    );
    assert_eq!(
        exchange(&p, &q("www.example."), "203.0.113.9", Protocol::Udp).await[0].rcode,
        Rcode::REFUSED
    );
    set_options(&p, |o| {
        o.query_access = QueryAccess::UseSpecifiedNetworkAcl;
        o.query_access_acl = vec!["203.0.113.0/24".parse().unwrap()];
    });
    assert_eq!(
        exchange(&p, &q("www.example."), "203.0.113.9", Protocol::Udp).await[0].rcode,
        Rcode::NOERROR
    );
    assert_eq!(
        exchange(&p, &q("www.example."), "198.51.100.1", Protocol::Udp).await[0].rcode,
        Rcode::REFUSED
    );
}

/// A fake secondary on 127.0.0.1 that answers NOTIFY with `rcode` (or not at all).
async fn secondary(rcode: Option<Rcode>) -> (u16, tokio::sync::mpsc::UnboundedReceiver<Message>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let Ok(m) = Message::from_wire(&buf[..len]) else {
                continue;
            };
            let _ = tx.send(m.clone());
            if let Some(rcode) = rcode {
                let mut r = Message::response_to(&m);
                r.header.aa = true;
                r.rcode = rcode;
                let _ = sock.send_to(&r.to_wire().unwrap(), peer).await;
            }
        }
    });
    (port, rx)
}

fn notify_pipeline(port: u16) -> Pipeline {
    let p = pipeline_with(
        zones(0),
        PipelineSettings {
            notify: NotifySettings {
                delay: Duration::from_millis(50),
                timeout: Duration::from_millis(200),
                retries: 1,
                min_retry: 1,
                port,
            },
            ..PipelineSettings::default()
        },
    );
    set_options(&p, |o| {
        o.notify = NotifyMode::SpecifiedNameServers;
        o.notify_name_servers = vec!["127.0.0.1".parse().unwrap()];
        o.zone_transfer = TransferAccess::Allow;
    });
    // SOA RETRY of 1 s so failed name servers are retried quickly.
    let soa = rr("example. 900 SOA ns1.example. hostadmin.example. 100 2 1 604800 900");
    p.zones()
        .write()
        .unwrap()
        .set_records(&zone(), vec![(soa, RecordInfo::new())])
        .unwrap();
    p
}

#[tokio::test(flavor = "multi_thread")]
async fn sends_notify_after_change() {
    let (port, mut rx) = secondary(Some(Rcode::NOERROR)).await;
    let p = notify_pipeline(port);
    p.notifier().trigger(&zone());
    p.notifier().trigger(&zone());
    let m = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(m.header.opcode, Opcode::NOTIFY);
    assert!(m.header.aa);
    assert_eq!(m.questions[0], Question::new(zone(), Rtype::SOA));
    assert!(matches!(&m.answers[0].rdata, Rdata::Soa(s) if s.serial == serial(&p)));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        rx.try_recv().is_err(),
        "two triggers in a row share one round"
    );
    assert!(p.notifier().failed(&zone()).is_empty());

    // Disabled notify sends nothing.
    set_options(&p, |o| o.notify = NotifyMode::None);
    p.notifier().trigger(&zone());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rx.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_notify_is_retried_until_transfer() {
    let (port, mut rx) = secondary(None).await;
    let p = notify_pipeline(port);
    p.notifier().trigger(&zone());
    // First attempt (with one retry), then the retry round after SOA RETRY.
    let first = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap();
    assert!(first.is_some());
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(p.notifier().failed(&zone()), ["127.0.0.1"]);
    let mut more = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        if tokio::time::timeout(Duration::from_millis(200), rx.recv())
            .await
            .is_ok()
        {
            more += 1;
        }
    }
    assert!(more >= 1, "retried");
    // The secondary pulls the zone: no more retries needed.
    exchange(&p, &axfr(), "127.0.0.1", Protocol::Tcp).await;
    assert!(p.notifier().failed(&zone()).is_empty());
}
