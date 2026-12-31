//! Dynamic updates (RFC 2136): a primary applying them, access control and TSIG security
//! policies, and a secondary forwarding them to its primary over real UDP/TCP listeners.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use netronym_proto::tsig::{ResponseVerifier, TsigAlgorithm, TsigKey, TsigKeys, sign_request};
use netronym_proto::{
    Header, Message, Name, Opcode, Question, Rclass, Rcode, Rdata, ResourceRecord, Rtype,
};
use netronym_server::notify::NotifySettings;
use netronym_server::refresh::RefreshSettings;
use netronym_server::{
    ListenerSettings, Pipeline, PipelineSettings, Protocol, RequestContext, Running,
};
use netronym_zone::auth::{AuthZones, PrimaryZoneDefaults};
use netronym_zone::options::{NotifyMode, TransferAccess, ZoneKind, ZoneOptions};
use netronym_zone::record::{RecordInfo, now_secs};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn zone() -> Name {
    n("example.")
}

fn key() -> TsigKey {
    TsigKey::from_secret_str(
        n("ddns.key."),
        TsigAlgorithm::HmacSha256,
        "c2VjcmV0LWRkbnM=",
    )
}

fn settings(peer_port: u16) -> PipelineSettings {
    PipelineSettings {
        tsig_keys: Arc::new([key()].into_iter().collect::<TsigKeys>()),
        notify: NotifySettings {
            delay: Duration::from_millis(50),
            timeout: Duration::from_millis(500),
            retries: 1,
            min_retry: 1,
            port: peer_port,
        },
        refresh: RefreshSettings {
            trigger_delay: Duration::from_millis(50),
            soa_timeout: Duration::from_millis(500),
            xfr_timeout: Duration::from_secs(5),
            retries: 1,
            min_refresh: 1,
            min_retry: 1,
            default_port: peer_port,
            ..RefreshSettings::default()
        },
        ..PipelineSettings::default()
    }
}

fn primary_zones(update: TransferAccess) -> AuthZones {
    let mut z = AuthZones::new();
    z.create_primary(
        &zone(),
        &PrimaryZoneDefaults {
            server_domain: n("ns1.example."),
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    for r in [
        "example. 300 NS ns2.example.",
        "ns1.example. 300 A 127.0.0.2",
        "ns2.example. 300 A 127.0.0.3",
        "www.example. 300 A 192.0.2.80",
    ] {
        z.add_record(&zone(), rr(r), RecordInfo::new()).unwrap();
    }
    let soa = rr("example. 60 SOA ns1.example. h.example. 100 60 30 600 60");
    z.set_records(&zone(), vec![(soa, RecordInfo::new())])
        .unwrap();
    let mut o = z.apex(&zone()).unwrap().options.clone();
    o.zone_transfer = TransferAccess::Allow;
    o.notify = NotifyMode::SpecifiedNameServers;
    o.notify_name_servers = vec!["127.0.0.3".parse().unwrap()];
    o.update = update;
    z.set_zone_options(&zone(), o).unwrap();
    z
}

fn update_msg(prerequisites: &[ResourceRecord], updates: &[ResourceRecord]) -> Message {
    Message {
        header: Header {
            id: 4242,
            opcode: Opcode::UPDATE,
            ..Header::default()
        },
        questions: vec![Question::new(zone(), Rtype::SOA)],
        answers: prerequisites.to_vec(),
        authority: updates.to_vec(),
        ..Message::default()
    }
}

fn delete_rrset(name: &str, rtype: Rtype) -> ResourceRecord {
    ResourceRecord::with_type(n(name), rtype, Rclass::ANY, 0, Rdata::Unknown(Vec::new()))
}

fn ctx(remote: &str, protocol: Protocol) -> RequestContext {
    RequestContext {
        remote: remote.parse().unwrap(),
        local: "127.0.0.3:53".parse().unwrap(),
        protocol,
        client_id: None,
    }
}

async fn send(p: &Pipeline, m: &Message) -> Message {
    let wire = p
        .handle(&ctx("127.0.0.9:5353", Protocol::Udp), &m.to_wire().unwrap())
        .await
        .unwrap();
    Message::from_wire(&wire).unwrap()
}

async fn send_signed(p: &Pipeline, m: &Message, key: &TsigKey) -> Message {
    let (signed, mac) = sign_request(&m.to_wire().unwrap(), key, 300, now_secs()).unwrap();
    let wire = p
        .handle(&ctx("127.0.0.9:5353", Protocol::Udp), &signed)
        .await
        .unwrap();
    ResponseVerifier::new(key.clone(), mac)
        .verify(&wire, now_secs())
        .unwrap()
        .expect("signed response")
}

fn a_records(p: &Pipeline, name: &str) -> Vec<String> {
    p.zones()
        .read()
        .unwrap()
        .get_rrset(&zone(), &n(name), Rtype::A)
        .map(|s| s.records().iter().map(|r| r.rdata.to_string()).collect())
        .unwrap_or_default()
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
async fn primary_applies_updates() {
    let p = Pipeline::new(primary_zones(TransferAccess::Allow), settings(53));
    let before = serial(&p);
    let r = send(&p, &update_msg(&[], &[rr("new.example. 300 A 192.0.2.5")])).await;
    assert_eq!(
        (r.rcode, r.header.opcode, r.header.id),
        (Rcode::NOERROR, Opcode::UPDATE, 4242)
    );
    assert!(r.header.qr && !r.header.aa);
    assert_eq!(a_records(&p, "new.example."), ["192.0.2.5"]);
    assert_eq!(serial(&p), before + 1);
    let comments = p
        .zones()
        .read()
        .unwrap()
        .get_rrset(&zone(), &n("new.example."), Rtype::A)
        .unwrap()
        .info()[0]
        .comments
        .clone();
    assert_eq!(
        comments,
        "Via Dynamic Updates (RFC 2136) from '127.0.0.9:5353'"
    );

    // A failed prerequisite changes nothing.
    let r = send(
        &p,
        &update_msg(
            &[delete_rrset("missing.example.", Rtype::A)],
            &[delete_rrset("www.example.", Rtype::A)],
        ),
    )
    .await;
    assert_eq!(r.rcode, Rcode::NXRRSET);
    assert_eq!(a_records(&p, "www.example."), ["192.0.2.80"]);
    // The prerequisite holds: delete the RRset.
    let r = send(
        &p,
        &update_msg(
            &[delete_rrset("www.example.", Rtype::A)],
            &[delete_rrset("www.example.", Rtype::A)],
        ),
    )
    .await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(a_records(&p, "www.example.").is_empty());

    // Request checks.
    let mut two = update_msg(&[], &[]);
    two.questions.push(Question::new(zone(), Rtype::SOA));
    assert_eq!(send(&p, &two).await.rcode, Rcode::FORMERR);
    let mut other = update_msg(&[], &[]);
    other.questions = vec![Question::new(n("other."), Rtype::SOA)];
    assert_eq!(send(&p, &other).await.rcode, Rcode::NOTAUTH);
    let r = send(&p, &update_msg(&[], &[rr("x.other. 300 A 192.0.2.1")])).await;
    assert_eq!(r.rcode, Rcode::NOTZONE);
    // An invalid record fails the whole update.
    let r = send(
        &p,
        &update_msg(
            &[],
            &[
                rr("ok.example. 300 A 192.0.2.6"),
                rr("bad.example. 9999 A 192.0.2.7"),
            ],
        ),
    )
    .await;
    assert_eq!(r.rcode, Rcode::SERVFAIL);
    assert!(a_records(&p, "ok.example.").is_empty());
}

#[tokio::test]
async fn access_control() {
    let p = Pipeline::new(primary_zones(TransferAccess::Deny), settings(53));
    let add = update_msg(&[], &[rr("new.example. 300 A 192.0.2.5")]);
    assert_eq!(send(&p, &add).await.rcode, Rcode::REFUSED);
    // Prerequisites are checked before access.
    let failing = update_msg(&[delete_rrset("missing.example.", Rtype::A)], &[]);
    assert_eq!(send(&p, &failing).await.rcode, Rcode::NXRRSET);

    {
        let mut z = p.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.update = TransferAccess::UseSpecifiedNetworkAcl;
        o.update_acl = vec!["127.0.0.9".parse().unwrap()];
        o.update_policies.insert(
            "ddns.key".into(),
            [("*.dyn.example".to_string(), vec![Rtype::A])]
                .into_iter()
                .collect(),
        );
        z.set_zone_options(&zone(), o).unwrap();
    }

    let dyn_add = update_msg(&[], &[rr("host.dyn.example. 300 A 192.0.2.9")]);
    assert_eq!(
        send(&p, &dyn_add).await.rcode,
        Rcode::REFUSED,
        "TSIG required"
    );
    let r = send_signed(&p, &dyn_add, &key()).await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(a_records(&p, "host.dyn.example."), ["192.0.2.9"]);
    let r = send_signed(&p, &add, &key()).await;
    assert_eq!(r.rcode, Rcode::REFUSED, "outside the key's policy");
    let comments = p
        .zones()
        .read()
        .unwrap()
        .get_rrset(&zone(), &n("host.dyn.example."), Rtype::A)
        .unwrap()
        .info()[0]
        .comments
        .clone();
    assert!(comments.contains("using key 'ddns.key.'"), "{comments}");
}

async fn serve(p: Arc<Pipeline>, ip: &str, port: u16) -> Running {
    let addr: SocketAddr = format!("{ip}:{port}").parse().unwrap();
    netronym_server::start(p, &[addr], ListenerSettings::default())
        .await
        .unwrap()
}

fn free_port() -> u16 {
    loop {
        let u = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        let port = u.local_addr().unwrap().port();
        let ok = std::net::TcpListener::bind(("127.0.0.2", port)).is_ok()
            && std::net::UdpSocket::bind(("127.0.0.3", port)).is_ok()
            && std::net::TcpListener::bind(("127.0.0.3", port)).is_ok();
        if ok {
            return port;
        }
    }
}

async fn wait_until<F: AsyncFnMut() -> bool>(mut f: F, what: &str) {
    for _ in 0..100 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_forwards_to_primary() {
    let port = free_port();
    let primary = Arc::new(Pipeline::new(
        primary_zones(TransferAccess::Allow),
        settings(port),
    ));
    {
        let mut z = primary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.update_policies.insert(
            "ddns.key".into(),
            [("signed.example".to_string(), vec![Rtype::ANY])]
                .into_iter()
                .collect(),
        );
        z.set_zone_options(&zone(), o).unwrap();
    }
    // The primary's NOTIFY leaves from 127.0.0.1, not its listener address.
    let secondary = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            notify_allowed_networks: vec!["127.0.0.1/32".parse().unwrap()],
            ..settings(port)
        },
    ));
    let _servers = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
    o.primary_name_servers = vec![format!("127.0.0.2:{port}")];
    o.update = TransferAccess::Allow;
    secondary
        .refresher()
        .create_zone(&zone(), ZoneKind::Secondary, o, false, &n("ns2.example."))
        .await
        .unwrap();
    wait_until(
        async || !a_records(&secondary, "www.example.").is_empty(),
        "initial transfer",
    )
    .await;

    // Signed: forwarded with the same key, applied by the primary, transferred back.
    let add = update_msg(&[], &[rr("signed.example. 300 A 192.0.2.44")]);
    let r = send_signed(&secondary, &add, &key()).await;
    assert_eq!((r.rcode, r.header.id), (Rcode::NOERROR, 4242));
    assert_eq!(a_records(&primary, "signed.example."), ["192.0.2.44"]);
    wait_until(
        async || a_records(&secondary, "signed.example.") == ["192.0.2.44"],
        "NOTIFY and IXFR of the update",
    )
    .await;
    // Unsigned: the primary's policy refuses it, and the secondary passes the answer on.
    let r = send(&secondary, &add).await;
    assert_eq!(r.rcode, Rcode::REFUSED);

    // The secondary's own access check comes first.
    {
        let mut z = secondary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.update = TransferAccess::Deny;
        z.set_zone_options(&zone(), o).unwrap();
    }
    let r = send_signed(&secondary, &add, &key()).await;
    assert_eq!(r.rcode, Rcode::REFUSED);
}

#[tokio::test]
async fn applied_updates_are_recorded_in_the_change_history_only_when_asked() {
    use netronym_server::audit::{AuditConfig, AuditLog, Change, Query};

    let dir = tempfile::tempdir().unwrap();
    let wanted = AuditConfig {
        dns_updates: true,
        ..AuditConfig::default()
    };
    let log = AuditLog::open(dir.path(), &wanted).unwrap();
    let p = Pipeline::new(primary_zones(TransferAccess::Allow), settings(53));
    p.set_audit(log.clone());
    let entries = |log: &AuditLog| {
        log.query(&Query {
            include_sync: true,
            ..Query::default()
        })
        .unwrap()
        .entries
    };

    let r = send_signed(
        &p,
        &update_msg(&[], &[rr("new.example. 300 A 192.0.2.5")]),
        &key(),
    )
    .await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    let e = entries(&log);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].action, "zones.dns_update");
    assert_eq!(
        (e[0].actor.name.as_str(), e[0].target.as_str()),
        ("ddns.key.", "example.")
    );
    assert_eq!(e[0].actor.address, Some("127.0.0.9".parse().unwrap()));
    assert!(
        matches!(&e[0].changes[0], Change::Zone { added, .. } if added == &["new.example. 300 IN A 192.0.2.5"])
    );

    // Unsigned updates name no key; a refused one changes nothing and records nothing.
    send(&p, &update_msg(&[], &[rr("two.example. 300 A 192.0.2.6")])).await;
    assert_eq!(entries(&log)[0].actor.name, "unsigned");
    send(
        &p,
        &update_msg(&[delete_rrset("missing.example.", Rtype::A)], &[]),
    )
    .await;
    assert_eq!(entries(&log).len(), 2);

    // Off by default.
    let quiet = tempfile::tempdir().unwrap();
    let log = AuditLog::open(quiet.path(), &AuditConfig::default()).unwrap();
    let p = Pipeline::new(primary_zones(TransferAccess::Allow), settings(53));
    p.set_audit(log.clone());
    send(&p, &update_msg(&[], &[rr("new.example. 300 A 192.0.2.5")])).await;
    assert!(entries(&log).is_empty());
}
