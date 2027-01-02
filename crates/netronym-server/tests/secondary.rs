//! Secondary and stub zones: a Netronym primary and a Netronym secondary on loopback, with real
//! UDP/TCP listeners (NOTIFY, SOA probe, AXFR, IXFR, TSIG, expiry).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use netronym_proto::tsig::{TsigAlgorithm, TsigKey, TsigKeys};
use netronym_proto::{Message, Name, Question, Rcode, ResourceRecord, Rtype};
use netronym_server::notify::NotifySettings;
use netronym_server::refresh::RefreshSettings;
use netronym_server::zones::ZoneManager;
use netronym_server::{
    ListenerSettings, Pipeline, PipelineSettings, Protocol, RequestContext, Running,
};
use netronym_zone::auth::{AuthZones, PrimaryZoneDefaults};
use netronym_zone::options::{NotifyMode, TransferAccess, ZoneKind, ZoneOptions};
use netronym_zone::record::RecordInfo;
use netronym_zone::store::ZoneStore;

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
    TsigKey::from_secret_str(n("xfr.key."), TsigAlgorithm::HmacSha256, "c2VjcmV0LXhmcg==")
}

/// Settings with fast timers; NOTIFY and refresh go to `peer_port`.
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

/// Binds UDP+TCP on 127.0.0.`last`, all servers sharing one port.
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

fn primary_zones() -> AuthZones {
    primary_zones_with("example. 1 SOA ns1.example. h.example. 100 2 1 4 60")
}

fn primary_zones_with(soa: &str) -> AuthZones {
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
    // Short timers so refresh and expiry happen within the test.
    let soa = rr(soa);
    z.set_records(&zone(), vec![(soa, RecordInfo::new())])
        .unwrap();
    let mut o = z.apex(&zone()).unwrap().options.clone();
    o.zone_transfer = TransferAccess::Allow;
    o.notify = NotifyMode::SpecifiedNameServers;
    o.notify_name_servers = vec!["127.0.0.3".parse().unwrap()];
    z.set_zone_options(&zone(), o).unwrap();
    z
}

fn secondary_options(tsig: bool, port: u16) -> ZoneOptions {
    let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
    o.primary_name_servers = vec![format!("127.0.0.2:{port}")];
    if tsig {
        o.primary_zone_transfer_tsig_key_name = Some("xfr.key".into());
    }
    o
}

async fn ask(p: &Pipeline, name: &str, qtype: Rtype) -> Message {
    let mut q = Message::query(1, Question::new(n(name), qtype));
    q.header.rd = false;
    let ctx = RequestContext {
        remote: "127.0.0.9:5353".parse().unwrap(),
        local: "127.0.0.3:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    };
    Message::from_wire(&p.handle(&ctx, &q.to_wire().unwrap()).await.unwrap()).unwrap()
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

struct Pair {
    primary: Arc<Pipeline>,
    secondary: Arc<Pipeline>,
    _servers: (Running, Running),
}

async fn pair(tsig: bool) -> Pair {
    let port = free_port();
    let primary = Arc::new(Pipeline::new(primary_zones(), settings(port)));
    if tsig {
        let mut z = primary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.zone_transfer_tsig_key_names = ["xfr.key".to_string()].into();
        z.set_zone_options(&zone(), o).unwrap();
    }
    let secondary = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    let servers = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    secondary
        .refresher()
        .create_zone(
            &zone(),
            ZoneKind::Secondary,
            secondary_options(tsig, port),
            false,
            &n("ns2.example."),
        )
        .await
        .unwrap();
    Pair {
        primary,
        secondary,
        _servers: servers,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn secondary_follows_primary() {
    let Pair {
        primary,
        secondary,
        _servers,
    } = pair(false).await;
    // Initial AXFR.
    wait_until(
        async || {
            ask(&secondary, "www.example.", Rtype::A)
                .await
                .answers
                .len()
                == 1
        },
        "initial transfer",
    )
    .await;
    let r = ask(&secondary, "www.example.", Rtype::A).await;
    assert!(r.header.aa);
    assert_eq!(serial(&secondary), serial(&primary));
    assert!(
        secondary
            .zones()
            .read()
            .unwrap()
            .apex(&zone())
            .unwrap()
            .history
            .is_empty(),
        "AXFR clears history"
    );

    // A change on the primary: NOTIFY, then IXFR.
    {
        let mut z = primary.zones().write().unwrap();
        z.add_record(&zone(), rr("new.example. 1 A 192.0.2.5"), RecordInfo::new())
            .unwrap();
        z.delete_record(
            &zone(),
            &n("www.example."),
            Rtype::A,
            &rr("x. A 192.0.2.80").rdata,
        )
        .unwrap();
    }
    primary.notifier().trigger(&zone());
    wait_until(
        async || {
            ask(&secondary, "new.example.", Rtype::A)
                .await
                .answers
                .len()
                == 1
        },
        "incremental transfer",
    )
    .await;
    assert_eq!(
        ask(&secondary, "www.example.", Rtype::A).await.rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(serial(&secondary), serial(&primary));
    assert!(
        !secondary
            .zones()
            .read()
            .unwrap()
            .apex(&zone())
            .unwrap()
            .history
            .is_empty(),
        "IXFR kept as history"
    );

    // NOTIFY from anyone else is refused; an old serial is acknowledged without refresh.
    let mut notify = Message::query(9, Question::new(zone(), Rtype::SOA));
    notify.header.opcode = netronym_proto::Opcode::NOTIFY;
    notify.header.rd = false;
    let stranger = RequestContext {
        remote: "127.0.0.9:5353".parse().unwrap(),
        local: "127.0.0.3:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    };
    let r = Message::from_wire(
        &secondary
            .handle(&stranger, &notify.to_wire().unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(r.rcode, Rcode::REFUSED);
    let from_primary = RequestContext {
        remote: "127.0.0.2:5353".parse().unwrap(),
        ..stranger
    };
    let r = Message::from_wire(
        &secondary
            .handle(&from_primary, &notify.to_wire().unwrap())
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (r.rcode, r.header.opcode),
        (Rcode::NOERROR, netronym_proto::Opcode::NOTIFY)
    );

    // The secondary serves transfers of its copy too.
    {
        let mut z = secondary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.zone_transfer = TransferAccess::Allow;
        z.set_zone_options(&zone(), o).unwrap();
    }
    let mut axfr = Message::query(3, Question::new(zone(), Rtype::AXFR));
    axfr.header.rd = false;
    let tcp = RequestContext {
        protocol: Protocol::Tcp,
        ..stranger
    };
    let msgs = secondary
        .handle_all(&tcp, &axfr.to_wire().unwrap())
        .await
        .unwrap();
    let m = Message::from_wire(&msgs[0]).unwrap();
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(m.answers.iter().any(|r| r.name == n("new.example.")));
}

fn live_expiry(p: &Pipeline) -> Option<u64> {
    p.zones().read().unwrap().apex(&zone()).unwrap().expiry
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Refreshes that find nothing new keep the expiry in memory: no save, an unchanged file, and a
/// restart that loads an expiry a little early, never late. A real change still saves.
#[tokio::test(flavor = "multi_thread")]
async fn unchanged_refreshes_do_not_rewrite_the_zone() {
    // EXPIRE 3600, so an expiry-only save waits for a 360 s lag.
    let port = free_port();
    let primary = Arc::new(Pipeline::new(
        primary_zones_with("example. 1 SOA ns1.example. h.example. 100 1 1 3600 60"),
        settings(port),
    ));
    let secondary = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    let _servers = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    let dir = tempfile::tempdir().unwrap();
    let store = ZoneStore::open(dir.path()).unwrap();
    let manager = Arc::new(ZoneManager::new(
        secondary.zones().clone(),
        Some(store.clone()),
        BTreeSet::new(),
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let (manager, calls) = (manager.clone(), calls.clone());
        secondary.refresher().set_change_hook(Box::new(move |z| {
            calls.fetch_add(1, Ordering::SeqCst);
            manager.mark_dirty(z);
        }));
    }
    secondary
        .refresher()
        .create_zone(
            &zone(),
            ZoneKind::Secondary,
            secondary_options(false, port),
            false,
            &n("ns2.example."),
        )
        .await
        .unwrap();
    // One call for creating the zone, one for its first transfer.
    wait_until(async || calls.load(Ordering::SeqCst) == 2, "first transfer").await;
    manager.flush();
    let path = store.path_for(&zone());
    let saved = std::fs::read(&path).unwrap();
    let e1 = live_expiry(&secondary).expect("expiry set after the transfer");

    wait_until(
        async || live_expiry(&secondary).is_some_and(|e| e >= e1 + 2),
        "refreshes that move the expiry",
    )
    .await;
    manager.flush();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "no save for expiry-only refreshes"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        saved,
        "the file is untouched"
    );

    // A restart: the stored expiry is no later than the live one, and within a tenth of EXPIRE.
    let mut restarted = AuthZones::new();
    let outcomes = store.load_all(&mut restarted).unwrap();
    assert!(outcomes.iter().all(|(_, r)| r.is_ok()));
    let loaded = restarted.apex(&zone()).unwrap();
    assert_eq!(loaded.expiry, Some(e1));
    let live = live_expiry(&secondary).unwrap();
    assert!(e1 <= live && live - e1 < 3600 / 10);
    assert!(!loaded.is_expired(now_secs()));

    // A change on the primary is saved.
    primary
        .zones()
        .write()
        .unwrap()
        .add_record(&zone(), rr("new.example. 1 A 192.0.2.5"), RecordInfo::new())
        .unwrap();
    primary.notifier().trigger(&zone());
    wait_until(
        async || calls.load(Ordering::SeqCst) >= 3,
        "the change saved",
    )
    .await;
    manager.flush();
    let mut reloaded = AuthZones::new();
    store.load_all(&mut reloaded).unwrap();
    assert!(
        reloaded
            .get_rrset(&zone(), &n("new.example."), Rtype::A)
            .is_some()
    );
    assert_eq!(
        reloaded.apex(&zone()).unwrap().soa_data().unwrap().serial,
        serial(&secondary)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tsig_protected_transfer() {
    let Pair {
        primary,
        secondary,
        _servers,
    } = pair(true).await;
    wait_until(
        async || {
            ask(&secondary, "www.example.", Rtype::A)
                .await
                .answers
                .len()
                == 1
        },
        "TSIG transfer",
    )
    .await;
    primary
        .zones()
        .write()
        .unwrap()
        .add_record(&zone(), rr("t.example. 1 A 192.0.2.7"), RecordInfo::new())
        .unwrap();
    primary.notifier().trigger(&zone());
    wait_until(
        async || ask(&secondary, "t.example.", Rtype::A).await.answers.len() == 1,
        "TSIG IXFR",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_key_fails_and_zone_expires() {
    let port = free_port();
    let primary = Arc::new(Pipeline::new(primary_zones(), settings(port)));
    {
        let mut z = primary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.zone_transfer_tsig_key_names = ["other.key".to_string()].into();
        z.set_zone_options(&zone(), o).unwrap();
    }
    let secondary = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    let _s = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    secondary
        .refresher()
        .create_zone(
            &zone(),
            ZoneKind::Secondary,
            secondary_options(true, port),
            false,
            &n("ns2.example."),
        )
        .await
        .unwrap();
    wait_until(
        async || {
            secondary
                .refresher()
                .status(&zone())
                .is_some_and(|s| s.failed)
        },
        "refresh failure",
    )
    .await;
    let r = ask(&secondary, "www.example.", Rtype::A).await;
    assert_eq!(
        r.rcode,
        Rcode::REFUSED,
        "never transferred: not authoritative"
    );

    // Let it transfer, then stop the primary: after SOA EXPIRE (4 s) the zone stops answering.
    {
        let mut z = primary.zones().write().unwrap();
        let mut o = z.apex(&zone()).unwrap().options.clone();
        o.zone_transfer_tsig_key_names = ["xfr.key".to_string()].into();
        z.set_zone_options(&zone(), o).unwrap();
    }
    wait_until(
        async || {
            ask(&secondary, "www.example.", Rtype::A)
                .await
                .answers
                .len()
                == 1
        },
        "transfer",
    )
    .await;
    drop(_s);
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        ask(&secondary, "www.example.", Rtype::A).await.rcode,
        Rcode::REFUSED,
        "expired"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn create_requires_soa_unless_ignored() {
    let port = free_port();
    let secondary = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    // Nothing listens on 127.0.0.2:port.
    let err = secondary
        .refresher()
        .create_zone(
            &zone(),
            ZoneKind::Secondary,
            secondary_options(false, port),
            false,
            &n("ns2.example."),
        )
        .await;
    assert!(err.is_err());
    assert!(secondary.zones().read().unwrap().apex(&zone()).is_none());
    secondary
        .refresher()
        .create_zone(
            &zone(),
            ZoneKind::Secondary,
            secondary_options(false, port),
            true,
            &n("ns2.example."),
        )
        .await
        .unwrap();
    assert!(secondary.zones().read().unwrap().apex(&zone()).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn stub_zone() {
    let port = free_port();
    let primary = Arc::new(Pipeline::new(primary_zones(), settings(port)));
    let stub = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    let _s = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(stub.clone(), "127.0.0.3", port).await,
    );
    let mut o = ZoneOptions::defaults_for(ZoneKind::Stub);
    o.primary_name_servers = vec![format!("127.0.0.2:{port}")];
    stub.refresher()
        .create_zone(&zone(), ZoneKind::Stub, o, false, &n("ns2.example."))
        .await
        .unwrap();
    wait_until(
        async || ask(&stub, "www.example.", Rtype::A).await.authority.len() == 2,
        "stub refresh",
    )
    .await;
    let r = ask(&stub, "www.example.", Rtype::A).await;
    assert!(!r.header.aa);
    assert!(r.answers.is_empty(), "stub zones refer, never answer");
    let mut glue: Vec<String> = r.additional.iter().map(|g| g.rdata.to_string()).collect();
    glue.sort();
    assert_eq!(glue, ["127.0.0.2", "127.0.0.3"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn zonemd_validation() {
    use netronym_zone::auth::ZONEMD_SHA384;
    let port = free_port();
    let mut zones = primary_zones();
    // A ZONEMD for serial 200: the digest excludes the apex ZONEMD, so set the serial last.
    zones.set_soa_serial(&zone(), 200).unwrap();
    let digest = zones.zone_digest(&zone(), ZONEMD_SHA384).unwrap();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let zonemd = rr(&format!("example. 1 ZONEMD 200 1 1 {hex}"));
    zones
        .set_records(&zone(), vec![(zonemd, RecordInfo::new())])
        .unwrap();
    zones.set_soa_serial(&zone(), 200).unwrap();
    assert_eq!(
        zones.validate_zonemd(&zone()),
        netronym_zone::auth::ZonemdOutcome::Valid
    );
    let primary = Arc::new(Pipeline::new(zones, settings(port)));
    let secondary = Arc::new(Pipeline::new(AuthZones::new(), settings(port)));
    let _servers = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    let mut o = secondary_options(false, port);
    o.validate_zone = true;
    secondary
        .refresher()
        .create_zone(&zone(), ZoneKind::Secondary, o, false, &n("ns2.example."))
        .await
        .unwrap();
    wait_until(async || serial(&secondary) == 200, "initial transfer").await;
    let status = || secondary.refresher().status(&zone()).unwrap();
    wait_until(async || !status().running, "refresh finished").await;
    assert!(!status().validation_failed);

    // A change without a new ZONEMD: the copy fails validation and is not served.
    primary
        .zones()
        .write()
        .unwrap()
        .add_record(&zone(), rr("new.example. 1 A 192.0.2.5"), RecordInfo::new())
        .unwrap();
    primary.notifier().trigger(&zone());
    wait_until(async || serial(&secondary) == 201, "incremental transfer").await;
    wait_until(async || status().validation_failed, "validation failure").await;
    assert_eq!(
        ask(&secondary, "new.example.", Rtype::A).await.rcode,
        Rcode::REFUSED,
        "a zone failing verification is not served"
    );
    // A new ZONEMD for the current serial makes it valid again on the next refresh.
    {
        let mut z = primary.zones().write().unwrap();
        z.set_soa_serial(&zone(), 300).unwrap();
        let digest = z.zone_digest(&zone(), ZONEMD_SHA384).unwrap();
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        let zonemd = rr(&format!("example. 1 ZONEMD 300 1 1 {hex}"));
        z.set_records(&zone(), vec![(zonemd, RecordInfo::new())])
            .unwrap();
        z.set_soa_serial(&zone(), 300).unwrap();
    }
    primary.notifier().trigger(&zone());
    wait_until(async || !status().validation_failed, "validation recovery").await;
    assert_eq!(serial(&secondary), 300);
    assert_eq!(
        ask(&secondary, "new.example.", Rtype::A)
            .await
            .answers
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn catalog_zones() {
    let port = free_port();
    let cat = n("cat.");
    let mut zones = primary_zones();
    zones.create_catalog(&cat).unwrap();
    let mut o = zones.apex(&cat).unwrap().options.clone();
    o.zone_transfer = TransferAccess::Allow;
    o.notify = NotifyMode::SpecifiedNameServers;
    o.notify_name_servers = vec!["127.0.0.3".parse().unwrap()];
    zones.set_zone_options(&cat, o).unwrap();
    // example. joins the catalog and keeps its own transfer and notify settings.
    let mut o = zones.apex(&zone()).unwrap().options.clone();
    o.catalog = Some(cat.clone());
    o.override_catalog_zone_transfer = true;
    o.override_catalog_notify = true;
    zones.set_zone_options(&zone(), o).unwrap();
    zones.sync_catalog(&cat).unwrap();
    let primary = Arc::new(Pipeline::new(zones, settings(port)));
    let secondary = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            // The primary's NOTIFY leaves from 127.0.0.1.
            notify_allowed_networks: vec!["127.0.0.1/32".parse().unwrap()],
            ..settings(port)
        },
    ));
    let _servers = (
        serve(primary.clone(), "127.0.0.2", port).await,
        serve(secondary.clone(), "127.0.0.3", port).await,
    );
    let mut o = ZoneOptions::defaults_for(ZoneKind::SecondaryCatalog);
    o.primary_name_servers = vec![format!("127.0.0.2:{port}")];
    secondary
        .refresher()
        .create_zone(
            &cat,
            ZoneKind::SecondaryCatalog,
            o,
            false,
            &n("ns2.example."),
        )
        .await
        .unwrap();
    // The member zone is created and transferred from the catalog's primary.
    wait_until(
        async || {
            ask(&secondary, "www.example.", Rtype::A)
                .await
                .answers
                .len()
                == 1
        },
        "member zone provisioned and transferred",
    )
    .await;
    let member = |p: &Pipeline, z: &str| {
        p.zones()
            .read()
            .unwrap()
            .apex(&n(z))
            .map(|a| (a.kind, a.options.catalog.clone()))
    };
    assert_eq!(
        member(&secondary, "example."),
        Some((ZoneKind::Secondary, Some(cat.clone())))
    );
    // Catalog zones are not queried.
    assert!(
        ask(&secondary, "version.cat.", Rtype::TXT)
            .await
            .answers
            .is_empty()
    );

    // A second member on the primary reaches the secondary through NOTIFY and IXFR.
    {
        let mut z = primary.zones().write().unwrap();
        z.create_primary(
            &n("two.test."),
            &PrimaryZoneDefaults {
                server_domain: n("ns1.example."),
                ..PrimaryZoneDefaults::default()
            },
        )
        .unwrap();
        let mut o = z.apex(&n("two.test.")).unwrap().options.clone();
        o.catalog = Some(cat.clone());
        z.set_zone_options(&n("two.test."), o).unwrap();
        assert!(z.sync_catalog(&cat).unwrap());
    }
    primary.notifier().trigger(&cat);
    wait_until(
        async || member(&secondary, "two.test.").is_some(),
        "second member provisioned",
    )
    .await;
    // Leaving the catalog removes the zone from the secondary.
    {
        let mut z = primary.zones().write().unwrap();
        let mut o = z.apex(&n("two.test.")).unwrap().options.clone();
        o.catalog = None;
        z.set_zone_options(&n("two.test."), o).unwrap();
        assert!(z.sync_catalog(&cat).unwrap());
    }
    primary.notifier().trigger(&cat);
    wait_until(
        async || member(&secondary, "two.test.").is_none(),
        "member removed",
    )
    .await;
    assert!(member(&secondary, "example.").is_some());
}

/// A local root secondary (RFC 8806) of ICANN's root zone transfer service: the root zone's
/// signed ZONEMD verifies, with the root DNSKEY RRset checked against the root trust anchors.
/// With a wrong trust anchor the same transfer fails verification.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Internet access (AXFR from lax.xfr.dns.icann.org)"]
async fn live_root_zone_zonemd() {
    use netronym_server::refresh::RefreshStatus;
    let root_secondary = |anchors_ok: bool| async move {
        let mut s = PipelineSettings::default();
        s.refresh.xfr_timeout = Duration::from_secs(60);
        let p = Arc::new(Pipeline::new(AuthZones::new(), s));
        let weak = Arc::downgrade(&p);
        p.refresher().set_parent_ds_lookup(Box::new(move |zone| {
            let weak = weak.clone();
            Box::pin(async move {
                match weak.upgrade() {
                    Some(p) => p.parent_ds(&zone).await,
                    None => netronym_zone::auth::ParentDs::Unknown,
                }
            })
        }));
        if !anchors_ok {
            netronym_resolver::anchors::set_root_trust_anchors(vec![rr(
                ". 0 DS 12345 8 2 0000000000000000000000000000000000000000000000000000000000000000",
            )]);
        }
        let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
        o.primary_name_servers = vec!["192.0.32.132".into()];
        o.validate_zone = true;
        p.refresher()
            .create_zone(
                &Name::root(),
                ZoneKind::Secondary,
                o,
                false,
                &n("localroot."),
            )
            .await
            .unwrap();
        let mut status: Option<RefreshStatus> = None;
        for _ in 0..240 {
            status = p.refresher().status(&Name::root());
            let serial = p
                .zones()
                .read()
                .unwrap()
                .apex(&Name::root())
                .and_then(|a| a.soa_data().map(|s| s.serial))
                .unwrap_or(0);
            if serial > 0 && status.as_ref().is_some_and(|s| !s.running) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        status.expect("root zone status")
    };
    let good = root_secondary(true).await;
    assert!(!good.failed && !good.validation_failed, "{good:?}");
    let saved = netronym_resolver::anchors::root_trust_anchors();
    let bad = root_secondary(false).await;
    netronym_resolver::anchors::set_root_trust_anchors(saved.to_vec());
    assert!(
        bad.validation_failed,
        "a root DNSKEY not covered by the anchor fails: {bad:?}"
    );
}
