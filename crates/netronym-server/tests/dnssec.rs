//! DNSSEC validation through the request pipeline, against a signed hierarchy of authoritative
//! servers on 127.0.0.x sharing one port. Keys come from fixed seeds so every test in this binary
//! shares the same root trust anchor.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use netronym_client::{NameServerAddress, Protocol as NsProtocol};
use netronym_dnssec::digest::create_ds;
use netronym_dnssec::zone::{Denial, ZoneSigning, sign_zone};
use netronym_dnssec::{DigestType, SigningKey};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::rdata::Dnskey;
use netronym_proto::{Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_resolver::{CacheSettings, RecursiveSettings};
use netronym_server::recursion::{RecursionMode, RecursionSettings};
use netronym_server::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, ZoneFileEntry, parse_str};
use tokio::net::UdpSocket;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn key(seed: u8) -> SigningKey {
    SigningKey::ed25519_from_seed(&[seed; 32]).unwrap()
}

fn now() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}

fn records(origin: &str, text: &str) -> Vec<ResourceRecord> {
    parse_str(
        text,
        &ParseOptions {
            origin: Some(n(origin)),
            default_ttl: 3600,
        },
    )
    .unwrap()
    .into_iter()
    .map(|e| e.record)
    .collect()
}

/// The DS record (SHA-256) for zone `origin` signed with `key`.
fn ds(origin: &str, key: &SigningKey) -> String {
    let dnskey = key.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP);
    let ds = create_ds(&n(origin), &dnskey, DigestType::SHA256).unwrap();
    let hex: String = ds.digest.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{origin} 3600 IN DS {} {} {} {hex}\n",
        ds.key_tag, ds.algorithm, ds.digest_type
    )
}

fn sign(origin: &str, text: &str, key: &SigningKey, denial: Denial) -> Vec<ResourceRecord> {
    let t = now();
    sign_zone(
        &n(origin),
        &records(origin, text),
        key,
        &ZoneSigning {
            denial,
            inception: t - 3600,
            expiration: t + 30 * 86400,
            ttl: 3600,
        },
    )
    .unwrap()
}

fn load(z: &mut AuthZones, origin: &str, recs: Vec<ResourceRecord>) {
    z.load_primary(
        &n(origin),
        recs.into_iter()
            .map(|record| ZoneFileEntry {
                record,
                comment: None,
            })
            .collect(),
    )
    .unwrap();
}

const NSEC3: Denial = Denial::Nsec3 {
    iterations: 0,
    salt: Vec::new(),
    opt_out: false,
};

/// The hierarchy: a signed root (127.0.0.2) delegating to `test.` (signed, NSEC, .3),
/// `insecure.` (unsigned, .4), `bogus.` (signed, one signature corrupted, .5) and `nsec3.`
/// (signed with NSEC3, .6) and `online.` (.7, signed and kept signed by the zone manager, as
/// `zone dnssec sign` does). `test.` also delegates `unsigned.test.` to .4.
fn hierarchy() -> Vec<(&'static str, AuthZones)> {
    let (root_key, test_key, bogus_key, nsec3_key) = (key(1), key(2), key(3), key(4));
    let z7 = online_zone();
    let online_ds: String = z7
        .ds_records(&n("online."), 3600)
        .iter()
        .map(|r| format!("{r}\n"))
        .collect();
    let root = format!(
        ". 86400 IN SOA ns.root. h.root. 1 3600 600 86400 60
. 86400 IN NS ns.root.
ns.root. 86400 IN A 127.0.0.2
test. 86400 IN NS ns1.test.
ns1.test. 86400 IN A 127.0.0.3
insecure. 86400 IN NS ns.insecure.
ns.insecure. 86400 IN A 127.0.0.4
bogus. 86400 IN NS ns.bogus.
ns.bogus. 86400 IN A 127.0.0.5
nsec3. 86400 IN NS ns.nsec3.
ns.nsec3. 86400 IN A 127.0.0.6
online. 86400 IN NS ns.online.
ns.online. 86400 IN A 127.0.0.7
{}{}{}{online_ds}",
        ds("test.", &test_key),
        ds("bogus.", &bogus_key),
        ds("nsec3.", &nsec3_key)
    );
    let test = "
test. 3600 IN SOA ns1.test. h.test. 1 3600 600 86400 60
test. 3600 IN NS ns1.test.
ns1.test. 3600 IN A 127.0.0.3
www.test. 3600 IN A 192.0.2.1
*.wild.test. 3600 IN TXT \"wildcard\"
out.test. 3600 IN CNAME www.insecure.
tonsec3.test. 3600 IN CNAME www.nsec3.
unsigned.test. 3600 IN NS ns.insecure.
";
    let insecure = "
insecure. 3600 IN SOA ns.insecure. h.insecure. 1 3600 600 86400 60
insecure. 3600 IN NS ns.insecure.
ns.insecure. 3600 IN A 127.0.0.4
www.insecure. 3600 IN A 192.0.2.4
";
    let unsigned_test = "
unsigned.test. 3600 IN SOA ns.insecure. h.insecure. 1 3600 600 86400 60
unsigned.test. 3600 IN NS ns.insecure.
www.unsigned.test. 3600 IN A 192.0.2.5
";
    let bogus = "
bogus. 3600 IN SOA ns.bogus. h.bogus. 1 3600 600 86400 60
bogus. 3600 IN NS ns.bogus.
ns.bogus. 3600 IN A 127.0.0.5
www.bogus. 3600 IN A 192.0.2.6
";
    let nsec3 = "
nsec3. 3600 IN SOA ns.nsec3. h.nsec3. 1 3600 600 86400 60
nsec3. 3600 IN NS ns.nsec3.
ns.nsec3. 3600 IN A 127.0.0.6
www.nsec3. 3600 IN A 192.0.2.7
";

    let mut z2 = AuthZones::new();
    load(&mut z2, ".", sign(".", &root, &root_key, Denial::Nsec));
    let mut z3 = AuthZones::new();
    load(
        &mut z3,
        "test.",
        sign("test.", test, &test_key, Denial::Nsec),
    );
    let mut z4 = AuthZones::new();
    load(&mut z4, "insecure.", records("insecure.", insecure));
    load(
        &mut z4,
        "unsigned.test.",
        records("unsigned.test.", unsigned_test),
    );
    let mut z5 = AuthZones::new();
    let mut b = sign("bogus.", bogus, &bogus_key, Denial::Nsec);
    for r in &mut b {
        if let Rdata::Rrsig(sig) = &mut r.rdata
            && sig.type_covered == Rtype::A
            && r.name == n("www.bogus.")
        {
            sig.signature[0] ^= 0xff;
        }
    }
    load(&mut z5, "bogus.", b);
    let mut z6 = AuthZones::new();
    load(&mut z6, "nsec3.", sign("nsec3.", nsec3, &nsec3_key, NSEC3));
    vec![
        ("127.0.0.2", z2),
        ("127.0.0.3", z3),
        ("127.0.0.4", z4),
        ("127.0.0.5", z5),
        ("127.0.0.6", z6),
        ("127.0.0.7", z7),
    ]
}

/// A primary zone signed online (ECDSA, NSEC3 with a salt), then changed: the changes must
/// stay signed and proven. Built once, so the root's DS matches every copy.
fn online_zone() -> AuthZones {
    static ZONE: std::sync::OnceLock<AuthZones> = std::sync::OnceLock::new();
    ZONE.get_or_init(build_online_zone).clone()
}

fn build_online_zone() -> AuthZones {
    use netronym_dnssec::Algorithm;
    use netronym_zone::auth::PrimaryZoneDefaults;
    use netronym_zone::auth::signing::{KeyType, NxProof, ZoneKey};
    use netronym_zone::record::RecordInfo;
    let zone = n("online.");
    let rr = |s: &str| ResourceRecord::parse(s, &zone, 3600).unwrap();
    let mut z = AuthZones::new();
    z.create_primary(
        &zone,
        &PrimaryZoneDefaults {
            server_domain: n("ns.online."),
            ..PrimaryZoneDefaults::default()
        },
    )
    .unwrap();
    for r in [
        "ns.online. 3600 A 127.0.0.7",
        "www.online. 3600 A 192.0.2.8",
        "*.wild.online. 3600 TXT \"online wildcard\"",
        "gone.online. 3600 A 192.0.2.9",
        "sub.online. 3600 NS ns.insecure.",
    ] {
        z.add_record(&zone, rr(r), RecordInfo::new()).unwrap();
    }
    let keys = vec![
        ZoneKey::new(
            SigningKey::generate(Algorithm::ECDSAP256SHA256).unwrap(),
            KeyType::KeySigning,
        ),
        ZoneKey::new(
            SigningKey::generate(Algorithm::ECDSAP256SHA256).unwrap(),
            KeyType::ZoneSigning,
        ),
    ];
    z.sign_zone(&zone, keys, 3600, NxProof::nsec3(1, 8).unwrap())
        .unwrap();
    z.add_record(
        &zone,
        rr("late.online. 3600 A 192.0.2.10"),
        RecordInfo::new(),
    )
    .unwrap();
    let gone = rr("gone.online. 3600 A 192.0.2.9");
    z.delete_record(&zone, &gone.name, gone.rtype, &gone.rdata)
        .unwrap();
    z
}

/// The root trust anchor for the test hierarchy.
fn anchors() -> Vec<ResourceRecord> {
    records(".", &ds(".", &key(1)))
}

/// Queries the test hierarchy's servers answered.
static QUERIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
/// Queries for the names `aggressive_use_of_validated_denials` asks after warming up.
static OTHER_QUERIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

async fn serve(sock: UdpSocket, zones: Arc<AuthZones>) {
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
            return;
        };
        QUERIES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let Ok(req) = Message::from_wire(&buf[..len]) else {
            continue;
        };
        if req
            .questions
            .first()
            .and_then(|q| q.name.labels().next())
            .is_some_and(|l| l.starts_with(b"other-"))
        {
            OTHER_QUERIES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let resp = zones.query(&req, false).unwrap_or_else(|| {
            let mut r = Message::response_to(&req);
            r.rcode = Rcode::REFUSED;
            r
        });
        let Ok(wire) = resp.encode_for_udp(4096) else {
            continue;
        };
        let _ = sock.send_to(&wire, peer).await;
    }
}

/// Starts the hierarchy; returns the shared port.
async fn start() -> u16 {
    netronym_resolver::anchors::set_root_trust_anchors(anchors());
    let servers = hierarchy();
    'retry: loop {
        let first = UdpSocket::bind("127.0.0.2:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let mut socks = vec![first];
        for (ip, _) in &servers[1..] {
            match UdpSocket::bind(SocketAddr::new(ip.parse().unwrap(), port)).await {
                Ok(s) => socks.push(s),
                Err(_) => continue 'retry,
            }
        }
        for (sock, (_, z)) in socks.into_iter().zip(servers) {
            tokio::spawn(serve(sock, Arc::new(z)));
        }
        return port;
    }
}

fn ns(ip: &str, port: u16) -> NameServerAddress {
    NameServerAddress::parse_with_protocol(&format!("{ip}:{port}"), NsProtocol::Udp).unwrap()
}

fn settings(port: u16, qname_minimization: bool) -> RecursionSettings {
    RecursionSettings {
        mode: RecursionMode::Allow,
        resolver: RecursiveSettings {
            root_servers: vec![ns("127.0.0.2", port)],
            name_server_port: port,
            allow_loopback_glue: true,
            qname_minimization,
            timeout: Duration::from_millis(500),
            retries: 1,
            async_ns_resolution: false,
            ..RecursiveSettings::default()
        },
        cache: CacheSettings {
            allow_loopback_glue: true,
            ..CacheSettings::default()
        },
        client_timeout: Duration::from_millis(3000),
        forwarder_timeout: Duration::from_millis(500),
        forwarder_retries: 1,
        ..RecursionSettings::default()
    }
}

fn pipeline(settings: RecursionSettings, hosted: AuthZones) -> Arc<Pipeline> {
    Arc::new(Pipeline::new(
        hosted,
        PipelineSettings {
            recursion: settings,
            dnssec_validation: true,
            // The test hierarchy uses the special-use TLD test.
            locally_served_zones: false,
            ..PipelineSettings::default()
        },
    ))
}

fn ctx() -> RequestContext {
    RequestContext {
        remote: "192.0.2.200:5353".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    }
}

fn query(name: &str, qtype: Rtype, dnssec_ok: bool, cd: bool) -> Message {
    let mut m = Message::query(0x4242, Question::new(n(name), qtype));
    m.header.cd = cd;
    m.edns = Some(Edns {
        dnssec_ok,
        ..Edns::default()
    });
    m
}

async fn ask(p: &Pipeline, name: &str, qtype: Rtype, dnssec_ok: bool, cd: bool) -> Message {
    let req = query(name, qtype, dnssec_ok, cd);
    let raw = p
        .handle(&ctx(), &req.to_wire().unwrap())
        .await
        .expect("response");
    Message::from_wire(&raw).unwrap()
}

fn ede_codes(m: &Message) -> Vec<u16> {
    m.edns
        .iter()
        .flat_map(|e| e.options.iter())
        .filter_map(|o| match o {
            EdnsOption::ExtendedError { info_code, .. } => Some(*info_code),
            _ => None,
        })
        .collect()
}

fn has(m: &Message, t: Rtype) -> bool {
    m.answers.iter().chain(&m.authority).any(|r| r.rtype == t)
}

/// The checks shared by the recursive and forwarding setups.
async fn check_answers(p: &Pipeline) {
    // Secure positive answer, with RRSIGs for DO.
    let m = ask(p, "www.test.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR, "{m:?}");
    assert!(m.header.ad, "secure answer gets AD: {m:?}");
    assert!(has(&m, Rtype::RRSIG));
    let m = ask(p, "www.test.", Rtype::A, false, false).await;
    assert!(!has(&m, Rtype::RRSIG), "no RRSIG without DO");

    // Secure NXDOMAIN and NODATA (NSEC).
    let m = ask(p, "nope.test.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NXDOMAIN);
    assert!(m.header.ad, "secure NXDOMAIN: {m:?}");
    assert!(has(&m, Rtype::NSEC));
    let m = ask(p, "www.test.", Rtype::MX, true, false).await;
    assert_eq!((m.rcode, m.answers.len()), (Rcode::NOERROR, 0));
    assert!(m.header.ad, "secure NODATA: {m:?}");

    // Wildcard expansion.
    let m = ask(p, "x.wild.test.", Rtype::TXT, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(m.header.ad, "secure wildcard answer: {m:?}");

    // NSEC3 zone.
    let m = ask(p, "www.nsec3.", Rtype::A, true, false).await;
    assert!(m.header.ad, "NSEC3 zone positive: {m:?}");
    let m = ask(p, "nope.nsec3.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NXDOMAIN);
    assert!(m.header.ad, "NSEC3 NXDOMAIN: {m:?}");

    // The zone signed online, including records changed after signing.
    for name in ["www.online.", "late.online.", "x.wild.online."] {
        let qtype = if name.contains("wild") {
            Rtype::TXT
        } else {
            Rtype::A
        };
        let m = ask(p, name, qtype, true, false).await;
        assert_eq!(m.rcode, Rcode::NOERROR, "{name}: {m:?}");
        assert!(!m.answers.is_empty(), "{name}: {m:?}");
        assert!(m.header.ad, "online-signed {name}: {m:?}");
    }
    for name in ["gone.online.", "nope.online."] {
        let m = ask(p, name, Rtype::A, true, false).await;
        assert_eq!(m.rcode, Rcode::NXDOMAIN, "{name}: {m:?}");
        assert!(m.header.ad, "online-signed NXDOMAIN {name}: {m:?}");
    }
    let m = ask(p, "www.online.", Rtype::MX, true, false).await;
    assert_eq!((m.rcode, m.answers.len()), (Rcode::NOERROR, 0));
    assert!(m.header.ad, "online-signed NODATA: {m:?}");
    // An insecure delegation from the online zone (NSEC3 proves there is no DS).
    let m = ask(p, "www.sub.online.", Rtype::A, true, false).await;
    assert!(!m.header.ad, "insecure delegation: {m:?}");

    // Insecure delegations: answers without AD.
    let m = ask(p, "www.insecure.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert_eq!(m.answers.len(), 1);
    assert!(!m.header.ad, "insecure zone: {m:?}");
    let m = ask(p, "www.unsigned.test.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR, "{m:?}");
    assert!(!m.header.ad);

    // A secure CNAME chain across signed zones keeps AD.
    let m = ask(p, "tonsec3.test.", Rtype::A, true, false).await;
    assert!(m.answers.iter().any(|r| r.rtype == Rtype::A), "{m:?}");
    assert!(m.header.ad, "secure chain: {m:?}");

    // A secure CNAME into an insecure zone.
    let m = ask(p, "out.test.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(
        m.answers.iter().any(|r| r.rtype == Rtype::A),
        "chain followed: {m:?}"
    );
    assert!(!m.header.ad, "chain ends insecure");

    // Bogus: SERVFAIL with "DNSSEC Bogus"; with CD the data as received.
    let m = ask(p, "www.bogus.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::SERVFAIL, "{m:?}");
    assert!(ede_codes(&m).contains(&6), "EDE DNSSEC Bogus: {m:?}");
    let m = ask(p, "www.bogus.", Rtype::A, true, true).await;
    assert_eq!(m.rcode, Rcode::NOERROR, "CD returns the bogus data: {m:?}");
    assert!(!m.header.ad);
    assert!(m.answers.iter().any(|r| r.rtype == Rtype::A));
    // The bad cache keeps answering SERVFAIL.
    let m = ask(p, "www.bogus.", Rtype::A, false, false).await;
    assert_eq!(m.rcode, Rcode::SERVFAIL);
}

#[tokio::test(flavor = "multi_thread")]
async fn recursive_validation() {
    let port = start().await;
    for qmin in [true, false] {
        let p = pipeline(settings(port, qmin), AuthZones::new());
        check_answers(&p).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarding_validation() {
    let port = start().await;
    // A validating recursive server the server under test forwards to.
    let upstream = pipeline(settings(port, true), AuthZones::new());
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let up_addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
                return;
            };
            let c = RequestContext {
                remote: peer,
                local: up_addr,
                protocol: Protocol::Udp,
                client_id: None,
            };
            if let Some(resp) = upstream.handle(&c, &buf[..len]).await {
                let _ = sock.send_to(&resp, peer).await;
            }
        }
    });
    let mut s = settings(port, true);
    s.forwarders = vec![(
        NameServerAddress::parse(&up_addr.to_string()).unwrap(),
        netronym_client::UpstreamOptions::default(),
    )];
    let p = pipeline(s, AuthZones::new());
    check_answers(&p).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn validation_off_and_negative_trust_anchor() {
    let port = start().await;
    // Validation off: the bogus answer is returned, never with AD.
    let p = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            recursion: settings(port, true),
            dnssec_validation: false,
            // The test hierarchy uses the special-use TLD test.
            locally_served_zones: false,
            ..PipelineSettings::default()
        },
    ));
    let m = ask(&p, "www.bogus.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(!m.header.ad);
    let m = ask(&p, "www.test.", Rtype::A, true, false).await;
    assert!(!m.header.ad);

    // A conditional forwarder zone with DNSSEC validation off for `bogus.` (an NTA).
    let p = pipeline(settings(port, true), AuthZones::new());
    {
        use netronym_zone::record::RecordInfo;
        let mut z = p.zones().write().unwrap();
        z.create_forwarder(&n("bogus."), &n("dns1.local."), None)
            .unwrap();
        let r = ResourceRecord::parse(
            "bogus. 0 FWD Udp this-server false NoProxy",
            &Name::root(),
            0,
        )
        .unwrap();
        z.add_record(&n("bogus."), r, RecordInfo::with_comments("known broken"))
            .unwrap();
    }
    let m = ask(&p, "www.bogus.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR, "{m:?}");
    assert!(!m.header.ad);
    assert!(
        ede_codes(&m).contains(&33),
        "EDE Negative Trust Anchor: {m:?}"
    );
}

/// The DNSSEC timer activates a Ready KSK once the parent's DS for it validates, looked up
/// through the server itself.
#[tokio::test(flavor = "multi_thread")]
async fn ksk_activated_by_validated_parent_ds() {
    use netronym_server::zones::ZoneManager;
    use netronym_zone::auth::signing::KeyState;
    let port = start().await;
    let mut hosted = online_zone();
    let zone = n("online.");
    hosted.apex_zone_mut(&zone).unwrap().dnssec_keys[0].state_transition_by = 1;
    let p = pipeline(settings(port, true), hosted);
    let m = ZoneManager::new(p.zones().clone(), None, Default::default());
    m.set_resolver(p.clone());
    m.dnssec_maintenance().await;
    let state = p.zones().read().unwrap().apex(&zone).unwrap().dnssec_keys[0].state;
    assert_eq!(state, KeyState::Active);

    // A KSK whose DS the parent does not publish stays Ready.
    let mut hosted = online_zone();
    {
        let a = hosted.apex_zone_mut(&zone).unwrap();
        a.dnssec_keys[0].state_transition_by = 1;
        // Swap in a key of the same algorithm that the root has no DS for.
        a.dnssec_keys[0].key = std::sync::Arc::new(
            SigningKey::generate(netronym_dnssec::Algorithm::ECDSAP256SHA256).unwrap(),
        );
    }
    let p = pipeline(settings(port, true), hosted);
    let m = ZoneManager::new(p.zones().clone(), None, Default::default());
    m.set_resolver(p.clone());
    m.dnssec_maintenance().await;
    let state = p.zones().read().unwrap().apex(&zone).unwrap().dnssec_keys[0].state;
    assert_eq!(state, KeyState::Ready);
}

/// RFC 8198: once validated NSEC/NSEC3 records are cached, NXDOMAIN for other names they cover
/// is answered (with AD) without asking the authoritative servers.
#[tokio::test(flavor = "multi_thread")]
async fn aggressive_use_of_validated_denials() {
    use std::sync::atomic::Ordering;
    let port = start().await;
    for zone in ["nsec3.", "test."] {
        let p = pipeline(settings(port, true), AuthZones::new());
        // Warm up: enough misses to collect the zone's whole (small) chain.
        for i in 0..12 {
            let m = ask(&p, &format!("warm{i}.{zone}"), Rtype::A, true, false).await;
            assert_eq!(m.rcode, Rcode::NXDOMAIN);
            assert!(m.header.ad, "{zone}: {m:?}");
        }
        let before = OTHER_QUERIES.load(Ordering::SeqCst);
        for i in 0..20 {
            let name = format!("other-{i}-x.{zone}");
            let m = ask(&p, &name, Rtype::A, true, false).await;
            assert_eq!(m.rcode, Rcode::NXDOMAIN, "{name}: {m:?}");
            assert!(m.header.ad, "{name}: {m:?}");
            assert!(has(
                &m,
                if zone == "test." {
                    Rtype::NSEC
                } else {
                    Rtype::NSEC3
                }
            ));
        }
        // The warm-up names are random, so a record of the chain may still be missing; without
        // RFC 8198 every one of the 20 would go out.
        let asked = OTHER_QUERIES.load(Ordering::SeqCst) - before;
        assert!(asked <= 3, "{zone}: {asked} of 20 covered names went out");
    }
}

/// RFC 8806: the root zone cut is served by the local root while it is usable, with answers
/// validated as usual; once it is not, the regular root servers are used again.
#[tokio::test(flavor = "multi_thread")]
async fn local_root_and_fallback() {
    use netronym_resolver::LocalRoot;
    use std::sync::atomic::{AtomicBool, Ordering};
    let port = start().await;
    let usable = Arc::new(AtomicBool::new(true));
    let flag = usable.clone();
    let mut s = settings(port, true);
    // The regular root servers do not answer at all.
    s.resolver.root_servers = vec![ns("127.0.0.99", port)];
    s.resolver.local_root = Some(LocalRoot {
        server: ns("127.0.0.2", port),
        usable: Arc::new(move || flag.load(Ordering::SeqCst)),
    });
    let p = pipeline(s.clone(), AuthZones::new());
    let m = ask(&p, "www.test.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NOERROR, "{m:?}");
    assert!(m.header.ad, "validated through the local root: {m:?}");
    let m = ask(&p, "nope.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::NXDOMAIN);
    assert!(m.header.ad);

    // The local copy is no longer usable: the (dead) regular root servers are asked instead.
    usable.store(false, Ordering::SeqCst);
    let p = pipeline(s, AuthZones::new());
    let m = ask(&p, "www.insecure.", Rtype::A, true, false).await;
    assert_eq!(m.rcode, Rcode::SERVFAIL, "{m:?}");
}

/// RFC 5011 refresh through the server: the root DNSKEY RRset (anchor key plus a new key,
/// signed by the anchor) is fetched, the anchor recorded as trusted and the new key as pending.
#[tokio::test(flavor = "multi_thread")]
async fn trust_anchor_refresh() {
    use netronym_server::trustanchors::{AnchorState, ManagedAnchors, refresh_once};
    use netronym_zone::auth::PrimaryZoneDefaults;
    use netronym_zone::auth::signing::{KeyType, NxProof, ZoneKey};
    let mut hosted = AuthZones::new();
    hosted
        .create_primary(&Name::root(), &PrimaryZoneDefaults::default())
        .unwrap();
    let keys = vec![
        // The anchor key, and a new KSK published next to it.
        ZoneKey::new(key(1), KeyType::KeySigning),
        ZoneKey::new(key(9), KeyType::KeySigning),
        ZoneKey::new(key(10), KeyType::ZoneSigning),
    ];
    hosted
        .sign_zone(&Name::root(), keys, 172_800, NxProof::Nsec)
        .unwrap();
    let p = pipeline(settings(1, true), hosted);
    let configured = anchors();
    netronym_resolver::anchors::set_root_trust_anchors(configured.clone());
    let mut state = ManagedAnchors::default();
    let (outcome, next) = refresh_once(&p, &mut state, &configured, u64::from(now()))
        .await
        .unwrap();
    assert!(outcome.changed, "{outcome:?}");
    let states: Vec<AnchorState> = state.keys.iter().map(|k| k.state).collect();
    assert!(
        states.contains(&AnchorState::Valid) && states.contains(&AnchorState::AddPending),
        "{states:?}"
    );
    assert_eq!(
        *netronym_resolver::anchors::root_trust_anchors(),
        configured,
        "a pending key is not trusted yet"
    );
    assert!((3600..=15 * 86_400).contains(&next), "{next}");
}
