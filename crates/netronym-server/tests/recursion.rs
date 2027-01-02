//! Recursion and forwarding through the request pipeline, against authoritative servers on
//! 127.0.0.x sharing one port.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_client::{
    CheckResult, NameServerAddress, Protocol as NsProtocol, Strategy, UpstreamOptions,
};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::{Message, Name, Question, Rcode, Rdata, Rtype};
use netronym_resolver::{CacheSettings, RecursiveSettings};
use netronym_server::recursion::{RecursionMode, RecursionSettings};
use netronym_server::upstreamcheck::UpstreamCheckSettings;
use netronym_server::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};
use tokio::net::UdpSocket;

const ROOT: &str = "
. 86400 IN SOA ns.root. h.root. 1 3600 600 86400 60
. 86400 IN NS ns.root.
ns.root. 86400 IN A 127.0.0.2
test. 86400 IN NS ns1.test.
ns1.test. 86400 IN A 127.0.0.3
other. 86400 IN NS ns.other.
ns.other. 86400 IN A 127.0.0.5
dead. 86400 IN NS ns.dead.
ns.dead. 86400 IN A 127.0.0.9
";

const TEST: &str = "
test. 3600 IN SOA ns1.test. h.test. 1 3600 600 86400 60
test. 3600 IN NS ns1.test.
ns1.test. 3600 IN A 127.0.0.3
www.test. 3600 IN A 192.0.2.1
short.test. 1 IN A 192.0.2.10
dual.test. 3600 IN A 192.0.2.4
dual.test. 3600 IN AAAA 2001:db8::4
mapped.test. 3600 IN A 192.0.2.5
mapped.test. 3600 IN AAAA ::ffff:192.0.2.5
private.test. 3600 IN A 192.168.1.20
private.test. 3600 IN A 192.0.2.6
alias.test. 3600 IN CNAME www.other.
evil.test. 3600 IN CNAME nas.lan.test.
nas.lan.test. 3600 IN A 192.168.1.2
hintprivate.test. 3600 IN HTTPS 1 . ipv4hint=10.0.0.1
hintpublic.test. 3600 IN HTTPS 1 . ipv4hint=192.0.2.7
svcbprivate.test. 3600 IN SVCB 1 . ipv4hint=10.0.0.1
mappedprivate.test. 3600 IN AAAA ::ffff:10.0.0.1
onlyprivate.test. 3600 IN A 10.0.0.5
sub.test. 3600 IN NS ns.other.
";

const OTHER: &str = "
other. 3600 IN SOA ns.other. h.other. 1 3600 600 86400 60
other. 3600 IN NS ns.other.
ns.other. 3600 IN A 127.0.0.5
www.other. 3600 IN A 192.0.2.2
cname.other. 3600 IN CNAME www.other.
short.other. 1 IN A 192.0.2.11
";

const SUB: &str = "
sub.test. 3600 IN SOA ns.other. h.other. 1 3600 600 86400 60
sub.test. 3600 IN NS ns.other.
host.sub.test. 3600 IN A 192.0.2.3
";

/// Hosted by the server under test.
const LOCAL: &str = "
local. 3600 IN SOA ns.local. h.local. 1 3600 600 86400 60
local. 3600 IN NS ns.local.
ns.local. 3600 IN A 192.0.2.53
alias.local. 3600 IN CNAME www.test.
";

type Log = Arc<Mutex<Vec<(String, Question, bool)>>>;

fn zones(texts: &[(&str, &str)]) -> AuthZones {
    let mut z = AuthZones::new();
    for (origin, text) in texts {
        let origin = Name::parse(origin).unwrap();
        let entries = parse_str(
            text,
            &ParseOptions {
                origin: Some(origin.clone()),
                default_ttl: 3600,
            },
        )
        .unwrap();
        z.load_primary(&origin, entries).unwrap();
    }
    z
}

async fn serve(sock: UdpSocket, zones: Arc<AuthZones>, log: Log, down: Arc<AtomicBool>) {
    let ip = sock.local_addr().unwrap().ip().to_string();
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
            return;
        };
        if down.load(Ordering::Relaxed) {
            continue;
        }
        let Ok(req) = Message::from_wire(&buf[..len]) else {
            continue;
        };
        if let Some(q) = req.question() {
            log.lock()
                .unwrap()
                .push((ip.clone(), q.clone(), req.header.rd));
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

struct Net {
    port: u16,
    log: Log,
    down: Arc<AtomicBool>,
}

impl Net {
    async fn start() -> Net {
        let log: Log = Arc::default();
        let down = Arc::new(AtomicBool::new(false));
        let ips = ["127.0.0.2", "127.0.0.3", "127.0.0.5", "127.0.0.6"];
        'retry: loop {
            let first = UdpSocket::bind("127.0.0.2:0").await.unwrap();
            let port = first.local_addr().unwrap().port();
            let mut socks = vec![first];
            for ip in &ips[1..] {
                match UdpSocket::bind(SocketAddr::new(ip.parse().unwrap(), port)).await {
                    Ok(s) => socks.push(s),
                    Err(_) => continue 'retry,
                }
            }
            for (sock, ip) in socks.into_iter().zip(ips) {
                let z = match ip {
                    "127.0.0.2" => zones(&[(".", ROOT)]),
                    "127.0.0.3" => zones(&[("test.", TEST)]),
                    _ => zones(&[("other.", OTHER), ("sub.test.", SUB)]),
                };
                tokio::spawn(serve(sock, Arc::new(z), log.clone(), down.clone()));
            }
            return Net { port, log, down };
        }
    }

    fn ns(&self, ip: &str) -> NameServerAddress {
        NameServerAddress::parse_with_protocol(&format!("{ip}:{}", self.port), NsProtocol::Udp)
            .unwrap()
    }

    /// A forwarder entry without options.
    fn up(&self, ip: &str) -> (NameServerAddress, UpstreamOptions) {
        (self.ns(ip), UpstreamOptions::default())
    }

    fn settings(&self) -> RecursionSettings {
        RecursionSettings {
            mode: RecursionMode::Allow,
            resolver: RecursiveSettings {
                root_servers: vec![self.ns("127.0.0.2")],
                name_server_port: self.port,
                allow_loopback_glue: true,
                timeout: Duration::from_millis(300),
                retries: 1,
                async_ns_resolution: false,
                ..RecursiveSettings::default()
            },
            cache: CacheSettings {
                allow_loopback_glue: true,
                minimum_ttl: 0,
                ..CacheSettings::default()
            },
            client_timeout: Duration::from_millis(1500),
            forwarder_timeout: Duration::from_millis(300),
            forwarder_retries: 1,
            ..RecursionSettings::default()
        }
    }

    fn pipeline(&self, settings: RecursionSettings, hosted: &[(&str, &str)]) -> Arc<Pipeline> {
        Arc::new(Pipeline::new(
            zones(hosted),
            PipelineSettings {
                recursion: settings,
                // The test hierarchy is unsigned; DNSSEC is covered by tests/dnssec.rs.
                dnssec_validation: false,
                // The test hierarchy uses the special-use TLD test.
                locally_served_zones: false,
                ..PipelineSettings::default()
            },
        ))
    }

    fn count(&self, name: &str) -> usize {
        let name = Name::parse(name).unwrap();
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, q, _)| q.name == name)
            .count()
    }

    fn seen_by(&self, ip: &str) -> Vec<(String, bool)> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .filter(|(i, ..)| i == ip)
            .map(|(_, q, rd)| (q.name.to_string().to_lowercase(), *rd))
            .collect()
    }
}

fn ctx(protocol: Protocol) -> RequestContext {
    RequestContext {
        remote: "192.0.2.200:5353".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol,
        client_id: None,
    }
}

fn query(name: &str, qtype: Rtype) -> Message {
    let mut m = Message::query(0x4242, Question::new(Name::parse(name).unwrap(), qtype));
    m.edns = Some(Edns::default());
    m
}

async fn ask(p: &Pipeline, req: &Message, proto: Protocol) -> Message {
    let raw = p
        .handle(&ctx(proto), &req.to_wire().unwrap())
        .await
        .expect("response");
    Message::from_wire(&raw).unwrap()
}

fn a_records(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::A(ip) => Some(ip.to_string()),
            _ => None,
        })
        .collect()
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

#[tokio::test(flavor = "multi_thread")]
async fn resolves_recursively_and_caches() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let r = ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(
        (r.header.id, r.header.ra, r.header.aa, r.header.rd),
        (0x4242, true, false, true)
    );
    assert_eq!(a_records(&r), ["192.0.2.1"]);
    let before = net.log.lock().unwrap().len();
    let again = ask(&p, &query("WWW.test.", Rtype::A), Protocol::Tcp).await;
    assert_eq!(a_records(&again), ["192.0.2.1"]);
    assert!(again.answers[0].ttl <= 3600);
    assert_eq!(
        net.log.lock().unwrap().len(),
        before,
        "second answer comes from the cache"
    );

    let nx = ask(&p, &query("missing.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(nx.rcode, Rcode::NXDOMAIN);
    assert_eq!(nx.authority[0].rtype, Rtype::SOA);

    // CNAME to another zone: the server follows it through the resolver.
    let c = ask(&p, &query("alias.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(c.answers[0].rtype, Rtype::CNAME);
    assert_eq!(a_records(&c), ["192.0.2.2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn recursion_acl_and_rd() {
    let net = Net::start().await;
    let deny = net.pipeline(
        RecursionSettings {
            mode: RecursionMode::Deny,
            ..net.settings()
        },
        &[],
    );
    let r = ask(&deny, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!((r.rcode, r.header.ra), (Rcode::REFUSED, false));

    // 192.0.2.200 is not a private address.
    let private_only = net.pipeline(
        RecursionSettings {
            mode: RecursionMode::AllowOnlyForPrivateNetworks,
            ..net.settings()
        },
        &[],
    );
    assert_eq!(
        ask(&private_only, &query("www.test.", Rtype::A), Protocol::Udp)
            .await
            .rcode,
        Rcode::REFUSED
    );

    let acl = net.pipeline(
        RecursionSettings {
            mode: RecursionMode::UseSpecifiedNetworkAcl,
            acl: vec![
                "!192.0.2.200".parse().unwrap(),
                "192.0.2.0/24".parse().unwrap(),
            ],
            ..net.settings()
        },
        &[],
    );
    assert_eq!(
        ask(&acl, &query("www.test.", Rtype::A), Protocol::Udp)
            .await
            .rcode,
        Rcode::REFUSED
    );

    let allow = net.pipeline(net.settings(), &[]);
    let mut no_rd = query("www.test.", Rtype::A);
    no_rd.header.rd = false;
    let r = ask(&allow, &no_rd, Protocol::Udp).await;
    assert_eq!((r.rcode, r.header.ra), (Rcode::REFUSED, true));
    assert_eq!(net.count("www.test."), 0, "nothing was resolved");

    // ANY over UDP is pushed to TCP.
    let any = ask(&allow, &query("www.test.", Rtype::ANY), Protocol::Udp).await;
    assert!(any.header.tc);
    assert!(any.answers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_cname_and_delegation_use_recursion() {
    let net = Net::start().await;
    // Forwarders that never answer: a delegation from a hosted zone bypasses them.
    let settings = RecursionSettings {
        forwarders: vec![net.up("127.0.0.9")],
        ..net.settings()
    };
    let hosted_test = format!("{TEST}\nlocal-only.test. 3600 IN A 192.0.2.99\n");
    let p = net.pipeline(settings, &[("local.", LOCAL), ("test.", &hosted_test)]);

    let r = ask(&p, &query("host.sub.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NOERROR, "{r:?}");
    assert_eq!(a_records(&r), ["192.0.2.3"]);
    assert!(!r.header.aa);
    // The hosted delegation is the starting point; the root only helps find ns.other.
    let root = net.seen_by("127.0.0.2");
    assert!(root.iter().all(|(n, _)| !n.ends_with("test.")), "{root:?}");
    assert!(net.seen_by("127.0.0.3").is_empty());

    // Hosted CNAME into a hosted zone stays authoritative.
    let r = ask(&p, &query("alias.local.", Rtype::A), Protocol::Udp).await;
    assert!(r.header.aa);
    assert_eq!(a_records(&r), ["192.0.2.1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_cname_to_remote_name() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[("local.", LOCAL)]);
    let r = ask(&p, &query("alias.local.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(!r.header.aa, "part of the answer came from recursion");
    assert_eq!(r.answers[0].rtype, Rtype::CNAME);
    assert_eq!(a_records(&r), ["192.0.2.1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarders() {
    let net = Net::start().await;
    // The other. server stands in for an upstream resolver.
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.9"), net.up("127.0.0.5")],
            forwarder_strategy: Strategy::Sequential,
            ..net.settings()
        },
        &[],
    );
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert_eq!(net.seen_by("127.0.0.5"), [("www.other.".to_string(), true)]);
    assert!(
        net.seen_by("127.0.0.2").is_empty(),
        "no iterative resolution"
    );

    let concurrent = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.9"), net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    let r = ask(&concurrent, &query("ns.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["127.0.0.5"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn downloads_resolve_host_names_through_the_forwarders() {
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    let resolver = p.recursor().http_settings(0).resolver;
    let (ip, _) = resolver
        .resolve("www.other", netronym_client::Ipv6Mode::Disabled)
        .await
        .unwrap();
    assert_eq!(ip.to_string(), "192.0.2.2");
    assert!(
        net.seen_by("127.0.0.2").is_empty(),
        "no iterative resolution when forwarders are set"
    );
    resolver
        .resolve("missing.other", netronym_client::Ipv6Mode::Disabled)
        .await
        .unwrap_err();

    // Without forwarders, iterative resolution as before.
    let p = net.pipeline(net.settings(), &[]);
    let (ip, _) = p
        .recursor()
        .http_settings(0)
        .resolver
        .resolve("www.other", netronym_client::Ipv6Mode::Disabled)
        .await
        .unwrap();
    assert_eq!(ip.to_string(), "192.0.2.2");
    assert!(!net.seen_by("127.0.0.2").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_requests_share_one_resolution() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let p = p.clone();
        tasks.push(tokio::spawn(async move {
            ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await
        }));
    }
    for t in tasks {
        assert_eq!(a_records(&t.await.unwrap()), ["192.0.2.1"]);
    }
    assert_eq!(net.count("www.test."), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_stale_when_upstream_is_down() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let r = ask(&p, &query("short.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.10"]);
    net.down.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let r = ask(&p, &query("short.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.10"]);
    assert_eq!(r.answers[0].ttl, 30, "RFC 8767 stale answer TTL");
    assert!(ede_codes(&r).contains(&3), "{:?}", r.edns);

    // Nothing cached and nobody answering: SERVFAIL with an explanation.
    let r = ask(&p, &query("www.dead.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::SERVFAIL);
    assert!(!ede_codes(&r).is_empty(), "{:?}", r.edns);
}

#[tokio::test(flavor = "multi_thread")]
async fn serves_stale_at_once_when_every_forwarder_is_down() {
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    let r = ask(&p, &query("short.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.11"]);
    net.down.store(true, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // Failures that are not cached under the stale name open the breaker (three in a row).
    for name in ["a.other.", "b.other.", "c.other."] {
        let r = ask(&p, &query(name, Rtype::A), Protocol::Udp).await;
        assert_eq!(r.rcode, Rcode::SERVFAIL);
    }
    assert!(
        p.recursor()
            .upstream_health()
            .iter()
            .all(|u| u.breaker == netronym_client::Breaker::Open)
    );
    let started = std::time::Instant::now();
    let r = ask(&p, &query("short.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.11"]);
    assert_eq!(r.answers[0].ttl, 30, "the stale answer");
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "waited {:?}",
        started.elapsed()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn backup_forwarders_and_group_upstreams_wait_for_open_breakers() {
    let net = Net::start().await;
    let backup = (
        net.ns("127.0.0.5"),
        UpstreamOptions {
            weight: 1,
            backup: true,
        },
    );
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.9"), backup],
            forwarder_strategy: Strategy::Sequential,
            ..net.settings()
        },
        &[],
    );
    for name in ["a.other.", "b.other.", "c.other."] {
        let r = ask(&p, &query(name, Rtype::A), Protocol::Udp).await;
        assert_eq!(r.rcode, Rcode::SERVFAIL, "{name}");
    }
    assert!(
        net.seen_by("127.0.0.5").is_empty(),
        "the backup was left alone"
    );
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert!(!net.seen_by("127.0.0.5").is_empty());

    // The same for a group's upstreams, with the options in the entries.
    let p = net.pipeline(net.settings(), &[]);
    let port = net.port;
    let group = p
        .recursor()
        .custom_upstreams(&[
            format!("127.0.0.9:{port};weight=2"),
            format!("127.0.0.5:{port};backup"),
        ])
        .unwrap();
    let remote = "192.0.2.200".parse().unwrap();
    let seen = net.seen_by("127.0.0.5").len();
    for name in ["x1.other.", "x2.other.", "x3.other."] {
        let r = p
            .recursor()
            .resolve_custom(&query(name, Rtype::A), remote, &group)
            .await
            .unwrap();
        assert_eq!(r.rcode, Rcode::SERVFAIL, "{name}");
    }
    assert_eq!(net.seen_by("127.0.0.5").len(), seen);
    let r = p
        .recursor()
        .resolve_custom(&query("www.other.", Rtype::A), remote, &group)
        .await
        .unwrap();
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert!(
        p.recursor()
            .upstream_health()
            .iter()
            .any(|u| u.roles == ["group"] && u.backup)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn prefetches_expiring_answers() {
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            prefetch_eligibility: 1,
            prefetch_trigger: 1,
            ..net.settings()
        },
        &[],
    );
    ask(&p, &query("short.test.", Rtype::A), Protocol::Udp).await;
    let n = net.count("short.test.");
    // The cached answer has at most 1 s left, so answering it triggers a refresh.
    let r = ask(&p, &query("short.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.10"]);
    for _ in 0..50 {
        if net.count("short.test.") > n {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("no prefetch query was sent");
}

/// Real resolution from the Internet root servers: `cargo test -- --ignored live`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Internet access"]
async fn live_resolution_from_root() {
    let p = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            recursion: RecursionSettings {
                mode: RecursionMode::Allow,
                client_timeout: Duration::from_secs(10),
                ..RecursionSettings::default()
            },
            // The test hierarchy uses the special-use TLD test.
            locally_served_zones: false,
            ..PipelineSettings::default()
        },
    ));
    for (name, qtype) in [
        ("www.example.com.", Rtype::A),
        ("www.wikipedia.org.", Rtype::AAAA),
        ("github.com.", Rtype::MX),
        ("_imaps._tcp.gmail.com.", Rtype::SRV),
        ("www.bbc.co.uk.", Rtype::A),
        ("cloudflare.com.", Rtype::HTTPS),
        ("nonexistent-name-for-netronym-tests.com.", Rtype::A),
    ] {
        let start = std::time::Instant::now();
        let r = ask(&p, &query(name, qtype), Protocol::Tcp).await;
        println!(
            "{name} {qtype}: {} answers={} {:?} in {:?}",
            r.rcode,
            r.answers.len(),
            ede_codes(&r),
            start.elapsed()
        );
        assert!(
            matches!(r.rcode, Rcode::NOERROR | Rcode::NXDOMAIN),
            "{name}: {r:?}"
        );
        if name.starts_with("nonexistent") {
            assert_eq!(r.rcode, Rcode::NXDOMAIN);
        } else {
            assert!(!r.answers.is_empty(), "{name}: {r:?}");
        }
    }
}

/// DNSSEC validation against the real Internet :
/// `cargo test -- --ignored live`. Both iterative resolution and forwarding to 1.1.1.1.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Internet access"]
async fn live_dnssec_validation() {
    let recursive = RecursionSettings {
        mode: RecursionMode::Allow,
        client_timeout: Duration::from_secs(10),
        ..RecursionSettings::default()
    };
    let forwarding = RecursionSettings {
        forwarders: vec![(
            NameServerAddress::parse("1.1.1.1").unwrap(),
            UpstreamOptions::default(),
        )],
        ..recursive.clone()
    };
    for (label, settings) in [("recursive", recursive), ("forwarding", forwarding)] {
        let p = Arc::new(Pipeline::new(
            AuthZones::new(),
            PipelineSettings {
                recursion: settings,
                // The test hierarchy uses the special-use TLD test.
                locally_served_zones: false,
                ..PipelineSettings::default()
            },
        ));
        let dnssec = |name: &str, qtype| {
            let mut m = query(name, qtype);
            m.edns = Some(Edns {
                dnssec_ok: true,
                ..Edns::default()
            });
            m
        };
        for (name, qtype, rcode, ad) in [
            ("isc.org.", Rtype::A, Rcode::NOERROR, true),
            ("www.ietf.org.", Rtype::AAAA, Rcode::NOERROR, true),
            ("nonexistent-name.isc.org.", Rtype::A, Rcode::NXDOMAIN, true),
            ("isc.org.", Rtype::TLSA, Rcode::NOERROR, true),
            ("cloudflare.com.", Rtype::A, Rcode::NOERROR, true),
            ("github.com.", Rtype::A, Rcode::NOERROR, false),
            ("dnssec-failed.org.", Rtype::A, Rcode::SERVFAIL, false),
        ] {
            let r = ask(&p, &dnssec(name, qtype), Protocol::Udp).await;
            assert_eq!(r.rcode, rcode, "{label} {name} {qtype}: {r:?}");
            assert_eq!(r.header.ad, ad, "{label} {name} {qtype} AD: {r:?}");
            if rcode == Rcode::SERVFAIL {
                assert!(
                    !ede_codes(&r).is_empty(),
                    "{label} {name}: extended error expected: {r:?}"
                );
            }
        }
    }
}

/// A hosted conditional forwarder zone: `zone` forwarded by `fwds` (FWD record data), plus
/// `records` (presentation lines).
fn add_forwarder_zone(p: &Pipeline, zone: &str, fwds: &[String], records: &[&str]) {
    use netronym_proto::ResourceRecord;
    use netronym_zone::record::RecordInfo;
    let zn = Name::parse(zone).unwrap();
    let mut z = p.zones().write().unwrap();
    z.create_forwarder(&zn, &Name::parse("dns1.local.").unwrap(), None)
        .unwrap();
    for f in fwds {
        let r = ResourceRecord::parse(&format!("{zone} 0 FWD {f}"), &Name::root(), 0).unwrap();
        z.add_record(&zn, r, RecordInfo::with_comments("lab forwarder"))
            .unwrap();
    }
    for r in records {
        let r = ResourceRecord::parse(r, &Name::root(), 300).unwrap();
        z.add_record(&zn, r, RecordInfo::new()).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn conditional_forwarder_zone() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let port = net.port;
    add_forwarder_zone(
        &p,
        "test.",
        &[format!("Udp 127.0.0.3:{port}")],
        &["local.test. 300 A 192.0.2.77"],
    );
    let r = ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!((r.rcode, r.header.aa), (Rcode::NOERROR, false), "{r:?}");
    assert_eq!(a_records(&r), ["192.0.2.1"]);
    assert_eq!(net.seen_by("127.0.0.3"), [("www.test.".to_string(), true)]);
    assert!(
        net.seen_by("127.0.0.2").is_empty(),
        "no iterative resolution"
    );
    // Data in the forwarder zone answers locally.
    let r = ask(&p, &query("local.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(
        (a_records(&r), r.header.aa),
        (vec!["192.0.2.77".to_string()], true)
    );
    // The answer is cached.
    let before = net.seen_by("127.0.0.3").len();
    let r = ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.1"]);
    assert_eq!(net.seen_by("127.0.0.3").len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn conditional_forwarder_priorities_and_this_server() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let port = net.port;
    // Priority 0 never answers; priority 1 does.
    add_forwarder_zone(
        &p,
        "test.",
        &[
            format!("Udp 127.0.0.9:{port} False DefaultProxy 0"),
            format!("Udp 127.0.0.3:{port} False DefaultProxy 1"),
        ],
        &[],
    );
    let r = ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.1"], "{r:?}");
    // this-server: the server's own resolution (iterative here).
    add_forwarder_zone(&p, "other.", &["Udp this-server".to_string()], &[]);
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"], "{r:?}");
    assert!(
        net.seen_by("127.0.0.5").iter().all(|(_, rd)| !rd),
        "iterative queries"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarder_zone_inside_resolution() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let port = net.port;
    // alias.test. is a CNAME to www.other. found by iterative resolution; www.other. is then
    // in a hosted forwarder zone and goes to its forwarder (with RD).
    add_forwarder_zone(&p, "other.", &[format!("Udp 127.0.0.5:{port}")], &[]);
    let r = ask(&p, &query("alias.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NOERROR, "{r:?}");
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert!(
        net.seen_by("127.0.0.5")
            .contains(&("www.other.".to_string(), true)),
        "{:?}",
        net.seen_by("127.0.0.5")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn aname_and_alias() {
    let net = Net::start().await;
    let local = format!(
        "{LOCAL}\nlocal. 600 IN ANAME www.test.\nalias2.local. 30 IN ALIAS A www.other.\nloop.local. 30 IN ANAME loop.local.\n"
    );
    let p = net.pipeline(net.settings(), &[("local.", &local)]);
    let r = ask(&p, &query("local.", Rtype::A), Protocol::Udp).await;
    assert_eq!((r.rcode, r.header.aa), (Rcode::NOERROR, true), "{r:?}");
    assert_eq!(a_records(&r), ["192.0.2.1"]);
    assert_eq!(r.answers[0].name, Name::parse("local.").unwrap());
    assert!(r.answers[0].ttl <= 600);
    let r = ask(&p, &query("alias2.local.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert_eq!(r.answers[0].ttl, 30, "capped at the ALIAS TTL");
    // NODATA at the target: NOERROR with the zone's SOA.
    let r = ask(&p, &query("local.", Rtype::AAAA), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(r.answers.is_empty());
    assert_eq!(r.authority.first().map(|a| a.rtype), Some(Rtype::SOA));
    let r = ask(&p, &query("loop.local.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::SERVFAIL);
}

#[tokio::test(flavor = "multi_thread")]
async fn app_records_without_apps() {
    let net = Net::start().await;
    let local = format!("{LOCAL}\napp.local. 60 IN APP \"Geo\" \"Geo.App\" -\n");
    let p = net.pipeline(net.settings(), &[("local.", &local)]);
    let r = ask(&p, &query("app.local.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::SERVFAIL);
    assert_eq!(r.authority.first().map(|a| a.rtype), Some(Rtype::SOA));
}

/// RFC 8806 against the real root zone: the local root transfers and verifies the IANA root zone
/// (ZONEMD and DNSSEC), then the resolver answers through it with the regular root servers
/// unreachable, validated (AD) as usual.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Internet access"]
async fn live_local_root() {
    use netronym_server::localroot::LocalRootService;
    let service = LocalRootService::start(
        "127.0.0.1:0".parse().unwrap(),
        &[],
        netronym_server::refresh::RefreshSettings {
            xfr_timeout: Duration::from_secs(60),
            ..Default::default()
        },
        &Name::parse("localroot.test.").unwrap(),
    )
    .await
    .unwrap();
    for _ in 0..240 {
        if service.is_usable() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(service.is_usable(), "root zone transferred and verified");
    let mut resolver = netronym_resolver::RecursiveSettings {
        // Nothing answers here: the root zone cut has to come from the local root.
        root_servers: vec![
            netronym_client::NameServerAddress::parse_with_protocol(
                "127.0.0.99:53",
                netronym_client::Protocol::Udp,
            )
            .unwrap(),
        ],
        ..Default::default()
    };
    resolver.local_root = Some(service.local_root().unwrap());
    let p = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            recursion: RecursionSettings {
                mode: RecursionMode::Allow,
                client_timeout: Duration::from_secs(10),
                resolver,
                ..RecursionSettings::default()
            },
            // The test hierarchy uses the special-use TLD test.
            locally_served_zones: false,
            ..PipelineSettings::default()
        },
    ));
    for (name, rcode) in [
        ("www.isc.org.", Rcode::NOERROR),
        ("nonexistent-tld-for-netronym-tests.", Rcode::NXDOMAIN),
    ] {
        let mut q = query(name, Rtype::A);
        q.edns = Some(netronym_proto::edns::Edns {
            dnssec_ok: true,
            ..Default::default()
        });
        let r = ask(&p, &q, Protocol::Tcp).await;
        assert_eq!(r.rcode, rcode, "{name}: {r:?}");
        assert!(r.header.ad, "{name} validated: {r:?}");
    }
    service.shutdown().await;
}

/// RFC 5011 against the real root: the root DNSKEY RRset is signed by a configured anchor and
/// its KSKs are the configured ones (none pending, none revoked).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs Internet access"]
async fn live_trust_anchor_refresh() {
    use netronym_server::trustanchors::{AnchorState, ManagedAnchors, refresh_once};
    let p = Arc::new(Pipeline::new(
        AuthZones::new(),
        PipelineSettings {
            recursion: RecursionSettings {
                mode: RecursionMode::Allow,
                client_timeout: Duration::from_secs(10),
                ..RecursionSettings::default()
            },
            // The test hierarchy uses the special-use TLD test.
            locally_served_zones: false,
            ..PipelineSettings::default()
        },
    ));
    let configured = netronym_resolver::anchors::root_trust_anchors().to_vec();
    let mut state = ManagedAnchors::default();
    let now = netronym_zone::record::now_secs();
    let (outcome, next) = refresh_once(&p, &mut state, &configured, now)
        .await
        .unwrap();
    println!("{outcome:?}, next refresh in {next}s");
    assert!(!state.keys.is_empty());
    assert!(
        state.keys.iter().all(|k| k.state == AnchorState::Valid),
        "{state:?}"
    );
    assert_eq!(state.anchors(&configured), configured);
}

// ---------------------------------------------------------------------------------------------
// Filtering in the pipeline.

fn filter_service(
    toml_text: &str,
) -> (
    Arc<netronym_server::filterlists::FilterService>,
    tempfile::TempDir,
) {
    let dir = tempfile::tempdir().unwrap();
    let section: netronym_server::filterlists::FilteringSection =
        toml::from_str(toml_text).unwrap();
    let service = netronym_server::filterlists::FilterService::new(
        dir.path(),
        section,
        Name::parse("dns.example.net").unwrap(),
    )
    .unwrap();
    (Arc::new(service), dir)
}

async fn ask_from(p: &Pipeline, req: &Message, remote: &str) -> Message {
    let ctx = RequestContext {
        remote: format!("{remote}:5353").parse().unwrap(),
        ..ctx(Protocol::Udp)
    };
    Message::from_wire(
        &p.handle(&ctx, &req.to_wire().unwrap())
            .await
            .expect("response"),
    )
    .unwrap()
}

fn rdata_strings(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .map(|r| format!("{} {}", r.rtype, r.rdata))
        .collect()
}

const FILTERING: &str = r#"
hosts_files = []
rules = [
  "||www.test^",
  "||www.other^",
  "||192.0.2.3^",
  "||local^",
  "@@||alias.test^$client=203.0.113.9",
  "||rw.test^$dnsrewrite=NOERROR;TXT;rewritten",
  "||refused.test^$dnsrewrite=REFUSED",
]
rewrites = [
  { domain = "nas.lan", answer = "192.168.1.10" },
  { domain = "web.lan", answer = "ns1.test" },
]

[[group]]
name = "strict"
networks = ["198.51.100.0/24"]
blocking_mode = { mode = "nxdomain" }
blocked_response_ttl = 60

[[group]]
name = "polite"
networks = ["198.51.101.0/24"]
blocking_mode = { mode = "refused" }
extended_error = false

[[group]]
name = "custom-ip"
networks = ["198.51.102.0/24"]
blocking_mode = { mode = "custom_ip", ipv4 = "192.0.2.254" }

[[group]]
name = "quiet"
networks = ["198.51.103.0/24"]
blocking_report = false
"#;

#[tokio::test(flavor = "multi_thread")]
async fn filtering_blocks_and_rewrites() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[("local.", LOCAL)]);
    let (filters, _dir) = filter_service(FILTERING);
    p.set_filters(filters.clone());
    let anyone = "192.0.2.200";

    // Default mode: null addresses, empty other types with an SOA, the Blocked EDE.
    let r = ask_from(&p, &query("www.test.", Rtype::A), anyone).await;
    assert_eq!(
        (r.rcode, a_records(&r)),
        (Rcode::NOERROR, vec!["0.0.0.0".to_string()])
    );
    assert_eq!((r.answers[0].ttl, ede_codes(&r)), (10, vec![15]));
    let r = ask_from(&p, &query("www.test.", Rtype::AAAA), anyone).await;
    assert_eq!(rdata_strings(&r), ["AAAA ::"]);
    let r = ask_from(&p, &query("www.test.", Rtype::MX), anyone).await;
    assert!(r.answers.is_empty());
    assert_eq!(
        r.authority[0].rdata.to_string(),
        "dns.example.net. hostmaster.dns.example.net. 1 1800 900 604800 10"
    );
    assert_eq!(net.count("www.test."), 0, "blocked names are not resolved");

    // Group modes.
    let r = ask_from(&p, &query("www.test.", Rtype::A), "198.51.100.7").await;
    assert_eq!(
        (r.rcode, r.authority.len(), r.authority[0].ttl),
        (Rcode::NXDOMAIN, 1, 60)
    );
    let r = ask_from(&p, &query("www.test.", Rtype::A), "198.51.101.7").await;
    assert_eq!((r.rcode, ede_codes(&r)), (Rcode::REFUSED, vec![]));
    let r = ask_from(&p, &query("www.test.", Rtype::A), "198.51.102.7").await;
    assert_eq!(a_records(&r), ["192.0.2.254"]);
    assert!(
        ask_from(&p, &query("www.test.", Rtype::AAAA), "198.51.102.7")
            .await
            .answers
            .is_empty()
    );

    // The blocking report: TXT queries get the reason, the EDE carries it, in every mode.
    let reason = "blocked by rule \"||www.test^\" in custom rules";
    let r = ask_from(&p, &query("www.test.", Rtype::TXT), anyone).await;
    assert_eq!(
        (r.rcode, rdata_strings(&r)),
        (
            Rcode::NOERROR,
            vec![format!("TXT \"{}\"", reason.replace('"', "\\\""))]
        )
    );
    let r = ask_from(&p, &query("www.test.", Rtype::TXT), "198.51.100.7").await;
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 1));
    let r = ask_from(&p, &query("www.test.", Rtype::A), anyone).await;
    assert!(r.edns.unwrap().options.iter().any(|o| matches!(o,
        EdnsOption::ExtendedError { info_code: 15, extra_text } if extra_text == reason)));
    let r = ask_from(&p, &query("www.test.", Rtype::TXT), "198.51.103.7").await;
    assert!(r.answers.is_empty() && !r.authority.is_empty());
    assert!(r.edns.unwrap().options.iter().any(|o| matches!(o,
        EdnsOption::ExtendedError { info_code: 15, extra_text } if extra_text.is_empty())));

    // CNAME cloaking and blocked addresses in answers.
    let r = ask_from(&p, &query("alias.test.", Rtype::A), anyone).await;
    assert_eq!(a_records(&r), ["0.0.0.0"]);
    let r = ask_from(&p, &query("host.sub.test.", Rtype::A), anyone).await;
    assert_eq!(a_records(&r), ["0.0.0.0"]);
    // An allowlisted question is not checked in its answer.
    let r = ask_from(&p, &query("alias.test.", Rtype::A), "203.0.113.9").await;
    assert_eq!(rdata_strings(&r), ["CNAME www.other.", "A 192.0.2.2"]);

    // Rewrite table, CNAME rewrite resolved, $dnsrewrite answers.
    let r = ask_from(&p, &query("nas.lan.", Rtype::A), anyone).await;
    assert_eq!(
        (r.rcode, a_records(&r)),
        (Rcode::NOERROR, vec!["192.168.1.10".to_string()])
    );
    assert!(ede_codes(&r).is_empty());
    let r = ask_from(&p, &query("web.lan.", Rtype::A), anyone).await;
    assert_eq!(rdata_strings(&r), ["CNAME ns1.test.", "A 127.0.0.3"]);
    assert_eq!(r.questions[0].name.to_string(), "web.lan.");
    let r = ask_from(&p, &query("rw.test.", Rtype::TXT), anyone).await;
    assert_eq!(rdata_strings(&r), ["TXT \"rewritten\""]);
    assert!(
        ask_from(&p, &query("rw.test.", Rtype::A), anyone)
            .await
            .answers
            .is_empty()
    );
    assert_eq!(
        ask_from(&p, &query("refused.test.", Rtype::A), anyone)
            .await
            .rcode,
        Rcode::REFUSED
    );

    // Hosted zones answer as configured.
    assert_eq!(
        a_records(&ask_from(&p, &query("ns.local.", Rtype::A), anyone).await),
        ["192.0.2.53"]
    );

    // Protection paused: blocking stops, rewrites stay.
    filters.current().pause_protection(Some(
        jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1),
    ));
    assert_eq!(
        a_records(&ask_from(&p, &query("www.test.", Rtype::A), anyone).await),
        ["192.0.2.1"]
    );
    assert_eq!(
        a_records(&ask_from(&p, &query("nas.lan.", Rtype::A), anyone).await),
        ["192.168.1.10"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_group_upstreams_have_their_own_cache() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let upstream = format!("127.0.0.5:{}", net.port);
    let (filters, _dir) = filter_service(&format!(
        "hosts_files = []\n[[group]]\nname = \"fwd\"\nnetworks = [\"198.51.100.0/24\"]\nupstreams = [\"{upstream}\"]"
    ));
    p.set_filters(filters);
    let r = ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.7").await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert_eq!(
        net.seen_by("127.0.0.5"),
        [("www.other.".to_string(), true)],
        "asked the group's upstream, recursion desired"
    );
    assert!(
        net.seen_by("127.0.0.2").is_empty(),
        "no iterative resolution for the group"
    );
    ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.8").await;
    assert_eq!(
        net.seen_by("127.0.0.5").len(),
        1,
        "answered from the group's cache"
    );
    // Everyone else resolves iteratively; the group's cache is not theirs.
    let r = ask_from(&p, &query("www.other.", Rtype::A), "192.0.2.200").await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert!(!net.seen_by("127.0.0.2").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_group_upstreams_are_neither_reported_nor_probed() {
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            forwarder_strategy: Strategy::Sequential,
            ..net.settings()
        },
        &[],
    );
    // Nobody answers on 127.0.0.9.
    let dead = format!("127.0.0.9:{}", net.port);
    let (filters, _dir) = filter_service(&format!(
        "hosts_files = []\n[[group]]\nname = \"fwd\"\nnetworks = [\"198.51.100.0/24\"]\nupstreams = [\"{dead}\"]"
    ));
    p.set_filters(filters.clone());
    for name in ["a.other.", "b.other.", "c.other."] {
        let r = ask_from(&p, &query(name, Rtype::A), "198.51.100.7").await;
        assert_eq!(r.rcode, Rcode::SERVFAIL, "{name}");
    }
    let group = |p: &Pipeline| {
        p.upstream_health()
            .into_iter()
            .filter(|u| u.roles == ["group"])
            .collect::<Vec<_>>()
    };
    let g = group(&p);
    assert_eq!((g.len(), g[0].breaker), (1, netronym_client::Breaker::Open));
    let later = std::time::Instant::now() + Duration::from_secs(3600);
    assert_eq!(p.recursor().health().due_probes(later).len(), 1);

    // Remove the upstream from the group.
    let mut section = filters.section();
    section.config.groups[0].policy.upstreams = None;
    assert!(filters.reconfigure(section).unwrap());
    assert!(group(&p).is_empty(), "no longer reported");
    assert!(
        p.recursor().health().due_probes(later).is_empty(),
        "no longer probed"
    );
    p.recursor().sweep_upstreams(std::time::Instant::now());
    assert!(p.recursor().health().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn conditional_forwarders_keep_their_own_statistics_and_breaker() {
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.9")],
            forwarder_strategy: Strategy::Sequential,
            ..net.settings()
        },
        &[],
    );
    let port = net.port;
    // The same (silent) address as the global forwarder.
    add_forwarder_zone(
        &p,
        "dead.",
        &[format!("Udp 127.0.0.9:{port} False DefaultProxy 0")],
        &[],
    );
    for name in ["a.dead.", "b.dead.", "c.dead.", "d.dead."] {
        let r = ask(&p, &query(name, Rtype::A), Protocol::Udp).await;
        assert_eq!(r.rcode, Rcode::SERVFAIL, "{name}");
    }
    let health = p.recursor().upstream_health();
    let by_role = |role: &str| {
        health
            .iter()
            .filter(|u| u.roles == [role])
            .collect::<Vec<_>>()
    };
    let (global, fwd) = (by_role("forwarder"), by_role("conditional"));
    assert_eq!((global.len(), fwd.len()), (1, 1), "{health:?}");
    assert_eq!(
        (global[0].breaker, global[0].total_timeouts),
        (netronym_client::Breaker::Closed, 0),
        "the FWD record's outcomes are not the global forwarder's"
    );
    assert!(fwd[0].total_timeouts >= 4, "{:?}", fwd[0]);
    assert_eq!(fwd[0].breaker, netronym_client::Breaker::Closed);
    assert!(fwd[0].key.contains("(FWD"), "{}", fwd[0].key);
    let later = std::time::Instant::now() + Duration::from_secs(3600);
    assert!(
        p.recursor().health().due_probes(later).is_empty(),
        "neither is probed"
    );

    // Not used for a while: the FWD record's forwarder goes.
    p.recursor()
        .sweep_upstreams(std::time::Instant::now() + Duration::from_secs(700));
    assert!(by_role("conditional").len() == 1, "the snapshot is a copy");
    assert!(
        p.recursor()
            .upstream_health()
            .iter()
            .all(|u| u.roles != ["conditional"])
    );
}

struct TagResponses;

impl netronym_server::pipeline::PostProcessor for TagResponses {
    fn post_process<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        _request: &'a Message,
        mut response: Message,
    ) -> netronym_server::pipeline::HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            response.header.aa = true;
            Some(response)
        })
    }
}

struct BlockApp;

impl netronym_server::pipeline::RequestBlockingHandler for BlockApp {
    fn is_allowed<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
    ) -> netronym_server::pipeline::HookFuture<'a, bool> {
        Box::pin(async move {
            request
                .question()
                .is_some_and(|q| q.name.to_string() == "www.other.")
        })
    }

    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
    ) -> netronym_server::pipeline::HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            (request.question()?.name.to_string() == "ns1.test.").then(|| {
                let mut r = Message::response_to(request);
                r.rcode = Rcode::NXDOMAIN;
                r
            })
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_hooks() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let (filters, _dir) =
        filter_service("hosts_files = []\nrules = [\"||www.test^\", \"||www.other^\"]");
    p.set_filters(filters);
    p.add_blocking_handler(Arc::new(BlockApp));
    p.add_post_processor(Arc::new(TagResponses));
    let r = ask_from(&p, &query("ns1.test.", Rtype::A), "192.0.2.200").await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN, "the app blocked it");
    assert!(r.header.aa, "post-processors see every response");
    let r = ask_from(&p, &query("www.test.", Rtype::A), "192.0.2.200").await;
    assert_eq!(a_records(&r), ["0.0.0.0"], "built-in filtering comes first");
    assert_eq!(
        a_records(&ask_from(&p, &query("www.other.", Rtype::A), "192.0.2.200").await),
        ["192.0.2.2"],
        "an app allowing a name bypasses the built-in blocking"
    );
}

// ---------------------------------------------------------------------------------------------
// Special-use zones, rate limits and trusted proxies.

fn pipeline_with(
    net: &Net,
    hosted: &[(&str, &str)],
    f: impl FnOnce(&mut PipelineSettings),
) -> Arc<Pipeline> {
    let mut s = PipelineSettings {
        recursion: net.settings(),
        dnssec_validation: false,
        ..PipelineSettings::default()
    };
    f(&mut s);
    Arc::new(Pipeline::new(zones(hosted), s))
}

const HOME: &str = "
home.arpa. 3600 IN SOA ns.home.arpa. h.home.arpa. 1 3600 600 86400 60
home.arpa. 3600 IN NS ns.home.arpa.
nas.home.arpa. 3600 IN A 192.168.1.10
";

#[tokio::test(flavor = "multi_thread")]
async fn special_use_zones() {
    let net = Net::start().await;
    let p = pipeline_with(&net, &[], |_| {});
    let r = ask(&p, &query("localhost.", Rtype::A), Protocol::Udp).await;
    assert_eq!(
        (r.rcode, r.header.aa, r.header.ra, a_records(&r)),
        (Rcode::NOERROR, true, true, vec!["127.0.0.1".to_string()])
    );
    assert!(r.edns.is_some(), "EDNS echoed");
    let r = ask(
        &p,
        &query("1.1.168.192.in-addr.arpa.", Rtype::PTR),
        Protocol::Udp,
    )
    .await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    // The test hierarchy's TLD is special: answered here, never asked upstream.
    let r = ask(&p, &query("www.test.", Rtype::A), Protocol::Udp).await;
    assert_eq!(
        (r.rcode, r.authority[0].name.to_string()),
        (Rcode::NXDOMAIN, ".".to_string())
    );
    assert_eq!(net.count("www.test."), 0);
    // Without RD it's not a recursive query: refused as before.
    let mut norec = query("localhost.", Rtype::A);
    norec.header.rd = false;
    assert_eq!(ask(&p, &norec, Protocol::Udp).await.rcode, Rcode::REFUSED);

    // A hosted zone wins over the special one.
    let hosted = pipeline_with(&net, &[("home.arpa.", HOME)], |_| {});
    assert_eq!(
        a_records(&ask(&hosted, &query("nas.home.arpa.", Rtype::A), Protocol::Udp).await),
        ["192.168.1.10"]
    );

    // Turned off: resolved normally.
    let off = pipeline_with(&net, &[], |s| s.locally_served_zones = false);
    assert_eq!(
        a_records(&ask(&off, &query("www.test.", Rtype::A), Protocol::Udp).await),
        ["192.0.2.1"]
    );

    // The filter's rewrites and blocks come first.
    let (filters, _dir) = filter_service(
        "hosts_files = []\nrules = [\"||blocked.home.arpa^\"]\nrewrites = [{ domain = \"printer.home.arpa\", answer = \"192.168.1.20\" }]",
    );
    p.set_filters(filters);
    assert_eq!(
        a_records(&ask(&p, &query("printer.home.arpa.", Rtype::A), Protocol::Udp).await),
        ["192.168.1.20"]
    );
    assert_eq!(
        a_records(&ask(&p, &query("blocked.home.arpa.", Rtype::A), Protocol::Udp).await),
        ["0.0.0.0"]
    );
    assert_eq!(
        ask(&p, &query("other.home.arpa.", Rtype::A), Protocol::Udp)
            .await
            .rcode,
        Rcode::NXDOMAIN
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limits() {
    let net = Net::start().await;
    let p = pipeline_with(&net, &[("local.", LOCAL)], |s| {
        s.rate_limit = toml::from_str("ipv4 = [{ prefix = 32, udp = 3, tcp = 2 }]\nsample_minutes = 1\nudp_truncation_percent = 100").unwrap();
    });
    let req = query("ns.local.", Rtype::A);
    for _ in 0..2 {
        assert_eq!(
            a_records(&ask(&p, &req, Protocol::Udp).await),
            ["192.0.2.53"]
        );
    }
    let r = ask(&p, &req, Protocol::Udp).await;
    assert!(r.header.tc && r.answers.is_empty(), "limited: truncated");
    // TCP is counted separately; over the limit the connection is closed (no response).
    let tcp = ctx(Protocol::Tcp);
    assert!(p.handle_all(&tcp, &req.to_wire().unwrap()).await.is_some());
    assert!(p.handle_all(&tcp, &req.to_wire().unwrap()).await.is_none());
    // Other clients are not affected.
    let other = RequestContext {
        remote: "192.0.2.201:5353".parse().unwrap(),
        ..ctx(Protocol::Udp)
    };
    assert!(p.handle(&other, &req.to_wire().unwrap()).await.is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn trusted_proxy_names_the_client() {
    let net = Net::start().await;
    // Recursion only for private clients; the proxy itself has a public address.
    let p = pipeline_with(&net, &[], |s| {
        s.trusted_proxies = vec!["198.51.100.5".parse().unwrap()];
        s.recursion.mode = RecursionMode::AllowOnlyForPrivateNetworks;
    });
    let ask_via = |remote: &str, ecs: Option<(&str, u8)>| {
        let mut req = query("www.other.", Rtype::A);
        if let Some((addr, prefix)) = ecs {
            let ecs = netronym_proto::ClientSubnet::new(addr.parse().unwrap(), prefix, 0);
            req.edns
                .as_mut()
                .unwrap()
                .options
                .push(EdnsOption::ClientSubnet(ecs));
        }
        let ctx = RequestContext {
            remote: format!("{remote}:5353").parse().unwrap(),
            ..ctx(Protocol::Udp)
        };
        let p = p.clone();
        async move {
            Message::from_wire(&p.handle(&ctx, &req.to_wire().unwrap()).await.unwrap()).unwrap()
        }
    };
    assert_eq!(
        ask_via("198.51.100.5", None).await.rcode,
        Rcode::REFUSED,
        "the proxy itself is public"
    );
    let r = ask_via("198.51.100.5", Some(("192.168.7.7", 32))).await;
    assert_eq!(
        a_records(&r),
        ["192.0.2.2"],
        "the proxy named a private client"
    );
    assert_eq!(
        ask_via("198.51.100.5", Some(("192.168.7.0", 24)))
            .await
            .rcode,
        Rcode::REFUSED,
        "a subnet is not a client"
    );
    assert_eq!(
        ask_via("203.0.113.1", Some(("192.168.7.7", 32)))
            .await
            .rcode,
        Rcode::REFUSED,
        "untrusted sender"
    );
}

// ---------------------------------------------------------------------------------------------
// Built-in features.

const FEATURES: &str = r#"
hosts_files = []

[[group]]
name = "v6only"
networks = ["198.51.100.0/24"]
dns64 = {}

[[group]]
name = "v4pref"
networks = ["198.51.101.0/24"]
filter_aaaa = { bypass_domains = ["mapped.test"] }

[[group]]
name = "guarded"
networks = ["198.51.102.0/24"]
rebinding_protection = {}
nxdomain_override = { rules = [{ domain = "*.test", addresses = ["192.0.2.99", "2001:db8::99"] }] }
"#;

#[tokio::test(flavor = "multi_thread")]
async fn builtin_policy_features() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let (filters, _dir) = filter_service(FEATURES);
    p.set_filters(filters);
    let anyone = "192.0.2.200";
    let v6only = "198.51.100.7";
    let v4pref = "198.51.101.7";
    let guarded = "198.51.102.7";

    // DNS64: synthesized from A records, real AAAA records kept, IPv4-mapped ones replaced.
    let r = ask_from(&p, &query("www.test.", Rtype::AAAA), v6only).await;
    assert_eq!(
        (r.rcode, rdata_strings(&r)),
        (Rcode::NOERROR, vec!["AAAA 64:ff9b::c000:201".to_string()])
    );
    assert!(r.answers[0].ttl <= 3600 && r.answers[0].ttl > 0);
    let r = ask_from(&p, &query("dual.test.", Rtype::AAAA), v6only).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8::4"]);
    let r = ask_from(&p, &query("mapped.test.", Rtype::AAAA), v6only).await;
    assert_eq!(rdata_strings(&r), ["AAAA 64:ff9b::c000:205"]);
    assert!(
        ask_from(&p, &query("www.test.", Rtype::AAAA), anyone)
            .await
            .answers
            .is_empty()
    );
    // DNSSEC-aware clients get the real answer (RFC 6147 5.5).
    let mut req = query("www.test.", Rtype::AAAA);
    req.edns = Some(Edns {
        dnssec_ok: true,
        ..Edns::default()
    });
    assert!(ask_from(&p, &req, v6only).await.answers.is_empty());
    // The PTR of a synthesized address points at the IPv4 reverse name.
    let ptr = "1.0.2.0.0.0.0.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.b.9.f.f.4.6.0.0.ip6.arpa.";
    let r = ask_from(&p, &query(ptr, Rtype::PTR), v6only).await;
    assert_eq!(rdata_strings(&r)[0], "CNAME 1.2.0.192.in-addr.arpa.");
    assert!(r.header.aa);

    // AAAA filtering: empty when A records exist, except bypassed domains.
    let r = ask_from(&p, &query("dual.test.", Rtype::AAAA), v4pref).await;
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));
    assert_eq!((r.authority[0].rtype, r.authority[0].ttl), (Rtype::SOA, 30));
    let r = ask_from(&p, &query("mapped.test.", Rtype::AAAA), v4pref).await;
    assert_eq!(rdata_strings(&r), ["AAAA ::ffff:192.0.2.5"]);
    let r = ask_from(&p, &query("dual.test.", Rtype::AAAA), anyone).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8::4"]);

    // Rebinding protection drops private addresses from internet answers.
    let r = ask_from(&p, &query("private.test.", Rtype::A), guarded).await;
    assert_eq!(a_records(&r), ["192.0.2.6"]);
    let r = ask_from(&p, &query("private.test.", Rtype::A), anyone).await;
    assert_eq!(a_records(&r).len(), 2);

    // NXDOMAIN override, by family; other types get an empty answer.
    let r = ask_from(&p, &query("missing.test.", Rtype::A), guarded).await;
    assert_eq!(
        (r.rcode, a_records(&r)),
        (Rcode::NOERROR, vec!["192.0.2.99".to_string()])
    );
    assert_eq!(r.answers[0].ttl, 300);
    let r = ask_from(&p, &query("missing.test.", Rtype::AAAA), guarded).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8::99"]);
    let r = ask_from(&p, &query("missing.test.", Rtype::MX), guarded).await;
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));
    let r = ask_from(&p, &query("missing.other.", Rtype::A), guarded).await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    let r = ask_from(&p, &query("missing.test.", Rtype::A), anyone).await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
}

#[tokio::test(flavor = "multi_thread")]
async fn rebinding_protection_judges_the_name_asked_and_the_hints() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let (filters, _dir) = filter_service(&format!(
        r#"hosts_files = []
rules = ["||10.0.0.1^", "||rule.test^$dnsrewrite=192.168.1.11"]
rewrites = [{{ domain = "local.test", answer = "192.168.1.10" }}]

[[group]]
name = "lan"
networks = ["198.51.102.0/24"]
rebinding_protection = {{ private_domains = ["lan.test"] }}

[[group]]
name = "guarded64"
networks = ["198.51.103.0/24"]
rebinding_protection = {{}}
dns64 = {{ prefix = "2001:db8:64::/96" }}

[[group]]
name = "plain64"
networks = ["198.51.104.0/24"]
dns64 = {{ prefix = "2001:db8:64::/96" }}

[[group]]
name = "routed"
networks = ["198.51.105.0/24"]
rebinding_protection = {{}}
upstreams = ["[/test/]127.0.0.3:{port}"]
"#,
        port = net.port
    ));
    p.set_filters(filters);
    let (lan, guarded64, plain64, routed) = (
        "198.51.102.7",
        "198.51.103.7",
        "198.51.104.7",
        "198.51.105.7",
    );

    // The exemption is by the name asked: a CNAME into an exempt name does not carry it.
    let r = ask_from(&p, &query("evil.test.", Rtype::A), lan).await;
    assert_eq!(rdata_strings(&r), ["CNAME nas.lan.test."]);
    let r = ask_from(&p, &query("nas.lan.test.", Rtype::A), lan).await;
    assert_eq!(a_records(&r), ["192.168.1.2"]);

    // A private address hint removes the whole HTTPS or SVCB record.
    let r = ask_from(&p, &query("hintprivate.test.", Rtype::HTTPS), lan).await;
    assert!(r.answers.is_empty(), "{r:?}");
    let r = ask_from(&p, &query("hintpublic.test.", Rtype::HTTPS), lan).await;
    assert_eq!(r.answers.len(), 1);
    let r = ask_from(&p, &query("svcbprivate.test.", Rtype::SVCB), lan).await;
    assert!(r.answers.is_empty(), "{r:?}");

    // DNS64 makes nothing of an A record that the protection refuses.
    let r = ask_from(&p, &query("onlyprivate.test.", Rtype::AAAA), plain64).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8:64::a00:5"]);
    let r = ask_from(&p, &query("onlyprivate.test.", Rtype::AAAA), guarded64).await;
    assert!(r.answers.is_empty(), "{r:?}");
    let r = ask_from(&p, &query("www.test.", Rtype::AAAA), guarded64).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8:64::c000:201"]);
    // Local answers (a rewrite, a `$dnsrewrite` rule) cannot rebind: they are synthesized.
    let r = ask_from(&p, &query("local.test.", Rtype::AAAA), guarded64).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8:64::c0a8:10a"], "{r:?}");
    let r = ask_from(&p, &query("rule.test.", Rtype::AAAA), guarded64).await;
    assert_eq!(rdata_strings(&r), ["AAAA 2001:db8:64::c0a8:10b"], "{r:?}");

    // Names the policy's own `[/domain/]` upstream routes are left alone.
    let r = ask_from(&p, &query("private.test.", Rtype::A), routed).await;
    assert_eq!(a_records(&r).len(), 2, "{r:?}");

    // A block-by-IP rule also catches the IPv4 address an AAAA answer or hint carries.
    let anyone = "192.0.2.200";
    let r = ask_from(&p, &query("mappedprivate.test.", Rtype::AAAA), anyone).await;
    assert_eq!(rdata_strings(&r), ["AAAA ::"], "{r:?}");
    let r = ask_from(&p, &query("svcbprivate.test.", Rtype::SVCB), anyone).await;
    assert!(
        r.answers.iter().all(|a| !matches!(a.rdata, Rdata::Svcb(_))),
        "{r:?}"
    );
    let r = ask_from(&p, &query("hintpublic.test.", Rtype::HTTPS), anyone).await;
    assert!(matches!(r.answers[0].rdata, Rdata::Https(_)), "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rebinding_protection_trusts_conditional_forwarders() {
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let (filters, _dir) = filter_service("hosts_files = []\nrebinding_protection = {}");
    p.set_filters(filters);
    let r = ask_from(&p, &query("private.test.", Rtype::A), "192.0.2.200").await;
    assert_eq!(a_records(&r), ["192.0.2.6"]);
    let port = net.port;
    add_forwarder_zone(&p, "test.", &[format!("Udp 127.0.0.3:{port}")], &[]);
    let r = ask_from(&p, &query("private.test.", Rtype::A), "192.0.2.200").await;
    assert_eq!(a_records(&r).len(), 2, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn access_and_default_records() {
    let net = Net::start().await;
    let p = pipeline_with(&net, &[("local.", LOCAL)], |s| {
        s.access = netronym_server::features::Access::new(
            &toml::from_str(
                r#"disallowed_clients = ["198.51.100.0/24"]
                   blocked_questions = [{ type = "ANY" }, { name = "test", subdomains = true, type = "TXT" }]"#,
            )
            .unwrap(),
        )
        .unwrap();
        s.default_records = netronym_server::features::DefaultRecords::new(
            &toml::from_str::<toml::Table>(
                r#"[[s]]
                   zones = ["*"]
                   records = ["@ MX 10 mail.local.", "www 60 A 192.0.2.80", "alias CNAME www"]"#,
            )
            .unwrap()["s"]
                .clone()
                .try_into::<Vec<_>>()
                .unwrap(),
        )
        .unwrap();
    });
    let anyone = "192.0.2.200";
    let wire = |m: &Message| m.to_wire().unwrap();
    let from = |ip: &str| RequestContext {
        remote: format!("{ip}:5353").parse().unwrap(),
        ..ctx(Protocol::Udp)
    };
    // Dropped: no response.
    let req = query("ns.local.", Rtype::A);
    assert!(p.handle(&from("198.51.100.9"), &wire(&req)).await.is_none());
    assert!(
        p.handle(&from(anyone), &wire(&query("x.", Rtype::ANY)))
            .await
            .is_none()
    );
    assert!(
        p.handle(&from(anyone), &wire(&query("a.test.", Rtype::TXT)))
            .await
            .is_none()
    );
    assert_eq!(a_records(&ask_from(&p, &req, anyone).await), ["192.0.2.53"]);

    // Default records fill in what hosted zones lack.
    let r = ask_from(&p, &query("local.", Rtype::MX), anyone).await;
    assert_eq!(
        (r.header.aa, rdata_strings(&r)),
        (true, vec!["MX 10 mail.local.".to_string()])
    );
    let r = ask_from(&p, &query("www.local.", Rtype::A), anyone).await;
    assert_eq!(
        (r.rcode, rdata_strings(&r)),
        (Rcode::NOERROR, vec!["A 192.0.2.80".to_string()])
    );
    assert_eq!(r.answers[0].ttl, 60);
    let r = ask_from(&p, &query("alias.local.", Rtype::A), anyone).await;
    assert_eq!(
        rdata_strings(&r)[0],
        "CNAME www.test.",
        "the zone's own CNAME wins"
    );
    let r = ask_from(&p, &query("ns.local.", Rtype::A), anyone).await;
    assert_eq!(rdata_strings(&r), ["A 192.0.2.53"]);
    let r = ask_from(&p, &query("nothing.local.", Rtype::A), anyone).await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
}

// ---------------------------------------------------------------------------------------------
// Query log and statistics.

#[tokio::test(flavor = "multi_thread")]
async fn queries_are_logged_and_counted() {
    use netronym_stats::{Kind, Search, Span};
    let net = Net::start().await;
    let p = pipeline_with(&net, &[("local.", LOCAL)], |s| {
        s.locally_served_zones = false;
        s.access = netronym_server::features::Access::new(
            &toml::from_str(r#"disallowed_clients = ["198.51.100.66"]"#).unwrap(),
        )
        .unwrap();
    });
    let (filters, _dir) = filter_service(
        r#"hosts_files = []
           rules = ["||www.other^"]
           rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]
           [[group]]
           name = "kids"
           networks = ["198.51.100.0/24"]
           [[group]]
           name = "private"
           networks = ["198.51.101.0/24"]
           query_log = false
           [[client]]
           name = "Tablet"
           ids = ["198.51.100.7"]"#,
    );
    p.set_filters(filters);
    let dir = tempfile::tempdir().unwrap();
    let stats =
        netronym_stats::Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
    p.set_stats(stats.clone());

    let anyone = "192.0.2.200";
    ask_from(&p, &query("www.test.", Rtype::A), anyone).await;
    ask_from(&p, &query("www.test.", Rtype::A), anyone).await;
    ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.7").await;
    ask_from(&p, &query("nas.lan.", Rtype::A), anyone).await;
    ask_from(&p, &query("ns.local.", Rtype::A), anyone).await;
    ask_from(&p, &query("secret.test.", Rtype::A), "198.51.101.9").await;
    let dropped = RequestContext {
        remote: "198.51.100.66:5353".parse().unwrap(),
        ..ctx(Protocol::Tcp)
    };
    assert!(
        p.handle(&dropped, &query("x.test.", Rtype::A).to_wire().unwrap())
            .await
            .is_none()
    );
    stats.flush();

    let page = stats.search(&Search::default()).unwrap();
    let got: Vec<(String, Kind)> = page
        .entries
        .iter()
        .rev()
        .map(|e| (e.qname.clone(), e.kind))
        .collect();
    assert_eq!(
        got,
        [
            ("www.test".to_string(), Kind::Recursive),
            ("www.test".to_string(), Kind::Cached),
            ("www.other".to_string(), Kind::Blocked),
            ("nas.lan".to_string(), Kind::Rewritten),
            ("ns.local".to_string(), Kind::Authoritative),
            ("x.test".to_string(), Kind::Dropped),
        ],
        "the private group's query is not in the log"
    );
    let blocked = &page.entries[3];
    assert_eq!(blocked.client_name.as_deref(), Some("Tablet"));
    assert_eq!(blocked.group.as_deref(), Some("kids"));
    assert_eq!(blocked.rule.as_deref(), Some("||www.other^"));
    assert_eq!(blocked.reason.as_deref(), Some("block_list"));
    assert_eq!(blocked.answer.as_deref(), Some("A 0.0.0.0"));
    assert_eq!(page.entries[0].rcode, "NONE");
    assert_eq!(page.entries[5].answer.as_deref(), Some("A 192.0.2.1"));
    assert_eq!(page.entries[5].protocol, "udp");

    let sum = stats.summary(Span::Hour).unwrap();
    assert_eq!(sum.totals.total, 7, "the private group still counts");
    assert_eq!(
        (sum.totals.blocked, sum.totals.cached, sum.totals.dropped),
        (1, 1, 1)
    );
    assert_eq!(sum.top_blocked[0].name, "www.other");
    assert!(sum.top_clients.iter().any(|t| t.name == "Tablet"));
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_by_mac_and_host_name() {
    use netronym_server::clients::Mac;
    use netronym_stats::{Kind, Search};
    let net = Net::start().await;
    let p = pipeline_with(&net, &[], |s| s.locally_served_zones = false);
    let (filters, _dir) = filter_service(
        r#"hosts_files = []
           [[client]]
           name = "Phone"
           ids = ["aa:bb:cc:dd:ee:01"]
           rules = ["||www.other^"]
           [[client]]
           name = "Laptop"
           ids = ["host:laptop.home.arpa"]
           rules = ["||www.test^"]"#,
    );
    p.set_filters(filters);
    let dir = tempfile::tempdir().unwrap();
    let stats =
        netronym_stats::Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
    p.set_stats(stats.clone());
    let mac = |s: &str| Mac::new(&netronym_filter::parse_mac(s).unwrap()).unwrap();
    p.clients().set_tables(
        vec![("198.51.100.20".parse().unwrap(), mac("aa:bb:cc:dd:ee:01"))],
        vec![
            (
                "198.51.100.21".parse().unwrap(),
                mac("aa:bb:cc:dd:ee:02"),
                Some("laptop.home.arpa".into()),
            ),
            (
                "198.51.100.22".parse().unwrap(),
                mac("aa:bb:cc:dd:ee:03"),
                Some("printer.home.arpa".into()),
            ),
        ],
    );

    ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.20").await;
    ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.23").await;
    ask_from(&p, &query("www.test.", Rtype::A), "198.51.100.21").await;
    ask_from(&p, &query("www.test.", Rtype::A), "198.51.100.22").await;
    stats.flush();

    let page = stats.search(&Search::default()).unwrap();
    let got: Vec<(&str, Option<&str>, Kind)> = page
        .entries
        .iter()
        .rev()
        .map(|e| (e.client.as_str(), e.client_name.as_deref(), e.kind))
        .collect();
    assert_eq!(
        got,
        [
            ("198.51.100.20", Some("Phone"), Kind::Blocked),
            ("198.51.100.23", None, Kind::Recursive),
            ("198.51.100.21", Some("Laptop"), Kind::Blocked),
            ("198.51.100.22", Some("printer.home.arpa"), Kind::Recursive),
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn runtime_client_names_from_reverse_lookups() {
    const REVERSE: &str = "
1.168.192.in-addr.arpa. 3600 IN SOA ns.local. h.local. 1 3600 600 86400 60
1.168.192.in-addr.arpa. 3600 IN NS ns.local.
20.1.168.192.in-addr.arpa. 3600 IN PTR printer.home.arpa.
";
    let net = Net::start().await;
    let p = pipeline_with(&net, &[("1.168.192.in-addr.arpa.", REVERSE)], |s| {
        s.locally_served_zones = true
    });
    let task = p.clients().spawn(Arc::downgrade(&p));
    let printer: std::net::IpAddr = "192.168.1.20".parse().unwrap();
    let public: std::net::IpAddr = "192.0.2.200".parse().unwrap();
    // The first ask starts the lookup in the background.
    assert_eq!(p.clients().name(printer, None), None);
    let mut found = None;
    for _ in 0..100 {
        found = p.clients().name(printer, None);
        if found.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert_eq!(
        found,
        Some((
            "printer.home.arpa".into(),
            netronym_filter::RuntimeSource::Rdns
        ))
    );
    // Public addresses are not looked up; unknown private ones fail quietly.
    assert_eq!(p.clients().name(public, None), None);
    let other: std::net::IpAddr = "192.168.1.21".parse().unwrap();
    assert_eq!(p.clients().name(other, None), None);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(p.clients().name(other, None), None);
    assert!(
        net.log
            .lock()
            .unwrap()
            .iter()
            .all(|(_, q, _)| !q.name.to_string().contains("in-addr"))
    );
    task.abort();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_query_log_names_the_upstream() {
    use netronym_stats::{Kind, Search};
    let net = Net::start().await;
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    let dir = tempfile::tempdir().unwrap();
    let stats =
        netronym_stats::Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
    p.set_stats(stats.clone());
    ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    stats.flush();
    let rows = stats.search(&Search::default()).unwrap().entries;
    assert_eq!(rows[1].kind, Kind::Recursive);
    let upstream = rows[1].upstream.clone().unwrap();
    assert!(upstream.starts_with("127.0.0.5"), "{upstream}");
    assert_eq!(rows[1].dnssec, Some(false));
    assert_eq!(
        (rows[0].kind, rows[0].upstream.as_deref()),
        (Kind::Cached, None)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fallback_private_reverse_single_label_and_bogus() {
    let net = Net::start().await;
    // Nothing answers at 127.0.0.9: the fallback does.
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.9")],
            fallback: vec![net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(
        a_records(&r),
        ["192.0.2.2"],
        "{r:?} seen {:?}",
        net.seen_by("127.0.0.5")
    );

    // Private reverse names go to their own servers; other names do not.
    let p = net.pipeline(
        RecursionSettings {
            private_ptr_upstreams: vec![net.up("127.0.0.5")],
            ..net.settings()
        },
        &[],
    );
    ask(
        &p,
        &query("20.1.168.192.in-addr.arpa.", Rtype::PTR),
        Protocol::Udp,
    )
    .await;
    assert!(
        net.seen_by("127.0.0.5")
            .contains(&("20.1.168.192.in-addr.arpa.".to_string(), true)),
        "{:?}",
        net.seen_by("127.0.0.5")
    );
    assert!(
        net.seen_by("127.0.0.2").is_empty(),
        "not resolved from the root"
    );

    // Single-label names and bogus answers.
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            forward_single_label: false,
            bogus_nxdomain: vec!["192.0.2.2/32".parse().unwrap()],
            ..net.settings()
        },
        &[],
    );
    let r = ask(&p, &query("nas.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert!(!net.seen_by("127.0.0.5").iter().any(|(n, _)| n == "nas."));
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NXDOMAIN, 0));

    // Local domains are never forwarded.
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            local_domains: vec![Name::parse("lan.").unwrap()],
            ..net.settings()
        },
        &[],
    );
    let r = ask(&p, &query("printer.lan.", Rtype::A), Protocol::Udp).await;
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert!(
        !net.seen_by("127.0.0.5")
            .iter()
            .any(|(n, _)| n.ends_with("lan."))
    );
}

#[test]
fn private_reverse_names() {
    use netronym_server::recursion::is_private_reverse;
    let yes = |n: &str| is_private_reverse(&Name::parse(n).unwrap());
    for n in [
        "1.0.0.10.in-addr.arpa.",
        "10.in-addr.arpa.",
        "5.20.172.in-addr.arpa.",
        "1.1.168.192.in-addr.arpa.",
        "9.254.169.in-addr.arpa.",
        "1.70.100.in-addr.arpa.",
        "1.0.0.127.in-addr.arpa.",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa.",
    ] {
        assert!(yes(n), "{n}");
    }
    for n in [
        "8.8.8.8.in-addr.arpa.",
        "5.32.172.in-addr.arpa.",
        "1.1.128.100.in-addr.arpa.",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.",
        "www.example.",
        "in-addr.arpa.",
    ] {
        assert!(!yes(n), "{n}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn group_upstreams_for_some_domains() {
    use netronym_server::recursion::parse_upstreams;
    let net = Net::start().await;
    let p = net.pipeline(net.settings(), &[]);
    let fwd = format!("127.0.0.5:{}", net.port);
    let (filters, _dir) = filter_service(&format!(
        r#"hosts_files = []
           [[group]]
           name = "lan"
           networks = ["198.51.100.0/24"]
           upstreams = ["[/other/]{fwd}"]"#
    ));
    p.set_filters(filters);
    let r = ask_from(&p, &query("www.other.", Rtype::A), "198.51.100.7").await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert!(
        net.seen_by("127.0.0.5")
            .contains(&("www.other.".to_string(), true)),
        "forwarded (RD set) for the group's domain"
    );
    assert!(net.seen_by("127.0.0.2").is_empty());
    // Other names: the server's own (iterative) resolution.
    let r = ask_from(&p, &query("www.test.", Rtype::A), "198.51.100.7").await;
    assert_eq!(a_records(&r), ["192.0.2.1"]);
    assert!(!net.seen_by("127.0.0.2").is_empty(), "from the root");

    let (defaults, domains) = parse_upstreams(&[
        "1.1.1.1".into(),
        "[/a.example/b.example/]9.9.9.9 8.8.8.8".into(),
        "[/x.a.example/]".into(),
    ])
    .unwrap();
    assert_eq!(defaults.len(), 1);
    assert_eq!(domains.len(), 3);
    assert_eq!(
        domains[0].0.to_string(),
        "x.a.example.",
        "most specific first"
    );
    assert!(domains[0].1.is_empty());
    assert_eq!(domains[1].1.len(), 2);
    assert!(parse_upstreams(&["[/a.example/9.9.9.9".into()]).is_err());
    assert!(parse_upstreams(&["[/a b/]9.9.9.9".into()]).is_err());
}

/// Two forwarders that serve the same data (127.0.0.5 and 127.0.0.6), the first always asked
/// first.
fn twin_settings(net: &Net, check: Option<UpstreamCheckSettings>) -> RecursionSettings {
    RecursionSettings {
        forwarders: vec![net.up("127.0.0.5"), net.up("127.0.0.6")],
        forwarder_strategy: Strategy::Sequential,
        upstream_check: check,
        ..net.settings()
    }
}

fn check_settings(reference: Option<NameServerAddress>) -> UpstreamCheckSettings {
    UpstreamCheckSettings {
        sample_every: 1,
        reference,
        query_log: netronym_stats::QueryLogConfig::default(),
    }
}

/// The counts of `result` on the upstream that has any, once they show (the check runs in a
/// task after the answer).
async fn checked(p: &Pipeline, result: CheckResult) -> Option<u64> {
    for _ in 0..60 {
        let found = p
            .upstream_health()
            .into_iter()
            .map(|h| h.quality.checks[result as usize])
            .find(|n| *n > 0);
        if found.is_some() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_checks_are_off_by_default() {
    let net = Net::start().await;
    let p = net.pipeline(twin_settings(&net, None), &[]);
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(net.seen_by("127.0.0.6").is_empty(), "no second opinion");
    assert!(p.upstream_checks().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_answer_is_asked_again_of_another_forwarder() {
    let net = Net::start().await;
    let p = net.pipeline(twin_settings(&net, Some(check_settings(None))), &[]);
    let r = ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert_eq!(checked(&p, CheckResult::Same).await, Some(1));
    assert_eq!(net.seen_by("127.0.0.6"), [("www.other.".to_string(), true)]);
    let view = p.upstream_checks().unwrap();
    assert!(
        view.recent.is_empty(),
        "agreement is not kept as an example"
    );
    // The check did not touch the forwarders' health: one request, on the one that answered.
    let requests: Vec<u64> = p
        .upstream_health()
        .iter()
        .map(|h| h.total_requests)
        .collect();
    assert_eq!(requests.iter().sum::<u64>(), 1, "{requests:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reference_that_resolves_less_is_recorded_as_a_disagreement() {
    let net = Net::start().await;
    // The root server only refers: no address where the forwarder gave one.
    let p = net.pipeline(
        RecursionSettings {
            forwarders: vec![net.up("127.0.0.5")],
            upstream_check: Some(check_settings(Some(net.ns("127.0.0.2")))),
            ..net.settings()
        },
        &[],
    );
    ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(checked(&p, CheckResult::ReferenceFiltered).await, Some(1));
    let view = p.upstream_checks().unwrap();
    assert_eq!(view.recent.len(), 1);
    let d = &view.recent[0];
    assert_eq!((d.name.as_str(), d.qtype.as_str()), ("www.other", "A"));
    assert_eq!(d.answer, "NOERROR 192.0.2.2");
    assert_eq!(d.reference_answer, "NOERROR (no data)");
}

#[tokio::test(flavor = "multi_thread")]
async fn names_on_the_ignored_list_are_not_checked() {
    let net = Net::start().await;
    let mut check = check_settings(None);
    check.query_log.ignored = vec!["other".into()];
    let p = net.pipeline(twin_settings(&net, Some(check)), &[]);
    ask(&p, &query("www.other.", Rtype::A), Protocol::Udp).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(net.seen_by("127.0.0.6").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_cut_short_at_a_cname_is_not_checked() {
    let net = Net::start().await;
    let p = net.pipeline(twin_settings(&net, Some(check_settings(None))), &[]);
    // The forwarder gave the CNAME and its target is resolved apart from it, so that answer is
    // not the whole one and a second opinion on it would blame the forwarder wrongly. The target
    // itself is a whole answer and is checked.
    let r = ask(&p, &query("cname.other.", Rtype::A), Protocol::Udp).await;
    assert_eq!(a_records(&r), ["192.0.2.2"]);
    assert_eq!(checked(&p, CheckResult::Same).await, Some(1));
    assert_eq!(net.seen_by("127.0.0.6"), [("www.other.".to_string(), true)]);
    let view = p.upstream_checks().unwrap();
    assert_eq!(view.skipped, 1);
    assert!(view.recent.is_empty());
    let counts: Vec<u64> = p
        .upstream_health()
        .iter()
        .flat_map(|h| h.quality.checks)
        .collect();
    assert_eq!(counts.iter().sum::<u64>(), 1, "{counts:?}");
}
