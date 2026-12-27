//! Iterative resolution against authoritative servers on 127.0.0.x, all on one port.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_client::{NameServerAddress, Protocol};
use netronym_proto::{Message, Name, Question, Rcode, Rdata, Rtype};
use netronym_resolver::{
    CacheSettings, DnsCache, QueryOptions, RecursiveResolver, RecursiveSettings, ResolveErrorKind,
    ResolverCache, ResolverContext,
};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};
use tokio::net::UdpSocket;

const ROOT: &str = "
. 86400 IN SOA ns.root. h.root. 1 3600 600 86400 60
. 86400 IN NS ns.root.
ns.root. 86400 IN A 127.0.0.2
test. 86400 IN NS ns1.test.
test. 86400 IN NS ns2.test.
ns1.test. 86400 IN A 127.0.0.3
ns2.test. 86400 IN A 127.0.0.4
other. 86400 IN NS ns.other.
ns.other. 86400 IN A 127.0.0.5
dead. 86400 IN NS ns.dead.
ns.dead. 86400 IN A 127.0.0.9
loop1. 86400 IN NS ns.loop2.
loop2. 86400 IN NS ns.loop1.
";

const TEST: &str = "
test. 3600 IN SOA ns1.test. h.test. 1 3600 600 86400 60
test. 3600 IN NS ns1.test.
test. 3600 IN NS ns2.test.
ns1.test. 3600 IN A 127.0.0.3
ns2.test. 3600 IN A 127.0.0.4
www.test. 3600 IN A 192.0.2.1
deep.a.b.test. 3600 IN A 192.0.2.4
alias.test. 3600 IN CNAME www.other.
sub.test. 3600 IN NS ns.other.
";

const OTHER: &str = "
other. 3600 IN SOA ns.other. h.other. 1 3600 600 86400 60
other. 3600 IN NS ns.other.
ns.other. 3600 IN A 127.0.0.5
www.other. 3600 IN A 192.0.2.2
";

const SUB: &str = "
sub.test. 3600 IN SOA ns.other. h.other. 1 3600 600 86400 60
sub.test. 3600 IN NS ns.other.
host.sub.test. 3600 IN A 192.0.2.3
";

type Log = Arc<Mutex<Vec<(String, Question)>>>;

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

async fn serve(sock: UdpSocket, zones: Arc<AuthZones>, log: Log) {
    let ip = sock.local_addr().unwrap().ip().to_string();
    let mut buf = vec![0u8; 4096];
    loop {
        let Ok((len, peer)) = sock.recv_from(&mut buf).await else {
            return;
        };
        let Ok(req) = Message::from_wire(&buf[..len]) else {
            continue;
        };
        if let Some(q) = req.question() {
            log.lock().unwrap().push((ip.clone(), q.clone()));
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
}

impl Net {
    /// Starts the root (127.0.0.2), test. (.3 and, unless `ns2_dead`, .4) and other./sub.test.
    /// (.5) servers. Nothing listens on 127.0.0.9.
    async fn start(ns2_dead: bool) -> Net {
        let log: Log = Arc::default();
        let mut ips = vec!["127.0.0.2", "127.0.0.3", "127.0.0.5"];
        if !ns2_dead {
            ips.push("127.0.0.4");
        }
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
            for (sock, ip) in socks.into_iter().zip(&ips) {
                let z = match *ip {
                    "127.0.0.2" => zones(&[(".", ROOT)]),
                    "127.0.0.5" => zones(&[("other.", OTHER), ("sub.test.", SUB)]),
                    _ => zones(&[("test.", TEST)]),
                };
                tokio::spawn(serve(sock, Arc::new(z), log.clone()));
            }
            return Net { port, log };
        }
    }

    fn settings(&self) -> RecursiveSettings {
        RecursiveSettings {
            root_servers: vec![
                NameServerAddress::parse_with_protocol(
                    &format!("127.0.0.2:{}", self.port),
                    Protocol::Udp,
                )
                .unwrap(),
            ],
            name_server_port: self.port,
            allow_loopback_glue: true,
            timeout: Duration::from_millis(300),
            retries: 1,
            async_ns_resolution: false,
            ..RecursiveSettings::default()
        }
    }

    fn queries(&self) -> Vec<(String, String, Rtype)> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|(ip, q)| (ip.clone(), q.name.to_string().to_lowercase(), q.qtype))
            .collect()
    }

    fn clear(&self) {
        self.log.lock().unwrap().clear();
    }
}

fn cache() -> Arc<DnsCache> {
    Arc::new(DnsCache::new(
        CacheSettings {
            allow_loopback_glue: true,
            ..CacheSettings::default()
        },
        1232,
    ))
}

fn q(name: &str, t: Rtype) -> Question {
    Question::new(Name::parse(name).unwrap(), t)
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

async fn resolve(
    r: &RecursiveResolver,
    c: &Arc<DnsCache>,
    question: &Question,
) -> Result<netronym_resolver::Resolution, netronym_resolver::ResolveError> {
    let cache: Arc<dyn ResolverCache> = c.clone();
    tokio::time::timeout(
        Duration::from_secs(20),
        r.resolve(
            question,
            cache,
            None,
            false,
            Arc::new(ResolverContext::default()),
        ),
    )
    .await
    .expect("resolution must finish")
}

#[tokio::test(flavor = "multi_thread")]
async fn resolves_with_qname_minimisation() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    let res = resolve(&r, &c, &q("deep.a.b.test.", Rtype::A))
        .await
        .unwrap();
    assert_eq!(res.message.rcode, Rcode::NOERROR);
    assert_eq!(a_records(&res.message), ["192.0.2.4"]);

    let seen = net.queries();
    // The root only ever sees "test." (after priming), never the full name.
    assert!(
        seen.iter()
            .filter(|(ip, ..)| ip == "127.0.0.2")
            .all(|(_, n, _)| n == "." || n == "test."),
        "{seen:?}"
    );
    // Concurrency 2 asks both test. servers each time, so their queries interleave: compare the
    // order in which each name is first asked.
    let mut auth: Vec<(&str, Rtype)> = Vec::new();
    for (_, n, t) in seen.iter().filter(|(ip, ..)| ip != "127.0.0.2") {
        if !auth.contains(&(n.as_str(), *t)) {
            auth.push((n.as_str(), *t));
        }
    }
    assert_eq!(
        auth,
        [
            ("b.test.", Rtype::A),
            ("a.b.test.", Rtype::A),
            ("deep.a.b.test.", Rtype::A)
        ],
        "{seen:?}"
    );

    let cached = c
        .query(
            &Message::query(1, q("deep.a.b.test.", Rtype::A)),
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(a_records(&cached), ["192.0.2.4"]);
    // A sibling name goes straight to the test. servers.
    net.clear();
    resolve(&r, &c, &q("www.test.", Rtype::A)).await.unwrap();
    assert!(
        net.queries()
            .iter()
            .all(|(ip, ..)| ip == "127.0.0.3" || ip == "127.0.0.4"),
        "{:?}",
        net.queries()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn resolves_without_minimisation() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(RecursiveSettings {
        qname_minimization: false,
        ..net.settings()
    });
    let c = cache();
    let res = resolve(&r, &c, &q("deep.a.b.test.", Rtype::A))
        .await
        .unwrap();
    assert_eq!(a_records(&res.message), ["192.0.2.4"]);
    assert!(
        net.queries()
            .iter()
            .filter(|(ip, ..)| ip == "127.0.0.2")
            .any(|(_, n, _)| n == "deep.a.b.test.")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn nxdomain_is_cached() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    let res = resolve(&r, &c, &q("missing.test.", Rtype::A))
        .await
        .unwrap();
    assert_eq!(res.message.rcode, Rcode::NXDOMAIN);
    let cached = c
        .query(
            &Message::query(1, q("missing.test.", Rtype::A)),
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(cached.rcode, Rcode::NXDOMAIN);
    assert_eq!(cached.authority[0].rtype, Rtype::SOA);
}

#[tokio::test(flavor = "multi_thread")]
async fn glueless_delegation_resolves_name_server() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    let res = resolve(&r, &c, &q("host.sub.test.", Rtype::A))
        .await
        .unwrap();
    assert_eq!(a_records(&res.message), ["192.0.2.3"]);
    assert!(
        net.queries()
            .iter()
            .any(|(ip, n, t)| ip == "127.0.0.5" && n == "ns.other." && *t == Rtype::A),
        "{:?}",
        net.queries()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cname_across_zones() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    let res = r
        .resolve_query(&q("alias.test.", Rtype::A), c.clone())
        .await
        .unwrap();
    assert_eq!(res.message.answers[0].rtype, Rtype::CNAME);
    assert_eq!(a_records(&res.message), ["192.0.2.2"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn fails_over_to_live_name_server() {
    let net = Net::start(true).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    for _ in 0..3 {
        let res = resolve(&r, &c, &q("www.test.", Rtype::A)).await.unwrap();
        assert_eq!(a_records(&res.message), ["192.0.2.1"]);
        c.flush();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_zone_fails_and_is_cached() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    let err = resolve(&r, &c, &q("www.dead.", Rtype::A))
        .await
        .unwrap_err();
    assert_eq!(err.kind, ResolveErrorKind::NoResponse, "{err:?}");
    let cached = c
        .query(
            &Message::query(1, q("www.dead.", Rtype::A)),
            None,
            QueryOptions::default(),
        )
        .unwrap();
    assert_eq!(cached.rcode, Rcode::SERVFAIL);
}

#[tokio::test(flavor = "multi_thread")]
async fn name_server_loop_terminates() {
    let net = Net::start(false).await;
    let r = RecursiveResolver::new(net.settings());
    let c = cache();
    match resolve(&r, &c, &q("www.loop1.", Rtype::A)).await {
        Err(_) => {}
        Ok(res) => assert_eq!(res.message.rcode, Rcode::SERVFAIL),
    }
    assert!(net.queries().len() < 100, "{}", net.queries().len());
}
