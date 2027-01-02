//! End-to-end client tests against local servers for every transport, the fallbacks, failover and
//! both proxy types. A live test against public resolvers is `#[ignore]`d.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use netronym_client::client::{EDE_BLOCKED_BY_UPSTREAM, EDE_NO_REACHABLE_AUTHORITY};
use netronym_client::proxy::{BypassItem, ProxyKind};
use netronym_client::{
    ClientError, ClientSettings, ConnectionPool, DnsClient, Endpoint, NameServerAddress, Protocol,
    Proxy, TlsSettings,
};
use netronym_proto::edns::{ClientSubnet, EdnsOption};
use netronym_proto::{Message, Name, Question, Rcode, Rdata, Rtype};
use support::*;

fn q(name: &str) -> Question {
    Question::new(Name::parse(name).unwrap(), Rtype::A)
}

fn settings(tls: Option<&Cert>) -> ClientSettings {
    ClientSettings {
        timeout: Duration::from_millis(500),
        retries: 2,
        tls: match tls {
            Some(c) => Arc::new(TlsSettings::from_certificates([c.cert.clone()]).unwrap()),
            None => TlsSettings::system(),
        },
        pool: Arc::new(ConnectionPool::default()),
        ..ClientSettings::default()
    }
}

fn ns(s: &str) -> NameServerAddress {
    NameServerAddress::parse(s).unwrap()
}

fn client(servers: &[&str], s: ClientSettings) -> DnsClient {
    DnsClient::new(servers.iter().map(|a| ns(a)).collect(), s)
}

fn assert_answered(m: &Message) {
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(
        matches!(m.answers.first().map(|r| &r.rdata), Some(Rdata::A(a)) if a.to_string() == "192.0.2.1"),
        "{m:?}"
    );
}

#[tokio::test]
async fn udp_and_tcp() {
    let (addr, useen, tseen) = udp_tcp_server(answering(), answering()).await;
    let c = client(&[&format!("udp://{addr}")], settings(None));
    let r = c.resolve(q("www.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(r.server.unwrap().protocol(), Protocol::Udp);
    let sent = useen.last().unwrap();
    assert!(sent.header.rd);
    assert_eq!(sent.edns.as_ref().unwrap().udp_payload_size, 1232);
    assert_eq!(
        r.message.header.id, 0,
        "response carries the caller's ID, not the random one"
    );

    let c = client(&[&format!("tcp://{addr}")], settings(None));
    assert_answered(&c.resolve(q("www.example.")).await.unwrap().message);
    assert_eq!(tseen.count(), 1);
}

#[tokio::test]
async fn exchanges_are_observed_by_role() {
    use netronym_client::observe::{Role, set_exchange_observer};
    let (addr, _, _) = udp_tcp_server(answering(), answering()).await;
    // The observer is global: only this test's names count.
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = seen.clone();
    set_exchange_observer(Some(Arc::new(move |e| {
        let name = e.query.questions[0].name.to_string();
        if name.starts_with("observed-") {
            sink.lock()
                .unwrap()
                .push((e.role, name, e.server, e.protocol));
        }
    })));
    let with_role = |role| ClientSettings {
        role,
        ..settings(None)
    };
    let c = client(
        &[&format!("udp://{addr}")],
        with_role(Some(Role::Forwarder)),
    );
    c.resolve(q("observed-a.example.")).await.unwrap();
    let c = client(&[&format!("udp://{addr}")], with_role(None));
    c.resolve(q("observed-b.example.")).await.unwrap();
    set_exchange_observer(None);
    let seen = seen.lock().unwrap();
    assert_eq!(
        *seen,
        [(
            Role::Forwarder,
            "observed-a.example.".to_string(),
            Some(addr),
            Protocol::Udp
        )]
    );
}

#[tokio::test]
async fn tls_https_quic() {
    let cert = cert();
    let (dot, dot_seen) = tls_server(&cert, answering()).await;
    let (doh, doh_seen) = doh_server(&cert, b"h2", answering()).await;
    let (doh1, _) = doh_server(&cert, b"http/1.1", answering()).await;
    let (doq, doq_seen) = doq_server(&cert, answering()).await;

    let c = client(
        &[&format!("tls://localhost:{} (127.0.0.1)", dot.port())],
        settings(Some(&cert)),
    );
    assert_answered(&c.resolve(q("a.example.")).await.unwrap().message);
    assert_eq!(dot_seen.count(), 1);

    // Certificate checks use the host name; a name not in the certificate fails.
    let c = client(
        &[&format!("tls://wrong.example:{} (127.0.0.1)", dot.port())],
        settings(Some(&cert)),
    );
    assert!(matches!(
        c.resolve(q("a.example.")).await,
        Err(ClientError::Tls(_))
    ));

    for url in [
        format!("https://localhost:{}/dns-query (127.0.0.1)", doh.port()),
        format!("https://localhost:{}/dns-query (127.0.0.1)", doh1.port()),
        format!("h3://localhost:{}/dns-query (127.0.0.1)", doh.port()),
    ] {
        let c = client(&[&url], settings(Some(&cert)));
        let r = c.resolve(q("b.example.")).await.unwrap();
        assert_answered(&r.message);
    }
    assert_eq!(
        doh_seen.last().unwrap().header.id,
        0,
        "DoH uses ID 0 (RFC 8484)"
    );

    let c = client(
        &[&format!("quic://localhost:{} (127.0.0.1)", doq.port())],
        settings(Some(&cert)),
    );
    let r = c.resolve(q("c.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(
        doq_seen.last().unwrap().header.id,
        0,
        "DoQ uses ID 0 (RFC 9250)"
    );
    // The pooled QUIC connection is reused.
    c.resolve(q("d.example.")).await.unwrap();
    assert_eq!(doq_seen.conns(), 1);
}

#[tokio::test]
async fn truncation_falls_back_to_tcp() {
    let tc = handler(|m| {
        let mut r = Message::response_to(&m);
        r.header.tc = true;
        Some(r)
    });
    let (addr, useen, tseen) = udp_tcp_server(tc, answering()).await;
    let c = client(&[&addr.to_string()], settings(None));
    let r = c.resolve(q("big.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(r.server.unwrap().protocol(), Protocol::Tcp);
    assert_eq!((useen.count(), tseen.count()), (1, 1));
}

#[tokio::test]
async fn qname_case_randomization() {
    let (addr, useen, _) = udp_tcp_server(answering(), answering()).await;
    let mut s = settings(None);
    s.randomize_name = true;
    let c = client(&[&addr.to_string()], s.clone());
    for _ in 0..8 {
        assert_answered(&c.resolve(q("www.example.com.")).await.unwrap().message);
    }
    let names: Vec<Vec<u8>> = useen
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|m| qname(m).as_wire().to_vec())
        .collect();
    assert!(
        names.iter().any(|n| n != names[0].as_slice()),
        "case varies between queries"
    );

    // A server that does not preserve case fails validation; the client retries over TCP with
    // the name lowercased.
    let lowercasing = handler(|mut m| {
        m.questions[0].name = m.questions[0].name.to_lowercase();
        Some(answer(&m))
    });
    let (addr, _, tseen) = udp_tcp_server(lowercasing, answering()).await;
    let c = client(&[&addr.to_string()], s);
    let r = c.resolve(q("www.example.com.")).await.unwrap();
    assert_eq!(r.server.unwrap().protocol(), Protocol::Tcp);
    assert_eq!(
        qname(&tseen.last().unwrap()).as_wire(),
        Name::parse("www.example.com.").unwrap().as_wire()
    );
}

#[tokio::test]
async fn spoofed_id_falls_back_to_tcp() {
    let wrong_id = handler(|m| {
        let mut r = answer(&m);
        r.header.id = m.header.id.wrapping_add(1);
        Some(r)
    });
    let (addr, _, tseen) = udp_tcp_server(wrong_id, answering()).await;
    let c = client(&[&addr.to_string()], settings(None));
    let r = c.resolve(q("x.example.")).await.unwrap();
    assert_eq!(r.server.unwrap().protocol(), Protocol::Tcp);
    assert_eq!(tseen.count(), 1);
}

#[tokio::test]
async fn edns_fallbacks() {
    // FORMERR to EDNS queries.
    let no_edns = handler(|m| {
        if m.edns.is_some() {
            let mut r = Message::response_to(&m);
            r.rcode = Rcode::FORMERR;
            Some(r)
        } else {
            Some(answer(&m))
        }
    });
    let (addr, useen) = udp_server("127.0.0.1:0", no_edns).await;
    let c = client(&[&addr.to_string()], settings(None));
    assert_answered(&c.resolve(q("old.example.")).await.unwrap().message);
    assert_eq!(useen.count(), 2);
    assert!(useen.last().unwrap().edns.is_none());

    // EDNS queries silently dropped: after the timeout, retried without EDNS.
    let drop_edns = handler(|m| {
        if m.edns.is_some() {
            None
        } else {
            Some(answer(&m))
        }
    });
    let (addr, _) = udp_server("127.0.0.1:0", drop_edns).await;
    let mut s = settings(None);
    s.timeout = Duration::from_millis(150);
    s.retries = 1;
    let c = client(&[&addr.to_string()], s.clone());
    assert_answered(&c.resolve(q("old.example.")).await.unwrap().message);

    // With DNSSEC validation on, EDNS is never dropped.
    s.dnssec_validation = true;
    let (addr, _) = udp_server(
        "127.0.0.1:0",
        handler(|m| {
            if m.edns.is_some() {
                None
            } else {
                Some(answer(&m))
            }
        }),
    )
    .await;
    let c = client(&[&addr.to_string()], s);
    assert!(matches!(
        c.resolve(q("old.example.")).await,
        Err(ClientError::NoResponse(_))
    ));

    // REFUSED to a query with ECS: retried without ECS.
    let no_ecs = handler(|m| {
        let has_ecs = m.edns.as_ref().is_some_and(|e| {
            e.options
                .iter()
                .any(|o| matches!(o, EdnsOption::ClientSubnet(_)))
        });
        if has_ecs {
            let mut r = Message::response_to(&m);
            r.rcode = Rcode::REFUSED;
            Some(r)
        } else {
            Some(answer(&m))
        }
    });
    let (addr, useen) = udp_server("127.0.0.1:0", no_ecs).await;
    let mut s = settings(None);
    s.client_subnet = Some(ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0));
    let c = client(&[&addr.to_string()], s);
    assert_answered(&c.resolve(q("ecs.example.")).await.unwrap().message);
    assert_eq!(useen.count(), 2);
}

#[tokio::test]
async fn failover_and_rcode_handling() {
    // A server that never answers, then a working one (sequential).
    let (dead, _) = udp_server("127.0.0.1:0", handler(|_| None)).await;
    let (good, _) = udp_server("127.0.0.1:0", answering()).await;
    let mut s = settings(None);
    s.timeout = Duration::from_millis(100);
    s.retries = 1;
    s.concurrency = 1;
    let c = DnsClient::new(
        vec![ns(&dead.to_string()), ns(&good.to_string())],
        s.clone(),
    );
    let r = c
        .internal_resolve(&c.build_query(q("f.example.")), true)
        .await
        .unwrap();
    assert_answered(&r.message);
    assert_eq!(r.server.unwrap().to_string(), good.to_string());
    assert_eq!(c.servers()[0].metadata().answered_queries(), 0);
    assert!(c.servers()[0].metadata().total_queries() >= 1);

    // SERVFAIL from one server and an answer from the other: the answer wins.
    let (sf, _) = udp_server("127.0.0.1:0", rcode(Rcode::SERVFAIL)).await;
    let (good, _) = udp_server("127.0.0.1:0", answering()).await;
    s.concurrency = 2;
    let c = client(&[&sf.to_string(), &good.to_string()], s.clone());
    assert_answered(&c.resolve(q("f.example.")).await.unwrap().message);

    // Only failures: the last failure response, annotated with EDE 22.
    let (sf2, _) = udp_server("127.0.0.1:0", rcode(Rcode::REFUSED)).await;
    let c = client(&[&sf.to_string(), &sf2.to_string()], s.clone());
    let r = c.resolve(q("f.example.")).await.unwrap();
    assert!(matches!(r.message.rcode, Rcode::SERVFAIL | Rcode::REFUSED));
    assert!(
        r.extended_errors
            .iter()
            .any(|e| e.info_code == EDE_NO_REACHABLE_AUTHORITY)
    );

    // NXDOMAIN without RA from a recursive upstream: flagged as blocked upstream.
    let blocking = handler(|m| {
        let mut r = Message::response_to(&m);
        r.rcode = Rcode::NXDOMAIN;
        Some(r)
    });
    let (b, _) = udp_server("127.0.0.1:0", blocking).await;
    let r = client(&[&b.to_string()], s.clone())
        .resolve(q("ads.example."))
        .await
        .unwrap();
    assert_eq!(r.message.rcode, Rcode::NXDOMAIN);
    assert!(
        r.extended_errors
            .iter()
            .any(|e| e.info_code == EDE_BLOCKED_BY_UPSTREAM)
    );

    // Nothing answers at all.
    let c = client(&[&dead.to_string()], s);
    assert!(matches!(
        c.resolve(q("f.example.")).await,
        Err(ClientError::NoResponse(_))
    ));
}

#[tokio::test]
async fn tcp_pooling_pipelining_and_reconnect() {
    let (addr, seen) = tcp_server("127.0.0.1:0", answering()).await;
    let c = client(&[&format!("tcp://{addr}")], settings(None));
    let mut tasks = Vec::new();
    for i in 0..20 {
        let c = c.clone();
        tasks.push(tokio::spawn(async move {
            c.resolve(q(&format!("h{i}.example."))).await
        }));
    }
    for t in tasks {
        assert_answered(&t.await.unwrap().unwrap().message);
    }
    assert_eq!(seen.conns(), 1, "one pooled, pipelined connection");

    // The server closes after every response: the client reconnects transparently.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = tcp_server_on(l, answering(), true).await;
    let c = client(&[&format!("tcp://{addr}")], settings(None));
    for i in 0..3 {
        assert_answered(
            &c.resolve(q(&format!("r{i}.example.")))
                .await
                .unwrap()
                .message,
        );
    }
    assert!(seen.conns() >= 3);
}

#[tokio::test]
async fn name_server_by_name() {
    let (addr, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = client(&[&format!("localhost:{}", addr.port())], settings(None));
    let r = c.resolve(q("n.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(c.servers()[0].ip_endpoint(), Some(addr));
}

fn proxy(kind: ProxyKind, addr: std::net::SocketAddr, creds: Option<(&str, &str)>) -> Arc<Proxy> {
    let creds = creds.map(|(u, p)| (u.to_string(), p.to_string()));
    // Loopback is bypassed by default; the test servers are on loopback.
    Arc::new(Proxy::new(kind, Endpoint::Ip(addr), creds).with_bypass_list(Vec::new()))
}

#[tokio::test]
async fn socks5_proxy_carries_udp_tcp_and_quic() {
    let (paddr, pseen) = socks5_proxy(Some(("user", "secret")), true).await;
    let (addr, useen, tseen) = udp_tcp_server(answering(), answering()).await;
    let mut s = settings(None);
    s.proxy = Some(proxy(ProxyKind::Socks5, paddr, Some(("user", "secret"))));

    let c = client(&[&addr.to_string()], s.clone());
    let r = c.resolve(q("p.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(
        r.server.unwrap().protocol(),
        Protocol::Udp,
        "UDP ASSOCIATE available"
    );
    assert_eq!(useen.count(), 1);

    let c = client(&[&format!("tcp://{addr}")], s.clone());
    assert_answered(&c.resolve(q("p.example.")).await.unwrap().message);
    assert_eq!(tseen.count(), 1);

    let cert = cert();
    let (doq, doq_seen) = doq_server(&cert, answering()).await;
    let mut qs = settings(Some(&cert));
    qs.proxy = s.proxy.clone();
    let c = client(
        &[&format!("quic://localhost:{} (127.0.0.1)", doq.port())],
        qs,
    );
    assert_answered(&c.resolve(q("pq.example.")).await.unwrap().message);
    assert_eq!(doq_seen.count(), 1);
    assert!(pseen.conns() >= 3);

    // Wrong password.
    let mut bad = settings(None);
    bad.proxy = Some(proxy(ProxyKind::Socks5, paddr, Some(("user", "nope"))));
    let c = client(&[&format!("tcp://{addr}")], bad);
    assert!(matches!(
        c.resolve(q("p.example.")).await,
        Err(ClientError::Proxy(_))
    ));
}

#[tokio::test]
async fn proxies_without_udp_upgrade_to_tcp() {
    let (addr, useen, tseen) = udp_tcp_server(answering(), answering()).await;
    for kind in [ProxyKind::Http, ProxyKind::Socks5] {
        let (paddr, pseen) = match kind {
            ProxyKind::Http => http_proxy().await,
            ProxyKind::Socks5 => socks5_proxy(None, false).await,
        };
        let mut s = settings(None);
        s.proxy = Some(proxy(kind, paddr, None));
        let r = client(&[&addr.to_string()], s)
            .resolve(q("h.example."))
            .await
            .unwrap();
        assert_answered(&r.message);
        assert_eq!(r.server.unwrap().protocol(), Protocol::Tcp, "{kind:?}");
        assert!(pseen.conns() >= 1);
    }
    assert_eq!(useen.count(), 0);
    assert_eq!(tseen.count(), 2);

    // Bypassed destinations skip the proxy entirely.
    let (paddr, pseen) = http_proxy().await;
    let mut s = settings(None);
    s.proxy = Some(Arc::new(
        Proxy::new(ProxyKind::Http, Endpoint::Ip(paddr), None)
            .with_bypass_list(vec![BypassItem::parse("127.0.0.0/8").unwrap()]),
    ));
    let r = client(&[&addr.to_string()], s)
        .resolve(q("b.example."))
        .await
        .unwrap();
    assert_eq!(r.server.unwrap().protocol(), Protocol::Udp);
    assert_eq!(pseen.conns(), 0);
}

#[tokio::test]
async fn doh_through_http_proxy() {
    let cert = cert();
    let (doh, seen) = doh_server(&cert, b"h2", answering()).await;
    let (paddr, pseen) = http_proxy().await;
    let mut s = settings(Some(&cert));
    s.proxy = Some(proxy(ProxyKind::Http, paddr, None));
    let c = client(
        &[&format!(
            "https://localhost:{}/dns-query (127.0.0.1)",
            doh.port()
        )],
        s,
    );
    assert_answered(&c.resolve(q("dp.example.")).await.unwrap().message);
    assert_eq!((seen.count(), pseen.conns()), (1, 1));
}

#[tokio::test]
async fn doh_status_is_logged_once_a_minute_and_only_when_asked() {
    let cert = cert();
    let (on, _) = doh_server(&cert, b"h2", answering()).await;
    let (off, _) = doh_server(&cert, b"h2", answering()).await;
    // Only `/dns-query` answers; any other path gets a 400.
    let bad = |port: u16| format!("https://localhost:{port}/other (127.0.0.1)");
    let mut s = settings(Some(&cert));
    s.retries = 1;
    s.log_http_status = true;
    let logging = client(&[&bad(on.port())], s.clone());
    s.log_http_status = false;
    let quiet = client(&[&bad(off.port())], s);
    for _ in 0..2 {
        assert!(matches!(
            logging.resolve(q("a.example.")).await,
            Err(ClientError::HttpStatus { status: 400, .. })
        ));
        assert!(quiet.resolve(q("a.example.")).await.is_err());
    }
    assert_eq!(
        netronym_client::statuslog::lines_written(&format!("localhost:{}", on.port())),
        1
    );
    assert_eq!(
        netronym_client::statuslog::lines_written(&format!("localhost:{}", off.port())),
        0
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_workers_return_first_answer() {
    let slow_hits = Arc::new(AtomicUsize::new(0));
    let hits = slow_hits.clone();
    let (slow, _) = udp_server(
        "127.0.0.1:0",
        handler(move |m| {
            hits.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(300));
            Some(answer(&m))
        }),
    )
    .await;
    let (fast, _) = udp_server("127.0.0.1:0", answering()).await;
    let mut s = settings(None);
    s.timeout = Duration::from_secs(2);
    let c = client(&[&slow.to_string(), &fast.to_string()], s);
    let started = std::time::Instant::now();
    let r = c.resolve(q("race.example.")).await.unwrap();
    assert_eq!(r.server.unwrap().to_string(), fast.to_string());
    assert!(started.elapsed() < Duration::from_millis(280));
}

/// Live queries against public resolvers over every transport. Run with `--ignored`.
#[tokio::test]
#[ignore]
async fn live_public_resolvers() {
    let servers = [
        "1.1.1.1",
        "tcp://1.1.1.1",
        "tls://one.one.one.one (1.1.1.1)",
        "https://cloudflare-dns.com/dns-query (1.1.1.1)",
        "quic://dns.adguard-dns.com",
        "tls://dns.quad9.net",
        "https://dns.google/dns-query",
        "9.9.9.9",
    ];
    for server in servers {
        let s = ClientSettings {
            timeout: Duration::from_secs(3),
            ..ClientSettings::default()
        };
        let c = DnsClient::new(vec![ns(server)], s);
        let r = c
            .resolve(q("example.com."))
            .await
            .unwrap_or_else(|e| panic!("{server}: {e}"));
        assert_eq!(r.message.rcode, Rcode::NOERROR, "{server}");
        assert!(!r.message.answers.is_empty(), "{server}");
        println!(
            "{server}: {} answers in {:?}",
            r.message.answers.len(),
            r.rtt
        );
    }
}

fn cookie_of(m: &Message) -> Option<([u8; 8], Vec<u8>)> {
    m.edns.as_ref()?.options.iter().find_map(|o| match o {
        EdnsOption::Cookie { client, server } => Some((*client, server.clone())),
        _ => None,
    })
}

fn with_cookie(mut r: Message, client: [u8; 8], server: Vec<u8>) -> Message {
    let mut e = r.edns.take().unwrap_or_default();
    e.options
        .retain(|o| !matches!(o, EdnsOption::Cookie { .. }));
    e.options.push(EdnsOption::Cookie { client, server });
    r.edns = Some(e);
    r
}

/// RFC 7873: the server cookie is learned from BADCOOKIE and the query resent with it.
#[tokio::test]
async fn dns_cookies_badcookie_retry() {
    let h = handler(|m| {
        let (client, server) = cookie_of(&m)?;
        let mut r = answer(&m);
        if server != [5u8; 16] {
            r.answers.clear();
            r.rcode = Rcode::BADCOOKIE;
        }
        Some(with_cookie(r, client, vec![5; 16]))
    });
    let (addr, useen, tseen) = udp_tcp_server(h, answering()).await;
    let c = client(&[&format!("udp://{addr}")], settings(None));
    let r = c.resolve(q("www.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(useen.count(), 2, "BADCOOKIE, then the resent query");
    assert_eq!(tseen.count(), 0);
    // The learned cookie is sent from the start next time.
    let r = c.resolve(q("www.example.")).await.unwrap();
    assert_answered(&r.message);
    assert_eq!(useen.count(), 3);
}

/// RFC 7873 section 5.3: a UDP reply echoing someone else's client cookie is ignored (here the
/// client then falls back to TCP).
#[tokio::test]
async fn dns_cookies_mismatch_is_spoofed() {
    let h = handler(|m| {
        cookie_of(&m)?;
        Some(with_cookie(answer(&m), [0xee; 8], vec![5; 16]))
    });
    let (addr, _, tseen) = udp_tcp_server(h, answering()).await;
    let c = client(&[&addr.to_string()], settings(None));
    let r = c.resolve(q("x.example.")).await.unwrap();
    assert_eq!(r.server.unwrap().protocol(), Protocol::Tcp);
    assert_eq!(tseen.count(), 1);
}

#[tokio::test]
async fn queries_leave_from_the_source_address() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    fn reply(wire: &[u8]) -> Vec<u8> {
        let q = Message::from_wire(wire).unwrap();
        let mut r = q.clone();
        r.header.qr = true;
        r.to_wire().unwrap()
    }
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = tokio::net::TcpListener::bind(addr).await.unwrap();
    let (peers_tx, mut peers) = tokio::sync::mpsc::unbounded_channel();
    let tx = peers_tx.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = tx.send(peer.ip());
            let _ = udp.send_to(&reply(&buf[..n]), peer).await;
        }
    });
    tokio::spawn(async move {
        while let Ok((mut s, peer)) = tcp.accept().await {
            let _ = peers_tx.send(peer.ip());
            let len = s.read_u16().await.unwrap() as usize;
            let mut buf = vec![0u8; len];
            s.read_exact(&mut buf).await.unwrap();
            let r = reply(&buf);
            s.write_u16(r.len() as u16).await.unwrap();
            s.write_all(&r).await.unwrap();
        }
    });
    let source = netronym_client::SourceAddresses {
        ipv4: Some("127.0.0.2".parse().unwrap()),
        ipv6: None,
    };
    for proto in ["udp", "tcp"] {
        let c = client(
            &[&format!("{proto}://{addr}")],
            ClientSettings {
                source,
                ..settings(None)
            },
        );
        c.resolve(q("www.example.")).await.unwrap();
        assert_eq!(
            peers.recv().await.unwrap().to_string(),
            "127.0.0.2",
            "{proto}"
        );
    }
    // Unset: the OS picks the loopback address.
    let c = client(&[&format!("udp://{addr}")], settings(None));
    c.resolve(q("www.example.")).await.unwrap();
    assert_eq!(peers.recv().await.unwrap().to_string(), "127.0.0.1");
}
