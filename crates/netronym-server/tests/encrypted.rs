//! DNS-over-TLS and DNS-over-HTTPS listeners, queried with netronym-client and raw HTTP.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;

use netronym_client::{
    ClientSettings, DnsClient, NameServerAddress, Protocol as NsProtocol, TlsSettings,
};
use netronym_proto::{Message, Name, Question, Rdata, Rtype};
use netronym_server::{ListenerSettings, Pipeline, PipelineSettings, Running};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};
use rustls::pki_types::CertificateDer;

const ZONE: &str = "
example.org. 3600 IN SOA ns.example.org. h.example.org. 1 3600 600 86400 60
example.org. 3600 IN NS ns.example.org.
www.example.org. 300 IN A 192.0.2.1
";

struct Server {
    pipeline: Arc<Pipeline>,
    running: Running,
    ca: CertificateDer<'static>,
    _dir: tempfile::TempDir,
    certs: Arc<netronym_server::tls::Certificates>,
}

fn write_cert(dir: &std::path::Path, names: &[&str]) -> CertificateDer<'static> {
    let names: Vec<String> = names.iter().map(|s| s.to_string()).collect();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
    cert.cert.der().clone()
}

async fn server(filtering: Option<&str>, trusted_proxies: &[&str]) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let ca = write_cert(dir.path(), &["dns.example.net", "*.dns.example.net"]);
    let tls = netronym_server::tls::TlsConfig {
        certificate: dir.path().join("cert.pem"),
        private_key: dir.path().join("key.pem"),
        server_name: Some("dns.example.net".into()),
    };
    let certs = netronym_server::tls::Certificates::load(&tls, "unused").unwrap();
    let origin = Name::parse("example.org").unwrap();
    let mut zones = AuthZones::new();
    zones
        .load_primary(
            &origin,
            parse_str(
                ZONE,
                &ParseOptions {
                    origin: Some(origin.clone()),
                    default_ttl: 3600,
                },
            )
            .unwrap(),
        )
        .unwrap();
    let pipeline = Arc::new(Pipeline::new(
        zones,
        PipelineSettings {
            trusted_proxies: trusted_proxies.iter().map(|p| p.parse().unwrap()).collect(),
            ..PipelineSettings::default()
        },
    ));
    if let Some(toml_text) = filtering {
        let section: netronym_server::filterlists::FilteringSection =
            toml::from_str(toml_text).unwrap();
        let fs = netronym_server::filterlists::FilterService::new(
            dir.path(),
            section,
            Name::parse("dns.example.net").unwrap(),
        )
        .unwrap();
        pipeline.set_filters(Arc::new(fs));
    }
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let settings = ListenerSettings {
        dot: vec![any],
        doh: vec![any],
        doh_plain: vec![any],
        doq: vec![any],
        doh3: vec![any],
        certificates: Some(certs.clone()),
        ..ListenerSettings::default()
    };
    let running = netronym_server::start(pipeline.clone(), &[any], settings)
        .await
        .unwrap();
    Server {
        pipeline,
        running,
        ca,
        _dir: dir,
        certs,
    }
}

fn client(server: NameServerAddress, ca: &CertificateDer<'static>) -> DnsClient {
    let tls = Arc::new(TlsSettings::from_certificates([ca.clone()]).unwrap());
    DnsClient::new(
        vec![server],
        ClientSettings {
            tls,
            retries: 0,
            ..ClientSettings::default()
        },
    )
}

fn addresses(m: &Message) -> Vec<String> {
    m.answers
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::A(a) => Some(a.to_string()),
            _ => None,
        })
        .collect()
}

async fn resolve(c: &DnsClient, name: &str) -> Message {
    c.resolve(Question::new(Name::parse(name).unwrap(), Rtype::A))
        .await
        .unwrap()
        .message
}

#[tokio::test(flavor = "multi_thread")]
async fn dot_and_doh_answer() {
    let s = server(None, &[]).await;
    let dot = NameServerAddress::from_domain_and_addr(
        "dns.example.net",
        s.running.dot[0],
        NsProtocol::Tls,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(dot, &s.ca), "www.example.org.").await),
        ["192.0.2.1"]
    );
    let doh_url = format!(
        "https://dns.example.net:{}/dns-query ({})",
        s.running.doh[0].port(),
        s.running.doh[0].ip()
    );
    let doh = NameServerAddress::parse(&doh_url).unwrap();
    assert_eq!(
        addresses(&resolve(&client(doh, &s.ca), "www.example.org.").await),
        ["192.0.2.1"]
    );
}

/// A raw HTTP/1.1 exchange over TLS (or plain TCP with `ca` None).
async fn http(
    addr: SocketAddr,
    ca: Option<&CertificateDer<'static>>,
    request: String,
) -> (u16, String, Vec<u8>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = Vec::new();
    match ca {
        Some(ca) => {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(ca.clone()).unwrap();
            let config =
                rustls::ClientConfig::builder_with_provider(netronym_client::tls::provider())
                    .with_safe_default_protocol_versions()
                    .unwrap()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
            let name = rustls::pki_types::ServerName::try_from("dns.example.net").unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            tls.write_all(request.as_bytes()).await.unwrap();
            let _ = tls.read_to_end(&mut buf).await;
        }
        None => {
            let mut tcp = tcp;
            tcp.write_all(request.as_bytes()).await.unwrap();
            let _ = tcp.read_to_end(&mut buf).await;
        }
    }
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, head, buf[split + 4..].to_vec())
}

fn query_wire(name: &str) -> Vec<u8> {
    Message::query(0, Question::new(Name::parse(name).unwrap(), Rtype::A))
        .to_wire()
        .unwrap()
}

fn get(path: &str, extra: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\nHost: dns.example.net\r\nAccept: application/dns-message\r\nConnection: close\r\n{extra}\r\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn doh_requests() {
    let s = server(None, &[]).await;
    let addr = s.running.doh[0];
    let b64 = data_encoding::BASE64URL_NOPAD.encode(&query_wire("www.example.org."));
    let (status, head, body) =
        http(addr, Some(&s.ca), get(&format!("/dns-query?dns={b64}"), "")).await;
    assert_eq!(status, 200);
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/dns-message")
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("cache-control: max-age=300"),
        "{head}"
    );
    assert_eq!(
        addresses(&Message::from_wire(&body).unwrap()),
        ["192.0.2.1"]
    );

    let wire = query_wire("www.example.org.");
    let post = format!(
        "POST /dns-query HTTP/1.1\r\nHost: dns.example.net\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        wire.len()
    );
    let mut req = post.into_bytes();
    req.extend_from_slice(&wire);
    let (status, _, body) = http(
        addr,
        Some(&s.ca),
        String::from_utf8_lossy(&req).into_owned(),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        addresses(&Message::from_wire(&body).unwrap()),
        ["192.0.2.1"]
    );

    let bad_type = "POST /dns-query HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert_eq!(http(addr, Some(&s.ca), bad_type.into()).await.0, 415);
    assert_eq!(http(addr, Some(&s.ca), get("/dns-query", "")).await.0, 400);
    assert_eq!(http(addr, Some(&s.ca), get("/other", "")).await.0, 404);
    assert_eq!(
        http(addr, Some(&s.ca), get("/dns-query/bad.id?dns=AAAA", ""))
            .await
            .0,
        400
    );
    // Plain HTTP only answers trusted proxies.
    assert_eq!(
        http(
            s.running.doh_plain[0],
            None,
            get(&format!("/dns-query?dns={b64}"), "")
        )
        .await
        .0,
        403
    );
}

/// Hosted zones aren't filtered, so the test uses the rewrite table for a name no zone holds:
/// everyone gets 10.0.0.1, the kid 10.9.9.9.
const FILTER: &str = r#"
hosts_files = []
rewrites = [{ domain = "rw.lan", answer = "10.0.0.1" }]
[[client]]
name = "Kid"
ids = ["kid", "192.168.9.9"]
rewrites = [{ domain = "rw.lan", answer = "10.9.9.9" }]
"#;

#[tokio::test(flavor = "multi_thread")]
async fn client_ids_and_real_ip() {
    let s = server(Some(FILTER), &["127.0.0.1"]).await;
    // DoT: the ClientID is in the server name.
    let kid_dot = NameServerAddress::from_domain_and_addr(
        "kid.dns.example.net",
        s.running.dot[0],
        NsProtocol::Tls,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(kid_dot, &s.ca), "rw.lan.").await),
        ["10.9.9.9"]
    );
    let plain_dot = NameServerAddress::from_domain_and_addr(
        "dns.example.net",
        s.running.dot[0],
        NsProtocol::Tls,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(plain_dot, &s.ca), "rw.lan.").await),
        ["10.0.0.1"]
    );
    // DoH: in the path, or in the server name.
    let b64 = data_encoding::BASE64URL_NOPAD.encode(&query_wire("rw.lan."));
    let (_, _, body) = http(
        s.running.doh[0],
        Some(&s.ca),
        get(&format!("/dns-query/kid?dns={b64}"), ""),
    )
    .await;
    assert_eq!(addresses(&Message::from_wire(&body).unwrap()), ["10.9.9.9"]);
    let kid_doh = format!(
        "https://kid.dns.example.net:{}/dns-query ({})",
        s.running.doh[0].port(),
        s.running.doh[0].ip()
    );
    let kid_doh = NameServerAddress::parse(&kid_doh).unwrap();
    assert_eq!(
        addresses(&resolve(&client(kid_doh, &s.ca), "rw.lan.").await),
        ["10.9.9.9"]
    );
    // Plain HTTP from a trusted proxy, naming the client in X-Real-IP.
    let (status, _, body) = http(
        s.running.doh_plain[0],
        None,
        get(
            &format!("/dns-query?dns={b64}"),
            "X-Real-IP: 192.168.9.9\r\n",
        ),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(addresses(&Message::from_wire(&body).unwrap()), ["10.9.9.9"]);
    let (_, _, body) = http(
        s.running.doh_plain[0],
        None,
        get(
            &format!("/dns-query?dns={b64}"),
            "X-Real-IP: 192.168.9.10\r\n",
        ),
    )
    .await;
    assert_eq!(addresses(&Message::from_wire(&body).unwrap()), ["10.0.0.1"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn certificate_reload() {
    let s = server(None, &[]).await;
    let dir = s.certs.server_name().to_string();
    assert_eq!(dir, "dns.example.net");
    assert!(!s.certs.reload_if_changed().unwrap());
    // A new certificate (different key) for the same names.
    let cert_path = s._dir.path();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let new_ca = write_cert(cert_path, &["dns.example.net"]);
    assert!(s.certs.reload_if_changed().unwrap());
    let dot = NameServerAddress::from_domain_and_addr(
        "dns.example.net",
        s.running.dot[0],
        NsProtocol::Tls,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(dot.clone(), &new_ca), "www.example.org.").await),
        ["192.0.2.1"]
    );
    // The old certificate is no longer offered.
    let old = client(dot, &s.ca);
    assert!(
        old.resolve(Question::new(
            Name::parse("www.example.org.").unwrap(),
            Rtype::A
        ))
        .await
        .is_err()
    );
    // A broken pair keeps the current certificate.
    std::fs::write(cert_path.join("key.pem"), "garbage").unwrap();
    assert!(s.certs.reload_if_changed().is_err());

    // A reload naming other files and another server name.
    let other = tempfile::tempdir().unwrap();
    let other_ca = write_cert(other.path(), &["resolver.example.com"]);
    let tls = netronym_server::tls::TlsConfig {
        certificate: other.path().join("cert.pem"),
        private_key: other.path().join("key.pem"),
        server_name: Some("resolver.example.com".into()),
    };
    assert!(s.certs.reconfigure(&tls, "unused").unwrap());
    assert_eq!(s.certs.server_name(), "resolver.example.com");
    let dot = NameServerAddress::from_domain_and_addr(
        "resolver.example.com",
        s.running.dot[0],
        NsProtocol::Tls,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(dot, &other_ca), "www.example.org.").await),
        ["192.0.2.1"]
    );
    let missing = netronym_server::tls::TlsConfig {
        certificate: other.path().join("nope.pem"),
        ..tls
    };
    assert!(s.certs.reconfigure(&missing, "unused").is_err());
    assert_eq!(
        s.certs.server_name(),
        "resolver.example.com",
        "unchanged after an error"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn doq_answers_with_client_ids() {
    let s = server(Some(FILTER), &[]).await;
    let doq = NameServerAddress::from_domain_and_addr(
        "dns.example.net",
        s.running.doq[0],
        NsProtocol::Quic,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(doq, &s.ca), "www.example.org.").await),
        ["192.0.2.1"]
    );
    let doq = NameServerAddress::from_domain_and_addr(
        "dns.example.net",
        s.running.doq[0],
        NsProtocol::Quic,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(doq, &s.ca), "rw.lan.").await),
        ["10.0.0.1"]
    );
    let kid = NameServerAddress::from_domain_and_addr(
        "kid.dns.example.net",
        s.running.doq[0],
        NsProtocol::Quic,
    )
    .unwrap();
    assert_eq!(
        addresses(&resolve(&client(kid, &s.ca), "rw.lan.").await),
        ["10.9.9.9"]
    );
}

fn quic_client(ca: &CertificateDer<'static>, alpn: &[u8]) -> quinn::Endpoint {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let mut tls = rustls::ClientConfig::builder_with_provider(netronym_client::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    ep.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    ep
}

#[tokio::test(flavor = "multi_thread")]
async fn doq_framing_errors() {
    let s = server(None, &[]).await;
    let ep = quic_client(&s.ca, b"doq");
    let conn = ep
        .connect(s.running.doq[0], "dns.example.net")
        .unwrap()
        .await
        .unwrap();
    // A length that doesn't match the message: the stream is reset with DOQ_PROTOCOL_ERROR.
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&[0, 50, 1, 2, 3]).await.unwrap();
    send.finish().unwrap();
    match recv.read_to_end(1000).await {
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(code))) => {
            assert_eq!(code.into_inner(), 0x2)
        }
        other => panic!("{other:?}"),
    }
    // A good query on the same connection still works.
    let wire = query_wire("www.example.org.");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    send.write_all(&framed).await.unwrap();
    send.finish().unwrap();
    let data = recv.read_to_end(70_000).await.unwrap();
    assert_eq!(
        usize::from(u16::from_be_bytes([data[0], data[1]])),
        data.len() - 2
    );
    assert_eq!(
        addresses(&Message::from_wire(&data[2..]).unwrap()),
        ["192.0.2.1"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn doh_over_http3() {
    let s = server(Some(FILTER), &[]).await;
    // The HTTP/2 listener advertises HTTP/3.
    let b64 = data_encoding::BASE64URL_NOPAD.encode(&query_wire("rw.lan."));
    let (_, head, _) = http(
        s.running.doh[0],
        Some(&s.ca),
        get(&format!("/dns-query?dns={b64}"), ""),
    )
    .await;
    let want = format!("alt-svc: h3=\":{}\"; ma=86400", s.running.doh3[0].port());
    assert!(head.to_ascii_lowercase().contains(&want), "{head}");

    let ep = quic_client(&s.ca, b"h3");
    let conn = ep
        .connect(s.running.doh3[0], "kid.dns.example.net")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let req = hyper::Request::get(format!("https://kid.dns.example.net/dns-query?dns={b64}"))
        .body(())
        .unwrap();
    let mut stream = sender.send_request(req).await.unwrap();
    stream.finish().await.unwrap();
    let resp = stream.recv_response().await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "application/dns-message");
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        use bytes::Buf;
        while chunk.has_remaining() {
            let c = chunk.chunk().to_vec();
            chunk.advance(c.len());
            body.extend(c);
        }
    }
    // The ClientID came from the server name.
    assert_eq!(addresses(&Message::from_wire(&body).unwrap()), ["10.9.9.9"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn probes_answer_on_every_listener() {
    use netronym_server::probes::{ProbeService, ProbesConfig};
    let s = server(None, &[]).await;
    let counters = || {
        s.pipeline
            .metrics()
            .render(&netronym_server::metrics::Gauges::default())
            .lines()
            .filter(|l| {
                l.starts_with("netronym_queries_total") || l.starts_with("netronym_responses")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let before = counters();
    let probes = ProbeService::new();
    probes.set_listeners(&s.running);
    probes.round(&ProbesConfig::default()).await;
    let status = probes.status();
    let mut seen: Vec<String> = status
        .results
        .iter()
        .filter(|r| r.skipped.is_none())
        .map(|r| {
            assert_eq!(r.ok, Some(true), "{}: {:?}", r.protocol, r.error);
            assert!(r.latency_ms.is_some() && r.last_success.is_some());
            r.protocol.clone()
        })
        .collect();
    seen.sort();
    assert_eq!(seen, ["doh", "doh3", "doq", "dot", "tcp", "udp"]);
    let skipped: Vec<(&str, &str)> = status
        .results
        .iter()
        .filter_map(|r| Some((r.protocol.as_str(), r.skipped.as_deref()?)))
        .collect();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].0, "doh_plain");
    assert!(skipped[0].1.contains("reverse proxy"));
    assert!(probes.failing().is_empty());
    assert_eq!(counters(), before, "the probes are not counted as queries");

    // A listener that stops answering is noticed, after two rounds.
    let mut gone = s.running.addresses();
    gone.udp = vec!["127.0.0.1:9".parse().unwrap()];
    let probes = ProbeService::new();
    probes.set_addresses(&gone);
    let quick = ProbesConfig {
        timeout_ms: 300,
        ..ProbesConfig::default()
    };
    probes.round(&quick).await;
    assert!(probes.failing().is_empty());
    probes.round(&quick).await;
    let failing = probes.failing();
    assert_eq!(failing.len(), 1);
    assert_eq!(
        (failing[0].protocol.as_str(), failing[0].ok),
        ("udp", Some(false))
    );
    assert!(failing[0].error.is_some());
}
