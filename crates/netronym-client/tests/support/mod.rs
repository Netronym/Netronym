//! Minimal DNS servers (UDP, TCP, TLS, DoH, DoQ) and proxies (SOCKS5, HTTP CONNECT) for testing
//! the client without network access.

#![allow(clippy::unwrap_used, clippy::expect_used, dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use netronym_proto::{Message, Name, Rcode, Rdata, ResourceRecord};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

pub type Handler = Arc<dyn Fn(Message) -> Option<Message> + Send + Sync>;

/// A NOERROR answer with `192.0.2.1` for the QNAME, echoing the question exactly.
pub fn answer(req: &Message) -> Message {
    let mut r = Message::response_to(req);
    r.header.ra = true;
    if let Some(q) = req.questions.first() {
        r.answers.push(ResourceRecord::new(
            q.name.clone(),
            60,
            Rdata::A("192.0.2.1".parse().unwrap()),
        ));
    }
    r.edns = req.edns.clone();
    r
}

pub fn handler(f: impl Fn(Message) -> Option<Message> + Send + Sync + 'static) -> Handler {
    Arc::new(f)
}

pub fn answering() -> Handler {
    handler(|m| Some(answer(&m)))
}

pub fn rcode(code: Rcode) -> Handler {
    handler(move |m| {
        let mut r = Message::response_to(&m);
        r.rcode = code;
        Some(r)
    })
}

pub struct Cert {
    pub cert: CertificateDer<'static>,
    pub key: PrivatePkcs8KeyDer<'static>,
}

pub fn cert() -> Cert {
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    Cert {
        cert: ck.cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()),
    }
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn server_tls(c: &Cert, alpn: &[&[u8]]) -> Arc<rustls::ServerConfig> {
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![c.cert.clone()],
            PrivateKeyDer::Pkcs8(c.key.clone_key()),
        )
        .unwrap();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

/// Requests seen by a test server.
#[derive(Default)]
pub struct Seen {
    pub requests: std::sync::Mutex<Vec<Message>>,
    pub connections: AtomicUsize,
}

impl Seen {
    pub fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    pub fn last(&self) -> Option<Message> {
        self.requests.lock().unwrap().last().cloned()
    }

    pub fn conns(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn respond(seen: &Seen, h: &Handler, raw: &[u8]) -> Option<Vec<u8>> {
    let req = Message::from_wire(raw).ok()?;
    seen.requests.lock().unwrap().push(req.clone());
    h(req).and_then(|r| r.to_wire().ok())
}

pub async fn udp_server(addr: &str, h: Handler) -> (SocketAddr, Arc<Seen>) {
    let sock = UdpSocket::bind(addr).await.unwrap();
    let local = sock.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if let Some(resp) = respond(&s2, &h, &buf[..n]) {
                let _ = sock.send_to(&resp, from).await;
            }
        }
    });
    (local, seen)
}

/// Like [`udp_server`], answering every query only after `delay`.
pub async fn slow_udp_server(
    addr: &str,
    delay: std::time::Duration,
    h: Handler,
) -> (SocketAddr, Arc<Seen>) {
    let sock = Arc::new(UdpSocket::bind(addr).await.unwrap());
    let local = sock.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                return;
            };
            if let Some(resp) = respond(&s2, &h, &buf[..n]) {
                let sock = sock.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    let _ = sock.send_to(&resp, from).await;
                });
            }
        }
    });
    (local, seen)
}

/// Serves length-framed DNS on an accepted stream until it closes. With `close_after_each`, the
/// connection is closed after every response.
async fn serve_framed<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    seen: Arc<Seen>,
    h: Handler,
    close_after_each: bool,
) {
    loop {
        let mut len = [0u8; 2];
        if s.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
        if s.read_exact(&mut msg).await.is_err() {
            return;
        }
        if let Some(resp) = respond(&seen, &h, &msg) {
            let mut out = (resp.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&resp);
            if s.write_all(&out).await.is_err() {
                return;
            }
        }
        if close_after_each {
            let _ = s.shutdown().await;
            return;
        }
    }
}

pub async fn tcp_server_on(listener: TcpListener, h: Handler, close_after_each: bool) -> Arc<Seen> {
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = listener.accept().await else {
                return;
            };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(serve_framed(s, s2.clone(), h.clone(), close_after_each));
        }
    });
    seen
}

pub async fn tcp_server(addr: &str, h: Handler) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind(addr).await.unwrap();
    let a = l.local_addr().unwrap();
    (a, tcp_server_on(l, h, false).await)
}

/// UDP and TCP on the same port.
pub async fn udp_tcp_server(udp: Handler, tcp: Handler) -> (SocketAddr, Arc<Seen>, Arc<Seen>) {
    loop {
        let (a, useen) = udp_server("127.0.0.1:0", udp.clone()).await;
        if let Ok(l) = TcpListener::bind(a).await {
            let tseen = tcp_server_on(l, tcp, false).await;
            return (a, useen, tseen);
        }
    }
}

pub async fn tls_server(c: &Cert, h: Handler) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(c, &[]));
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let (acc, seen, h) = (acceptor.clone(), s2.clone(), h.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acc.accept(s).await {
                    serve_framed(tls, seen, h, false).await;
                }
            });
        }
    });
    (a, seen)
}

/// DoH server at `/dns-query` (POST). `alpn` picks HTTP/2 or HTTP/1.1.
pub async fn doh_server(c: &Cert, alpn: &'static [u8], h: Handler) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(c, &[alpn]));
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let (acc, seen, h) = (acceptor.clone(), s2.clone(), h.clone());
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(s).await else { return };
                let svc = hyper::service::service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (seen, h) = (seen.clone(), h.clone());
                    async move {
                        let ok = req.uri().path() == "/dns-query"
                            && req.method() == hyper::Method::POST
                            && req
                                .headers()
                                .get("content-type")
                                .is_some_and(|v| v == "application/dns-message");
                        let body = req
                            .into_body()
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        let resp = if ok { respond(&seen, &h, &body) } else { None };
                        Ok::<_, std::convert::Infallible>(match resp {
                            Some(r) => Response::builder()
                                .header("content-type", "application/dns-message")
                                .body(Full::new(Bytes::from(r)))
                                .unwrap(),
                            None => Response::builder()
                                .status(StatusCode::BAD_REQUEST)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        })
                    }
                });
                if alpn == b"h2" {
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                } else {
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), svc)
                        .await;
                }
            });
        }
    });
    (a, seen)
}

pub async fn doq_server(c: &Cert, h: Handler) -> (SocketAddr, Arc<Seen>) {
    let tls = server_tls(c, &[b"doq"]);
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from((*tls).clone()).unwrap();
    let cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let a = ep.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            s2.connections.fetch_add(1, Ordering::SeqCst);
            let (seen, h) = (s2.clone(), h.clone());
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let (seen, h) = (seen.clone(), h.clone());
                    tokio::spawn(async move {
                        let Ok(data) = recv.read_to_end(65537).await else {
                            return;
                        };
                        if data.len() < 2 {
                            return;
                        }
                        if let Some(resp) = respond(&seen, &h, &data[2..]) {
                            let mut out = (resp.len() as u16).to_be_bytes().to_vec();
                            out.extend_from_slice(&resp);
                            let _ = send.write_all(&out).await;
                            let _ = send.finish();
                            let _ = send.stopped().await;
                        }
                    });
                }
            });
        }
    });
    (a, seen)
}

/// SOCKS5 proxy with CONNECT and (optionally) UDP ASSOCIATE; `auth` requires username/password.
pub async fn socks5_proxy(
    auth: Option<(&'static str, &'static str)>,
    udp: bool,
) -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(socks_session(s, auth, udp));
        }
    });
    (a, seen)
}

async fn read_addr(s: &mut TcpStream) -> Option<SocketAddr> {
    let atyp = s.read_u8().await.ok()?;
    match atyp {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await.ok()?;
            Some(SocketAddr::from((
                [b[0], b[1], b[2], b[3]],
                u16::from_be_bytes([b[4], b[5]]),
            )))
        }
        3 => {
            let len = s.read_u8().await.ok()? as usize;
            let mut b = vec![0u8; len + 2];
            s.read_exact(&mut b).await.ok()?;
            let host = String::from_utf8_lossy(&b[..len]).to_string();
            let port = u16::from_be_bytes([b[len], b[len + 1]]);
            tokio::net::lookup_host((host.as_str(), port))
                .await
                .ok()?
                .find(SocketAddr::is_ipv4)
        }
        _ => None,
    }
}

async fn socks_session(mut s: TcpStream, auth: Option<(&str, &str)>, udp: bool) {
    let mut head = [0u8; 2];
    if s.read_exact(&mut head).await.is_err() {
        return;
    }
    let mut methods = vec![0u8; head[1] as usize];
    let _ = s.read_exact(&mut methods).await;
    match auth {
        None => {
            let _ = s.write_all(&[5, 0]).await;
        }
        Some((u, p)) => {
            if !methods.contains(&2) {
                let _ = s.write_all(&[5, 0xff]).await;
                return;
            }
            let _ = s.write_all(&[5, 2]).await;
            let ver = s.read_u8().await.unwrap_or(0);
            let ul = s.read_u8().await.unwrap_or(0) as usize;
            let mut user = vec![0u8; ul];
            let _ = s.read_exact(&mut user).await;
            let pl = s.read_u8().await.unwrap_or(0) as usize;
            let mut pass = vec![0u8; pl];
            let _ = s.read_exact(&mut pass).await;
            let ok = ver == 1 && user == u.as_bytes() && pass == p.as_bytes();
            let _ = s.write_all(&[1, if ok { 0 } else { 1 }]).await;
            if !ok {
                return;
            }
        }
    }
    let mut req = [0u8; 3];
    if s.read_exact(&mut req).await.is_err() {
        return;
    }
    let Some(target) = read_addr(&mut s).await else {
        return;
    };
    match req[1] {
        1 => {
            let Ok(mut up) = TcpStream::connect(target).await else {
                let _ = s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return;
            };
            let _ = s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
            let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
        }
        3 if udp => {
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = relay.local_addr().unwrap().port().to_be_bytes();
            let _ = s
                .write_all(&[5, 0, 0, 1, 0, 0, 0, 0, port[0], port[1]])
                .await;
            let mut client: Option<SocketAddr> = None;
            let mut buf = vec![0u8; 65535];
            let mut ctl = [0u8; 1];
            loop {
                tokio::select! {
                    r = s.read(&mut ctl) => if !matches!(r, Ok(n) if n > 0) { return },
                    r = relay.recv_from(&mut buf) => {
                        let Ok((n, from)) = r else { return };
                        if client.is_none() || Some(from) == client {
                            // From the client: [0,0,0,atyp,addr,port,data]
                            client = Some(from);
                            if n < 10 || buf[3] != 1 {
                                continue;
                            }
                            let dst = SocketAddr::from((
                                [buf[4], buf[5], buf[6], buf[7]],
                                u16::from_be_bytes([buf[8], buf[9]]),
                            ));
                            let _ = relay.send_to(&buf[10..n], dst).await;
                        } else if let (Some(c), SocketAddr::V4(src)) = (client, from) {
                            let mut out = vec![0, 0, 0, 1];
                            out.extend_from_slice(&src.ip().octets());
                            out.extend_from_slice(&src.port().to_be_bytes());
                            out.extend_from_slice(&buf[..n]);
                            let _ = relay.send_to(&out, c).await;
                        }
                    }
                }
            }
        }
        _ => {
            let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
        }
    }
}

/// HTTP CONNECT proxy.
pub async fn http_proxy() -> (SocketAddr, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let seen = Arc::new(Seen::default());
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            s2.connections.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut b = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if s.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    head.push(b[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                let target = text.split_whitespace().nth(1).unwrap_or("").to_string();
                let Ok(mut up) = TcpStream::connect(target).await else {
                    let _ = s.write_all(b"HTTP/1.0 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = s
                    .write_all(b"HTTP/1.0 200 Connection established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    (a, seen)
}

pub fn qname(m: &Message) -> Name {
    m.questions[0].name.clone()
}
