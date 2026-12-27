//! DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) listeners.
//!
//! - DoT: TLS with ALPN `dot`, then the same length-framed message stream as TCP.
//! - DoH: HTTP/1.1 or HTTP/2 (ALPN) on `/dns-query`, GET with `?dns=` (base64url) or POST
//!   `application/dns-message`. Plain HTTP listeners are for a TLS-terminating reverse proxy and
//!   only answer `trusted_proxies`, whose `X-Real-IP` header (`http_real_ip_header`) names the
//!   client; queries from other addresses get 403.
//!
//! ClientIDs (AdGuard Home `dnsforward/clientid.go`): `<id>.<server_name>` as the TLS server
//! name, or `/dns-query/<id>` for DoH (the path wins over the server name). An invalid DoH path
//! ClientID is a 400; an unrelated server name just means no ClientID.
//!
//! DoH responses carry `Cache-Control: max-age` with the smallest TTL of the
//! answer (RFC 8484 section 5.1).

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use netronym_filter::clients::{client_id_from_doh_path, client_id_from_server_name};
use netronym_proto::Message;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::timeout;
use tokio_rustls::TlsAcceptor;

use crate::listener::{ListenerSettings, serve_connection};
use crate::pipeline::{ClientId, Pipeline, Protocol, RequestContext};
use crate::ratelimit::RateDecision;
use crate::tls::Certificates;

const DNS_MESSAGE: &str = "application/dns-message";

/// The ClientID in a TLS server name (SNI).
pub(crate) fn sni_client_id(certs: &Certificates, sni: Option<&str>) -> Option<ClientId> {
    match client_id_from_server_name(&certs.server_name(), sni?) {
        Ok(id) => id.as_deref().and_then(ClientId::new),
        Err(e) => {
            tracing::debug!(sni, error = %e, "no ClientID");
            None
        }
    }
}

/// Accepts DNS-over-TLS connections.
pub(crate) async fn dot_loop(
    listener: TcpListener,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    requests: Arc<Semaphore>,
    connections: Arc<Semaphore>,
    settings: Arc<ListenerSettings>,
    mut stop: watch::Receiver<bool>,
) {
    let Some(certs) = settings.certificates.clone() else {
        tracing::error!(%local, "DoT listener needs a certificate");
        return;
    };
    let acceptor = match certs.server_config(&[crate::tls::ALPN_DOT]) {
        Ok(c) => TlsAcceptor::from(c),
        Err(e) => {
            tracing::error!(%local, error = %e, "DoT listener not started");
            return;
        }
    };
    loop {
        let permit = tokio::select! {
            _ = stop.changed() => return,
            p = connections.clone().acquire_owned() => match p { Ok(p) => p, Err(_) => return },
        };
        let (tcp, remote) = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(%local, error = %e, "DoT accept error");
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);
        let (acceptor, pipeline, requests, settings, certs, stop) = (
            acceptor.clone(),
            pipeline.clone(),
            requests.clone(),
            settings.clone(),
            certs.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            let tls = match timeout(settings.tcp_receive_timeout, acceptor.accept(tcp)).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => {
                    tracing::debug!(%remote, error = %e, "DoT handshake failed");
                    return;
                }
                Err(_) => return,
            };
            let sni = tls.get_ref().1.server_name();
            let client_id = sni_client_id(&certs, sni);
            tracing::debug!(%remote, ?sni, ?client_id, "DoT connection");
            let ctx = RequestContext {
                remote,
                local,
                protocol: Protocol::Tls,
                client_id,
            };
            serve_connection(tls, ctx, pipeline, requests, settings, stop).await;
            drop(permit);
        });
    }
}

/// Accepts DNS-over-HTTPS connections (`https`) or plain HTTP ones from reverse proxies.
pub(crate) async fn doh_loop(
    listener: TcpListener,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    connections: Arc<Semaphore>,
    settings: Arc<ListenerSettings>,
    https: bool,
    mut stop: watch::Receiver<bool>,
) {
    let certs = if https {
        settings.certificates.clone()
    } else {
        None
    };
    if https && certs.is_none() {
        tracing::error!(%local, "DoH listener needs a certificate");
        return;
    }
    let acceptor = match certs
        .as_ref()
        .map(|c| c.server_config(&[b"h2", b"http/1.1"]))
    {
        Some(Ok(c)) => Some(TlsAcceptor::from(c)),
        Some(Err(e)) => {
            tracing::error!(%local, error = %e, "DoH listener not started");
            return;
        }
        None => None,
    };
    loop {
        let permit = tokio::select! {
            _ = stop.changed() => return,
            p = connections.clone().acquire_owned() => match p { Ok(p) => p, Err(_) => return },
        };
        let (tcp, remote) = tokio::select! {
            _ = stop.changed() => return,
            r = listener.accept() => match r {
                Ok(v) => v,
                Err(e) => {
                    tracing::debug!(%local, error = %e, "DoH accept error");
                    continue;
                }
            },
        };
        let _ = tcp.set_nodelay(true);
        let (acceptor, pipeline, settings, certs, mut stop) = (
            acceptor.clone(),
            pipeline.clone(),
            settings.clone(),
            certs.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            let conn = DohConnection {
                pipeline,
                settings: settings.clone(),
                remote,
                local,
                https: acceptor.is_some(),
                sni_client_id: None,
            };
            match acceptor {
                Some(acceptor) => {
                    let tls =
                        match timeout(settings.tcp_receive_timeout, acceptor.accept(tcp)).await {
                            Ok(Ok(t)) => t,
                            _ => return,
                        };
                    let sni_client_id = certs
                        .as_ref()
                        .and_then(|c| sni_client_id(c, tls.get_ref().1.server_name()));
                    serve_http(
                        TokioIo::new(tls),
                        DohConnection {
                            sni_client_id,
                            ..conn
                        },
                        &mut stop,
                    )
                    .await;
                }
                None => serve_http::<TokioIo<TcpStream>>(TokioIo::new(tcp), conn, &mut stop).await,
            }
            drop(permit);
        });
    }
}

async fn serve_http<I>(io: I, conn: DohConnection, stop: &mut watch::Receiver<bool>)
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let conn = Arc::new(conn);
    let service = hyper::service::service_fn(move |req| {
        let conn = conn.clone();
        async move { Ok::<_, Infallible>(conn.handle(req).await) }
    });
    let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    let serving = builder.serve_connection(io, service);
    tokio::select! {
        _ = stop.changed() => {}
        r = serving => if let Err(e) = r {
            tracing::debug!(error = %e, "DoH connection ended");
        },
    }
}

pub(crate) struct DohConnection {
    pub(crate) pipeline: Arc<Pipeline>,
    pub(crate) settings: Arc<ListenerSettings>,
    pub(crate) remote: SocketAddr,
    pub(crate) local: SocketAddr,
    pub(crate) https: bool,
    pub(crate) sni_client_id: Option<ClientId>,
}

fn text(status: StatusCode, body: &'static str) -> Response<Bytes> {
    let mut r = Response::new(Bytes::from_static(body.as_bytes()));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    r
}

fn decode_base64url(s: &str) -> Option<Vec<u8>> {
    data_encoding::BASE64URL_NOPAD
        .decode(s.trim_end_matches('=').as_bytes())
        .ok()
}

/// The largest DoH request body (a DNS message).
pub(crate) const MAX_BODY: usize = 65_535;

impl DohConnection {
    /// The client's address: a trusted proxy's real-IP header, else the peer.
    fn client_ip(&self, headers: &HeaderMap) -> Option<IpAddr> {
        let peer = netronym_proto::net::canonical_ip(self.remote.ip());
        let live = self.pipeline.live();
        let trusted = netronym_proto::net::is_address_allowed(peer, &live.trusted_proxies, false);
        if !trusted {
            return self.https.then_some(peer);
        }
        let from_header = self.settings.real_ip_header.as_deref().and_then(|h| {
            headers
                .get(h)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<IpAddr>().ok())
        });
        Some(from_header.map_or(peer, netronym_proto::net::canonical_ip))
    }

    /// HTTP/1.1 and HTTP/2: collects the body, then [`DohConnection::respond`].
    async fn handle(&self, req: Request<Incoming>) -> Response<Full<Bytes>> {
        let (parts, body) = req.into_parts();
        let body = if parts.method == Method::POST {
            match timeout(
                self.settings.tcp_receive_timeout,
                Limited::new(body, MAX_BODY).collect(),
            )
            .await
            {
                Ok(Ok(b)) => b.to_bytes(),
                Ok(Err(_)) => {
                    return text(StatusCode::PAYLOAD_TOO_LARGE, "Payload Too Large").map(Full::new);
                }
                Err(_) => {
                    return text(StatusCode::REQUEST_TIMEOUT, "Request Timeout").map(Full::new);
                }
            }
        } else {
            Bytes::new()
        };
        let mut r = self
            .respond(&parts.method, &parts.uri, &parts.headers, &body)
            .await
            .map(Full::new);
        if let Some(alt) = &self.settings.alt_svc
            && let Ok(v) = HeaderValue::from_str(alt)
        {
            r.headers_mut().insert(hyper::header::ALT_SVC, v);
        }
        r
    }

    /// A DoH request, whatever HTTP version carried it.
    pub(crate) async fn respond(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Response<Bytes> {
        let path = uri.path();
        if path != "/dns-query" && !path.starts_with("/dns-query/") {
            return text(StatusCode::NOT_FOUND, "Not Found");
        }
        let client_id = match client_id_from_doh_path(path) {
            Ok(Some(id)) => ClientId::new(&id),
            Ok(None) => self.sni_client_id,
            Err(_) => return text(StatusCode::BAD_REQUEST, "Invalid ClientID"),
        };
        let Some(ip) = self.client_ip(headers) else {
            return text(
                StatusCode::FORBIDDEN,
                "DNS-over-HTTPS (DoH) queries are supported only on HTTPS.",
            );
        };
        if self.pipeline.rate_limiter().check(ip, false) != RateDecision::Allow {
            return text(StatusCode::TOO_MANY_REQUESTS, "Too Many Requests");
        }
        let wire = match *method {
            Method::GET => {
                let dns = uri.query().and_then(|q| {
                    q.split('&')
                        .find_map(|kv| kv.strip_prefix("dns="))
                        .and_then(decode_base64url)
                });
                match dns {
                    Some(w) => w,
                    None => return text(StatusCode::BAD_REQUEST, "Bad Request"),
                }
            }
            Method::POST => {
                let ct = headers
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if !ct
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case(DNS_MESSAGE)
                {
                    return text(StatusCode::UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type");
                }
                body.to_vec()
            }
            _ => return text(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed"),
        };
        let ctx = RequestContext {
            remote: SocketAddr::new(ip, 0),
            local: self.local,
            protocol: Protocol::Https,
            client_id,
        };
        let Some(answer) = self.pipeline.handle(&ctx, &wire).await else {
            let mut r = text(StatusCode::SERVICE_UNAVAILABLE, "Service Unavailable");
            r.headers_mut()
                .insert(hyper::header::CONNECTION, HeaderValue::from_static("close"));
            return r;
        };
        let max_age = Message::from_wire(&answer).ok().map(|m| {
            m.answers
                .iter()
                .chain(&m.authority)
                .filter(|r| r.rtype != netronym_proto::Rtype::OPT)
                .map(|r| r.ttl)
                .min()
                .unwrap_or(0)
        });
        let mut r = Response::new(Bytes::from(answer));
        r.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(DNS_MESSAGE));
        if let Some(age) = max_age
            && let Ok(v) = HeaderValue::from_str(&format!("max-age={age}"))
        {
            r.headers_mut().insert(CACHE_CONTROL, v);
        }
        r
    }
}
