//! DNS-over-HTTPS (RFC 8484).
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ClientConnection/HttpsClientConnection.cs` (GPL-3.0), translated to
//! Rust and modified.
//!
//! Queries are `POST`ed as `application/dns-message`. `https://` URLs negotiate
//! HTTP/2 or HTTP/1.1 by ALPN; `http://` URLs use HTTP/1.1 over
//! plain TCP (for a local TLS-terminating proxy). One connection per (server, proxy) is kept:
//! HTTP/2 multiplexes queries over it, HTTP/1.1 sends them one at a time.
//! `h3://` URLs are sent the same way as `https://` ones (HTTP/2 or HTTP/1.1 over TLS, to the same
//! host, port and path): DoH servers that offer HTTP/3 serve HTTP/2 on the same URL, and outbound
//! HTTP/3 is not implemented. The first connection to each such server logs a warning.

use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::{http1, http2};
use hyper::{Method, Request, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo};
use netronym_proto::Message;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::stream::open_tcp;
use super::{
    LastQueried, QueryResult, TLS_HANDSHAKE_TIMEOUT, TransportContext, parse_response,
    validate_response,
};
use crate::address::NameServerAddress;
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::tls::{ALPN_H2, server_name};

/// Largest response body accepted (a DNS message is at most 65535 octets).
const MAX_BODY: usize = 65535;

enum Sender {
    H2(http2::SendRequest<Full<Bytes>>),
    H1(http1::SendRequest<Full<Bytes>>),
}

pub struct HttpsConnection {
    server: NameServerAddress,
    proxy: Option<Arc<Proxy>>,
    ctx: TransportContext,
    sender: tokio::sync::Mutex<Option<Sender>>,
    last_queried: LastQueried,
}

impl std::fmt::Debug for HttpsConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsConnection")
            .field("server", &self.server.to_string())
            .finish()
    }
}

fn http_err(e: impl std::fmt::Display) -> ClientError {
    ClientError::Http(e.to_string())
}

/// Logs the HTTP/3 fallback once per server, not on every reconnect.
fn warn_h3_once(server: &NameServerAddress) {
    static WARNED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);
    let first = WARNED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(server.to_string());
    if first {
        tracing::warn!(
            "{server}: DNS-over-HTTP/3 is not supported for outgoing queries; using HTTP/2 over TLS"
        );
    }
}

/// The scheme sent on the wire: `h3://` upstreams are queried as `https://`.
fn wire_scheme(url: &url::Url) -> &str {
    if url.scheme().eq_ignore_ascii_case("h3") {
        "https"
    } else {
        url.scheme()
    }
}

impl HttpsConnection {
    pub(crate) fn new(
        server: NameServerAddress,
        proxy: Option<Arc<Proxy>>,
        ctx: TransportContext,
    ) -> Self {
        HttpsConnection {
            server,
            proxy,
            ctx,
            sender: tokio::sync::Mutex::new(None),
            last_queried: LastQueried::new(),
        }
    }

    pub(crate) fn last_queried(&self) -> Instant {
        self.last_queried.get()
    }

    fn url(&self) -> Result<&url::Url, ClientError> {
        self.server
            .doh_url()
            .ok_or_else(|| ClientError::Unsupported(format!("{} is not a DoH server", self.server)))
    }

    async fn connect(&self) -> Result<Sender, ClientError> {
        let url = self.url()?;
        if url.scheme().eq_ignore_ascii_case("h3") {
            warn_h3_once(&self.server);
        }
        match url.scheme() {
            "https" | "h3" => {}
            "http" => {
                let tcp = open_tcp(&self.server, self.proxy.as_ref(), &self.ctx).await?;
                let (send, conn) = http1::handshake(TokioIo::new(tcp))
                    .await
                    .map_err(http_err)?;
                tokio::spawn(conn);
                return Ok(Sender::H1(send));
            }
            other => {
                return Err(ClientError::Unsupported(format!("DoH over {other}://")));
            }
        }
        let tcp = open_tcp(&self.server, self.proxy.as_ref(), &self.ctx).await?;
        let connector = TlsConnector::from(self.ctx.tls.doh());
        let name = server_name(&self.server.host())?;
        let tls = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
            .await
            .map_err(|_| ClientError::Tls(format!("handshake with {} timed out", self.server)))?
            .map_err(|e| ClientError::Tls(format!("{}: {e}", self.server)))?;
        let h2 = tls.get_ref().1.alpn_protocol() == Some(ALPN_H2);
        if h2 {
            let (send, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .map_err(http_err)?;
            tokio::spawn(conn);
            Ok(Sender::H2(send))
        } else {
            let (send, conn) = http1::handshake(TokioIo::new(tls))
                .await
                .map_err(http_err)?;
            tokio::spawn(conn);
            Ok(Sender::H1(send))
        }
    }

    fn build(&self, body: &[u8], absolute: bool) -> Result<Request<Full<Bytes>>, ClientError> {
        let url = self.url()?;
        let authority = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_string(),
        };
        let path = match url.query() {
            Some(q) => format!("{}?{q}", url.path()),
            None => url.path().to_string(),
        };
        let uri: Uri = if absolute {
            format!("{}://{authority}{path}", wire_scheme(url))
                .parse()
                .map_err(http_err)?
        } else {
            path.parse().map_err(http_err)?
        };
        let mut req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header("accept", "application/dns-message")
            .header("content-type", "application/dns-message")
            .header("user-agent", "DoH client");
        if !absolute {
            req = req.header("host", authority);
        }
        req.body(Full::new(Bytes::copy_from_slice(body)))
            .map_err(http_err)
    }

    async fn send_once(&self, body: &[u8]) -> Result<Vec<u8>, ClientError> {
        let mut guard = self.sender.lock().await;
        let usable = match guard.as_mut() {
            Some(Sender::H2(s)) => !s.is_closed(),
            Some(Sender::H1(s)) => !s.is_closed(),
            None => false,
        };
        if !usable {
            *guard = Some(self.connect().await?);
        }
        let response = match guard.as_mut() {
            Some(Sender::H2(s)) => {
                let mut s = s.clone();
                drop(guard);
                s.ready().await.map_err(http_err)?;
                s.send_request(self.build(body, true)?).await
            }
            Some(Sender::H1(s)) => {
                s.ready().await.map_err(http_err)?;
                let req = self.build(body, false)?;
                s.send_request(req).await
            }
            None => return Err(ClientError::NoResponse(self.server.to_string())),
        };
        let response = response.map_err(http_err)?;
        let status = response.status();
        if !status.is_success() {
            return Err(ClientError::HttpStatus {
                server: self.server.to_string(),
                status: status.as_u16(),
            });
        }
        let body = http_body_util::Limited::new(response.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(http_err)?
            .to_bytes();
        Ok(body.to_vec())
    }

    pub async fn query(
        &self,
        request: &mut Message,
        t: Duration,
        retries: u32,
    ) -> Result<QueryResult, ClientError> {
        self.last_queried.touch();
        let body = request
            .to_wire()
            .map_err(|e| ClientError::Encode(e.to_string()))?;
        let mut reset_done = false;
        let mut attempt = 0;
        while attempt < retries {
            attempt += 1;
            let started = Instant::now();
            let raw = match timeout(t, self.send_once(&body)).await {
                Err(_) => continue,
                Ok(Err(e)) => {
                    // The pooled connection may have been closed by the server; reconnect once
                    // without using up an attempt, then report errors as they come.
                    *self.sender.lock().await = None;
                    if attempt == 1 && !reset_done && !matches!(e, ClientError::HttpStatus { .. }) {
                        reset_done = true;
                        attempt = 0;
                        continue;
                    }
                    return Err(e);
                }
                Ok(Ok(raw)) => raw,
            };
            let message = parse_response(&raw, &self.server)?;
            validate_response(request, &message, &self.server)?;
            return Ok(QueryResult {
                message,
                rtt: started.elapsed(),
            });
        }
        Err(ClientError::NoResponse(self.server.to_string()))
    }
}
