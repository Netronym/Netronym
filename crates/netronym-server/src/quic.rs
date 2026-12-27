//! DNS-over-QUIC (RFC 9250) and DNS-over-HTTPS over HTTP/3 listeners.
//!
//! DoQ: ALPN `doq`, one query per client-initiated bidirectional stream, each message preceded by
//! its 2-byte length, the response followed by FIN. A query that doesn't arrive whole within the
//! receive timeout resets the stream; a client over its rate
//! limit gets the connection closed with DOQ_EXCESSIVE_LOAD. ClientIDs come from the TLS server
//! name, as for DoT. 0-RTT is off (queries could be replayed).
//!
//! DoH/3: ALPN `h3`, the same requests and answers as DoH over HTTP/1.1 and HTTP/2. The HTTP/1.1
//! and HTTP/2 listeners advertise it with `Alt-Svc`.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
use quinn::{Connection, Endpoint, VarInt};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::encrypted::{DohConnection, MAX_BODY, sni_client_id};
use crate::listener::ListenerSettings;
use crate::pipeline::{ClientId, Pipeline, Protocol, RequestContext};
use crate::ratelimit::RateDecision;
use crate::tls::Certificates;

/// RFC 9250 section 8.4 error codes.
const DOQ_NO_ERROR: u32 = 0x0;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;
const DOQ_EXCESSIVE_LOAD: u32 = 0x4;
const DOQ_UNSPECIFIED_ERROR: u32 = 0x5;

/// A QUIC endpoint on `addr` offering `alpn`.
pub(crate) fn endpoint(
    addr: SocketAddr,
    certs: &Arc<Certificates>,
    alpn: &[u8],
    settings: &ListenerSettings,
) -> std::io::Result<Endpoint> {
    let tls = certs
        .server_config(&[alpn])
        .map_err(std::io::Error::other)?;
    let crypto = QuicServerConfig::try_from(tls).map_err(std::io::Error::other)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(settings.quic_max_streams))
        .max_idle_timeout(quinn::IdleTimeout::try_from(settings.quic_idle_timeout).ok());
    if alpn == crate::tls::ALPN_DOQ {
        // DoQ uses no unidirectional streams (RFC 9250 section 4.2).
        transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    }
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, addr)
}

fn client_id_of(certs: &Certificates, conn: &Connection) -> Option<ClientId> {
    let sni = conn
        .handshake_data()
        .and_then(|d| d.downcast::<HandshakeData>().ok())
        .and_then(|d| d.server_name);
    sni_client_id(certs, sni.as_deref())
}

/// Accepts DNS-over-QUIC connections.
pub(crate) async fn doq_loop(
    endpoint: Endpoint,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    settings: Arc<ListenerSettings>,
    certs: Arc<Certificates>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let incoming = tokio::select! {
            _ = stop.changed() => break,
            i = endpoint.accept() => match i { Some(i) => i, None => break },
        };
        let (pipeline, settings, certs, stop) = (
            pipeline.clone(),
            settings.clone(),
            certs.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!(error = %e, "DoQ handshake failed");
                    return;
                }
            };
            serve_doq(conn, local, pipeline, settings, certs, stop).await;
        });
    }
    endpoint.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
}

async fn serve_doq(
    conn: Connection,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    settings: Arc<ListenerSettings>,
    certs: Arc<Certificates>,
    mut stop: watch::Receiver<bool>,
) {
    let remote = conn.remote_address();
    let client_id = client_id_of(&certs, &conn);
    let ctx = RequestContext {
        remote,
        local,
        protocol: Protocol::Quic,
        client_id,
    };
    loop {
        let (mut send, mut recv) = tokio::select! {
            _ = stop.changed() => {
                conn.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
                return;
            }
            s = conn.accept_bi() => match s { Ok(s) => s, Err(_) => return },
        };
        if pipeline.rate_limiter().check(remote.ip(), false) != RateDecision::Allow {
            conn.close(VarInt::from_u32(DOQ_EXCESSIVE_LOAD), b"rate limited");
            return;
        }
        let (pipeline, receive_timeout) = (pipeline.clone(), settings.tcp_receive_timeout);
        tokio::spawn(async move {
            let data = match timeout(receive_timeout, recv.read_to_end(2 + MAX_BODY)).await {
                Ok(Ok(d)) => d,
                Ok(Err(_)) => {
                    let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
                    return;
                }
                Err(_) => {
                    let _ = send.reset(VarInt::from_u32(DOQ_UNSPECIFIED_ERROR));
                    let _ = recv.stop(VarInt::from_u32(DOQ_UNSPECIFIED_ERROR));
                    return;
                }
            };
            if data.len() < 2
                || usize::from(u16::from_be_bytes([data[0], data[1]])) != data.len() - 2
            {
                let _ = send.reset(VarInt::from_u32(DOQ_PROTOCOL_ERROR));
                return;
            }
            match pipeline.handle(&ctx, &data[2..]).await {
                Some(answer) => {
                    let Ok(len) = u16::try_from(answer.len()) else {
                        let _ = send.reset(VarInt::from_u32(DOQ_UNSPECIFIED_ERROR));
                        return;
                    };
                    let mut out = Vec::with_capacity(answer.len() + 2);
                    out.extend_from_slice(&len.to_be_bytes());
                    out.extend_from_slice(&answer);
                    if send.write_all(&out).await.is_ok() {
                        let _ = send.finish();
                    }
                }
                None => {
                    let _ = send.reset(VarInt::from_u32(DOQ_NO_ERROR));
                }
            }
        });
    }
}

/// Accepts DNS-over-HTTPS connections over HTTP/3.
pub(crate) async fn doh3_loop(
    endpoint: Endpoint,
    local: SocketAddr,
    pipeline: Arc<Pipeline>,
    settings: Arc<ListenerSettings>,
    certs: Arc<Certificates>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let incoming = tokio::select! {
            _ = stop.changed() => break,
            i = endpoint.accept() => match i { Some(i) => i, None => break },
        };
        let (pipeline, settings, certs, mut stop) = (
            pipeline.clone(),
            settings.clone(),
            certs.clone(),
            stop.clone(),
        );
        tokio::spawn(async move {
            let Ok(conn) = incoming.await else { return };
            let doh = Arc::new(DohConnection {
                pipeline,
                settings,
                remote: conn.remote_address(),
                local,
                https: true,
                sni_client_id: client_id_of(&certs, &conn),
            });
            let mut h3 = match h3::server::builder()
                .build::<_, Bytes>(h3_quinn::Connection::new(conn))
                .await
            {
                Ok(h) => h,
                Err(e) => {
                    tracing::debug!(error = %e, "HTTP/3 setup failed");
                    return;
                }
            };
            loop {
                let resolver = tokio::select! {
                    _ = stop.changed() => return,
                    r = h3.accept() => match r {
                        Ok(Some(r)) => r,
                        _ => return,
                    },
                };
                let doh = doh.clone();
                tokio::spawn(async move {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    let mut body = Vec::new();
                    let read = async {
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            if body.len() + chunk.remaining() > MAX_BODY {
                                return false;
                            }
                            while chunk.has_remaining() {
                                let c = chunk.chunk();
                                body.extend_from_slice(c);
                                let n = c.len();
                                chunk.advance(n);
                            }
                        }
                        true
                    };
                    let resp = match timeout(doh.settings.tcp_receive_timeout, read).await {
                        Ok(true) => {
                            doh.respond(req.method(), req.uri(), req.headers(), &body)
                                .await
                        }
                        _ => {
                            let mut r = hyper::Response::new(Bytes::new());
                            *r.status_mut() = hyper::StatusCode::PAYLOAD_TOO_LARGE;
                            r
                        }
                    };
                    let (parts, data) = resp.into_parts();
                    if stream
                        .send_response(hyper::Response::from_parts(parts, ()))
                        .await
                        .is_ok()
                    {
                        let _ = stream.send_data(data).await;
                        let _ = stream.finish().await;
                    }
                });
            }
        });
    }
    endpoint.close(VarInt::from_u32(0), b"");
}
