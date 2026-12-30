//! DNS-over-QUIC (RFC 9250).
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ClientConnection/QuicClientConnection.cs` (GPL-3.0), translated to
//! Rust and modified.
//!
//! One QUIC connection (ALPN `doq`) per (server, proxy); each query uses its own bidirectional
//! stream carrying a 2-octet length prefix, the request is sent with FIN, and the server may not
//! open streams towards the client. Through a SOCKS5 proxy, QUIC packets are relayed over UDP
//! ASSOCIATE via a local loopback tunnel.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netronym_proto::Message;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint as QuinnEndpoint, TransportConfig, VarInt};
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use super::{
    CONNECT_TIMEOUT, LastQueried, QueryResult, TransportContext, parse_response, validate_response,
};
use crate::address::{Endpoint, NameServerAddress};
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::resolve::ensure_address;

/// RFC 9250 section 4.3 error codes.
const DOQ_NO_ERROR: u32 = 0;

struct Active {
    endpoint: QuinnEndpoint,
    connection: quinn::Connection,
    tunnel: Option<JoinHandle<()>>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.connection.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
        if let Some(t) = &self.tunnel {
            t.abort();
        }
    }
}

pub struct QuicConnection {
    server: NameServerAddress,
    proxy: Option<Arc<Proxy>>,
    ctx: TransportContext,
    active: tokio::sync::Mutex<Option<Arc<Active>>>,
    last_queried: LastQueried,
}

impl std::fmt::Debug for QuicConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicConnection")
            .field("server", &self.server.to_string())
            .finish()
    }
}

fn quic_err(e: impl std::fmt::Display) -> ClientError {
    ClientError::Quic(e.to_string())
}

/// Relays QUIC datagrams between a local socket and the SOCKS5 UDP association.
async fn start_tunnel(
    proxy: &Proxy,
    target: Endpoint,
) -> Result<(SocketAddr, JoinHandle<()>), ClientError> {
    let relay = proxy.udp_relay().await?;
    let local = UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let local_addr = local.local_addr()?;
    let task = tokio::spawn(async move {
        let mut peer: Option<SocketAddr> = None;
        let mut a = vec![0u8; 65535];
        let mut b = Vec::new();
        loop {
            tokio::select! {
                r = local.recv_from(&mut a) => match r {
                    Ok((n, from)) => {
                        peer = Some(from);
                        if relay.send_to(&a[..n], &target).await.is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                },
                r = relay.recv_from(&mut b) => match r {
                    Ok((_, data)) => {
                        if let Some(p) = peer {
                            let _ = local.send_to(&data, p).await;
                        }
                    }
                    Err(_) => return,
                },
            }
        }
    });
    Ok((local_addr, task))
}

impl QuicConnection {
    pub(crate) fn new(
        server: NameServerAddress,
        proxy: Option<Arc<Proxy>>,
        ctx: TransportContext,
    ) -> Self {
        QuicConnection {
            server,
            proxy,
            ctx,
            active: tokio::sync::Mutex::new(None),
            last_queried: LastQueried::new(),
        }
    }

    pub(crate) fn last_queried(&self) -> Instant {
        self.last_queried.get()
    }

    async fn connect(&self) -> Result<Active, ClientError> {
        let target = self.server.endpoint();
        let bypassed = match (&self.proxy, &target) {
            (Some(p), Some(t)) => p.is_bypassed(t),
            _ => true,
        };
        let (remote, tunnel) = match &self.proxy {
            Some(p) if !bypassed => {
                if !p.is_udp_available().await? {
                    return Err(ClientError::Proxy(
                        "the configured proxy does not support the UDP transport QUIC needs".into(),
                    ));
                }
                let target = target.ok_or_else(|| ClientError::NameServerLookup {
                    host: self.server.to_string(),
                    reason: "no address or name".into(),
                })?;
                let (addr, task) = start_tunnel(p, target).await?;
                (addr, Some(task))
            }
            _ => (
                ensure_address(&self.server, self.ctx.resolver.as_ref(), self.ctx.ipv6).await?,
                None,
            ),
        };
        let bind = SocketAddr::new(self.ctx.source.for_remote(remote), 0);
        let mut endpoint = QuinnEndpoint::client(bind)?;
        let crypto = QuicClientConfig::try_from(self.ctx.tls.doq()).map_err(quic_err)?;
        let mut transport = TransportConfig::default();
        transport.max_concurrent_uni_streams(VarInt::from_u32(0));
        transport.max_concurrent_bidi_streams(VarInt::from_u32(0));
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        endpoint.set_default_client_config(config);
        let host = self.server.host();
        let connecting = endpoint.connect(remote, &host).map_err(quic_err)?;
        let connection = timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| ClientError::NoResponse(self.server.to_string()))?
            .map_err(quic_err)?;
        Ok(Active {
            endpoint,
            connection,
            tunnel,
        })
    }

    async fn get(&self) -> Result<Arc<Active>, ClientError> {
        let mut guard = self.active.lock().await;
        if let Some(a) = guard.as_ref()
            && a.connection.close_reason().is_none()
        {
            return Ok(a.clone());
        }
        let a = Arc::new(self.connect().await?);
        *guard = Some(a.clone());
        Ok(a)
    }

    async fn drop_connection(&self, a: &Arc<Active>) {
        let mut guard = self.active.lock().await;
        if guard.as_ref().is_some_and(|g| Arc::ptr_eq(g, a)) {
            *guard = None;
        }
        a.endpoint.close(VarInt::from_u32(DOQ_NO_ERROR), b"");
    }

    async fn exchange(
        &self,
        conn: &quinn::Connection,
        wire: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let (mut send, mut recv) = conn.open_bi().await.map_err(quic_err)?;
        let len = u16::try_from(wire.len())
            .map_err(|_| ClientError::Encode("message exceeds 65535 bytes".into()))?;
        let mut framed = Vec::with_capacity(wire.len() + 2);
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(wire);
        send.write_all(&framed).await.map_err(quic_err)?;
        send.finish().map_err(quic_err)?;
        let data = recv.read_to_end(65535 + 2).await.map_err(quic_err)?;
        if data.len() < 2 {
            return Err(ClientError::Malformed {
                server: self.server.to_string(),
                reason: "short DoQ response".into(),
            });
        }
        let n = u16::from_be_bytes([data[0], data[1]]) as usize;
        data.get(2..2 + n)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| ClientError::Malformed {
                server: self.server.to_string(),
                reason: "DoQ length prefix exceeds stream data".into(),
            })
    }

    pub async fn query(
        &self,
        request: &mut Message,
        t: Duration,
        retries: u32,
    ) -> Result<QueryResult, ClientError> {
        self.last_queried.touch();
        let wire = request
            .to_wire()
            .map_err(|e| ClientError::Encode(e.to_string()))?;
        let started = Instant::now();
        let mut reset_done = false;
        let mut attempt = 0;
        while attempt < retries {
            attempt += 1;
            let active = match timeout(t, self.get()).await {
                Err(_) => continue,
                Ok(r) => r?,
            };
            let raw = match timeout(t, self.exchange(&active.connection, &wire)).await {
                Err(_) => continue,
                Ok(Err(e @ ClientError::Quic(_))) => {
                    self.drop_connection(&active).await;
                    if attempt == 1 && !reset_done {
                        // The pooled connection went idle or was closed; reconnect once.
                        reset_done = true;
                        attempt = 0;
                        continue;
                    }
                    if attempt < retries {
                        continue;
                    }
                    return Err(e);
                }
                Ok(r) => r?,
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
