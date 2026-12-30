//! TCP and DNS-over-TLS.
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ClientConnection/TcpClientConnection.cs` and
//! `TechnitiumLibrary.Net/Dns/ClientConnection/TlsClientConnection.cs` (GPL-3.0), translated to
//! Rust and modified.
//!
//! One long-lived connection per (server, proxy) carries pipelined queries (RFC 7766 section 6.2.1):
//! requests are written under a send lock, a reader task matches responses to waiting queries by
//! message ID, and a request whose ID is already in flight gets a new random ID. The connection is
//! re-established on the next query after it fails or stays idle for [`READ_IDLE_TIMEOUT`].

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use netronym_proto::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use super::{
    CONNECT_TIMEOUT, LastQueried, QueryResult, TLS_HANDSHAKE_TIMEOUT, TransportContext,
    parse_response, validate_response,
};
use crate::address::{Endpoint, NameServerAddress, Protocol};
use crate::error::ClientError;
use crate::proxy::{Proxy, connect_direct};
use crate::random::random_u16;
use crate::resolve::ensure_address;
use crate::tls::server_name;

pub const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

type Waiter = oneshot::Sender<Result<Vec<u8>, ClientError>>;

#[derive(Debug, Default)]
struct Pending {
    waiters: HashMap<u16, (u64, Waiter)>,
}

struct Active {
    writer: WriteHalf<Box<dyn Duplex>>,
    alive: Arc<AtomicBool>,
    generation: u64,
}

pub struct StreamConnection {
    server: NameServerAddress,
    proxy: Option<Arc<Proxy>>,
    ctx: TransportContext,
    active: tokio::sync::Mutex<Option<Active>>,
    pending: Arc<Mutex<Pending>>,
    generation: AtomicU64,
    last_queried: LastQueried,
}

impl std::fmt::Debug for StreamConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamConnection")
            .field("server", &self.server.to_string())
            .finish()
    }
}

/// Opens a TCP connection to `server`, directly or through `proxy`.
pub(crate) async fn open_tcp(
    server: &NameServerAddress,
    proxy: Option<&Arc<Proxy>>,
    ctx: &TransportContext,
) -> Result<TcpStream, ClientError> {
    let connect = async {
        match proxy {
            None => {
                let addr = ensure_address(server, ctx.resolver.as_ref(), ctx.ipv6).await?;
                if ctx.source.is_set() {
                    Ok(connect_from(addr, ctx.source).await?)
                } else {
                    Ok(connect_direct(&Endpoint::Ip(addr)).await?)
                }
            }
            Some(p) => {
                let target = server
                    .endpoint()
                    .ok_or_else(|| ClientError::NameServerLookup {
                        host: server.to_string(),
                        reason: "no address or name".into(),
                    })?;
                p.connect(&target).await
            }
        }
    };
    let stream = timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| ClientError::NoResponse(server.to_string()))??;
    let sock = socket2::SockRef::from(&stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(2));
    let _ = sock.set_tcp_keepalive(&keepalive);
    Ok(stream)
}

fn frame(wire: &[u8]) -> Result<Vec<u8>, ClientError> {
    let len = u16::try_from(wire.len())
        .map_err(|_| ClientError::Encode("message exceeds 65535 bytes".into()))?;
    let mut out = Vec::with_capacity(wire.len() + 2);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(wire);
    Ok(out)
}

impl StreamConnection {
    pub(crate) fn new(
        server: NameServerAddress,
        proxy: Option<Arc<Proxy>>,
        ctx: TransportContext,
    ) -> Self {
        StreamConnection {
            server,
            proxy,
            ctx,
            active: tokio::sync::Mutex::new(None),
            pending: Arc::new(Mutex::new(Pending::default())),
            generation: AtomicU64::new(0),
            last_queried: LastQueried::new(),
        }
    }

    pub(crate) fn last_queried(&self) -> Instant {
        self.last_queried.get()
    }

    async fn connect(&self) -> Result<Active, ClientError> {
        let tcp = open_tcp(&self.server, self.proxy.as_ref(), &self.ctx).await?;
        let stream: Box<dyn Duplex> = if self.server.protocol() == Protocol::Tls {
            let connector = TlsConnector::from(self.ctx.tls.dot());
            let name = server_name(&self.server.host())?;
            let tls = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
                .await
                .map_err(|_| ClientError::Tls(format!("handshake with {} timed out", self.server)))?
                .map_err(|e| ClientError::Tls(format!("{}: {e}", self.server)))?;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };
        let (reader, writer) = tokio::io::split(stream);
        let alive = Arc::new(AtomicBool::new(true));
        let generation = self.generation.fetch_add(1, Ordering::Relaxed) + 1;
        tokio::spawn(read_loop(
            reader,
            self.pending.clone(),
            alive.clone(),
            generation,
            self.server.to_string(),
        ));
        Ok(Active {
            writer,
            alive,
            generation,
        })
    }

    /// Registers a waiter and writes the request. Returns the ID it was sent with.
    async fn send(&self, request: &mut Message, waiter: Waiter) -> Result<u16, ClientError> {
        let mut active = self.active.lock().await;
        if active
            .as_ref()
            .is_none_or(|a| !a.alive.load(Ordering::Acquire))
        {
            *active = Some(self.connect().await?);
        }
        let Some(conn) = active.as_mut() else {
            return Err(ClientError::NoResponse(self.server.to_string()));
        };
        {
            let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            while p.waiters.contains_key(&request.header.id) {
                request.header.id = random_u16();
            }
            p.waiters
                .insert(request.header.id, (conn.generation, waiter));
        }
        let framed = request
            .to_wire()
            .map_err(|e| ClientError::Encode(e.to_string()))
            .and_then(|w| frame(&w));
        let result = match framed {
            Ok(f) => conn
                .writer
                .write_all(&f)
                .await
                .and(conn.writer.flush().await)
                .map_err(ClientError::from),
            Err(e) => Err(e),
        };
        if let Err(e) = result {
            conn.alive.store(false, Ordering::Release);
            *active = None;
            self.remove(request.header.id);
            return Err(e);
        }
        Ok(request.header.id)
    }

    fn remove(&self, id: u16) {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waiters
            .remove(&id);
    }

    pub async fn query(
        &self,
        request: &mut Message,
        t: Duration,
        retries: u32,
    ) -> Result<QueryResult, ClientError> {
        self.last_queried.touch();
        let mut first_error: Option<ClientError> = None;
        for attempt in 1..=retries {
            let started = Instant::now();
            let (tx, rx) = oneshot::channel();
            let id = match timeout(t, self.send(request, tx)).await {
                Err(_) => continue,
                Ok(Err(e)) => {
                    if attempt == retries && matches!(e, ClientError::Io(_)) {
                        return Err(e);
                    }
                    first_error.get_or_insert(e);
                    continue;
                }
                Ok(Ok(id)) => id,
            };
            let outcome = timeout(t, rx).await;
            self.remove(id);
            let raw = match outcome {
                Err(_) | Ok(Err(_)) => continue,
                Ok(Ok(Err(e))) => {
                    if attempt == retries && matches!(e, ClientError::Io(_)) {
                        return Err(e);
                    }
                    continue;
                }
                Ok(Ok(Ok(raw))) => raw,
            };
            let message = parse_response(&raw, &self.server)?;
            validate_response(request, &message, &self.server)?;
            return Ok(QueryResult {
                message,
                rtt: started.elapsed(),
            });
        }
        Err(first_error.unwrap_or_else(|| ClientError::NoResponse(self.server.to_string())))
    }
}

async fn read_loop(
    mut reader: ReadHalf<Box<dyn Duplex>>,
    pending: Arc<Mutex<Pending>>,
    alive: Arc<AtomicBool>,
    generation: u64,
    server: String,
) {
    let reason = loop {
        let read = async {
            let mut len = [0u8; 2];
            reader.read_exact(&mut len).await?;
            let mut msg = vec![0u8; u16::from_be_bytes(len) as usize];
            reader.read_exact(&mut msg).await?;
            Ok::<_, std::io::Error>(msg)
        };
        match timeout(READ_IDLE_TIMEOUT, read).await {
            Err(_) => break "connection idle".to_string(),
            Ok(Err(e)) => break e.to_string(),
            Ok(Ok(msg)) => {
                if msg.len() < 2 {
                    continue;
                }
                let id = u16::from_be_bytes([msg[0], msg[1]]);
                let waiter = {
                    let mut p = pending.lock().unwrap_or_else(|e| e.into_inner());
                    match p.waiters.get(&id) {
                        Some((g, _)) if *g == generation => p.waiters.remove(&id),
                        _ => None,
                    }
                };
                if let Some((_, w)) = waiter {
                    let _ = w.send(Ok(msg));
                }
            }
        }
    };
    alive.store(false, Ordering::Release);
    let failed: Vec<Waiter> = {
        let mut p = pending.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<u16> = p
            .waiters
            .iter()
            .filter(|(_, (g, _))| *g == generation)
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .filter_map(|id| p.waiters.remove(&id))
            .map(|(_, w)| w)
            .collect()
    };
    for w in failed {
        let _ = w.send(Err(ClientError::Io(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            format!("connection to {server} closed: {reason}"),
        ))));
    }
}

/// Connects from the configured source address.
async fn connect_from(
    addr: std::net::SocketAddr,
    source: super::SourceAddresses,
) -> std::io::Result<TcpStream> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };
    socket.bind(std::net::SocketAddr::new(source.for_remote(addr), 0))?;
    let s = socket.connect(addr).await?;
    s.set_nodelay(true)?;
    Ok(s)
}
