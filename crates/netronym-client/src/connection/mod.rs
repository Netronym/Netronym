//! Per-transport connections and the connection pool.
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ClientConnection/DnsClientConnection.cs`: UDP queries use a fresh
//! socket each time; TCP, TLS, HTTPS and QUIC connections are pooled per (server, proxy) and reused
//! until idle for [`CONNECTION_EXPIRY`].

mod https;
mod quic;
pub(crate) mod stream;
mod udp;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use netronym_proto::{Message, Rcode};

use crate::Ipv6Mode;
use crate::address::{NameServerAddress, Protocol};
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::resolve::HostResolver;
use crate::tls::TlsSettings;

pub use https::HttpsConnection;
pub use quic::QuicConnection;
pub use stream::StreamConnection;

pub const CONNECTION_EXPIRY: Duration = Duration::from_secs(15 * 60);
/// Connect timeout for stream transports.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// The local addresses queries are sent from (unset: the OS chooses).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceAddresses {
    pub ipv4: Option<std::net::Ipv4Addr>,
    pub ipv6: Option<std::net::Ipv6Addr>,
}

impl SourceAddresses {
    /// The address to bind to for `remote` (port 0), unspecified when none is set.
    pub fn for_remote(&self, remote: std::net::SocketAddr) -> std::net::IpAddr {
        match remote {
            std::net::SocketAddr::V4(_) => {
                self.ipv4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED).into()
            }
            std::net::SocketAddr::V6(_) => {
                self.ipv6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED).into()
            }
        }
    }

    pub fn is_set(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_some()
    }
}

/// What a transport needs besides the server and the proxy.
#[derive(Debug, Clone)]
pub struct TransportContext {
    pub tls: Arc<TlsSettings>,
    pub resolver: Arc<dyn HostResolver>,
    pub ipv6: Ipv6Mode,
    pub source: SourceAddresses,
}

/// A parsed, validated response and its round trip time.
#[derive(Debug)]
pub struct QueryResult {
    pub message: Message,
    pub rtt: Duration,
}

/// Response matching (RFC 5452 section 9.1). QNAMEs are compared exactly,
/// including case, which is what makes 0x20 randomization effective.
pub(crate) fn validate_response(
    request: &Message,
    response: &Message,
    server: &NameServerAddress,
) -> Result<(), ClientError> {
    let invalid = |reason: &str| ClientError::Validation {
        server: server.to_string(),
        reason: reason.to_string(),
    };
    if !response.header.qr {
        return Err(invalid("QR flag not set to response (1)"));
    }
    if response.questions.len() == request.questions.len() {
        for (q, r) in request.questions.iter().zip(&response.questions) {
            if q.name.as_wire() != r.name.as_wire() {
                return Err(invalid("QNAME mismatch"));
            }
            if q.qtype != r.qtype {
                return Err(invalid("QTYPE mismatch"));
            }
            if q.qclass != r.qclass {
                return Err(invalid("QCLASS mismatch"));
            }
        }
    } else if !matches!(response.rcode, Rcode::FORMERR | Rcode::REFUSED) {
        return Err(invalid("question count mismatch"));
    }
    if response.header.id != request.header.id {
        return Err(ClientError::Spoofed {
            server: server.to_string(),
            reason: "query ID mismatch".into(),
        });
    }
    Ok(())
}

pub(crate) fn parse_response(
    raw: &[u8],
    server: &NameServerAddress,
) -> Result<Message, ClientError> {
    Message::from_wire(raw).map_err(|e| ClientError::Malformed {
        server: server.to_string(),
        reason: e.to_string(),
    })
}

/// A connection to one server over one transport.
#[derive(Debug, Clone)]
pub enum Connection {
    Udp(Box<udp::UdpConnection>),
    Stream(Arc<StreamConnection>),
    Https(Arc<HttpsConnection>),
    Quic(Arc<QuicConnection>),
}

impl Connection {
    /// Sends `request` with `retries` attempts of `timeout` each. The request ID may be changed
    /// to avoid collisions on a shared stream.
    pub async fn query(
        &self,
        request: &mut Message,
        timeout: Duration,
        retries: u32,
    ) -> Result<QueryResult, ClientError> {
        let retries = retries.max(1);
        match self {
            Connection::Udp(c) => c.query(request, timeout, retries).await,
            Connection::Stream(c) => c.query(request, timeout, retries).await,
            Connection::Https(c) => c.query(request, timeout, retries).await,
            Connection::Quic(c) => c.query(request, timeout, retries).await,
        }
    }
}

#[derive(Debug, Clone)]
enum PooledConnection {
    Stream(Arc<StreamConnection>),
    Https(Arc<HttpsConnection>),
    Quic(Arc<QuicConnection>),
}

impl PooledConnection {
    fn last_queried(&self) -> Instant {
        match self {
            PooledConnection::Stream(c) => c.last_queried(),
            PooledConnection::Https(c) => c.last_queried(),
            PooledConnection::Quic(c) => c.last_queried(),
        }
    }
}

type PoolKey = (NameServerAddress, String, u64);

/// Reusable stream/HTTPS/QUIC connections. Clients share [`ConnectionPool::global`] unless given
/// their own.
#[derive(Debug, Default)]
pub struct ConnectionPool {
    entries: Mutex<HashMap<PoolKey, PooledConnection>>,
}

static GLOBAL: LazyLock<Arc<ConnectionPool>> =
    LazyLock::new(|| Arc::new(ConnectionPool::default()));

impl ConnectionPool {
    pub fn global() -> Arc<ConnectionPool> {
        GLOBAL.clone()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|e| e.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(
        &self,
        server: &NameServerAddress,
        proxy: Option<&Arc<Proxy>>,
        ctx: &TransportContext,
    ) -> Connection {
        if server.protocol() == Protocol::Udp {
            return Connection::Udp(Box::new(udp::UdpConnection::new(
                server.clone(),
                proxy.cloned(),
                ctx.clone(),
            )));
        }
        let key = (
            server.clone(),
            proxy.map(|p| p.key()).unwrap_or_default(),
            ctx.tls.id(),
        );
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        entries.retain(|_, c| now.duration_since(c.last_queried()) < CONNECTION_EXPIRY);
        let entry = entries.entry(key).or_insert_with(|| {
            let (s, p, c) = (server.clone(), proxy.cloned(), ctx.clone());
            match server.protocol() {
                Protocol::Https => PooledConnection::Https(Arc::new(HttpsConnection::new(s, p, c))),
                Protocol::Quic => PooledConnection::Quic(Arc::new(QuicConnection::new(s, p, c))),
                _ => PooledConnection::Stream(Arc::new(StreamConnection::new(s, p, c))),
            }
        });
        match entry {
            PooledConnection::Stream(c) => Connection::Stream(c.clone()),
            PooledConnection::Https(c) => Connection::Https(c.clone()),
            PooledConnection::Quic(c) => Connection::Quic(c.clone()),
        }
    }
}

/// Last-use timestamp shared by pooled connections.
#[derive(Debug)]
pub(crate) struct LastQueried(Mutex<Instant>);

impl LastQueried {
    pub(crate) fn new() -> Self {
        LastQueried(Mutex::new(Instant::now()))
    }

    pub(crate) fn touch(&self) {
        if let Ok(mut g) = self.0.lock() {
            *g = Instant::now();
        }
    }

    pub(crate) fn get(&self) -> Instant {
        self.0.lock().map(|g| *g).unwrap_or_else(|_| Instant::now())
    }
}
