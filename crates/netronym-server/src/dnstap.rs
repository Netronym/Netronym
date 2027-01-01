//! dnstap output: client queries and responses as dnstap messages (`CLIENT_QUERY`,
//! `CLIENT_RESPONSE`) and, with `upstream = true`, queries to forwarders and authoritative
//! servers and their answers (`FORWARDER_*`, `RESOLVER_*`), over Frame Streams to a Unix
//! socket or a TCP address (`dnstap`, `dnstap-read`, `fstrm_capture`, Vector and others read it).
//!
//! Adapted from TelltaleDNS `crates/telltale/src/dnstap.rs` (Apache-2.0 OR MIT; used here under
//! the MIT license, see NOTICE): the Frame Streams writer (the bidirectional handshake, the
//! reconnect backoff, the drop policy) and the message encoding. Here the tap sits in
//! `Pipeline::handle_all`, so client messages carry the raw request and the response exactly as
//! sent, and upstream messages come from `netronym_client::observe`.
//!
//! ```toml
//! [dnstap]
//! socket = "/run/netronym/dnstap.sock"   # a Unix socket the reader listens on, or
//! # address = "127.0.0.1:6000"           # the reader's TCP address
//! client = true                          # CLIENT_QUERY / CLIENT_RESPONSE
//! upstream = false                       # FORWARDER_* and RESOLVER_*
//! sample_every = 1                       # 1 in N exchanges
//! queue = 10000                          # exchanges waiting for the writer
//! ```
//!
//! The query path never waits: a sampled exchange is copied into a bounded queue with
//! `try_send`, and a full queue (or a missing reader) drops the copy and counts it. A thread
//! named `dnstap` speaks Frame Streams and reconnects with a 1 s, doubling to 30 s, backoff.
//!
//! dnstap is an operator's wire-level tool: it ignores `query_log = false`, `[query_log]
//! ignored` and `anonymize_client_ip`, and keeps full addresses. Upstream messages are
//! re-encoded from the parsed message, so their bytes can differ from what went over the wire
//! (name compression). Probes are not sent.
//!
//! The protobuf field numbers are those of `dnstap.proto` from github.com/dnstap/dnstap.pb at
//! commit 687347e16beebce5e075ff654871584597b2341c (checked).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netronym_client::observe::{Exchange, Role};
use netronym_proto::Message;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::pipeline::{Protocol, RequestContext};
use crate::protobuf::{bytes, fixed32, uint};

const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";

/// Control frame types (Frame Streams).
const ACCEPT: u32 = 1;
const START: u32 = 2;
const STOP: u32 = 3;
const READY: u32 = 4;
#[cfg(test)]
const FINISH: u32 = 5;
const FIELD_CONTENT_TYPE: u32 = 1;

/// dnstap `Message.Type`.
const RESOLVER_QUERY: u64 = 3;
const RESOLVER_RESPONSE: u64 = 4;
const CLIENT_QUERY: u64 = 5;
const CLIENT_RESPONSE: u64 = 6;
const FORWARDER_QUERY: u64 = 7;
const FORWARDER_RESPONSE: u64 = 8;

/// Longest wait for the reader: connecting, its handshake reply, and each write. Without a write
/// timeout a reader that stops reading (its socket buffer full) parks the writer for good.
const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Frames written in one `write_all`.
const BATCH: usize = 64;

/// `[dnstap]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DnstapConfig {
    /// A Unix socket the reader listens on (relative: to the config file).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<PathBuf>,
    /// The reader's TCP address, `host:port`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Default: `server_domain`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Default: `Netronym <version>`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `CLIENT_QUERY` and `CLIENT_RESPONSE`.
    pub client: bool,
    /// `FORWARDER_*` and `RESOLVER_*`.
    pub upstream: bool,
    /// One exchange in N is sent.
    pub sample_every: u32,
    /// Exchanges waiting for the writer; more are dropped.
    pub queue: usize,
}

impl Default for DnstapConfig {
    fn default() -> DnstapConfig {
        DnstapConfig {
            socket: None,
            address: None,
            identity: None,
            version: None,
            client: true,
            upstream: false,
            sample_every: 1,
            queue: 10_000,
        }
    }
}

impl DnstapConfig {
    /// Whether anything is sent: a reader is named and a message kind is on.
    pub fn is_enabled(&self) -> bool {
        (self.socket.is_some() || self.address.is_some()) && (self.client || self.upstream)
    }

    /// Makes a relative socket path relative to `base`; checks the values.
    pub fn resolve(&mut self, base: &Path) -> Result<(), String> {
        if self.socket.is_some() && self.address.is_some() {
            return Err("[dnstap] set socket or address, not both".into());
        }
        if let Some(s) = &mut self.socket
            && s.is_relative()
        {
            *s = base.join(&*s);
        }
        if let Some(a) = &self.address {
            let (host, port) = a
                .trim_start_matches("tcp://")
                .rsplit_once(':')
                .ok_or_else(|| format!("[dnstap] address {a:?}: expected host:port"))?;
            if host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .is_empty()
            {
                return Err(format!("[dnstap] address {a:?}: no host"));
            }
            port.parse::<u16>()
                .map_err(|_| format!("[dnstap] address {a:?}: invalid port"))?;
        }
        if self.sample_every < 1 {
            return Err("[dnstap] sample_every must be at least 1".into());
        }
        if !(100..=1_000_000).contains(&self.queue) {
            return Err("[dnstap] queue must be between 100 and 1000000".into());
        }
        Ok(())
    }
}

static SENT: AtomicU64 = AtomicU64::new(0);
static DROPPED: AtomicU64 = AtomicU64::new(0);
static ACTIVE: AtomicBool = AtomicBool::new(false);
/// The newest tap's number (upper bits) and whether its reader is connected (bit 0), in one
/// word so that an older writer cannot set the flag after a newer tap's `start()` cleared it.
static LINK: AtomicU64 = AtomicU64::new(0);

/// Compare-and-swap loop on `LINK` (`fetch_update` is deprecated on the newest toolchains and
/// `try_update` is newer than the minimum supported one): stores `f(old)` unless it is `None`,
/// and returns the old value.
fn update_link(f: impl Fn(u64) -> Option<u64>) -> Option<u64> {
    let mut old = LINK.load(Ordering::Relaxed);
    loop {
        let new = f(old)?;
        match LINK.compare_exchange_weak(old, new, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(old),
            Err(now) => old = now,
        }
    }
}

fn connected() -> bool {
    LINK.load(Ordering::Relaxed) & 1 == 1
}

/// Tests that start a tap take turns: the connection gauge is process-wide.
#[cfg(test)]
pub(crate) static TEST_TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The generation of the tap that installed the upstream observer (0: none), so that a tap
/// that is dropped late (a request still held it) does not remove its successor's observer.
static OBSERVER_OWNER: std::sync::Mutex<u64> = std::sync::Mutex::new(0);

/// Turns the metrics off (dnstap was switched off).
pub(crate) fn deactivate() {
    ACTIVE.store(false, Ordering::Relaxed);
    LINK.fetch_and(!1, Ordering::Relaxed);
}

/// Appends `netronym_dnstap_*` in the Prometheus text format; nothing unless dnstap is on.
pub fn render_metrics(out: &mut String) {
    use std::fmt::Write as _;
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let _ = write!(
        out,
        "# HELP netronym_dnstap_messages_total dnstap frames written to the reader.\n\
         # TYPE netronym_dnstap_messages_total counter\n\
         netronym_dnstap_messages_total {}\n\
         # HELP netronym_dnstap_dropped_total Exchanges not delivered to the dnstap reader (queue full, no reader, or a failed write).\n\
         # TYPE netronym_dnstap_dropped_total counter\n\
         netronym_dnstap_dropped_total {}\n\
         # HELP netronym_dnstap_connected Whether the dnstap reader is connected.\n\
         # TYPE netronym_dnstap_connected gauge\n\
         netronym_dnstap_connected {}\n",
        SENT.load(Ordering::Relaxed),
        DROPPED.load(Ordering::Relaxed),
        u8::from(connected()),
    );
}

/// This tap's own counts, mirrored into the process-wide statics.
#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    dropped: AtomicU64,
}

impl Counters {
    fn sent(&self, n: u64) {
        self.sent.fetch_add(n, Ordering::Relaxed);
        SENT.fetch_add(n, Ordering::Relaxed);
    }

    fn dropped(&self, n: u64) {
        self.dropped.fetch_add(n, Ordering::Relaxed);
        DROPPED.fetch_add(n, Ordering::Relaxed);
    }
}

/// A message as copied from the query path.
enum Wire {
    Bytes(Vec<u8>),
    /// Encoded by the writer thread, off the query path.
    Message(Box<Message>),
}

impl Wire {
    fn bytes(&self) -> Option<std::borrow::Cow<'_, [u8]>> {
        match self {
            Wire::Bytes(b) => Some(std::borrow::Cow::Borrowed(b)),
            Wire::Message(m) => m.to_wire().ok().map(std::borrow::Cow::Owned),
        }
    }
}

/// Who the exchange was with.
enum Side {
    /// A client's query to us.
    Client {
        remote: SocketAddr,
        local: SocketAddr,
        protocol: Protocol,
    },
    /// Our query to an upstream.
    Upstream {
        role: Role,
        server: Option<SocketAddr>,
        protocol: netronym_client::Protocol,
    },
}

/// One sampled exchange.
struct Copy {
    side: Side,
    query: Wire,
    response: Option<Wire>,
    /// Wall clock of the query and of the response, in nanoseconds since the epoch.
    query_ns: u128,
    response_ns: u128,
}

/// The query path's handle: sampling and the queue.
pub struct Dnstap {
    config: DnstapConfig,
    /// The default identity the tap was started with (for the change check).
    default_identity: String,
    every: u64,
    seen_client: AtomicU64,
    seen_upstream: AtomicU64,
    tx: SyncSender<Copy>,
    counters: Arc<Counters>,
    generation: u64,
}

impl std::fmt::Debug for Dnstap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dnstap")
            .field("every", &self.every)
            .finish_non_exhaustive()
    }
}

/// Nanoseconds since the epoch.
pub fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

impl Dnstap {
    /// Starts the writer thread for `config` (already resolved and enabled). `identity` is used
    /// unless the configuration sets one. `None` when the thread cannot be started.
    pub fn start(config: &DnstapConfig, identity: &str) -> Option<Arc<Dnstap>> {
        let target = match (&config.socket, &config.address) {
            (Some(s), _) => Target::Unix(s.clone()),
            (None, Some(a)) => Target::Tcp(a.trim_start_matches("tcp://").to_owned()),
            (None, None) => return None,
        };
        let (tx, rx) = sync_channel::<Copy>(config.queue.max(1));
        let counters = Arc::new(Counters::default());
        // A new generation; the previous tap's connection state does not carry over.
        let previous = update_link(|s| Some(((s >> 1) + 1) << 1)).unwrap_or_default();
        let generation = (previous >> 1) + 1;
        let shown = config
            .identity
            .clone()
            .unwrap_or_else(|| identity.to_owned());
        let version = config
            .version
            .clone()
            .unwrap_or_else(|| format!("Netronym {}", env!("CARGO_PKG_VERSION")));
        let writer_counters = counters.clone();
        let spawned = std::thread::Builder::new()
            .name("dnstap".into())
            .spawn(move || {
                writer(
                    &target,
                    &rx,
                    shown.as_bytes(),
                    version.as_bytes(),
                    &writer_counters,
                    generation,
                );
            });
        if let Err(e) = spawned {
            warn!("dnstap disabled: cannot start its thread: {e}");
            return None;
        }
        info!(sample_every = config.sample_every, "dnstap output started");
        let tap = Arc::new(Dnstap {
            config: config.clone(),
            default_identity: identity.to_owned(),
            every: u64::from(config.sample_every.max(1)),
            seen_client: AtomicU64::new(0),
            seen_upstream: AtomicU64::new(0),
            tx,
            counters,
            generation,
        });
        if config.upstream {
            let weak: Weak<Dnstap> = Arc::downgrade(&tap);
            let mut owner = OBSERVER_OWNER.lock().unwrap_or_else(|e| e.into_inner());
            netronym_client::observe::set_exchange_observer(Some(Arc::new(move |e| {
                if let Some(t) = weak.upgrade() {
                    t.upstream(e);
                }
            })));
            *owner = generation;
        }
        ACTIVE.store(true, Ordering::Relaxed);
        Some(tap)
    }

    /// Whether this tap was started with these settings.
    pub fn matches(&self, config: &DnstapConfig, identity: &str) -> bool {
        self.config == *config && self.default_identity == identity
    }

    fn sampled(&self, seen: &AtomicU64) -> bool {
        seen.fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(self.every)
    }

    fn offer(&self, c: Copy) {
        if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) = self.tx.try_send(c) {
            self.counters.dropped(1);
        }
    }

    /// Offers one client exchange: the request as received and the response exactly as sent
    /// (`None`: the request was dropped). `query_ns` is when the request arrived.
    pub fn client(
        &self,
        ctx: &RequestContext,
        raw: &[u8],
        response: Option<&[u8]>,
        query_ns: u128,
    ) {
        if !self.config.client || !self.sampled(&self.seen_client) {
            return;
        }
        self.offer(Copy {
            side: Side::Client {
                remote: ctx.remote,
                local: ctx.local,
                protocol: ctx.protocol,
            },
            query: Wire::Bytes(raw.to_vec()),
            response: response.map(|r| Wire::Bytes(r.to_vec())),
            query_ns,
            response_ns: now_ns(),
        });
    }

    /// Offers one answered exchange with an upstream.
    fn upstream(&self, e: &Exchange<'_>) {
        if !self.sampled(&self.seen_upstream) {
            return;
        }
        self.offer(Copy {
            side: Side::Upstream {
                role: e.role,
                server: e.server,
                protocol: e.protocol,
            },
            query: Wire::Message(Box::new(e.query.clone())),
            response: Some(Wire::Message(Box::new(e.response.clone()))),
            query_ns: e
                .sent
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos()),
            response_ns: now_ns(),
        });
    }
}

impl Drop for Dnstap {
    fn drop(&mut self) {
        if self.config.upstream {
            let mut owner = OBSERVER_OWNER.lock().unwrap_or_else(|e| e.into_inner());
            if *owner == self.generation {
                netronym_client::observe::set_exchange_observer(None);
                *owner = 0;
            }
        }
    }
}

#[derive(Debug, Clone)]
enum Target {
    Unix(PathBuf),
    Tcp(String),
}

trait Stream: Read + Write + Send {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()>;
}

impl Stream for std::os::unix::net::UnixStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        std::os::unix::net::UnixStream::set_read_timeout(self, d)
    }
}

impl Stream for TcpStream {
    fn set_read_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        TcpStream::set_read_timeout(self, d)
    }
}

fn connect(t: &Target) -> std::io::Result<Box<dyn Stream>> {
    let mut s: Box<dyn Stream> = match t {
        Target::Unix(p) => {
            let s = std::os::unix::net::UnixStream::connect(p)?;
            s.set_read_timeout(Some(IO_TIMEOUT))?;
            s.set_write_timeout(Some(IO_TIMEOUT))?;
            Box::new(s)
        }
        Target::Tcp(a) => {
            use std::net::ToSocketAddrs as _;
            let addr = a
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| std::io::Error::other(format!("{a}: no address")))?;
            let s = TcpStream::connect_timeout(&addr, IO_TIMEOUT)?;
            s.set_read_timeout(Some(IO_TIMEOUT))?;
            s.set_write_timeout(Some(IO_TIMEOUT))?;
            s.set_nodelay(true)?;
            Box::new(s)
        }
    };
    // Bidirectional handshake: READY (our content type), the reader's ACCEPT, then START.
    s.write_all(&control(READY, true))?;
    let accepted = read_control(&mut *s)?;
    if accepted != ACCEPT {
        return Err(std::io::Error::other(format!(
            "expected ACCEPT, got control frame {accepted}"
        )));
    }
    s.write_all(&control(START, true))?;
    Ok(s)
}

/// A control frame: escape (0), length, type, and the content-type field.
fn control(kind: u32, with_type: bool) -> Vec<u8> {
    let mut body = kind.to_be_bytes().to_vec();
    if with_type {
        body.extend_from_slice(&FIELD_CONTENT_TYPE.to_be_bytes());
        body.extend_from_slice(&(CONTENT_TYPE.len() as u32).to_be_bytes());
        body.extend_from_slice(CONTENT_TYPE);
    }
    let mut f = 0u32.to_be_bytes().to_vec();
    f.extend_from_slice(&(body.len() as u32).to_be_bytes());
    f.extend(body);
    f
}

/// Reads one control frame and returns its type.
fn read_control(s: &mut dyn Stream) -> std::io::Result<u32> {
    let mut w = [0u8; 4];
    s.read_exact(&mut w)?;
    if u32::from_be_bytes(w) != 0 {
        return Err(std::io::Error::other("expected a control frame"));
    }
    s.read_exact(&mut w)?;
    let len = u32::from_be_bytes(w) as usize;
    if !(4..=512).contains(&len) {
        return Err(std::io::Error::other("bad control frame length"));
    }
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    Ok(u32::from_be_bytes([body[0], body[1], body[2], body[3]]))
}

/// Sets the flag only while `generation` is still the newest tap's.
fn set_connected(generation: u64, on: bool) {
    update_link(|s| (s >> 1 == generation).then_some((s & !1) | u64::from(on)));
}

fn writer(
    target: &Target,
    rx: &Receiver<Copy>,
    identity: &[u8],
    version: &[u8],
    counters: &Counters,
    generation: u64,
) {
    let mut conn: Option<Box<dyn Stream>> = None;
    let mut backoff = Duration::from_secs(1);
    let mut next_try = Instant::now();
    let mut warned = false;
    loop {
        let first = match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(c) => Some(c),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        if conn.is_none() && Instant::now() >= next_try {
            match connect(target) {
                Ok(s) => {
                    info!(?target, "dnstap: connected");
                    conn = Some(s);
                    backoff = Duration::from_secs(1);
                    warned = false;
                    set_connected(generation, true);
                }
                Err(e) => {
                    set_connected(generation, false);
                    if !warned {
                        warn!(?target, error = %e, "dnstap: cannot reach the reader; retrying (exchanges are dropped meanwhile)");
                        warned = true;
                    }
                    next_try = Instant::now() + backoff;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
        let Some(first) = first else {
            continue;
        };
        let mut batch = vec![first];
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(c) => batch.push(c),
                Err(_) => break,
            }
        }
        let Some(s) = conn.as_mut() else {
            counters.dropped(batch.len() as u64);
            continue;
        };
        let mut frames = Vec::with_capacity(1024 * batch.len());
        let mut count = 0u64;
        for c in &batch {
            let mut ok = false;
            for kind in kinds(c) {
                if let Some(payload) = encode(identity, version, kind, c) {
                    frames.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                    frames.extend(payload);
                    count += 1;
                    ok = true;
                }
            }
            if !ok {
                counters.dropped(1);
            }
        }
        match s.write_all(&frames) {
            Ok(()) => counters.sent(count),
            Err(e) => {
                if !warned {
                    warn!(?target, error = %e, "dnstap: the reader is not taking messages; reconnecting (exchanges are dropped meanwhile)");
                    warned = true;
                }
                counters.dropped(batch.len() as u64);
                conn = None;
                set_connected(generation, false);
                next_try = Instant::now() + backoff;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
    if let Some(mut s) = conn {
        // STOP, then the reader's FINISH (not waited for long).
        if s.write_all(&control(STOP, false)).is_ok() {
            let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
            let _ = read_control(&mut *s);
        }
    }
    set_connected(generation, false);
}

/// The message types of an exchange: the query, and the response when there is one.
fn kinds(c: &Copy) -> Vec<u64> {
    let (q, r) = match &c.side {
        Side::Client { .. } => (CLIENT_QUERY, CLIENT_RESPONSE),
        Side::Upstream {
            role: Role::Forwarder,
            ..
        } => (FORWARDER_QUERY, FORWARDER_RESPONSE),
        Side::Upstream {
            role: Role::Resolver,
            ..
        } => (RESOLVER_QUERY, RESOLVER_RESPONSE),
    };
    if c.response.is_some() {
        vec![q, r]
    } else {
        vec![q]
    }
}

/// `SocketFamily` and the address bytes; IPv4-mapped IPv6 addresses count as IPv4.
fn family_addr(ip: IpAddr) -> (u64, Vec<u8>) {
    match netronym_proto::net::canonical_ip(ip) {
        IpAddr::V4(v4) => (1, v4.octets().to_vec()),
        IpAddr::V6(v6) => (2, v6.octets().to_vec()),
    }
}

/// One `Dnstap` message wrapping a `Message` of type `kind`; `None` when an upstream message
/// cannot be encoded.
fn encode(identity: &[u8], version: &[u8], kind: u64, c: &Copy) -> Option<Vec<u8>> {
    let query = c.query.bytes()?;
    let response = match (&c.response, is_response(kind)) {
        (Some(r), true) => Some(r.bytes()?),
        _ => None,
    };
    let mut m = Vec::with_capacity(64 + query.len() + response.as_ref().map_or(0, |r| r.len()));
    uint(&mut m, 1, kind);
    match &c.side {
        Side::Client {
            remote,
            local,
            protocol,
        } => {
            let (family, addr) = family_addr(remote.ip());
            uint(&mut m, 2, family);
            // SocketProtocol: UDP 1, TCP 2, DOT 3, DOH 4, DOQ 7.
            uint(
                &mut m,
                3,
                match protocol {
                    Protocol::Udp => 1,
                    Protocol::Tcp => 2,
                    Protocol::Tls => 3,
                    Protocol::Https => 4,
                    Protocol::Quic => 7,
                },
            );
            bytes(&mut m, 4, &addr);
            let (local_family, local_addr) = family_addr(local.ip());
            if local_family == family {
                bytes(&mut m, 5, &local_addr);
            }
            uint(&mut m, 6, u64::from(remote.port()));
            if local_family == family {
                uint(&mut m, 7, u64::from(local.port()));
            }
        }
        // The upstream is the responder: response_address and response_port.
        Side::Upstream {
            server, protocol, ..
        } => {
            let proto = match protocol {
                netronym_client::Protocol::Udp => 1,
                netronym_client::Protocol::Tcp => 2,
                netronym_client::Protocol::Tls => 3,
                netronym_client::Protocol::Https => 4,
                netronym_client::Protocol::Quic => 7,
            };
            if let Some(a) = server {
                let (family, addr) = family_addr(a.ip());
                uint(&mut m, 2, family);
                uint(&mut m, 3, proto);
                bytes(&mut m, 5, &addr);
                uint(&mut m, 7, u64::from(a.port()));
            } else {
                uint(&mut m, 3, proto);
            }
        }
    }
    let secs = |ns: u128| u64::try_from(ns / 1_000_000_000).unwrap_or(0);
    let nanos = |ns: u128| u32::try_from(ns % 1_000_000_000).unwrap_or(0);
    uint(&mut m, 8, secs(c.query_ns));
    fixed32(&mut m, 9, nanos(c.query_ns));
    bytes(&mut m, 10, &query);
    if let Some(r) = response {
        uint(&mut m, 12, secs(c.response_ns));
        fixed32(&mut m, 13, nanos(c.response_ns));
        bytes(&mut m, 14, &r);
    }
    let mut d = Vec::with_capacity(m.len() + 64);
    bytes(&mut d, 1, identity);
    bytes(&mut d, 2, version);
    bytes(&mut d, 14, &m);
    uint(&mut d, 15, 1); // Dnstap.Type MESSAGE
    Some(d)
}

fn is_response(kind: u64) -> bool {
    matches!(
        kind,
        CLIENT_RESPONSE | FORWARDER_RESPONSE | RESOLVER_RESPONSE
    )
}

/// What the tests of the tap and of the pipeline need to play the reader.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::protobuf::{Fields, fields, first};

    pub(crate) enum Frame {
        Control(u32),
        Data(Vec<u8>),
    }

    pub(crate) fn read_frame(s: &mut impl Read) -> Frame {
        let mut w = [0u8; 4];
        s.read_exact(&mut w).unwrap();
        let len = u32::from_be_bytes(w) as usize;
        if len == 0 {
            s.read_exact(&mut w).unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(w) as usize];
            s.read_exact(&mut body).unwrap();
            return Frame::Control(u32::from_be_bytes(body[..4].try_into().unwrap()));
        }
        let mut f = vec![0u8; len];
        s.read_exact(&mut f).unwrap();
        Frame::Data(f)
    }

    /// The reader's side of the handshake.
    pub(crate) fn accept_handshake(s: &mut (impl Read + Write)) {
        assert!(matches!(read_frame(s), Frame::Control(READY)));
        s.write_all(&control(ACCEPT, true)).unwrap();
        assert!(matches!(read_frame(s), Frame::Control(START)));
    }

    /// The `Dnstap` message and its `Message`, decoded.
    pub(crate) fn message(frame: &[u8]) -> (Fields, Fields) {
        let top = fields(frame);
        assert_eq!(first(&top, 15).unwrap().varint(), 1, "Dnstap.Type MESSAGE");
        let inner = fields(first(&top, 14).unwrap().bytes());
        (top, inner)
    }

    pub(crate) fn finish() -> Vec<u8> {
        control(FINISH, false)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::testing::*;
    use super::*;
    use crate::protobuf::{Field, first};
    use netronym_proto::{Name, Question, Rtype};
    use std::os::unix::net::UnixListener;

    /// The connection gauge is process-wide: tests that start a tap take turns.
    fn serial() -> std::sync::MutexGuard<'static, ()> {
        TEST_TURN.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn ctx(protocol: Protocol) -> RequestContext {
        RequestContext {
            remote: "192.0.2.5:40000".parse().unwrap(),
            local: "192.0.2.1:53".parse().unwrap(),
            protocol,
            client_id: None,
        }
    }

    fn config(socket: &Path) -> DnstapConfig {
        DnstapConfig {
            socket: Some(socket.to_owned()),
            ..DnstapConfig::default()
        }
    }

    fn query_bytes() -> Vec<u8> {
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
            .to_vec()
    }

    #[test]
    fn frame_streams_handshake_and_messages() {
        let _turn = serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dnstap.sock");
        let l = UnixListener::bind(&path).unwrap();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            accept_handshake(&mut s);
            let mut frames = Vec::new();
            for _ in 0..2 {
                let Frame::Data(f) = read_frame(&mut s) else {
                    panic!("expected a data frame")
                };
                frames.push(f);
            }
            let stop = read_frame(&mut s);
            s.write_all(&finish()).unwrap();
            (frames, matches!(stop, Frame::Control(STOP)))
        });
        let mut cfg = config(&path);
        cfg.version = Some("v-test".into());
        let tap = Dnstap::start(&cfg, "node.example").unwrap();
        let raw = query_bytes();
        let mut response = raw.clone();
        response[2] = 0x81;
        let at = 1_700_000_000_123_456_789u128;
        tap.client(&ctx(Protocol::Tls), &raw, Some(&response), at);
        let (frames, stopped) = {
            // STOP comes when the tap is dropped and its queue is empty.
            std::thread::sleep(Duration::from_millis(300));
            drop(tap);
            reader.join().unwrap()
        };
        assert!(stopped, "STOP after the tap is dropped");
        for (i, f) in frames.iter().enumerate() {
            let (top, inner) = message(f);
            assert_eq!(first(&top, 1).unwrap().bytes(), b"node.example");
            assert_eq!(first(&top, 2).unwrap().bytes(), b"v-test");
            let kind = first(&inner, 1).unwrap().varint();
            assert_eq!(
                kind,
                if i == 0 {
                    CLIENT_QUERY
                } else {
                    CLIENT_RESPONSE
                }
            );
            assert_eq!(first(&inner, 2).unwrap().varint(), 1, "INET");
            assert_eq!(first(&inner, 3).unwrap().varint(), 3, "DOT");
            assert_eq!(first(&inner, 4).unwrap().bytes(), [192, 0, 2, 5]);
            assert_eq!(first(&inner, 5).unwrap().bytes(), [192, 0, 2, 1]);
            assert_eq!(first(&inner, 6).unwrap().varint(), 40000);
            assert_eq!(first(&inner, 7).unwrap().varint(), 53);
            assert_eq!(first(&inner, 8).unwrap().varint(), 1_700_000_000);
            assert_eq!(first(&inner, 9), Some(&Field::Fixed32(123_456_789)));
            assert_eq!(first(&inner, 10).unwrap().bytes(), raw);
            if kind == CLIENT_RESPONSE {
                assert_eq!(first(&inner, 14).unwrap().bytes(), response);
                assert!(first(&inner, 12).is_some() && first(&inner, 13).is_some());
            } else {
                assert!(first(&inner, 14).is_none());
            }
        }
    }

    #[test]
    fn tcp_target() {
        let _turn = serial();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            accept_handshake(&mut s);
            let Frame::Data(f) = read_frame(&mut s) else {
                panic!("expected a data frame")
            };
            f
        });
        let cfg = DnstapConfig {
            address: Some(addr.to_string()),
            ..DnstapConfig::default()
        };
        let tap = Dnstap::start(&cfg, "node").unwrap();
        let raw = query_bytes();
        tap.client(&ctx(Protocol::Udp), &raw, None, now_ns());
        let (_, inner) = message(&reader.join().unwrap());
        assert_eq!(first(&inner, 1).unwrap().varint(), CLIENT_QUERY);
        assert_eq!(first(&inner, 3).unwrap().varint(), 1, "UDP");
        assert_eq!(first(&inner, 10).unwrap().bytes(), raw);
    }

    #[test]
    fn sampling_and_dropped_without_reader() {
        let _turn = serial();
        let dir = tempfile::tempdir().unwrap();
        let cfg = DnstapConfig {
            sample_every: 2,
            ..config(&dir.path().join("missing.sock"))
        };
        let tap = Dnstap::start(&cfg, "node").unwrap();
        let raw = query_bytes();
        let began = Instant::now();
        for _ in 0..10 {
            tap.client(&ctx(Protocol::Udp), &raw, Some(&raw), now_ns());
        }
        assert!(began.elapsed() < Duration::from_secs(1));
        let deadline = Instant::now() + Duration::from_secs(10);
        while tap.counters.dropped.load(Ordering::Relaxed) < 5 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(tap.counters.dropped.load(Ordering::Relaxed), 5);
        assert_eq!(tap.counters.sent.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn full_queue_never_blocks() {
        let _turn = serial();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("stalled.sock");
        let l = UnixListener::bind(&path).unwrap();
        let (release, held) = std::sync::mpsc::channel::<()>();
        let reader = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            accept_handshake(&mut s);
            // Never reads again until released.
            let _ = held.recv();
        });
        let cfg = DnstapConfig {
            queue: 100,
            ..config(&path)
        };
        let tap = Dnstap::start(&cfg, "node").unwrap();
        // Let the writer connect first.
        std::thread::sleep(Duration::from_millis(300));
        let raw = vec![0x5a; 4096];
        let began = Instant::now();
        for _ in 0..20_000 {
            tap.client(&ctx(Protocol::Tcp), &raw, Some(&raw), now_ns());
        }
        assert!(
            began.elapsed() < Duration::from_secs(10),
            "{:?}",
            began.elapsed()
        );
        assert!(tap.counters.dropped.load(Ordering::Relaxed) > 0);
        drop(release);
        reader.join().unwrap();
    }

    /// A reload to a reader that is not there must not leave the old reader's `connected = 1`.
    #[test]
    fn connected_gauge_follows_the_newest_tap() {
        let _turn = serial();
        // start(): a reader that accepts the connection but never answers keeps the new
        // writer from touching the gauge, so only start() can have cleared it.
        let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        LINK.fetch_or(1, Ordering::Relaxed);
        let cfg = DnstapConfig {
            address: Some(silent.local_addr().unwrap().to_string()),
            ..DnstapConfig::default()
        };
        let tap = Dnstap::start(&cfg, "node").unwrap();
        assert!(!connected(), "cleared by start()");
        drop(tap);

        // The writer's failed connect: it first waits a second for a copy, so the gauge set
        // here is the one it must clear.
        let dir = tempfile::tempdir().unwrap();
        let tap = Dnstap::start(&config(&dir.path().join("missing.sock")), "node").unwrap();
        LINK.fetch_or(1, Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(10);
        while connected() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!connected(), "cleared by the failed connect");
        drop(tap);
    }

    #[test]
    fn upstream_messages() {
        let mut q = Message::query(
            7,
            Question::new(Name::parse("a.example.").unwrap(), Rtype::A),
        );
        q.header.rd = true;
        let mut r = q.clone();
        r.header.qr = true;
        for (role, kinds) in [
            (Role::Forwarder, (FORWARDER_QUERY, FORWARDER_RESPONSE)),
            (Role::Resolver, (RESOLVER_QUERY, RESOLVER_RESPONSE)),
        ] {
            let c = Copy {
                side: Side::Upstream {
                    role,
                    server: Some("9.9.9.9:853".parse().unwrap()),
                    protocol: netronym_client::Protocol::Tls,
                },
                query: Wire::Message(Box::new(q.clone())),
                response: Some(Wire::Message(Box::new(r.clone()))),
                query_ns: 1_700_000_000_000_000_000,
                response_ns: 1_700_000_000_500_000_000,
            };
            assert_eq!(super::kinds(&c), [kinds.0, kinds.1]);
            for kind in [kinds.0, kinds.1] {
                let (_, inner) = message(&encode(b"node", b"v", kind, &c).unwrap());
                assert_eq!(first(&inner, 1).unwrap().varint(), kind);
                assert_eq!(first(&inner, 2).unwrap().varint(), 1, "INET");
                assert_eq!(first(&inner, 3).unwrap().varint(), 3, "DOT");
                assert_eq!(first(&inner, 5).unwrap().bytes(), [9, 9, 9, 9]);
                assert_eq!(first(&inner, 7).unwrap().varint(), 853);
                assert!(first(&inner, 4).is_none(), "no client address");
                assert_eq!(first(&inner, 10).unwrap().bytes(), q.to_wire().unwrap());
                assert_eq!(first(&inner, 14).is_some(), kind == kinds.1);
            }
        }
    }

    #[test]
    fn config_checks() {
        let base = Path::new("/etc/netronym");
        let mut c: DnstapConfig =
            toml::from_str("socket = \"dnstap.sock\"\nsample_every = 3").unwrap();
        c.resolve(base).unwrap();
        assert_eq!(
            c.socket.as_deref(),
            Some(Path::new("/etc/netronym/dnstap.sock"))
        );
        assert!(c.is_enabled());
        assert!(!DnstapConfig::default().is_enabled());
        for bad in [
            "socket = \"a.sock\"\naddress = \"127.0.0.1:6000\"",
            "socket = \"a.sock\"\nsample_every = 0",
            "address = \"nope\"",
            "address = \"127.0.0.1:x\"",
            "socket = \"a.sock\"\nqueue = 10",
        ] {
            let mut c: DnstapConfig = toml::from_str(bad).unwrap();
            assert!(c.resolve(base).is_err(), "{bad}");
        }
    }
}
