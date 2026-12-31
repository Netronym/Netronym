//! Synthetic probes: every `[probes] interval_secs` the server asks each of its own DNS
//! listeners a question through that listener's protocol (UDP, TCP, DoT, DoH, DoH3, DoQ), so a
//! listener that accepts nothing is noticed before a client complains.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/probes.rs` (Apache-2.0 OR MIT, used under MIT),
//! translated to Netronym's listeners and client and modified.
//!
//! ```toml
//! [probes]
//! enabled = true
//! interval_secs = 60     # 10..=86400; the first round runs 10 s after the listeners start
//! timeout_ms = 2000      # 100..=30000, per probe
//! cert_warn_days = 14    # 1..=365: certificates closer to expiry raise a server message
//! ```
//!
//! A probe is a real client of the listener (the upstream client, with certificate checks off
//! since it connects by IP), so it proves the whole path: socket, TLS, HTTP/2 or QUIC, the
//! pipeline. It asks `<random>.probe.netronym.invalid`, a name only this process knows: the
//! pipeline answers it NXDOMAIN at the very top, before access rules, rate limits, the query log,
//! statistics and metrics (see [`is_probe`]). Any well-formed response is a success.

use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netronym_client::{
    ClientSettings, ConnectionPool, DnsClient, NameServerAddress, Protocol, TlsSettings,
};
use netronym_proto::{Message, Name, Opcode, Question, Rtype};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;

use crate::listener::ListenerAddresses;

/// Failures in a row after which a target counts as failing.
pub const FAILING_AFTER: u32 = 2;
/// The delay before the first round, so the listeners are settled.
const FIRST_ROUND_AFTER: Duration = Duration::from_secs(10);
/// The file next to the data that holds this run's probe label.
pub const TOKEN_FILE: &str = "probe.token";
const PROBE_DOMAIN: &str = "probe.netronym.invalid.";

fn yes() -> bool {
    true
}

fn default_interval() -> u64 {
    60
}

fn default_timeout() -> u64 {
    2000
}

fn default_warn_days() -> u32 {
    14
}

/// `[probes]` in `netronym.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProbesConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_warn_days")]
    pub cert_warn_days: u32,
}

impl Default for ProbesConfig {
    fn default() -> Self {
        ProbesConfig {
            enabled: true,
            interval_secs: default_interval(),
            timeout_ms: default_timeout(),
            cert_warn_days: default_warn_days(),
        }
    }
}

impl ProbesConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(10..=86_400).contains(&self.interval_secs) {
            return Err("[probes] interval_secs must be 10 to 86400".into());
        }
        if !(100..=30_000).contains(&self.timeout_ms) {
            return Err("[probes] timeout_ms must be 100 to 30000".into());
        }
        if !(1..=365).contains(&self.cert_warn_days) {
            return Err("[probes] cert_warn_days must be 1 to 365".into());
        }
        Ok(())
    }
}

// ---- the probe name ---------------------------------------------------------------------------

/// This run's secret label: 16 hex digits, random at first use.
pub fn token() -> &'static str {
    static TOKEN: OnceLock<String> = OnceLock::new();
    TOKEN.get_or_init(|| {
        let mut b = [0u8; 8];
        if getrandom::fill(&mut b).is_err() {
            let t = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            b = (t as u64 ^ u64::from(std::process::id()).rotate_left(32)).to_le_bytes();
        }
        data_encoding::HEXLOWER.encode(&b)
    })
}

/// The probe name for a label (a token read from `probe.token`).
pub fn name_for(token: &str) -> Option<Name> {
    Name::parse(&format!("{token}.{PROBE_DOMAIN}")).ok()
}

/// `<token>.probe.netronym.invalid.`
pub fn probe_name() -> Name {
    probe_name_ref().clone()
}

fn probe_name_ref() -> &'static Name {
    static NAME: OnceLock<Name> = OnceLock::new();
    NAME.get_or_init(|| name_for(token()).unwrap_or_else(Name::root))
}

/// Whether `m` is one of our own probes: a plain query with exactly the probe name. Any other
/// name under `probe.netronym.invalid` is an ordinary query.
pub fn is_probe(m: &Message) -> bool {
    m.header.opcode == Opcode::QUERY
        && m.questions.len() == 1
        && m.questions[0].name == *probe_name_ref()
}

/// Whether a raw request is one of our probes, read off the header and the first question's
/// name without parsing the message. The listeners use it to answer probes without a concurrency
/// permit, so a busy server (all permits taken) is not mistaken for a stuck one. It agrees with
/// [`is_probe`] on every message that parses.
pub fn is_probe_packet(raw: &[u8]) -> bool {
    let name = probe_name_ref().as_wire();
    // Header: opcode QUERY (the flags' bits 3-6 clear) and exactly one question.
    raw.len() >= 12 + name.len() + 4
        && raw[2] & 0x78 == 0
        && raw[4..6] == [0, 1]
        && raw[12..12 + name.len()].eq_ignore_ascii_case(name)
}

/// Writes the label to `<data_dir>/probe.token` (readable by its user only), for
/// `netronymd healthcheck`.
pub fn write_token_file(data_dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(data_dir.join(TOKEN_FILE))?
        .write_all(token().as_bytes())
}

/// The label in `<data_dir>/probe.token`, when it is one.
pub fn read_token_file(data_dir: &Path) -> Option<String> {
    let t = std::fs::read_to_string(data_dir.join(TOKEN_FILE)).ok()?;
    let t = t.trim();
    (t.len() == 16 && t.bytes().all(|c| c.is_ascii_hexdigit())).then(|| t.to_owned())
}

/// The address a client reaches a listener at: a wildcard bind is asked on loopback.
pub fn reachable(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

fn random_id() -> u16 {
    let mut b = [0u8; 2];
    let _ = getrandom::fill(&mut b);
    u16::from_be_bytes(b)
}

fn query_for(name: &Name, id: u16) -> Message {
    Message::query(id, Question::new(name.clone(), Rtype::A))
}

/// Asks `addr` over UDP with a socket of its own: true on a response to our id (any rcode). For
/// the watchdog and `netronymd healthcheck`, which run outside the runtime.
pub fn ask_udp_blocking(addr: SocketAddr, name: &Name, wait: Duration) -> bool {
    let id = random_id();
    let Ok(wire) = query_for(name, id).to_wire() else {
        return false;
    };
    let bind = SocketAddr::new(
        match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
        0,
    );
    let Ok(sock) = UdpSocket::bind(bind) else {
        return false;
    };
    if sock.set_read_timeout(Some(wait)).is_err()
        || sock.connect(addr).is_err()
        || sock.send(&wire).is_err()
    {
        return false;
    }
    let mut buf = [0u8; 4096];
    // Each ask has its own socket, so a late answer to an earlier one cannot arrive here.
    sock.recv(&mut buf)
        .is_ok_and(|n| n >= 12 && buf[..2] == id.to_be_bytes() && buf[2] & 0x80 != 0)
}

// ---- results ----------------------------------------------------------------------------------

/// One listener's latest probe.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListenerProbe {
    /// `udp`, `tcp`, `dot`, `doh`, `doh3`, `doq`, `proxy` or `doh_plain`.
    pub protocol: String,
    /// The address asked (a wildcard listener is asked on loopback).
    pub address: String,
    /// Whether the last probe answered; absent while pending or skipped.
    pub ok: Option<bool>,
    pub latency_ms: Option<f64>,
    pub error: Option<String>,
    pub failures_in_row: u32,
    pub failures_total: u64,
    /// Unix seconds of the last success.
    pub last_success: Option<u64>,
    /// Unix seconds of the last probe.
    pub last_checked: Option<u64>,
    /// Why this listener is not probed.
    pub skipped: Option<String>,
}

impl ListenerProbe {
    fn new(t: &Target) -> Self {
        ListenerProbe {
            protocol: t.protocol.to_owned(),
            address: t.address.to_string(),
            ok: None,
            latency_ms: None,
            error: None,
            failures_in_row: 0,
            failures_total: 0,
            last_success: None,
            last_checked: None,
            skipped: t.skipped.map(str::to_owned),
        }
    }

    fn failing(&self) -> bool {
        self.skipped.is_none() && self.failures_in_row >= FAILING_AFTER
    }
}

/// The probes at a glance.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListenerProbeStatus {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Unix seconds of the last round.
    pub last_round: Option<u64>,
    pub results: Vec<ListenerProbe>,
}

/// One thing to probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub protocol: &'static str,
    pub address: SocketAddr,
    pub skipped: Option<&'static str>,
}

/// What to probe at the addresses the listeners bound: one target per address and protocol, a
/// wildcard asked on loopback, the same target once; PROXY-protocol and plain-HTTP listeners are
/// listed as skipped.
pub fn targets_for(a: &ListenerAddresses) -> Vec<Target> {
    let mut out: Vec<Target> = Vec::new();
    let mut add = |protocol: &'static str, list: &[SocketAddr], skipped: Option<&'static str>| {
        for addr in list {
            let t = Target {
                protocol,
                address: reachable(*addr),
                skipped,
            };
            if !out.contains(&t) {
                out.push(t);
            }
        }
    };
    add("udp", &a.udp, None);
    add("tcp", &a.tcp, None);
    add("dot", &a.dot, None);
    add("doh", &a.doh, None);
    add("doh3", &a.doh3, None);
    add("doq", &a.doq, None);
    add(
        "doh_plain",
        &a.doh_plain,
        Some("plain HTTP behind a reverse proxy; probe the proxy instead"),
    );
    add("proxy", &a.proxy, Some("needs a PROXY protocol header"));
    out
}

#[derive(Default)]
struct State {
    addresses: ListenerAddresses,
    targets: Vec<Target>,
    results: Vec<ListenerProbe>,
    last_round: Option<u64>,
    config: Option<ProbesConfig>,
}

/// The probes' state: what to ask, the latest results and failure counts.
pub struct ProbeService {
    state: Mutex<State>,
}

impl ProbeService {
    pub fn new() -> Arc<Self> {
        Arc::new(ProbeService {
            state: Mutex::new(State::default()),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the targets from the bound listeners.
    pub fn set_listeners(&self, r: &crate::Running) {
        self.set_addresses(&r.addresses());
    }

    pub fn set_addresses(&self, a: &ListenerAddresses) {
        let targets = targets_for(a);
        let mut st = self.state();
        st.addresses = a.clone();
        st.results = targets.iter().map(ListenerProbe::new).collect();
        st.targets = targets;
        st.last_round = None;
    }

    /// The addresses the targets were made from.
    pub fn addresses(&self) -> ListenerAddresses {
        self.state().addresses.clone()
    }

    /// Remembers the settings the status shows.
    pub fn set_config(&self, cfg: &ProbesConfig) {
        self.state().config = Some(cfg.clone());
    }

    /// Probes every [`ProbesConfig::interval_secs`] (the first round 10 s after the start), with
    /// the settings `config` gives each time; results are cleared while `enabled` is false.
    pub fn spawn(
        self: &Arc<Self>,
        config: impl Fn() -> ProbesConfig + Send + Sync + 'static,
    ) -> JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(FIRST_ROUND_AFTER).await;
            loop {
                let cfg = config();
                me.set_config(&cfg);
                if cfg.enabled {
                    me.round(&cfg).await;
                } else {
                    me.clear();
                }
                tokio::time::sleep(Duration::from_secs(cfg.interval_secs.max(10))).await;
            }
        })
    }

    /// One round now: every target at once, each within the timeout.
    pub async fn round(&self, cfg: &ProbesConfig) {
        let targets = self.state().targets.clone();
        let timeout = Duration::from_millis(cfg.timeout_ms);
        // A fresh pool per round, so each probe connects (and the listener accepts) again.
        let pool = Arc::new(ConnectionPool::default());
        let mut set = tokio::task::JoinSet::new();
        for (i, t) in targets.iter().enumerate() {
            if t.skipped.is_none() {
                let (t, pool) = (t.clone(), pool.clone());
                set.spawn(async move { (i, ask(&t, timeout, pool).await) });
            }
        }
        let mut outcomes: Vec<Option<Result<Duration, String>>> = vec![None; targets.len()];
        while let Some(done) = set.join_next().await {
            if let Ok((i, r)) = done
                && let Some(slot) = outcomes.get_mut(i)
            {
                *slot = Some(r);
            }
        }
        self.record(&targets, outcomes, unix_now());
    }

    /// Folds one round's outcomes (in `targets` order) into the results.
    fn record(
        &self,
        targets: &[Target],
        outcomes: Vec<Option<Result<Duration, String>>>,
        now: u64,
    ) {
        let mut st = self.state();
        if st.targets != targets {
            // The listeners changed under the round: its outcomes belong to the old targets.
            return;
        }
        for (r, outcome) in st.results.iter_mut().zip(outcomes) {
            match outcome {
                Some(Ok(took)) => {
                    r.ok = Some(true);
                    r.latency_ms = Some((took.as_secs_f64() * 100_000.0).round() / 100.0);
                    r.error = None;
                    r.failures_in_row = 0;
                    r.last_success = Some(now);
                    r.last_checked = Some(now);
                }
                Some(Err(e)) => {
                    r.ok = Some(false);
                    r.latency_ms = None;
                    r.error = Some(e);
                    r.failures_in_row = r.failures_in_row.saturating_add(1);
                    r.failures_total += 1;
                    r.last_checked = Some(now);
                }
                None => {}
            }
        }
        st.last_round = Some(now);
    }

    /// Back to "not probed" (probes are off).
    fn clear(&self) {
        let mut st = self.state();
        let totals: HashMap<(String, String), u64> = st
            .results
            .iter()
            .map(|r| ((r.protocol.clone(), r.address.clone()), r.failures_total))
            .collect();
        st.results = st
            .targets
            .iter()
            .map(|t| {
                let mut r = ListenerProbe::new(t);
                r.failures_total = totals
                    .get(&(r.protocol.clone(), r.address.clone()))
                    .copied()
                    .unwrap_or(0);
                r
            })
            .collect();
        st.last_round = None;
    }

    pub fn status(&self) -> ListenerProbeStatus {
        let st = self.state();
        let cfg = st.config.clone().unwrap_or_default();
        ListenerProbeStatus {
            enabled: cfg.enabled,
            interval_secs: cfg.interval_secs,
            last_round: st.last_round,
            results: st.results.clone(),
        }
    }

    /// The targets that failed [`FAILING_AFTER`] rounds in a row.
    pub fn failing(&self) -> Vec<ListenerProbe> {
        self.state()
            .results
            .iter()
            .filter(|r| r.failing())
            .cloned()
            .collect()
    }

    /// `netronym_probe_*` in the Prometheus text format (skipped and pending targets: nothing).
    pub fn render_metrics(&self, out: &mut String) {
        use std::fmt::Write as _;
        let st = self.state();
        let probed: Vec<&ListenerProbe> = st.results.iter().filter(|r| r.ok.is_some()).collect();
        if probed.is_empty() {
            return;
        }
        let label = |r: &ListenerProbe| {
            format!(
                "protocol=\"{}\",address=\"{}\"",
                crate::metrics::escape_label(&r.protocol),
                crate::metrics::escape_label(&r.address)
            )
        };
        let _ = writeln!(
            out,
            "# HELP netronym_probe_up 1 when the last probe of this listener was answered.\n\
             # TYPE netronym_probe_up gauge"
        );
        for r in &probed {
            let _ = writeln!(
                out,
                "netronym_probe_up{{{}}} {}",
                label(r),
                u8::from(r.ok == Some(true))
            );
        }
        let _ = writeln!(
            out,
            "# HELP netronym_probe_duration_seconds Time the last successful probe took.\n\
             # TYPE netronym_probe_duration_seconds gauge"
        );
        for r in probed.iter().filter(|r| r.latency_ms.is_some()) {
            let _ = writeln!(
                out,
                "netronym_probe_duration_seconds{{{}}} {}",
                label(r),
                r.latency_ms.unwrap_or(0.0) / 1000.0
            );
        }
        let _ = writeln!(
            out,
            "# HELP netronym_probe_failures_total Probes of this listener that failed since the start.\n\
             # TYPE netronym_probe_failures_total counter"
        );
        for r in &probed {
            let _ = writeln!(
                out,
                "netronym_probe_failures_total{{{}}} {}",
                label(r),
                r.failures_total
            );
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---- asking -----------------------------------------------------------------------------------

/// Asks one target the probe question; the time it took, or why it failed.
async fn ask(t: &Target, timeout: Duration, pool: Arc<ConnectionPool>) -> Result<Duration, String> {
    let name = probe_name();
    let id = random_id();
    let start = Instant::now();
    let work = async {
        if t.protocol == "doh3" {
            return ask_doh3(t.address, &query_for(&name, id), id).await;
        }
        let protocol = match t.protocol {
            "udp" => Protocol::Udp,
            "tcp" => Protocol::Tcp,
            "dot" => Protocol::Tls,
            "doq" => Protocol::Quic,
            _ => Protocol::Https,
        };
        let server = if protocol == Protocol::Https {
            NameServerAddress::parse_with_protocol(
                &format!("https://{}/dns-query", t.address),
                Protocol::Https,
            )
        } else {
            NameServerAddress::from_socket_addr(t.address, protocol)
        }
        .map_err(|e| e.to_string())?;
        let settings = ClientSettings {
            timeout,
            retries: 0,
            concurrency: 1,
            tls: Arc::new(TlsSettings::insecure()),
            pool,
            ..ClientSettings::default()
        };
        let client = DnsClient::new(vec![server], settings);
        let resp = client
            .raw_resolve(&query_for(&name, id))
            .await
            .map_err(|e| e.to_string())?;
        if resp.message.header.qr && resp.message.header.id == id {
            Ok(())
        } else {
            Err("the answer was not a response to the probe".into())
        }
    };
    match tokio::time::timeout(timeout, work).await {
        Ok(Ok(())) => Ok(start.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err("timed out".into()),
    }
}

/// DNS over HTTP/3: a `GET /dns-query?dns=...` on a QUIC connection with ALPN `h3`.
async fn ask_doh3(addr: SocketAddr, query: &Message, id: u16) -> Result<(), String> {
    use bytes::Buf;
    let mut tls = (*TlsSettings::insecure().dot()).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let bind = SocketAddr::new(
        match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        },
        0,
    );
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|e| e.to_string())?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
    let host = addr.ip().to_string();
    let conn = endpoint
        .connect(addr, &host)
        .map_err(|e| e.to_string())?
        .await
        .map_err(|e| e.to_string())?;
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| e.to_string())?;
    let driver =
        tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let result = async {
        let wire = query.to_wire().map_err(|e| e.to_string())?;
        let b64 = data_encoding::BASE64URL_NOPAD.encode(&wire);
        let authority = match addr {
            SocketAddr::V4(a) => a.to_string(),
            SocketAddr::V6(a) => a.to_string(),
        };
        let req = hyper::Request::get(format!("https://{authority}/dns-query?dns={b64}"))
            .header("accept", "application/dns-message")
            .body(())
            .map_err(|e| e.to_string())?;
        let mut stream = sender.send_request(req).await.map_err(|e| e.to_string())?;
        stream.finish().await.map_err(|e| e.to_string())?;
        let resp = stream.recv_response().await.map_err(|e| e.to_string())?;
        if resp.status() != 200 {
            return Err(format!("HTTP {}", resp.status()));
        }
        let mut body = Vec::new();
        while let Some(mut chunk) = stream.recv_data().await.map_err(|e| e.to_string())? {
            while chunk.has_remaining() {
                let c = chunk.chunk().to_vec();
                chunk.advance(c.len());
                body.extend(c);
            }
        }
        let m = Message::from_wire(&body).map_err(|e| e.to_string())?;
        if m.header.qr && m.header.id == id {
            Ok(())
        } else {
            Err("the answer was not a response to the probe".into())
        }
    }
    .await;
    conn.close(0u32.into(), b"");
    driver.abort();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn query(name: &str) -> Message {
        Message::query(1, Question::new(Name::parse(name).unwrap(), Rtype::A))
    }

    #[test]
    fn a_probe_is_recognised_on_the_raw_packet() {
        let probe = Message::query(7, Question::new(probe_name(), Rtype::A))
            .to_wire()
            .unwrap();
        assert!(is_probe_packet(&probe));
        let (m, _) = Message::from_wire_info(&probe).unwrap();
        assert!(is_probe(&m));
        let upper = Message::query(
            7,
            Question::new(
                Name::parse(&probe_name().to_string().to_uppercase()).unwrap(),
                Rtype::A,
            ),
        )
        .to_wire()
        .unwrap();
        assert!(is_probe_packet(&upper));
        // Another name under the probe domain, another opcode, a truncated packet.
        let other = query("x.probe.netronym.invalid.").to_wire().unwrap();
        assert!(!is_probe_packet(&other));
        let mut notify = probe.clone();
        notify[2] |= 4 << 3;
        assert!(!is_probe_packet(&notify));
        assert!(!is_probe_packet(&probe[..probe.len() - 4]));
        assert!(!is_probe_packet(&[]));
    }

    #[test]
    fn targets_follow_the_bound_addresses() {
        let a = ListenerAddresses {
            udp: vec![
                addr("0.0.0.0:5353"),
                addr("[::]:5353"),
                addr("0.0.0.0:5353"),
            ],
            tcp: vec![addr("192.168.1.2:53")],
            doh: vec![addr("0.0.0.0:443")],
            doh_plain: vec![addr("127.0.0.1:8053")],
            proxy: vec![addr("0.0.0.0:5354")],
            ..ListenerAddresses::default()
        };
        let t: Vec<(String, String, bool)> = targets_for(&a)
            .into_iter()
            .map(|t| {
                (
                    t.protocol.into(),
                    t.address.to_string(),
                    t.skipped.is_some(),
                )
            })
            .collect();
        let want = [
            ("udp", "127.0.0.1:5353", false),
            ("udp", "[::1]:5353", false),
            ("tcp", "192.168.1.2:53", false),
            ("doh", "127.0.0.1:443", false),
            ("doh_plain", "127.0.0.1:8053", true),
            ("proxy", "127.0.0.1:5354", true),
        ];
        assert_eq!(
            t,
            want.map(|(p, a, s)| (p.to_string(), a.to_string(), s))
                .to_vec()
        );
    }

    fn service(protocols: &[&'static str]) -> (Arc<ProbeService>, Vec<Target>) {
        let svc = ProbeService::new();
        let targets: Vec<Target> = protocols
            .iter()
            .map(|p| Target {
                protocol: p,
                address: addr("127.0.0.1:53"),
                skipped: None,
            })
            .collect();
        {
            let mut st = svc.state();
            st.results = targets.iter().map(ListenerProbe::new).collect();
            st.targets = targets.clone();
        }
        (svc, targets)
    }

    #[test]
    fn failures_in_row_reset_on_success() {
        let (svc, t) = service(&["udp", "tcp"]);
        let fail = || {
            vec![
                Some(Err("refused".to_string())),
                Some(Ok(Duration::from_millis(3))),
            ]
        };
        svc.record(&t, fail(), 100);
        assert!(svc.failing().is_empty());
        svc.record(&t, fail(), 160);
        let failing = svc.failing();
        assert_eq!(failing.len(), 1);
        assert_eq!(failing[0].protocol, "udp");
        assert_eq!(
            (failing[0].failures_in_row, failing[0].failures_total),
            (2, 2)
        );
        let r = &svc.status().results;
        assert_eq!(r[0].last_success, None);
        assert_eq!(r[1].last_success, Some(160));
        assert_eq!(r[1].latency_ms, Some(3.0));
        svc.record(&t, vec![Some(Ok(Duration::from_millis(1))), None], 220);
        let r = &svc.status().results;
        assert_eq!(
            (r[0].ok, r[0].failures_in_row, r[0].failures_total),
            (Some(true), 0, 2)
        );
        assert_eq!(r[0].last_success, Some(220));
        assert!(svc.failing().is_empty());
        // Outcomes of another set of targets are dropped.
        svc.record(&t[..1], vec![Some(Err("x".into()))], 300);
        assert_eq!(svc.status().last_round, Some(220));
    }

    #[test]
    fn clearing_forgets_the_state_but_not_the_failure_count() {
        let (svc, t) = service(&["udp"]);
        svc.record(&t, vec![Some(Err("e".into()))], 10);
        svc.clear();
        let st = svc.status();
        assert_eq!(st.last_round, None);
        assert_eq!(st.results[0].ok, None);
        assert_eq!(st.results[0].failures_total, 1);
    }

    #[test]
    fn only_the_secret_name_is_a_probe() {
        let secret = format!("{}.probe.netronym.invalid.", token());
        assert!(is_probe(&query(&secret)));
        assert!(is_probe(&query(&secret.to_ascii_uppercase())));
        assert!(!is_probe(&query("x.probe.netronym.invalid.")));
        assert!(!is_probe(&query("probe.netronym.invalid.")));
        assert!(!is_probe(&query(&format!("www.{secret}"))));
        let mut two = query(&secret);
        two.questions.push(two.questions[0].clone());
        assert!(!is_probe(&two));
        let mut notify = query(&secret);
        notify.header.opcode = Opcode::NOTIFY;
        assert!(!is_probe(&notify));
        assert_eq!(token().len(), 16);
        assert_eq!(probe_name(), name_for(token()).unwrap());
    }

    #[test]
    fn the_token_file_is_private_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read_token_file(dir.path()), None);
        write_token_file(dir.path()).unwrap();
        assert_eq!(read_token_file(dir.path()).as_deref(), Some(token()));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(TOKEN_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::write(dir.path().join(TOKEN_FILE), "not a token").unwrap();
        assert_eq!(read_token_file(dir.path()), None);
    }

    #[test]
    fn metrics_skip_what_was_not_probed() {
        let (svc, t) = service(&["udp", "tcp"]);
        let mut out = String::new();
        svc.render_metrics(&mut out);
        assert!(out.is_empty());
        svc.record(
            &t,
            vec![Some(Ok(Duration::from_millis(5))), Some(Err("no".into()))],
            1,
        );
        svc.render_metrics(&mut out);
        assert!(
            out.contains("netronym_probe_up{protocol=\"udp\",address=\"127.0.0.1:53\"} 1"),
            "{out}"
        );
        assert!(
            out.contains("netronym_probe_up{protocol=\"tcp\",address=\"127.0.0.1:53\"} 0"),
            "{out}"
        );
        assert!(
            out.contains(
                "netronym_probe_duration_seconds{protocol=\"udp\",address=\"127.0.0.1:53\"} 0.005"
            ),
            "{out}"
        );
        assert!(
            !out.contains("netronym_probe_duration_seconds{protocol=\"tcp\""),
            "{out}"
        );
        assert!(
            out.contains(
                "netronym_probe_failures_total{protocol=\"tcp\",address=\"127.0.0.1:53\"} 1"
            ),
            "{out}"
        );
    }

    #[test]
    fn configuration_ranges() {
        assert!(ProbesConfig::default().validate().is_ok());
        for (c, msg) in [
            (
                ProbesConfig {
                    interval_secs: 9,
                    ..Default::default()
                },
                "interval_secs must be 10 to 86400",
            ),
            (
                ProbesConfig {
                    timeout_ms: 99,
                    ..Default::default()
                },
                "timeout_ms must be 100 to 30000",
            ),
            (
                ProbesConfig {
                    cert_warn_days: 0,
                    ..Default::default()
                },
                "cert_warn_days must be 1 to 365",
            ),
            (
                ProbesConfig {
                    cert_warn_days: 366,
                    ..Default::default()
                },
                "cert_warn_days must be 1 to 365",
            ),
        ] {
            assert!(c.validate().unwrap_err().contains(msg));
        }
    }

    #[test]
    fn the_blocking_ask_sees_a_responder_and_a_silent_port() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = server.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let mut reply = buf[..n].to_vec();
            reply[2] |= 0x80;
            server.send_to(&reply, from).unwrap();
        });
        assert!(ask_udp_blocking(at, &probe_name(), Duration::from_secs(2)));
        t.join().unwrap();
        let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!ask_udp_blocking(
            silent.local_addr().unwrap(),
            &probe_name(),
            Duration::from_millis(100)
        ));
    }
}
