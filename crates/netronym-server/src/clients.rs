//! Runtime clients (AdGuard Home's runtime client index, Pi-hole's network table): what the
//! server learns about the addresses querying it, beyond the configured clients.
//!
//! - MAC addresses, from the kernel's neighbour table (netlink, `/proc/net/arp` as a fallback)
//!   and from DHCP leases, so `[[filtering.client]]` identifiers that are MAC addresses match;
//! - names, from the hosts files, DHCP leases and reverse lookups (PTR, asked of this server,
//!   so local zones answer first) of private addresses. They name clients in the query log and
//!   statistics, and match `host:<name>` client identifiers.
//!
//! ```toml
//! [runtime_clients]
//! neighbours = true      # read the neighbour table for MAC addresses (Linux)
//! rdns = true            # look up the names of private addresses
//! refresh_seconds = 60   # how often the neighbour table and leases are read
//! ```
//!
//! Every address that queries is remembered too (first and last seen, query count), so clients
//! show up even when no table names them: behind a router, on another VLAN, without a PTR
//! record. At most [`MAX_SEEN`] addresses are kept, for [`SEEN_FOR`] after their last query.
//!
//! An address the tables do not know yet is looked up in the background, so its first
//! queries may miss its MAC address or name; a MAC address is asked for again after
//! [`MAC_RETRY`], a name after [`RDNS_NEGATIVE`].

#[cfg(target_os = "linux")]
mod netlink;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, Instant};

use netronym_filter::{Filtering, RuntimeSource};
use netronym_proto::{Name, Question, Rdata, Rtype};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::dhcp::DhcpService;
use crate::pipeline::Pipeline;

/// How long an address whose MAC address is not known waits before it is asked for again.
pub const MAC_RETRY: Duration = Duration::from_secs(300);
/// How long a reverse lookup's name is kept.
pub const RDNS_POSITIVE: Duration = Duration::from_secs(3600);
/// How long a failed reverse lookup waits before it is tried again.
pub const RDNS_NEGATIVE: Duration = Duration::from_secs(600);
/// The shortest time between two reads of the neighbour table.
const MIN_REFRESH: Duration = Duration::from_secs(5);
const RDNS_TIMEOUT: Duration = Duration::from_secs(5);
/// The most querying addresses remembered.
pub const MAX_SEEN: usize = 4096;
/// How long an address is remembered after its last query.
pub const SEEN_FOR: Duration = Duration::from_secs(7 * 86400);
const RDNS_CONCURRENCY: usize = 4;

/// The `[runtime_clients]` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RuntimeClientsConfig {
    /// Read the kernel's neighbour table for MAC addresses (Linux; in a container, only with
    /// host networking).
    pub neighbours: bool,
    /// Look up the names of private addresses (RFC 1918, CGNAT, ULA, link-local, loopback).
    pub rdns: bool,
    /// How often the neighbour table and DHCP leases are read, seconds (at least 5).
    pub refresh_seconds: u64,
}

impl Default for RuntimeClientsConfig {
    fn default() -> Self {
        RuntimeClientsConfig {
            neighbours: true,
            rdns: true,
            refresh_seconds: 60,
        }
    }
}

/// A MAC address (EUI-48 or EUI-64), without allocation.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mac {
    len: u8,
    bytes: [u8; 8],
}

impl Mac {
    /// 6 or 8 bytes, not all zero.
    pub fn new(b: &[u8]) -> Option<Mac> {
        if !(b.len() == 6 || b.len() == 8) || b.iter().all(|&x| x == 0) {
            return None;
        }
        let mut bytes = [0; 8];
        bytes[..b.len()].copy_from_slice(b);
        Some(Mac {
            len: b.len() as u8,
            bytes,
        })
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, b) in self.as_slice().iter().enumerate() {
            if i > 0 {
                f.write_str(":")?;
            }
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// One runtime client, as the API lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeClient {
    pub ip: IpAddr,
    /// `aa:bb:cc:dd:ee:ff`, when known.
    pub mac: Option<String>,
    /// The name from the most trusted source.
    pub name: Option<String>,
    pub source: Option<RuntimeSource>,
    /// When it last queried this server (Unix milliseconds), if it has since the start.
    pub last_seen_ms: Option<u64>,
    /// When it first queried since the start (Unix milliseconds).
    pub first_seen_ms: Option<u64>,
    /// Queries since the start.
    pub queries: u64,
}

/// What is known about a querying address; updated without a write lock on each query.
#[derive(Debug)]
struct Seen {
    first_ms: u64,
    last_ms: AtomicU64,
    queries: AtomicU64,
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

#[derive(Debug, Clone, Default)]
struct Tables {
    /// From the neighbour table, then DHCP leases over it.
    macs: HashMap<IpAddr, Mac>,
    dhcp_names: HashMap<IpAddr, String>,
    /// Reverse lookups: the name (none when the lookup failed) and until when it holds.
    rdns: HashMap<IpAddr, (Option<String>, Instant)>,
    /// Addresses whose MAC address was asked for, until when not to ask again.
    mac_asked: HashMap<IpAddr, Instant>,
}

enum Ask {
    Mac(IpAddr),
    Rdns(IpAddr),
}

/// The runtime client tables, read on every request and written by a background task.
#[derive(Default)]
pub struct ClientDirectory {
    tables: RwLock<Arc<Tables>>,
    seen: RwLock<HashMap<IpAddr, Arc<Seen>>>,
    config: RwLock<RuntimeClientsConfig>,
    dhcp: RwLock<Option<Arc<DhcpService>>>,
    asks: Mutex<Option<mpsc::Sender<Ask>>>,
}

impl fmt::Debug for ClientDirectory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientDirectory")
            .field(
                "config",
                &*self.config.read().unwrap_or_else(|e| e.into_inner()),
            )
            .finish_non_exhaustive()
    }
}

/// Addresses that get reverse lookups: names for them are local, not on the internet.
/// Forgets addresses that have not queried for [`SEEN_FOR`].
fn prune_seen(seen: &mut HashMap<IpAddr, Arc<Seen>>, now: u64) {
    let cutoff = now.saturating_sub(SEEN_FOR.as_millis() as u64);
    seen.retain(|_, s| s.last_ms.load(Ordering::Relaxed) >= cutoff);
}

pub fn is_private(ip: IpAddr) -> bool {
    match netronym_proto::net::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            v6.is_loopback() || (s & 0xfe00) == 0xfc00 || (s & 0xffc0) == 0xfe80
        }
    }
}

/// The reverse lookup name of `ip`.
pub fn reverse_name(ip: IpAddr) -> Option<Name> {
    let text = match netronym_proto::net::canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let mut s = String::with_capacity(73);
            for b in v6.octets().iter().rev() {
                use std::fmt::Write;
                let _ = write!(s, "{:x}.{:x}.", b & 0xf, b >> 4);
            }
            s.push_str("ip6.arpa.");
            s
        }
    };
    text.parse().ok()
}

impl ClientDirectory {
    pub fn new(config: RuntimeClientsConfig) -> ClientDirectory {
        ClientDirectory {
            config: RwLock::new(config),
            ..ClientDirectory::default()
        }
    }

    fn tables(&self) -> Arc<Tables> {
        self.tables
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn update(&self, f: impl FnOnce(&mut Tables)) {
        let mut cur = self.tables.write().unwrap_or_else(|e| e.into_inner());
        let mut t = (**cur).clone();
        f(&mut t);
        *cur = Arc::new(t);
    }

    pub fn config(&self) -> RuntimeClientsConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Applies new settings; returns whether they changed.
    pub fn reconfigure(&self, config: &RuntimeClientsConfig) -> bool {
        let mut cur = self.config.write().unwrap_or_else(|e| e.into_inner());
        if *cur == *config {
            return false;
        }
        *cur = config.clone();
        drop(cur);
        self.update(|t| {
            if !config.neighbours {
                t.mac_asked.clear();
            }
            if !config.rdns {
                t.rdns.clear();
            }
        });
        true
    }

    /// Reads DHCP leases from `service` from now on.
    pub fn set_dhcp(&self, service: Arc<DhcpService>) {
        *self.dhcp.write().unwrap_or_else(|e| e.into_inner()) = Some(service);
    }

    fn ask(&self, a: Ask) {
        if let Some(tx) = &*self.asks.lock().unwrap_or_else(|e| e.into_inner()) {
            let _ = tx.try_send(a);
        }
    }

    /// The MAC address of `ip`, when known; an unknown address is looked up in the background.
    pub fn mac(&self, ip: IpAddr) -> Option<Mac> {
        let ip = netronym_proto::net::canonical_ip(ip);
        let ask = {
            let t = self.tables.read().unwrap_or_else(|e| e.into_inner());
            if let Some(m) = t.macs.get(&ip) {
                return Some(*m);
            }
            t.mac_asked
                .get(&ip)
                .is_none_or(|&until| until <= Instant::now())
        };
        if ask && !ip.is_loopback() && !ip.is_unspecified() {
            self.ask(Ask::Mac(ip));
        }
        None
    }

    /// The name of `ip` and where it came from: the hosts files, then DHCP leases, then a
    /// reverse lookup (started in the background when there is none yet or it is old).
    pub fn name(
        &self,
        ip: IpAddr,
        filtering: Option<&Filtering>,
    ) -> Option<(String, RuntimeSource)> {
        let ip = netronym_proto::net::canonical_ip(ip);
        if let Some(n) = filtering.and_then(|f| f.hosts_name(ip)) {
            return Some((n.to_string(), RuntimeSource::HostsFile));
        }
        let (found, ask) = {
            let t = self.tables.read().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = t.dhcp_names.get(&ip) {
                return Some((n.clone(), RuntimeSource::Dhcp));
            }
            match t.rdns.get(&ip) {
                Some((n, until)) => (n.clone(), *until <= Instant::now()),
                None => (None, true),
            }
        };
        if ask && is_private(ip) && !ip.is_unspecified() && self.config().rdns {
            self.ask(Ask::Rdns(ip));
        }
        found.map(|n| (n, RuntimeSource::Rdns))
    }

    /// Notes a query from `ip`.
    pub fn saw(&self, ip: IpAddr) {
        let ip = netronym_proto::net::canonical_ip(ip);
        let now = unix_ms();
        if let Some(s) = self.seen.read().unwrap_or_else(|e| e.into_inner()).get(&ip) {
            s.last_ms.store(now, Ordering::Relaxed);
            s.queries.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut seen = self.seen.write().unwrap_or_else(|e| e.into_inner());
        if seen.len() >= MAX_SEEN && !seen.contains_key(&ip) {
            prune_seen(&mut seen, now);
            if seen.len() >= MAX_SEEN
                && let Some(oldest) = seen
                    .iter()
                    .min_by_key(|(_, s)| s.last_ms.load(Ordering::Relaxed))
                    .map(|(ip, _)| *ip)
            {
                seen.remove(&oldest);
            }
        }
        let s = seen.entry(ip).or_insert_with(|| {
            Arc::new(Seen {
                first_ms: now,
                last_ms: AtomicU64::new(now),
                queries: AtomicU64::new(0),
            })
        });
        s.last_ms.store(now, Ordering::Relaxed);
        s.queries.fetch_add(1, Ordering::Relaxed);
    }

    /// Every address that queried, or has a MAC address or a name, by address.
    pub fn list(&self, filtering: Option<&Filtering>) -> Vec<RuntimeClient> {
        let t = self.tables();
        let seen: Vec<(IpAddr, Arc<Seen>)> = self
            .seen
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(ip, s)| (*ip, s.clone()))
            .collect();
        let seen: HashMap<IpAddr, Arc<Seen>> = seen.into_iter().collect();
        let mut ips: Vec<IpAddr> = t
            .macs
            .keys()
            .chain(seen.keys())
            .chain(t.dhcp_names.keys())
            .chain(
                t.rdns
                    .iter()
                    .filter(|(_, (n, _))| n.is_some())
                    .map(|(ip, _)| ip),
            )
            .copied()
            .collect();
        ips.sort_unstable();
        ips.dedup();
        ips.into_iter()
            .map(|ip| {
                let named = self.name_without_lookup(&t, ip, filtering);
                let s = seen.get(&ip);
                RuntimeClient {
                    ip,
                    mac: t.macs.get(&ip).map(Mac::to_string),
                    source: named.as_ref().map(|n| n.1),
                    name: named.map(|n| n.0),
                    last_seen_ms: s.map(|s| s.last_ms.load(Ordering::Relaxed)),
                    first_seen_ms: s.map(|s| s.first_ms),
                    queries: s.map_or(0, |s| s.queries.load(Ordering::Relaxed)),
                }
            })
            .collect()
    }

    fn name_without_lookup(
        &self,
        t: &Tables,
        ip: IpAddr,
        filtering: Option<&Filtering>,
    ) -> Option<(String, RuntimeSource)> {
        if let Some(n) = filtering.and_then(|f| f.hosts_name(ip)) {
            return Some((n.to_string(), RuntimeSource::HostsFile));
        }
        if let Some(n) = t.dhcp_names.get(&ip) {
            return Some((n.clone(), RuntimeSource::Dhcp));
        }
        t.rdns
            .get(&ip)
            .and_then(|(n, _)| n.clone())
            .map(|n| (n, RuntimeSource::Rdns))
    }

    /// Replaces the neighbour table entries and DHCP leases (what a refresh reads).
    #[doc(hidden)]
    pub fn set_tables(
        &self,
        neighbours: Vec<(IpAddr, Mac)>,
        leases: Vec<(IpAddr, Mac, Option<String>)>,
    ) {
        let now = Instant::now();
        self.update(|t| {
            t.macs = neighbours
                .into_iter()
                .map(|(ip, m)| (netronym_proto::net::canonical_ip(ip), m))
                .collect();
            t.dhcp_names.clear();
            for (ip, m, name) in leases {
                let ip = netronym_proto::net::canonical_ip(ip);
                t.macs.insert(ip, m);
                if let Some(n) = name.filter(|n| !n.is_empty()) {
                    t.dhcp_names.insert(ip, n);
                }
            }
            t.mac_asked
                .retain(|ip, until| *until > now && !t.macs.contains_key(ip));
            // Old names are kept a day past their time, for the query log.
            t.rdns
                .retain(|_, (_, until)| *until + Duration::from_secs(86400) > now);
        });
    }

    fn refresh(&self) {
        prune_seen(
            &mut self.seen.write().unwrap_or_else(|e| e.into_inner()),
            unix_ms(),
        );
        let neighbours = if self.config().neighbours {
            read_neighbours()
        } else {
            Vec::new()
        };
        let leases = self
            .dhcp
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|d| {
                d.active()
                    .into_iter()
                    .filter_map(|(ip, mac, name)| Some((IpAddr::V4(ip), Mac::new(&mac)?, name)))
                    .collect()
            })
            .unwrap_or_default();
        self.set_tables(neighbours, leases);
    }

    /// Starts the background task: periodic refreshes, lookups of unknown addresses.
    pub fn spawn(self: &Arc<Self>, pipeline: Weak<Pipeline>) -> tokio::task::JoinHandle<()> {
        let (tx, rx) = mpsc::channel(1024);
        *self.asks.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        tokio::spawn(run(self.clone(), pipeline, rx))
    }
}

async fn run(dir: Arc<ClientDirectory>, pipeline: Weak<Pipeline>, mut rx: mpsc::Receiver<Ask>) {
    let limit = Arc::new(tokio::sync::Semaphore::new(RDNS_CONCURRENCY));
    let mut last = Instant::now() - Duration::from_secs(86400);
    let mut macs_wanted = false;
    loop {
        let period = Duration::from_secs(dir.config().refresh_seconds).max(MIN_REFRESH);
        let mut due = last + period;
        if macs_wanted {
            due = due.min(last + MIN_REFRESH);
        }
        tokio::select! {
            _ = tokio::time::sleep_until(due.into()) => {}
            ask = rx.recv() => match ask {
                None => return,
                Some(Ask::Mac(ip)) => {
                    dir.update(|t| {
                        t.mac_asked.insert(ip, Instant::now() + MAC_RETRY);
                    });
                    macs_wanted = true;
                }
                Some(Ask::Rdns(ip)) => {
                    let pending = dir.tables().rdns.get(&ip).is_some_and(|(_, u)| *u > Instant::now());
                    if !pending {
                        dir.update(|t| {
                            let old = t.rdns.get(&ip).and_then(|(n, _)| n.clone());
                            t.rdns.insert(ip, (old, Instant::now() + RDNS_TIMEOUT * 2));
                        });
                        let (dir, pipeline, limit) = (dir.clone(), pipeline.clone(), limit.clone());
                        tokio::spawn(async move {
                            let Ok(_permit) = limit.acquire().await else { return };
                            let Some(p) = pipeline.upgrade() else { return };
                            let name = lookup_name(&p, ip).await;
                            let hold = if name.is_some() { RDNS_POSITIVE } else { RDNS_NEGATIVE };
                            dir.update(|t| {
                                t.rdns.insert(ip, (name, Instant::now() + hold));
                            });
                        });
                    }
                }
            }
        }
        if Instant::now() >= due {
            let d = dir.clone();
            let _ = tokio::task::spawn_blocking(move || d.refresh()).await;
            last = Instant::now();
            macs_wanted = false;
        }
    }
}

async fn lookup_name(pipeline: &Pipeline, ip: IpAddr) -> Option<String> {
    let q = Question::new(reverse_name(ip)?, Rtype::PTR);
    let answer = pipeline.direct_query(q, false, RDNS_TIMEOUT).await?;
    answer.answers.iter().find_map(|r| match &r.rdata {
        Rdata::Ptr(n) => {
            let mut s = n.to_string();
            if s.len() > 1 && s.ends_with('.') {
                s.pop();
            }
            Some(s)
        }
        _ => None,
    })
}

/// The kernel's neighbour table: addresses with a usable link-layer address.
fn read_neighbours() -> Vec<(IpAddr, Mac)> {
    #[cfg(target_os = "linux")]
    {
        match netlink::neighbours() {
            Ok(v) => return v,
            Err(e) => {
                tracing::debug!(error = %e, "netlink neighbour dump failed; reading /proc/net/arp")
            }
        }
        match std::fs::read_to_string("/proc/net/arp") {
            Ok(text) => parse_proc_arp(&text),
            Err(e) => {
                tracing::debug!(error = %e, "neighbour table unavailable");
                Vec::new()
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    Vec::new()
}

/// `/proc/net/arp`: complete entries (flag 0x2) only.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_arp(text: &str) -> Vec<(IpAddr, Mac)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let ip: IpAddr = f.first()?.parse().ok()?;
            let flags = u32::from_str_radix(f.get(2)?.trim_start_matches("0x"), 16).ok()?;
            if flags & 0x2 == 0 {
                return None;
            }
            let mac = Mac::new(&netronym_filter::parse_mac(f.get(3)?)?)?;
            Some((ip, mac))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn querying_addresses_are_listed_without_a_mac_or_name() {
        let dir = ClientDirectory::new(RuntimeClientsConfig {
            rdns: false,
            ..RuntimeClientsConfig::default()
        });
        let a: IpAddr = "10.35.70.20".parse().unwrap();
        dir.saw(a);
        dir.saw(a);
        dir.saw("::ffff:10.35.70.21".parse().unwrap());
        let list = dir.list(None);
        let ips: Vec<String> = list.iter().map(|c| c.ip.to_string()).collect();
        assert_eq!(ips, ["10.35.70.20", "10.35.70.21"]);
        assert_eq!(list[0].queries, 2);
        assert!(list[0].last_seen_ms >= list[0].first_seen_ms);
        assert!(list[0].mac.is_none() && list[0].name.is_none());
    }

    #[test]
    fn seen_addresses_are_bounded_and_forgotten() {
        let dir = ClientDirectory::default();
        for i in 0..MAX_SEEN as u32 + 10 {
            dir.saw(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)));
        }
        let seen = dir.seen.read().unwrap();
        assert_eq!(seen.len(), MAX_SEEN);
        assert!(seen.contains_key(&IpAddr::V4(std::net::Ipv4Addr::from(
            0x0a00_0000 + MAX_SEEN as u32 + 9
        ))));
        drop(seen);
        let later = unix_ms() + SEEN_FOR.as_millis() as u64 + 1;
        prune_seen(&mut dir.seen.write().unwrap(), later);
        assert!(dir.seen.read().unwrap().is_empty());
    }

    fn mac(s: &str) -> Mac {
        Mac::new(&netronym_filter::parse_mac(s).unwrap()).unwrap()
    }

    #[test]
    fn mac_text() {
        assert_eq!(mac("AA-BB-CC-00-01-02").to_string(), "aa:bb:cc:00:01:02");
        assert!(Mac::new(&[0; 6]).is_none());
        assert!(Mac::new(&[1; 5]).is_none());
    }

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("192.168.1.20".parse().unwrap())
                .unwrap()
                .to_string(),
            "20.1.168.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_name("::ffff:10.0.0.1".parse().unwrap())
                .unwrap()
                .to_string(),
            "1.0.0.10.in-addr.arpa."
        );
        assert_eq!(
            reverse_name("fd00::1".parse().unwrap())
                .unwrap()
                .to_string(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa."
        );
    }

    #[test]
    fn private_addresses() {
        for a in [
            "10.1.2.3",
            "192.168.0.1",
            "172.20.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "127.0.0.1",
            "fd12::1",
            "fe80::1",
            "::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(is_private(a.parse().unwrap()), "{a}");
        }
        for a in ["8.8.8.8", "100.128.0.1", "2001:db8::1", "172.32.0.1"] {
            assert!(!is_private(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn proc_arp() {
        let text = "IP address       HW type     Flags       HW address            Mask     Device\n\
            192.168.1.10     0x1         0x2         aa:bb:cc:dd:ee:01     *        eth0\n\
            192.168.1.11     0x1         0x0         00:00:00:00:00:00     *        eth0\n\
            192.168.1.12     0x1         0x6         aa:bb:cc:dd:ee:02     *        eth0\n";
        assert_eq!(
            parse_proc_arp(text),
            vec![
                ("192.168.1.10".parse().unwrap(), mac("aa:bb:cc:dd:ee:01")),
                ("192.168.1.12".parse().unwrap(), mac("aa:bb:cc:dd:ee:02")),
            ]
        );
    }

    #[test]
    fn tables() {
        let d = ClientDirectory::new(RuntimeClientsConfig::default());
        let a: IpAddr = "192.168.1.10".parse().unwrap();
        let b: IpAddr = "192.168.1.11".parse().unwrap();
        assert_eq!(d.mac(a), None);
        d.set_tables(
            vec![(a, mac("aa:bb:cc:dd:ee:01")), (b, mac("aa:bb:cc:dd:ee:02"))],
            vec![(b, mac("aa:bb:cc:dd:ee:03"), Some("laptop.home.arpa".into()))],
        );
        assert_eq!(d.mac(a), Some(mac("aa:bb:cc:dd:ee:01")));
        // A lease is newer than the neighbour table.
        assert_eq!(
            d.mac("::ffff:192.168.1.11".parse().unwrap()),
            Some(mac("aa:bb:cc:dd:ee:03"))
        );
        assert_eq!(
            d.name(b, None),
            Some(("laptop.home.arpa".into(), RuntimeSource::Dhcp))
        );
        assert_eq!(d.name(a, None), None);
        d.update(|t| {
            t.rdns.insert(
                a,
                (Some("printer.lan".into()), Instant::now() + RDNS_POSITIVE),
            );
        });
        assert_eq!(
            d.name(a, None),
            Some(("printer.lan".into(), RuntimeSource::Rdns))
        );
        let list = d.list(None);
        assert_eq!(list.len(), 2);
        assert_eq!(list[1].mac.as_deref(), Some("aa:bb:cc:dd:ee:03"));
        assert_eq!(list[1].source, Some(RuntimeSource::Dhcp));
    }
}
