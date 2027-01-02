//! Runtime clients (AdGuard Home's runtime client index, Pi-hole's network table): what the
//! server learns about the addresses querying it, beyond the configured clients.
//!
//! Derived from AdGuard Home `internal/client/runtimeindex.go` and `internal/client/addrproc.go`
//! (GPL-3.0), translated to Rust and modified.
//!
//! - MAC addresses, from the kernel's neighbour table (netlink, `/proc/net/arp` as a fallback)
//!   and from DHCP leases, so `[[filtering.client]]` identifiers that are MAC addresses match;
//! - names, from the hosts files, DHCP leases, routers and other DHCP servers
//!   (`[[runtime_clients.source]]`, see `clients/sources.rs`), what devices announce over mDNS
//!   (see `clients/mdns.rs`) and reverse lookups (PTR, asked of this server, so local zones
//!   answer first) of private addresses. They name clients in the query log and statistics, and
//!   match `host:<name>` client identifiers.
//!
//! ```toml
//! [runtime_clients]
//! neighbours = true      # read the neighbour table for MAC addresses (Linux)
//! rdns = true            # look up the names of private addresses
//! mdns = true            # listen to the names devices announce over mDNS (never sends)
//! identify = true        # guess what each device is (local data only; see identify.rs)
//! identify_signatures = ""   # extra or replacement device signatures (same shape as the shipped)
//! refresh_seconds = 60   # how often the neighbour table and leases are read
//! [[runtime_clients.source]]   # a router or DHCP server's client list; see clients/sources.rs
//! ```
//!
//! A name comes from the hosts files, else this server's DHCP leases, else the sources (in
//! their order), else mDNS, else a reverse lookup. A MAC address comes from this server's DHCP
//! leases, else the neighbour table, else the sources.
//!
//! Every address that queries is remembered too (first and last seen, query count), so clients
//! show up even when no table names them: behind a router, on another VLAN, without a PTR
//! record. At most [`MAX_SEEN`] addresses are kept, for [`SEEN_FOR`] after their last query.
//!
//! An address the tables do not know yet is looked up in the background, so its first
//! queries may miss its MAC address or name; a MAC address is asked for again after
//! [`MAC_RETRY`], a name after [`RDNS_NEGATIVE`].

pub(crate) mod mdns;
#[cfg(target_os = "linux")]
mod netlink;
pub mod sources;

use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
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
    /// Listen to the names devices announce over mDNS (passive; never sends).
    pub mdns: bool,
    /// Guess what each device is, from its MAC vendor, announced names and the domains it asks
    /// for (local data only; see `identify.rs`).
    pub identify: bool,
    /// A TOML file of device signatures added to the shipped ones (same `[[device]]` shape): one
    /// with a shipped `id` replaces it, `enabled = false` removes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identify_signatures: Option<std::path::PathBuf>,
    /// How often the neighbour table and DHCP leases are read, seconds (at least 5).
    pub refresh_seconds: u64,
    /// Routers, DHCP servers and lease files that name devices.
    #[serde(rename = "source", skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<sources::SourceConfig>,
}

impl RuntimeClientsConfig {
    /// Checks the sources and resolves their relative paths, and the signatures file's, against
    /// `base`. The signatures file itself is read when it is used: a bad one must not stop the
    /// server (see `identify::Identifier`).
    pub fn resolve(&mut self, base: &std::path::Path) -> Result<(), String> {
        sources::validate(&self.sources)?;
        for s in &mut self.sources {
            s.resolve(base);
        }
        if let Some(p) = self.identify_signatures.take()
            && !p.as_os_str().is_empty()
        {
            self.identify_signatures = Some(base.join(p));
        }
        Ok(())
    }
}

impl Default for RuntimeClientsConfig {
    fn default() -> Self {
        RuntimeClientsConfig {
            neighbours: true,
            rdns: true,
            mdns: true,
            identify: true,
            identify_signatures: None,
            refresh_seconds: 60,
            sources: Vec::new(),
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
    /// The `[[runtime_clients.source]]` that named it.
    pub source_name: Option<String>,
    pub source_type: Option<sources::SourceType>,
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
    /// From the sources: names with the source's name and type, and MAC addresses.
    source_names: HashMap<IpAddr, (String, Arc<str>, sources::SourceType)>,
    source_macs: HashMap<IpAddr, Mac>,
    /// Names devices announced over mDNS.
    mdns: HashMap<IpAddr, String>,
}

/// What the sources say, merged.
struct SourceTables {
    names: HashMap<IpAddr, (String, Arc<str>, sources::SourceType)>,
    macs: HashMap<IpAddr, Mac>,
}

/// A name and where it came from.
struct Named {
    name: String,
    source: RuntimeSource,
    source_name: Option<Arc<str>>,
    source_type: Option<sources::SourceType>,
}

impl Named {
    fn new(name: &str, source: RuntimeSource) -> Named {
        Named {
            name: name.to_string(),
            source,
            source_name: None,
            source_type: None,
        }
    }
}

impl Tables {
    /// The name of `ip` from DHCP leases, the sources or (with `mdns`) mDNS.
    fn learned_name(&self, ip: IpAddr, mdns: bool) -> Option<Named> {
        if let Some(n) = self.dhcp_names.get(&ip) {
            return Some(Named::new(n, RuntimeSource::Dhcp));
        }
        if let Some((n, source, kind)) = self.source_names.get(&ip) {
            return Some(Named {
                name: n.clone(),
                source: RuntimeSource::Router,
                source_name: Some(source.clone()),
                source_type: Some(*kind),
            });
        }
        if !mdns {
            return None;
        }
        self.mdns
            .get(&ip)
            .map(|n| Named::new(n, RuntimeSource::Mdns))
    }

    fn mac(&self, ip: IpAddr) -> Option<Mac> {
        self.macs
            .get(&ip)
            .or_else(|| self.source_macs.get(&ip))
            .copied()
    }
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
    poller: Mutex<sources::Poller>,
    /// Wakes the source task: the settings changed, or a read is wanted now.
    sources_wake: tokio::sync::Notify,
    mdns_status: Mutex<sources::MdnsStatus>,
    /// Told when an address appears in `seen`.
    events: OnceLock<Arc<crate::events::EventHub>>,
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
        self.sources_wake.notify_one();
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

    /// Reads what [`ask`](Self::ask) queues (tests).
    #[cfg(test)]
    pub(crate) fn watch_asks(&self) -> Box<dyn FnMut() -> usize> {
        let (tx, mut rx) = mpsc::channel(1024);
        *self.asks.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        Box::new(move || std::iter::from_fn(|| rx.try_recv().ok()).count())
    }

    /// The MAC address of `ip`, when known; an unknown address is looked up in the background.
    pub fn mac(&self, ip: IpAddr) -> Option<Mac> {
        let ip = netronym_proto::net::canonical_ip(ip);
        let ask = {
            let t = self.tables.read().unwrap_or_else(|e| e.into_inner());
            if let Some(m) = t.mac(ip) {
                return Some(m);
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

    /// The MAC address of `ip` when known: [`mac`](Self::mac) without the background lookup.
    pub fn known_mac(&self, ip: IpAddr) -> Option<Mac> {
        let ip = netronym_proto::net::canonical_ip(ip);
        self.tables
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .mac(ip)
    }

    /// Every name known for `ip` (DHCP, a source, mDNS, and a reverse lookup when it found one),
    /// without duplicates; a device's mDNS name often sits behind its DHCP name.
    pub fn announced_names(&self, ip: IpAddr) -> Vec<String> {
        let ip = netronym_proto::net::canonical_ip(ip);
        let t = self.tables();
        let mut out: Vec<String> = Vec::new();
        let names = [
            t.dhcp_names.get(&ip),
            t.source_names.get(&ip).map(|s| &s.0),
            t.mdns.get(&ip),
            t.rdns.get(&ip).and_then(|(n, _)| n.as_ref()),
        ];
        for n in names.into_iter().flatten() {
            if !out.contains(n) {
                out.push(n.clone());
            }
        }
        out
    }

    /// The name of `ip` and where it came from: the hosts files, then DHCP leases, the sources
    /// and mDNS, then a reverse lookup (started in the background when there is none yet or it
    /// is old).
    pub fn name(
        &self,
        ip: IpAddr,
        filtering: Option<&Filtering>,
    ) -> Option<(String, RuntimeSource)> {
        self.name_from(ip, filtering, true, true)
    }

    /// The name `host:<name>` client identifiers match: [`name`](Self::name) without mDNS, whose
    /// names any device on the network can claim for any address.
    pub fn host_name(&self, ip: IpAddr, filtering: Option<&Filtering>) -> Option<String> {
        self.name_from(ip, filtering, false, true).map(|n| n.0)
    }

    /// [`host_name`](Self::host_name) without the reverse lookup it starts for an unknown
    /// address.
    pub fn known_host_name(&self, ip: IpAddr, filtering: Option<&Filtering>) -> Option<String> {
        self.name_from(ip, filtering, false, false).map(|n| n.0)
    }

    fn name_from(
        &self,
        ip: IpAddr,
        filtering: Option<&Filtering>,
        mdns: bool,
        lookup: bool,
    ) -> Option<(String, RuntimeSource)> {
        let ip = netronym_proto::net::canonical_ip(ip);
        if let Some(n) = filtering.and_then(|f| f.hosts_name(ip)) {
            return Some((n.to_string(), RuntimeSource::HostsFile));
        }
        let (found, ask) = {
            let t = self.tables.read().unwrap_or_else(|e| e.into_inner());
            if let Some(n) = t.learned_name(ip, mdns) {
                return Some((n.name, n.source));
            }
            match t.rdns.get(&ip) {
                Some((n, until)) => (n.clone(), *until <= Instant::now()),
                None => (None, true),
            }
        };
        if lookup && ask && is_private(ip) && !ip.is_unspecified() && self.config().rdns {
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
        let inserted = !seen.contains_key(&ip);
        let s = seen.entry(ip).or_insert_with(|| {
            Arc::new(Seen {
                first_ms: now,
                last_ms: AtomicU64::new(now),
                queries: AtomicU64::new(0),
            })
        });
        s.last_ms.store(now, Ordering::Relaxed);
        s.queries.fetch_add(1, Ordering::Relaxed);
        drop(seen);
        if inserted && let Some(hub) = self.events.get() {
            hub.publish(crate::events::EventKind::Client(
                crate::events::ClientEvent {
                    action: crate::events::ClientAction::Appeared,
                    ip: ip.to_string(),
                    first_seen_ms: now,
                },
            ));
        }
    }

    /// Lets `saw` announce addresses it sees for the first time.
    pub fn set_events(&self, events: Arc<crate::events::EventHub>) {
        let _ = self.events.set(events);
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
            .chain(t.source_names.keys())
            .chain(t.source_macs.keys())
            .chain(t.mdns.keys())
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
                    mac: t.mac(ip).map(|m| m.to_string()),
                    source: named.as_ref().map(|n| n.source),
                    source_name: named
                        .as_ref()
                        .and_then(|n| n.source_name.as_deref().map(str::to_string)),
                    source_type: named.as_ref().and_then(|n| n.source_type),
                    name: named.map(|n| n.name),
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
    ) -> Option<Named> {
        if let Some(n) = filtering.and_then(|f| f.hosts_name(ip)) {
            return Some(Named::new(n, RuntimeSource::HostsFile));
        }
        if let Some(n) = t.learned_name(ip, true) {
            return Some(n);
        }
        t.rdns
            .get(&ip)
            .and_then(|(n, _)| n.as_deref())
            .map(|n| Named::new(n, RuntimeSource::Rdns))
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

    /// Starts the background tasks: periodic refreshes, lookups of unknown addresses, the
    /// sources and mDNS.
    pub fn spawn(self: &Arc<Self>, pipeline: Weak<Pipeline>) -> tokio::task::JoinHandle<()> {
        let (tx, rx) = mpsc::channel(1024);
        *self.asks.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let sources = self.spawn_sources();
        let dir = self.clone();
        tokio::spawn(async move {
            let _sources = AbortOnDrop(sources);
            run(dir, pipeline, rx).await;
        })
    }

    /// Starts the task that reads the sources and listens to mDNS.
    pub fn spawn_sources(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        tokio::spawn(run_sources(self.clone()))
    }

    fn poller(&self) -> std::sync::MutexGuard<'_, sources::Poller> {
        self.poller.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads every enabled source now.
    pub fn read_sources_now(&self) {
        self.poller().all_due();
        self.sources_wake.notify_one();
    }

    /// How the sources and mDNS listening are doing.
    pub fn sources_status(&self) -> sources::SourcesStatus {
        let config = self.config();
        let running = self.poller().status();
        let mut mdns = self
            .mdns_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        mdns.enabled = config.mdns;
        mdns.names = self.tables().mdns.len();
        sources::SourcesStatus {
            mdns,
            sources: config
                .sources
                .iter()
                .map(|c| {
                    running
                        .iter()
                        .find(|s| s.name == c.name && s.kind == c.kind)
                        .cloned()
                        .unwrap_or_else(|| sources::SourceStatus {
                            name: c.name.clone(),
                            kind: c.kind,
                            enabled: c.enabled,
                            last_success_ms: None,
                            last_attempt_ms: None,
                            entries: 0,
                            error: None,
                            failures: 0,
                        })
                })
                .collect(),
        }
    }

    fn publish_sources(&self) {
        let merged = self.poller().merged();
        self.update(|t| {
            t.source_names = merged.names;
            t.source_macs = merged.macs;
        });
    }

    /// Replaces the names heard over mDNS.
    fn set_mdns(&self, names: HashMap<IpAddr, String>) {
        self.update(|t| t.mdns = names);
    }

    fn set_mdns_status(&self, listening: bool, error: Option<String>) {
        let mut s = self.mdns_status.lock().unwrap_or_else(|e| e.into_inner());
        s.listening = listening;
        s.error = error;
    }
}

/// Aborts the task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Stops the mDNS task and clears what it published. The abort takes effect at the task's
/// next `.await`, so it is awaited first: a write from the dying task must not land after
/// the clearing.
async fn stop_mdns(dir: &ClientDirectory, mut task: AbortOnDrop) {
    task.0.abort();
    let _ = (&mut task.0).await;
    dir.set_mdns(HashMap::new());
    dir.set_mdns_status(false, None);
}

/// Reads each enabled source when it is due, and starts or stops mDNS listening, as the
/// settings say.
async fn run_sources(dir: Arc<ClientDirectory>) {
    type Read = (
        sources::SourceConfig,
        Option<std::time::SystemTime>,
        Result<Vec<sources::Entry>, String>,
    );
    let mut reads: tokio::task::JoinSet<Read> = tokio::task::JoinSet::new();
    let mut mdns: Option<AbortOnDrop> = None;
    loop {
        let config = dir.config();
        if config.mdns && mdns.is_none() {
            mdns = Some(AbortOnDrop(tokio::spawn(mdns::run(dir.clone()))));
        } else if !config.mdns
            && let Some(task) = mdns.take()
        {
            stop_mdns(&dir, task).await;
        }
        let now = Instant::now();
        let (dropped, due, wake) = {
            let mut p = dir.poller();
            let dropped = p.sync(&config.sources, now);
            let due = p.take_due(now);
            (dropped, due, p.next_wake(now))
        };
        if dropped {
            dir.publish_sources();
        }
        for (c, mtime) in due {
            reads.spawn(async move {
                let r = sources::read(&c).await;
                (c, mtime, r)
            });
        }
        tokio::select! {
            Some(done) = reads.join_next(), if !reads.is_empty() => {
                if let Ok((c, mtime, r)) = done
                    && dir.poller().finish(&c, mtime, r)
                {
                    dir.publish_sources();
                }
            }
            _ = tokio::time::sleep_until(wake.into()) => {}
            _ = dir.sources_wake.notified() => {}
        }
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
        let a: IpAddr = "192.168.70.20".parse().unwrap();
        dir.saw(a);
        dir.saw(a);
        dir.saw("::ffff:192.168.70.21".parse().unwrap());
        let list = dir.list(None);
        let ips: Vec<String> = list.iter().map(|c| c.ip.to_string()).collect();
        assert_eq!(ips, ["192.168.70.20", "192.168.70.21"]);
        assert_eq!(list[0].queries, 2);
        assert!(list[0].last_seen_ms >= list[0].first_seen_ms);
        assert!(list[0].mac.is_none() && list[0].name.is_none());
    }

    #[test]
    fn a_new_address_is_announced_once() {
        use crate::events::{EventHub, EventKind};
        let dir = ClientDirectory::default();
        let hub = Arc::new(EventHub::new());
        dir.set_events(hub.clone());
        let (mut rx, _) = hub.subscribe_events(None);
        dir.saw("192.168.70.20".parse().unwrap());
        dir.saw("192.168.70.20".parse().unwrap());
        let EventKind::Client(c) = &rx.try_recv().unwrap().kind else {
            panic!("a client event")
        };
        assert_eq!(c.ip, "192.168.70.20");
        assert!(c.first_seen_ms > 1_600_000_000_000);
        assert!(rx.try_recv().is_err());
        dir.saw("::ffff:192.168.70.21".parse().unwrap());
        let EventKind::Client(c) = &rx.try_recv().unwrap().kind else {
            panic!("a second client event")
        };
        assert_eq!(c.ip, "192.168.70.21");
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

    #[tokio::test]
    async fn the_known_readers_queue_no_lookups() {
        let dir = ClientDirectory::default();
        let mut queued = dir.watch_asks();
        let ip: IpAddr = "192.168.70.20".parse().unwrap();
        assert!(dir.known_mac(ip).is_none() && dir.known_host_name(ip, None).is_none());
        assert_eq!(queued(), 0);
        assert!(dir.mac(ip).is_none() && dir.host_name(ip, None).is_none());
        assert_eq!(queued(), 2, "the asking readers do queue them");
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

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stopping_mdns_leaves_no_late_write_behind() {
        let dir = Arc::new(ClientDirectory::new(RuntimeClientsConfig::default()));
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let task = {
            let (dir, started) = (dir.clone(), started.clone());
            tokio::spawn(async move {
                // Busy until after the abort is requested; no `.await` before the writes.
                started.store(true, std::sync::atomic::Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(200));
                dir.set_mdns_status(true, None);
                dir.set_mdns(HashMap::from([(
                    "192.168.1.10".parse().unwrap(),
                    "late.local".to_string(),
                )]));
            })
        };
        while !started.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::task::yield_now().await;
        }
        stop_mdns(&dir, AbortOnDrop(task)).await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(!dir.sources_status().mdns.listening);
        assert!(dir.tables().mdns.is_empty());
    }

    #[test]
    fn mdns_names_are_shown_but_not_matched_by_host_identifiers() {
        let d = ClientDirectory::new(RuntimeClientsConfig::default());
        let a: IpAddr = "192.168.1.10".parse().unwrap();
        let b: IpAddr = "192.168.1.11".parse().unwrap();
        d.set_mdns(HashMap::from([
            (a, "laptop.local".to_string()),
            (b, "tv.local".to_string()),
        ]));
        assert_eq!(
            d.name(a, None),
            Some(("laptop.local".into(), RuntimeSource::Mdns))
        );
        assert_eq!(d.host_name(a, None), None);
        // The other sources still match; an mDNS name never shadows a reverse lookup.
        d.set_tables(
            vec![],
            vec![(b, mac("aa:bb:cc:dd:ee:03"), Some("tv.lan".into()))],
        );
        assert_eq!(d.host_name(b, None).as_deref(), Some("tv.lan"));
        d.update(|t| {
            t.rdns.insert(
                a,
                (Some("laptop.lan".into()), Instant::now() + RDNS_POSITIVE),
            );
        });
        assert_eq!(d.host_name(a, None).as_deref(), Some("laptop.lan"));
        assert_eq!(
            d.name(a, None),
            Some(("laptop.local".into(), RuntimeSource::Mdns))
        );
    }

    #[test]
    fn announced_names_are_all_the_names_without_duplicates() {
        let d = ClientDirectory::new(RuntimeClientsConfig::default());
        let a: IpAddr = "192.168.1.10".parse().unwrap();
        assert!(d.announced_names(a).is_empty());
        d.set_tables(
            vec![],
            vec![(a, mac("aa:bb:cc:dd:ee:01"), Some("Roku-Ultra".into()))],
        );
        d.update(|t| {
            t.mdns.insert(a, "Living-Room-Roku.local".into());
            t.rdns.insert(
                a,
                (Some("Roku-Ultra".into()), Instant::now() + RDNS_POSITIVE),
            );
        });
        assert_eq!(
            d.announced_names("::ffff:192.168.1.10".parse().unwrap()),
            ["Roku-Ultra", "Living-Room-Roku.local"]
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
