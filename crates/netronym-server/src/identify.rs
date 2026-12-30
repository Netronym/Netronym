//! Device type recognition: a scored guess of what each address on the network is ("Roku player,
//! likely"), from the MAC vendor (the IEEE table), the names the device announces (DHCP, router
//! sources, mDNS, reverse DNS) and the catalog domains it asks for (from the query log),
//! scored against the signatures in `data/devices.toml` (see `identify/catalog.rs` and
//! `identify/score.rs`).
//!
//! It never acts by itself: the guess is shown, and suggests a client name and a group that
//! only ever pre-fill an editor. It uses local data only and nothing leaves the host. With
//! `[query_log] anonymize_client_ip` the log holds networks, not devices, so domains are not read.
//!
//! The [`Identifier`] runs on each node in the background: a first pass [`FIRST_PASS`] after the
//! start, then one every [`PASS_EVERY`], and on demand. Each pass is bounded: at most
//! [`MAX_DEVICES`] devices (the most recently seen); the domains of a device are read from the
//! query log of the last [`DOMAIN_WINDOW_MS`] (at most [`MAX_ROWS_PER_CLIENT`] rows) when they are
//! older than [`DOMAINS_FRESH_MS`], for at most [`LOG_READS_PER_PASS`] devices (the oldest first),
//! on a read-only connection of their own; only catalog domains are kept, at most
//! [`MAX_DOMAINS_PER_DEVICE`] per device. Results are kept in memory only: the query log is
//! persisted, so the first pass after a restart rebuilds them.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/identify.rs`, `identify/catalog.rs`,
//! `identify/score.rs` and `presets/devices.toml` (Apache-2.0 OR MIT; used here under the MIT
//! license, see NOTICE): the signature format, the scoring weights and levels, and the device
//! catalog.

pub mod catalog;
pub mod score;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use netronym_filter::clients::{ClientConfig, DeviceClass, GroupConfig};
use serde::Serialize;

use crate::clients::{RuntimeClient, RuntimeClientsConfig};
use crate::pipeline::Pipeline;
use catalog::Catalog;
use score::{Guess, Inputs, Level};

/// The MAC vendor lookup (the OUI table lives in netronym-api and is injected).
pub type VendorLookup = fn(&[u8]) -> Option<&'static str>;

/// The first pass runs this long after the start.
pub const FIRST_PASS: Duration = Duration::from_secs(30);
/// The time between two passes.
pub const PASS_EVERY: Duration = Duration::from_secs(600);
/// The most devices one pass looks at.
pub const MAX_DEVICES: usize = 1024;
/// The most devices whose domains one pass reads from the query log.
pub const LOG_READS_PER_PASS: usize = 128;
/// How far back the query log is read, milliseconds.
pub const DOMAIN_WINDOW_MS: i64 = 86_400_000;
/// The most recent logged queries read for one device.
pub const MAX_ROWS_PER_CLIENT: u32 = 5000;
/// How long a device's domains are kept before they are read again, milliseconds.
pub const DOMAINS_FRESH_MS: i64 = 3_600_000;
/// The most catalog domains kept for one device.
pub const MAX_DOMAINS_PER_DEVICE: usize = 32;
/// A pass on demand that finished this recently answers the next request for one too.
const REUSE_FOR: Duration = Duration::from_secs(5);
/// Devices not seen for this long, without a MAC address or a name, are left out.
const RECENT_MS: i64 = 7 * 86_400_000;

/// What one pass found.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct IdentifyReport {
    /// Addresses looked at.
    pub devices: usize,
    /// Of those, the ones with a guess.
    pub identified: usize,
    /// How long the pass took, milliseconds.
    pub took_ms: u64,
    /// Why the local signatures file (`identify_signatures`) is not in use: only the shipped
    /// signatures, or the previous good ones, are.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signatures_error: Option<String>,
}

/// The result of the last pass.
#[derive(Debug, Default)]
pub struct Snapshot {
    /// When it was computed (Unix milliseconds); 0 before the first pass.
    pub at_ms: i64,
    pub guesses: HashMap<IpAddr, Guess>,
}

/// The pass on demand that is running, and the last one that finished.
#[derive(Default)]
struct OnDemand {
    running: Option<tokio::sync::watch::Receiver<Option<IdentifyReport>>>,
    last: Option<(Instant, IdentifyReport)>,
}

/// What a device's domains were when they were read (Unix ms).
type DomainCache = HashMap<IpAddr, (Vec<(String, u32)>, i64)>;

/// One address a pass looks at.
struct Device {
    ip: IpAddr,
    mac: Option<Vec<u8>>,
}

/// Lock order. No lock is taken while another of the identifier's is held, with one exception:
/// `domains` (the cache) may be held while the clients directory's own short, leaf read lock is
/// taken (`announced_names`), which never calls back here. In particular `catalog` is never held
/// together with `domains`: `reconfigure` drops the catalog guard before it clears the cache, and
/// `pass` learns that the catalog was replaced from `catalog_epoch` (an atomic) instead of reading
/// `catalog` under the cache lock. No guard is held across an `.await`.
pub struct Identifier {
    vendor: OnceLock<VendorLookup>,
    catalog: RwLock<Arc<Catalog>>,
    /// Counts the catalogs that replaced another; bumped before the cache is cleared.
    catalog_epoch: std::sync::atomic::AtomicU64,
    signatures: Mutex<Option<std::path::PathBuf>>,
    /// Why the last load of the signatures file failed.
    load_error: Mutex<Option<String>>,
    enabled: AtomicBool,
    domains: Mutex<DomainCache>,
    current: RwLock<Arc<Snapshot>>,
    on_demand: Mutex<OnDemand>,
    /// Passes that ran (not counting the ones answered from another's report).
    passes: std::sync::atomic::AtomicU64,
    /// One pass at a time.
    pass_lock: tokio::sync::Mutex<()>,
    wake: tokio::sync::Notify,
}

impl std::fmt::Debug for Identifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identifier")
            .field("enabled", &self.enabled.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

impl Identifier {
    /// Loads the catalog (the shipped one and `identify_signatures`). A signatures file that
    /// can't be loaded is logged and left out: the shipped signatures are used.
    pub fn new(cfg: &RuntimeClientsConfig) -> Identifier {
        let (catalog, error) = match Catalog::load(cfg.identify_signatures.as_deref()) {
            Ok(c) => (c, None),
            Err(e) => {
                tracing::error!(error = %e, "device signatures not loaded; using the shipped ones");
                (Catalog::shipped().clone(), Some(e))
            }
        };
        Identifier::with_catalog(cfg, catalog, error)
    }

    fn with_catalog(
        cfg: &RuntimeClientsConfig,
        catalog: Catalog,
        error: Option<String>,
    ) -> Identifier {
        Identifier {
            vendor: OnceLock::new(),
            catalog: RwLock::new(Arc::new(catalog)),
            catalog_epoch: std::sync::atomic::AtomicU64::new(0),
            signatures: Mutex::new(cfg.identify_signatures.clone()),
            load_error: Mutex::new(error),
            enabled: AtomicBool::new(cfg.identify),
            domains: Mutex::new(HashMap::new()),
            current: RwLock::new(Arc::new(Snapshot::default())),
            on_demand: Mutex::new(OnDemand::default()),
            passes: std::sync::atomic::AtomicU64::new(0),
            pass_lock: tokio::sync::Mutex::new(()),
            wake: tokio::sync::Notify::new(),
        }
    }

    /// Why the signatures file is not in use, if it isn't.
    pub fn load_error(&self) -> Option<String> {
        self.load_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Applies new settings: reads the signatures file again (a bad one is logged and the
    /// catalog in use stays) and switches recognition on or off. Returns whether anything
    /// changed. It can't fail, so a reload never stops half way because of it.
    pub fn reconfigure(&self, cfg: &RuntimeClientsConfig) -> bool {
        let mut changed = false;
        // A report kept for requests that follow may be about other settings.
        self.on_demand
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last = None;
        match Catalog::load(cfg.identify_signatures.as_deref()) {
            Ok(catalog) => {
                *self.load_error.lock().unwrap_or_else(|e| e.into_inner()) = None;
                let replaced = {
                    let mut cur = self.catalog.write().unwrap_or_else(|e| e.into_inner());
                    let differs = cur.signatures() != catalog.signatures();
                    if differs {
                        *cur = Arc::new(catalog);
                        self.catalog_epoch.fetch_add(1, Ordering::AcqRel);
                    }
                    differs
                };
                if replaced {
                    // What the old catalog kept of the domains means nothing to the new one.
                    // Done after the catalog guard is dropped (see the lock order).
                    self.cache().clear();
                    changed = true;
                }
            }
            Err(e) => {
                tracing::error!(error = %e, "device signatures not reloaded; keeping the previous ones");
                *self.load_error.lock().unwrap_or_else(|e| e.into_inner()) = Some(e);
            }
        }
        {
            let mut path = self.signatures.lock().unwrap_or_else(|e| e.into_inner());
            if *path != cfg.identify_signatures {
                *path = cfg.identify_signatures.clone();
                changed = true;
            }
        }
        if self.enabled.swap(cfg.identify, Ordering::Relaxed) != cfg.identify {
            changed = true;
            if !cfg.identify {
                self.clear();
            }
        }
        if changed {
            self.wake.notify_one();
        }
        changed
    }

    fn clear(&self) {
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(Snapshot::default());
        self.domains
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// How many passes ran.
    pub fn passes(&self) -> u64 {
        self.passes.load(Ordering::Relaxed)
    }

    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Names MAC address vendors.
    pub fn set_vendor_lookup(&self, f: VendorLookup) {
        let _ = self.vendor.set(f);
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The last pass's guess for `ip`.
    pub fn guess(&self, ip: IpAddr) -> Option<Guess> {
        let ip = netronym_proto::net::canonical_ip(ip);
        self.snapshot().guesses.get(&ip).cloned()
    }

    pub fn catalog(&self) -> Arc<Catalog> {
        self.catalog
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// One pass over the devices now.
    pub async fn pass(&self, pipeline: &Pipeline) -> IdentifyReport {
        let _one = self.pass_lock.lock().await;
        if !self.enabled() {
            return IdentifyReport::default();
        }
        self.passes.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        let now = unix_ms();
        // The epoch first: a catalog swapped in between makes the epoch stale, never the reverse.
        let epoch = self.catalog_epoch.load(Ordering::Acquire);
        let catalog = self.catalog();
        let stats = pipeline.stats().cloned();
        let log_ok = stats.as_ref().is_some_and(|st| {
            let s = st.settings();
            st.wanted() && s.query_log.enabled && !s.query_log.anonymize_client_ip
        });

        let mut devices = recent_devices(pipeline.clients().list(None), now);
        if let (true, Some(st)) = (log_ok, stats.clone())
            && devices.len() < MAX_DEVICES
        {
            let limit = u32::try_from(MAX_DEVICES).unwrap_or(u32::MAX);
            let rows =
                tokio::task::spawn_blocking(move || st.client_activity(now - RECENT_MS, limit))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default();
            let known: std::collections::HashSet<IpAddr> = devices.iter().map(|d| d.ip).collect();
            for row in rows {
                if devices.len() >= MAX_DEVICES {
                    break;
                }
                if let Ok(ip) = row.client.parse::<IpAddr>() {
                    let ip = netronym_proto::net::canonical_ip(ip);
                    if !known.contains(&ip) {
                        devices.push(Device { ip, mac: None });
                    }
                }
            }
        }
        let ips: Vec<IpAddr> = devices.iter().map(|d| d.ip).collect();

        // The domains asked for, from the query log.
        let reads = match (log_ok, stats) {
            (true, Some(st)) => {
                let wanted = plan_reads(&self.cache(), &ips, now);
                let wanted_text: Vec<String> = wanted.iter().map(IpAddr::to_string).collect();
                let by_client = if wanted.is_empty() {
                    Some(HashMap::new())
                } else {
                    tokio::task::spawn_blocking(move || {
                        st.client_names(&wanted_text, now - DOMAIN_WINDOW_MS, MAX_ROWS_PER_CLIENT)
                    })
                    .await
                    .ok()
                    .and_then(|r| match r {
                        Ok(m) => Some(m),
                        Err(e) => {
                            tracing::debug!(error = %e, "device recognition: query log not read");
                            None
                        }
                    })
                };
                Some((wanted, by_client.unwrap_or_default()))
            }
            _ => None,
        };
        match reads {
            Some((wanted, by_client)) => {
                self.store_reads(&catalog, epoch, wanted, by_client, &ips, now);
            }
            None => self.cache().clear(),
        }

        let vendor_of = self.vendor.get().copied();
        let guesses: HashMap<IpAddr, Guess> = {
            let cache = self.cache();
            devices
                .iter()
                .filter_map(|d| {
                    let (vendor, mac_prefix) = match (&d.mac, vendor_of) {
                        (Some(m), Some(f)) => (
                            f(m).map(str::to_owned),
                            m.get(..3)
                                .map(|p| format!("{:02X}:{:02X}:{:02X}", p[0], p[1], p[2])),
                        ),
                        _ => (None, None),
                    };
                    let inputs = Inputs {
                        vendor,
                        mac_prefix,
                        names: pipeline.clients().announced_names(d.ip),
                        domains: cache.get(&d.ip).map(|c| c.0.clone()).unwrap_or_default(),
                    }
                    .normalized();
                    score::score(catalog.signatures(), &inputs).map(|g| (d.ip, g))
                })
                .collect()
        };
        let report = IdentifyReport {
            devices: devices.len(),
            identified: guesses.len(),
            took_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            signatures_error: self.load_error(),
        };
        if self.enabled() {
            *self.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(Snapshot {
                at_ms: now,
                guesses,
            });
        }
        tracing::debug!(
            devices = report.devices,
            identified = report.identified,
            took_ms = report.took_ms,
            "device recognition pass"
        );
        report
    }

    /// A pass for a request: it runs in a task of its own (the request giving up doesn't stop
    /// it), and requests that come while it runs, or within [`REUSE_FOR`] of its end, share its
    /// report, so retries can't stack scans of the query log.
    pub async fn pass_now(
        self: &Arc<Self>,
        pipeline: &Arc<Pipeline>,
    ) -> Result<IdentifyReport, String> {
        let mut rx = {
            let mut st = self.on_demand.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rx) = st.running.clone() {
                rx
            } else if let Some((at, r)) = &st.last
                && at.elapsed() < REUSE_FOR
            {
                return Ok(r.clone());
            } else {
                let (tx, rx) = tokio::sync::watch::channel(None);
                st.running = Some(rx.clone());
                let (me, pipeline) = (self.clone(), pipeline.clone());
                tokio::spawn(async move {
                    let report = me.pass(&pipeline).await;
                    {
                        let mut st = me.on_demand.lock().unwrap_or_else(|e| e.into_inner());
                        st.running = None;
                        st.last = Some((Instant::now(), report.clone()));
                    }
                    tx.send_replace(Some(report));
                });
                rx
            }
        };
        let report = rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| "device recognition stopped".to_owned())?;
        Ok(report.clone().unwrap_or_default())
    }

    /// Keeps what a pass read from the query log, unless the catalog it reduced it with was
    /// replaced meanwhile (the next pass reads again), and drops the devices that are gone.
    fn store_reads(
        &self,
        catalog: &Catalog,
        epoch: u64,
        wanted: Vec<IpAddr>,
        mut by_client: HashMap<String, Vec<(String, u64)>>,
        ips: &[IpAddr],
        now: i64,
    ) {
        let mut cache = self.cache();
        if self.catalog_epoch.load(Ordering::Acquire) == epoch {
            for ip in wanted {
                if let Some(names) = by_client.remove(&ip.to_string()) {
                    cache.insert(ip, (reduce(catalog, names), now));
                }
            }
        }
        prune_cache(&mut cache, ips);
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, DomainCache> {
        self.domains.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts the background task: a pass after [`FIRST_PASS`], then every [`PASS_EVERY`] (or
    /// sooner when the settings change). It stops when the pipeline is gone.
    pub fn spawn(self: &Arc<Self>, pipeline: Weak<Pipeline>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(FIRST_PASS).await;
            loop {
                let Some(p) = pipeline.upgrade() else { return };
                me.pass(&p).await;
                drop(p);
                tokio::select! {
                    () = tokio::time::sleep(PASS_EVERY) => {}
                    () = me.wake.notified() => {}
                }
            }
        })
    }
}

/// The addresses a pass looks at: seen in the last 7 days or with a MAC address or a name, the
/// most recently seen first, at most [`MAX_DEVICES`].
fn recent_devices(mut rows: Vec<RuntimeClient>, now: i64) -> Vec<Device> {
    let cutoff = now.saturating_sub(RECENT_MS);
    rows.retain(|r| {
        r.mac.is_some()
            || r.name.is_some()
            || r.last_seen_ms
                .is_some_and(|t| i64::try_from(t).is_ok_and(|t| t >= cutoff))
    });
    rows.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms).then(a.ip.cmp(&b.ip)));
    rows.truncate(MAX_DEVICES);
    rows.into_iter()
        .map(|r| Device {
            ip: r.ip,
            mac: r.mac.as_deref().and_then(netronym_filter::parse_mac),
        })
        .collect()
}

/// The devices whose domains are read this pass: those without a read or with an old one, the
/// oldest first, at most [`LOG_READS_PER_PASS`].
fn plan_reads(cache: &DomainCache, devices: &[IpAddr], now: i64) -> Vec<IpAddr> {
    let mut due: Vec<(i64, IpAddr)> = devices
        .iter()
        .filter_map(|ip| match cache.get(ip) {
            None => Some((i64::MIN, *ip)),
            Some((_, at)) if now.saturating_sub(*at) >= DOMAINS_FRESH_MS => Some((*at, *ip)),
            Some(_) => None,
        })
        .collect();
    due.sort();
    due.truncate(LOG_READS_PER_PASS);
    due.into_iter().map(|d| d.1).collect()
}

/// Forgets the addresses that are not among `devices` any more.
fn prune_cache(cache: &mut DomainCache, devices: &[IpAddr]) {
    let present: std::collections::HashSet<&IpAddr> = devices.iter().collect();
    cache.retain(|ip, _| present.contains(ip));
}

/// The catalog domains among the names a device asked for (a name counts for each catalog
/// domain it is under), with their query counts: the top
/// [`MAX_DOMAINS_PER_DEVICE`], sorted by name.
fn reduce(catalog: &Catalog, names: Vec<(String, u64)>) -> Vec<(String, u32)> {
    let mut by_domain: HashMap<&str, u64> = HashMap::new();
    for (name, n) in &names {
        for d in catalog.domains_of(name) {
            *by_domain.entry(d).or_default() += n;
        }
    }
    let mut v: Vec<(String, u32)> = by_domain
        .into_iter()
        .map(|(d, n)| (d.to_owned(), u32::try_from(n).unwrap_or(u32::MAX)))
        .collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(MAX_DOMAINS_PER_DEVICE);
    v.sort();
    v
}

// --- What the API shows.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Likely,
    Possibly,
    /// A client's `kind` says so.
    Set,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum GuessSource {
    Inferred,
    Override,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ReasonKind {
    Domain,
    Vendor,
    Name,
    /// The MAC vendor is not the product's maker: the score was halved.
    VendorMismatch,
}

/// One piece of evidence.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Reason {
    pub kind: ReasonKind,
    /// The domain, the vendor (with its MAC prefix) or the name.
    pub value: String,
    /// What it adds to the score.
    pub points: f32,
    /// For a domain: the queries in the last 24 hours.
    pub queries: Option<u32>,
}

/// The next best product, when it is close.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RunnerUp {
    pub product_id: String,
    pub product: String,
    pub score: f32,
}

/// A guess of what a device is.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DeviceGuess {
    pub class: DeviceClass,
    /// The catalog's stable id; none for an override.
    pub product_id: Option<String>,
    /// What to show ("Roku player"); none for an override.
    pub product: Option<String>,
    pub confidence: Confidence,
    /// 0..1; 1 for `set`.
    pub score: f32,
    pub source: GuessSource,
    /// Empty for an override.
    pub reasons: Vec<Reason>,
    pub runner_up: Option<RunnerUp>,
    /// The client whose `kind` set it.
    pub override_client: Option<String>,
    /// A name for the device, for an address that is not a client yet. Only pre-fills an editor.
    pub suggested_name: Option<String>,
    /// The enabled group that claims the class, when the device isn't in it. Only pre-fills an
    /// editor.
    pub suggested_group: Option<String>,
    /// When the guess was computed (Unix milliseconds); none for an override.
    pub computed_ms: Option<i64>,
}

fn round2(x: f32) -> f32 {
    (x * 100.0).round() / 100.0
}

/// The evidence behind `g`, strongest first.
fn reasons(g: &Guess) -> Vec<Reason> {
    let halve = if g.vendor_mismatch { 0.5 } else { 1.0 };
    let mut out = Vec::new();
    for (name, w, queries) in &g.matched_domains {
        let share = if g.domain_total > 0.0 {
            w / g.domain_total
        } else {
            0.0
        };
        out.push(Reason {
            kind: ReasonKind::Domain,
            value: name.clone(),
            points: round2(score::W_DOMAINS * share * halve),
            queries: Some(*queries),
        });
    }
    let vendor = g.vendor.as_ref().map(|v| match &g.mac_prefix {
        Some(p) => format!("{v} ({p})"),
        None => v.clone(),
    });
    if g.vendor_matched
        && let Some(v) = &vendor
    {
        out.push(Reason {
            kind: ReasonKind::Vendor,
            value: v.clone(),
            points: round2(score::W_VENDOR * halve),
            queries: None,
        });
    }
    if let Some(n) = &g.matched_name {
        out.push(Reason {
            kind: ReasonKind::Name,
            value: n.clone(),
            points: round2(score::W_NAME * halve),
            queries: None,
        });
    }
    out.sort_by(|a, b| b.points.total_cmp(&a.points));
    if g.vendor_mismatch
        && let Some(v) = g.vendor.clone()
    {
        out.push(Reason {
            kind: ReasonKind::VendorMismatch,
            value: v,
            points: 0.0,
            queries: None,
        });
    }
    out
}

/// A name for an address that is not a client yet: the first label of its runtime name, else
/// the product's name, made unique among the clients' names with " 2", " 3", …
fn suggest_name(runtime_name: Option<&str>, product: &str, clients: &[ClientConfig]) -> String {
    let base = runtime_name
        .and_then(|n| n.trim().trim_end_matches('.').split('.').next())
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(product)
        .to_owned();
    let taken = |n: &str| clients.iter().any(|c| c.name.eq_ignore_ascii_case(n));
    if !taken(&base) {
        return base;
    }
    (2..)
        .map(|i| format!("{base} {i}"))
        .find(|n| !taken(n))
        .unwrap_or(base)
}

/// What the API shows for a device: the `kind` of the client its requests match (an override),
/// else the last pass's guess, with the suggestions. `client` and `group` are the client and
/// group its requests get; `runtime_name` the name the server knows it by.
pub fn device_for(
    inferred: Option<(&Guess, i64)>,
    clients: &[ClientConfig],
    groups: &[GroupConfig],
    client: Option<&str>,
    group: Option<&str>,
    runtime_name: Option<&str>,
) -> Option<DeviceGuess> {
    let kind = client
        .and_then(|n| clients.iter().find(|c| c.name == n))
        .and_then(|c| c.kind.map(|k| (c.name.as_str(), k)));
    let mut out = match (kind, inferred) {
        (Some((name, class)), _) => DeviceGuess {
            class,
            product_id: None,
            product: None,
            confidence: Confidence::Set,
            score: 1.0,
            source: GuessSource::Override,
            reasons: Vec::new(),
            runner_up: None,
            override_client: Some(name.to_owned()),
            suggested_name: None,
            suggested_group: None,
            computed_ms: None,
        },
        (None, Some((g, at_ms))) => DeviceGuess {
            class: g.class,
            product_id: Some(g.product_id.clone()),
            product: Some(g.product.clone()),
            confidence: match g.level {
                Level::Likely => Confidence::Likely,
                Level::Possibly => Confidence::Possibly,
            },
            score: round2(g.score),
            source: GuessSource::Inferred,
            reasons: reasons(g),
            runner_up: g.runner_up.as_ref().map(|(id, name, s)| RunnerUp {
                product_id: id.clone(),
                product: name.clone(),
                score: round2(*s),
            }),
            override_client: None,
            suggested_name: client
                .is_none()
                .then(|| suggest_name(runtime_name, &g.product, clients)),
            suggested_group: None,
            computed_ms: Some(at_ms),
        },
        (None, None) => return None,
    };
    if out.class != DeviceClass::Unknown {
        out.suggested_group = groups
            .iter()
            .find(|g| g.enabled && g.device_classes.contains(&out.class))
            .filter(|g| group != Some(g.name.as_str()))
            .map(|g| g.name.clone());
    }
    Some(out)
}
