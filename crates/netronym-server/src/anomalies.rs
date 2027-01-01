//! Unusual activity per device: query rate spikes, heavy traffic to one domain, many new
//! domains, regular phone-home, NXDOMAIN storms and random-looking names, each learned from the
//! device's own past traffic and explained with its evidence.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/anomaly.rs` and
//! `crates/telltale-api/src/model.rs` (Apache-2.0 OR MIT; used here under the MIT license, see
//! NOTICE): saving the engine's state, the mute rules and the finding identifiers.
//!
//! ```toml
//! [anomalies]
//! enabled = true
//! sensitivity = "normal"        # low | normal | high
//! learning_days = 7             # 1..=60: a device is learned before baseline findings
//! disabled_kinds = []           # rate_spike domain_volume drift beacon nxdomain_storm dga
//! nxdomain_per_minute = 30      # 5..=10000
//! nxdomain_percent = 50         # 1..=100
//! ignore_domains = []           # registrable domains (apple.com) never reported for domain kinds
//! max_devices = 1024            # 16..=16384
//!
//! [[anomalies.mute]]
//! name = "TV sweeps"            # unique, 1..=64 characters
//! clients = ["Living room TV"]  # configured client names, networks and groups: at least one
//! networks = ["192.168.1.0/24"]
//! groups = ["IoT"]
//! kinds = ["nxdomain_storm"]    # empty: every kind
//! until = "2027-01-31T00:00:00Z" # optional (RFC 3339)
//! ```
//!
//! The watch runs on its own thread ([`AnomalyService`]), fed by a bounded queue from the query
//! path: the path adds one copy of the name and one non-blocking send, and a full queue drops the
//! query and counts it. The device is the client address, or with `[query_log]
//! anonymize_client_ip` its network, so no address is stored then: turning it on while running
//! (or starting with it on over a state saved with addresses) drops the devices that are
//! addresses, which learn again as networks, and moves their findings to the network (those of
//! one network merge) before the state is saved. Clients whose policy turns
//! the query log off are not observed, nor are names on `[query_log] ignored`. The detectors are
//! in [`engine`]; this module keeps the findings (aggregated, acknowledged, muted), saves the
//! state to `<data_dir>/anomalies.json` and sends the notifications.

mod dga;
mod engine;
#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use netronym_filter::DeviceClass;
use netronym_proto::net::Subnet;
use netronym_stats::QueryLogConfig;
use serde::{Deserialize, Serialize};

/// The 15f registrable-domain approximation, shared with the traffic map and the device timeline.
pub use engine::registrable;
pub use engine::{AnomalyKind, Engine, EngineSettings, RawFinding, Relearned, Sensitivity};

use crate::Pipeline;

/// Queries waiting for the thread.
const QUEUE: usize = 8192;
/// How often the thread closes windows without traffic.
const TICK: Duration = Duration::from_secs(5);
/// Messages handled under one lock.
const BATCH: usize = 1024;
/// Findings kept.
const MAX_FINDINGS: usize = 1000;
/// Findings whose last occurrence is older are dropped.
const MAX_AGE_MS: i64 = 30 * 86_400_000;
/// Notifications per node per UTC hour; the rest are counted.
const NOTIFY_PER_HOUR: u32 = 10;
/// After a change (an acknowledgement, a relearn) the state is saved this long afterwards.
const SAVE_AFTER: Duration = Duration::from_secs(10);
const HOUR_MS: i64 = 3_600_000;
/// The state file's name in the data directory.
pub const STATE_FILE: &str = "anomalies.json";

/// `[anomalies]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AnomaliesConfig {
    pub enabled: bool,
    pub sensitivity: Sensitivity,
    pub learning_days: u32,
    pub disabled_kinds: Vec<AnomalyKind>,
    pub nxdomain_per_minute: u32,
    pub nxdomain_percent: u32,
    pub ignore_domains: Vec<String>,
    pub max_devices: u32,
    #[serde(rename = "mute")]
    pub mutes: Vec<MuteConfig>,
}

impl Default for AnomaliesConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            sensitivity: Sensitivity::Normal,
            learning_days: 7,
            disabled_kinds: Vec::new(),
            nxdomain_per_minute: 30,
            nxdomain_percent: 50,
            ignore_domains: Vec::new(),
            max_devices: 1024,
            mutes: Vec::new(),
        }
    }
}

/// `[[anomalies.mute]]`: findings of these devices (and kinds) are kept and listed, but not
/// counted as open and never notified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MuteConfig {
    pub name: String,
    /// Configured client names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<String>,
    /// Addresses or networks (`192.168.1.0/24`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Empty: every kind.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kinds: Vec<AnomalyKind>,
    /// RFC 3339; after it the mute stays in the file but no longer matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
}

impl MuteConfig {
    /// When it ends (Unix milliseconds); none: never.
    pub fn until_ms(&self) -> Option<i64> {
        self.until
            .as_deref()
            .and_then(|t| t.parse::<jiff::Timestamp>().ok())
            .map(|t| t.as_millisecond())
    }

    pub fn expired(&self, at_ms: i64) -> bool {
        self.until_ms().is_some_and(|u| u <= at_ms)
    }

    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        let bad = |what: String| format!("anomalies.mute {:?}: {what}", self.name);
        if name.is_empty() || name.chars().count() > 64 {
            return Err(bad("name must be 1 to 64 characters".into()));
        }
        if self.clients.is_empty() && self.networks.is_empty() && self.groups.is_empty() {
            return Err(bad(
                "needs at least one of clients, networks and groups".into()
            ));
        }
        for n in &self.networks {
            n.parse::<Subnet>()
                .map_err(|_| bad(format!("networks: {n:?} is not an address or network")))?;
        }
        if let Some(u) = &self.until {
            u.parse::<jiff::Timestamp>()
                .map_err(|e| bad(format!("until: {u:?} is not an RFC 3339 time ({e})")))?;
        }
        Ok(())
    }

    /// Whether the mute covers `device` (a client's name and group as given by `info`) for
    /// `kind` at `at_ms`.
    fn covers(&self, kind: AnomalyKind, device: IpAddr, info: &DeviceInfo, at_ms: i64) -> bool {
        if self.expired(at_ms) || !(self.kinds.is_empty() || self.kinds.contains(&kind)) {
            return false;
        }
        let same = |list: &[String], one: Option<&str>| {
            one.is_some_and(|o| list.iter().any(|x| x.eq_ignore_ascii_case(o)))
        };
        self.networks
            .iter()
            .filter_map(|n| n.parse::<Subnet>().ok())
            .any(|n| n.contains(device))
            || same(&self.clients, info.client.as_deref())
            || same(&self.groups, info.group.as_deref())
    }
}

impl AnomaliesConfig {
    pub fn validate(&self) -> Result<(), String> {
        let range = |key: &str, v: u32, lo: u32, hi: u32| {
            if (lo..=hi).contains(&v) {
                Ok(())
            } else {
                Err(format!("anomalies.{key}: {v} is not between {lo} and {hi}"))
            }
        };
        range("learning_days", self.learning_days, 1, 60)?;
        range("nxdomain_per_minute", self.nxdomain_per_minute, 5, 10_000)?;
        range("nxdomain_percent", self.nxdomain_percent, 1, 100)?;
        range("max_devices", self.max_devices, 16, 16_384)?;
        for d in &self.ignore_domains {
            let d = d.trim().trim_end_matches('.');
            if d.is_empty() || d.len() > 253 || d.contains(char::is_whitespace) {
                return Err(format!("anomalies.ignore_domains: {d:?} is not a domain"));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for m in &self.mutes {
            m.validate()?;
            if !seen.insert(m.name.trim().to_lowercase()) {
                return Err(format!(
                    "anomalies.mute: the name {:?} is used twice",
                    m.name.trim()
                ));
            }
        }
        Ok(())
    }

    fn engine_settings(&self) -> EngineSettings {
        EngineSettings {
            learning_days: self.learning_days,
            sensitivity: self.sensitivity,
            max_devices: usize::try_from(self.max_devices).unwrap_or(usize::MAX),
            ignore_domains: self
                .ignore_domains
                .iter()
                .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect(),
            nxdomain_per_minute: self.nxdomain_per_minute,
            nxdomain_percent: self.nxdomain_percent,
            disabled: AnomalyKind::mask(&self.disabled_kinds),
        }
    }
}

/// One query as the pipeline hands it over.
#[derive(Debug, Clone)]
pub struct Seen {
    pub at_ms: i64,
    pub device: IpAddr,
    /// Lower case, no trailing dot.
    pub name: String,
    pub nxdomain: bool,
}

/// An acknowledgement: someone looked at the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ack {
    pub by: String,
    pub at_ms: i64,
}

/// A finding: what the detectors reported, aggregated over repeated occurrences.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub kind: AnomalyKind,
    /// The device: an address, or the network when addresses are anonymized.
    pub device: IpAddr,
    pub domain: Option<String>,
    pub first_ms: i64,
    pub last_ms: i64,
    pub window_s: u32,
    /// Occurrences while it was open.
    pub count: u32,
    pub observed: f64,
    pub baseline: f64,
    pub spread: f64,
    pub threshold: f64,
    pub detail: String,
    pub samples: Vec<String>,
    pub acknowledged: Option<Ack>,
    /// The mute that matched when the occurrence was recorded.
    pub muted_by: Option<String>,
}

impl Finding {
    /// Whether the finding counts as open: not acknowledged and not muted.
    pub fn is_open(&self) -> bool {
        self.acknowledged.is_none() && self.muted_by.is_none()
    }
}

/// What is known about a device, for display and notification text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The configured client.
    pub client: Option<String>,
    pub group: Option<String>,
    /// The client's name, else the name the server learned.
    pub name: Option<String>,
    pub class: Option<DeviceClass>,
    /// The prefix length when the device is a network (anonymized addresses).
    pub network: Option<u8>,
}

impl DeviceInfo {
    /// The address, with its prefix length when the device is a network (an address that isn't
    /// one never gets a prefix).
    pub fn address_text(&self, addr: IpAddr) -> String {
        match self.network {
            Some(prefix) if netronym_stats::anonymize(addr) == addr => format!("{addr}/{prefix}"),
            _ => addr.to_string(),
        }
    }
}

/// A new, unmuted finding, for the notification.
#[derive(Debug, Clone)]
pub struct Note {
    pub finding: Finding,
    pub device: DeviceInfo,
}

/// The text of a notification.
pub fn note_text(n: &Note) -> String {
    let addr = n.finding.device;
    let who = match (&n.device.name, n.device.class) {
        _ if n.device.address_text(addr) != addr.to_string() => {
            format!("network {}", n.device.address_text(addr))
        }
        (Some(name), _) => format!("{name} ({addr})"),
        (None, Some(class)) => format!("{} {addr}", class.as_str()),
        (None, None) => addr.to_string(),
    };
    format!(
        "{who}: {}. {}",
        n.finding.kind.title(),
        n.finding.detail.trim_end()
    )
}

/// The fields of a notification: device, address, kind, domain and finding.
pub fn note_fields(n: &Note) -> Vec<(String, String)> {
    let f = &n.finding;
    let mut out = vec![
        (
            "Device".to_owned(),
            n.device
                .name
                .clone()
                .unwrap_or_else(|| f.device.to_string()),
        ),
        ("Address".to_owned(), f.device.to_string()),
        ("Kind".to_owned(), f.kind.title().to_owned()),
    ];
    if let Some(d) = &f.domain {
        out.push(("Domain".to_owned(), d.clone()));
    }
    out.push(("Finding".to_owned(), f.id.clone()));
    out
}

/// The identifier of a finding: the window's start (hex) and a hash of what it is about. Every
/// node that sees the same finding gives it the same identifier, and the identifier alone says
/// how old the finding is.
pub fn anomaly_id(
    kind: AnomalyKind,
    device: &str,
    domain: Option<&str>,
    window_start_s: u64,
    window_s: u32,
) -> String {
    let mut h: u32 = 0x811c_9dc5;
    let key = format!(
        "{}|{device}|{}|{window_s}",
        kind.label(),
        domain.unwrap_or("")
    );
    for b in key.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    format!("{:08x}{h:08x}", window_start_s & 0xffff_ffff)
}

/// What the API shows of the service.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// Oldest first.
    pub findings: Vec<Finding>,
    pub devices: usize,
    /// Devices still in their learning period.
    pub learning: usize,
    pub evicted: u64,
    /// Queries not observed because the queue was full.
    pub dropped: u64,
    /// Notifications not sent because of the hourly cap.
    pub suppressed: u64,
}

#[derive(Debug)]
enum Msg {
    Seen(Seen),
    Flush(SyncSender<()>),
    Shutdown,
}

#[derive(Debug, Clone)]
struct Settings {
    config: AnomaliesConfig,
    query_log: QueryLogConfig,
}

#[derive(Debug)]
struct State {
    engine: Engine,
    findings: VecDeque<Finding>,
    suppressed: u64,
    dirty_since: Option<Instant>,
    /// The UTC hour notifications are counted in, and how many it has had.
    notified: (i64, u32),
    /// Whether the devices are networks (`anonymize_client_ip`). Here rather than in the
    /// settings so that a batch applies it under the same lock as the state it changes.
    anonymize: bool,
}

impl State {
    /// Turning `anonymize_client_ip` on: the devices that are addresses are dropped (they learn
    /// again as networks) and the findings of an address become findings of its network, those
    /// of one network merged. `true`: something changed.
    fn anonymize_existing(&mut self) -> bool {
        let mut changed = self.engine.drop_addresses() > 0;
        for f in &mut self.findings {
            let network = netronym_stats::anonymize(f.device);
            if network != f.device {
                f.device = network;
                f.id = anomaly_id(
                    f.kind,
                    &network.to_string(),
                    f.domain.as_deref(),
                    u64::try_from(f.first_ms / 1000).unwrap_or(0),
                    f.window_s,
                );
                changed = true;
            }
        }
        if changed {
            fold(&mut self.findings, |f| {
                (
                    f.kind,
                    f.device,
                    f.domain.clone(),
                    f.acknowledged.is_some(),
                    f.muted_by.is_some(),
                )
            });
            fold(&mut self.findings, |f| f.id.clone());
            self.dirty_since.get_or_insert_with(Instant::now);
        }
        changed
    }
}

/// Merges the findings that have the same key into the first of them (the list keeps its
/// order): the counts add up, the first sighting is the earliest and the last the latest, the
/// latest says what it was; one that is still open leaves the result open.
fn fold<K: Eq>(findings: &mut VecDeque<Finding>, key: impl Fn(&Finding) -> K) {
    let mut kept: Vec<Finding> = Vec::with_capacity(findings.len());
    for f in findings.drain(..) {
        match kept.iter_mut().find(|k| key(k) == key(&f)) {
            Some(k) => merge(k, f),
            None => kept.push(f),
        }
    }
    findings.extend(kept);
}

fn merge(into: &mut Finding, other: Finding) {
    into.count = into.count.saturating_add(other.count);
    if other.first_ms < into.first_ms {
        into.first_ms = other.first_ms;
        into.id = other.id;
    }
    if other.last_ms >= into.last_ms {
        into.last_ms = other.last_ms;
        into.window_s = other.window_s;
        into.observed = other.observed;
        into.baseline = other.baseline;
        into.spread = other.spread;
        into.threshold = other.threshold;
        into.detail = other.detail;
        into.samples = other.samples;
    }
    if other.acknowledged.is_none() {
        into.acknowledged = None;
    } else if let (Some(a), Some(b)) = (&into.acknowledged, &other.acknowledged)
        && b.at_ms > a.at_ms
    {
        into.acknowledged = other.acknowledged;
    }
    if other.muted_by.is_none() {
        into.muted_by = None;
    }
}

type NotifyHook = Box<dyn Fn(&Note) + Send + Sync>;
type NotifyReady = Box<dyn Fn() -> bool + Send + Sync>;

struct Shared {
    state: Mutex<State>,
    settings: RwLock<Settings>,
    path: PathBuf,
    /// One save at a time: later state must be the one that stays.
    saving: Mutex<()>,
    pipeline: OnceLock<Weak<Pipeline>>,
    notify: OnceLock<NotifyHook>,
    /// Whether a notification would reach a channel now; unset: it would.
    notify_ready: OnceLock<NotifyReady>,
    /// Unix milliseconds the thread treats as now; 0: the real clock (tests set it).
    clock_ms: AtomicI64,
    /// Runs in `process` between reading the settings and taking the state lock (tests).
    #[cfg(test)]
    after_settings: OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared").field("path", &self.path).finish()
    }
}

/// The state file.
#[derive(Serialize)]
struct SavedRef<'a> {
    version: u32,
    engine: &'a Engine,
    findings: &'a VecDeque<Finding>,
    suppressed: u64,
}

#[derive(Deserialize)]
struct Saved {
    engine: Engine,
    findings: Vec<Finding>,
    #[serde(default)]
    suppressed: u64,
}

const STATE_VERSION: u32 = 1;

fn load(path: &Path) -> Option<Saved> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "unusual activity state not read; devices learn again");
            return None;
        }
    };
    #[derive(Deserialize)]
    struct Header {
        version: Option<u64>,
    }
    let header: Header = match serde_json::from_slice(&bytes) {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "unusual activity state damaged; devices learn again");
            return None;
        }
    };
    if header.version != Some(u64::from(STATE_VERSION)) {
        tracing::warn!(path = %path.display(), "unusual activity state is of another version; devices learn again");
        return None;
    }
    match serde_json::from_slice::<Saved>(&bytes) {
        Ok(s) => Some(s),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "unusual activity state damaged; devices learn again");
            None
        }
    }
}

fn prefix_of(ip: IpAddr) -> u8 {
    if ip.is_ipv4() { 24 } else { 48 }
}

impl Shared {
    fn now_ms(&self) -> i64 {
        match self.clock_ms.load(Ordering::Relaxed) {
            0 => netronym_stats::now_ms(),
            t => t,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn settings(&self) -> Settings {
        self.settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Who the devices are, for the mutes and for display. The filtering settings are read once.
    fn describe_all(&self, ips: &[IpAddr]) -> Vec<DeviceInfo> {
        let anonymized = self
            .settings
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .query_log
            .anonymize_client_ip;
        let pipeline = self.pipeline.get().and_then(Weak::upgrade);
        let (Some(p), false) = (pipeline, anonymized) else {
            return ips
                .iter()
                .map(|ip| DeviceInfo {
                    network: (anonymized && netronym_stats::anonymize(*ip) == *ip)
                        .then(|| prefix_of(*ip)),
                    ..DeviceInfo::default()
                })
                .collect();
        };
        let section = p.filter_service().map(|f| f.section());
        let filtering = p.filter_service().map(|f| f.current());
        let guesses = p.identifier().snapshot();
        let (clients, groups) = section.as_ref().map_or((&[][..], &[][..]), |s| {
            (&s.config.clients[..], &s.config.groups[..])
        });
        ips.iter()
            .map(|&ip| {
                let (client, group) = p.describe_client(ip);
                let runtime = p.clients().name(ip, filtering.as_deref()).map(|n| n.0);
                let guess = guesses
                    .guesses
                    .get(&netronym_proto::net::canonical_ip(ip))
                    .map(|g| (g, guesses.at_ms));
                let class = crate::identify::device_for(
                    guess,
                    clients,
                    groups,
                    client.as_deref(),
                    group.as_deref(),
                    runtime.as_deref(),
                )
                .map(|d| d.class)
                .filter(|c| *c != DeviceClass::Unknown);
                DeviceInfo {
                    name: client.clone().or(runtime),
                    client,
                    group,
                    class,
                    network: None,
                }
            })
            .collect()
    }

    /// Takes the findings of the detectors into the list: counts a repeat of an open finding,
    /// or adds a new one (and makes its notification, within the hourly cap, if one would be sent).
    fn record(
        &self,
        st: &mut State,
        raw: RawFinding,
        info: &DeviceInfo,
        mutes: &[MuteConfig],
        now_ms: i64,
    ) -> Option<Note> {
        let muted_by = mutes
            .iter()
            .find(|m| m.covers(raw.kind, raw.device, info, raw.window_start_ms))
            .map(|m| m.name.clone());
        if let Some(f) = st.findings.iter_mut().find(|f| {
            f.acknowledged.is_none()
                && f.kind == raw.kind
                && f.device == raw.device
                && f.domain == raw.domain
                && f.muted_by.is_some() == muted_by.is_some()
        }) {
            f.count = f.count.saturating_add(1);
            f.last_ms = raw.window_start_ms;
            f.window_s = raw.window_s;
            f.observed = raw.observed;
            f.baseline = raw.baseline;
            f.spread = raw.spread;
            f.threshold = raw.threshold;
            f.detail = raw.detail;
            f.samples = raw.samples;
            f.muted_by = muted_by;
            return None;
        }
        let finding = Finding {
            id: anomaly_id(
                raw.kind,
                &raw.device.to_string(),
                raw.domain.as_deref(),
                u64::try_from(raw.window_start_ms / 1000).unwrap_or(0),
                raw.window_s,
            ),
            kind: raw.kind,
            device: raw.device,
            domain: raw.domain,
            first_ms: raw.window_start_ms,
            last_ms: raw.window_start_ms,
            window_s: raw.window_s,
            count: 1,
            observed: raw.observed,
            baseline: raw.baseline,
            spread: raw.spread,
            threshold: raw.threshold,
            detail: raw.detail,
            samples: raw.samples,
            acknowledged: None,
            muted_by,
        };
        if st.findings.len() >= MAX_FINDINGS {
            st.findings.pop_front();
        }
        st.findings.push_back(finding.clone());
        if finding.muted_by.is_some() || !self.notify_ready.get().is_none_or(|ready| ready()) {
            return None;
        }
        let hour = now_ms.div_euclid(HOUR_MS);
        if st.notified.0 != hour {
            st.notified = (hour, 0);
        }
        if st.notified.1 >= NOTIFY_PER_HOUR {
            st.suppressed += 1;
            tracing::info!(
                kind = finding.kind.label(),
                device = %finding.device,
                "unusual activity not notified: {NOTIFY_PER_HOUR} notifications this hour already"
            );
            return None;
        }
        st.notified.1 += 1;
        Some(Note {
            finding,
            device: info.clone(),
        })
    }

    /// Writes the state atomically (temporary file and rename); `false`: it couldn't.
    fn save(&self) -> bool {
        let _one = self.saving.lock().unwrap_or_else(PoisonError::into_inner);
        let json = {
            let mut st = self.lock();
            st.dirty_since = None;
            serde_json::to_vec(&SavedRef {
                version: STATE_VERSION,
                engine: &st.engine,
                findings: &st.findings,
                suppressed: st.suppressed,
            })
        };
        let json = match json {
            Ok(j) => j,
            Err(e) => {
                tracing::warn!(error = %e, "unusual activity state not saved");
                return false;
            }
        };
        let tmp = self.path.with_extension("json.tmp");
        if let Err(e) = std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &self.path))
        {
            tracing::warn!(path = %self.path.display(), error = %e, "unusual activity state not saved");
            return false;
        }
        true
    }

    /// Handles what the queue holds. `true`: stop.
    fn process(&self, batch: Vec<Msg>, hour: &mut i64) -> bool {
        let settings = self.settings();
        #[cfg(test)]
        if let Some(hook) = self.after_settings.get() {
            hook();
        }
        let now = self.now_ms();
        let mut raws = Vec::new();
        let mut flushes = Vec::new();
        let mut stop = false;
        {
            let mut st = self.lock();
            for m in batch {
                match m {
                    Msg::Seen(s) => {
                        if settings.query_log.ignored(&s.name) {
                            continue;
                        }
                        let device = if st.anonymize {
                            netronym_stats::anonymize(s.device)
                        } else {
                            s.device
                        };
                        raws.extend(st.engine.observe(s.at_ms, device, &s.name, s.nxdomain));
                    }
                    Msg::Flush(tx) => flushes.push(tx),
                    Msg::Shutdown => stop = true,
                }
            }
            if settings.config.enabled {
                raws.extend(st.engine.advance(now));
            }
        }
        let mut notes = Vec::new();
        if !raws.is_empty() {
            let mut devices: Vec<IpAddr> = raws.iter().map(|r| r.device).collect();
            devices.sort();
            devices.dedup();
            let infos = self.describe_all(&devices);
            let mut st = self.lock();
            for mut raw in raws {
                let mut info = devices
                    .iter()
                    .position(|d| *d == raw.device)
                    .and_then(|i| infos.get(i))
                    .cloned()
                    .unwrap_or_default();
                // Found before anonymizing was turned on, recorded after: it names the network.
                if st.anonymize && netronym_stats::anonymize(raw.device) != raw.device {
                    raw.device = netronym_stats::anonymize(raw.device);
                    info = DeviceInfo {
                        network: Some(prefix_of(raw.device)),
                        ..DeviceInfo::default()
                    };
                }
                notes.extend(self.record(&mut st, raw, &info, &settings.config.mutes, now));
            }
        }
        let rolled = *hour != now.div_euclid(HOUR_MS);
        if rolled {
            *hour = now.div_euclid(HOUR_MS);
            let mut st = self.lock();
            st.findings.retain(|f| now - f.last_ms <= MAX_AGE_MS);
        }
        if let Some(hook) = self.notify.get() {
            for n in &notes {
                hook(n);
            }
        }
        let due = self
            .lock()
            .dirty_since
            .is_some_and(|t| t.elapsed() >= SAVE_AFTER);
        if rolled || due || stop {
            self.save();
        }
        for tx in flushes {
            let _ = tx.send(());
        }
        stop
    }
}

fn run(shared: &Shared, rx: &Receiver<Msg>) {
    let mut hour = shared.now_ms().div_euclid(HOUR_MS);
    loop {
        let mut batch = Vec::new();
        match rx.recv_timeout(TICK) {
            Ok(m) => batch.push(m),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(m) => batch.push(m),
                Err(_) => break,
            }
        }
        if shared.process(batch, &mut hour) {
            return;
        }
    }
}

/// The watch: the detectors' state, the findings and the thread that feeds them.
#[derive(Debug)]
pub struct AnomalyService {
    tx: SyncSender<Msg>,
    enabled: AtomicBool,
    dropped: AtomicU64,
    shared: Arc<Shared>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AnomalyService {
    /// Loads the saved state (a missing, damaged or other-version file starts fresh, with a
    /// warning) and starts the thread (`netronym-anomalies`).
    pub fn open(
        data_dir: &Path,
        config: &AnomaliesConfig,
        query_log: &QueryLogConfig,
    ) -> Arc<Self> {
        let path = data_dir.join(STATE_FILE);
        let (mut engine, findings, suppressed) = match load(&path) {
            Some(s) => (s.engine, s.findings.into(), s.suppressed),
            None => (Engine::default(), VecDeque::new(), 0),
        };
        engine.repair();
        engine.set_settings(config.engine_settings());
        let mut state = State {
            engine,
            findings,
            suppressed,
            dirty_since: None,
            notified: (0, 0),
            anonymize: query_log.anonymize_client_ip,
        };
        let migrated = query_log.anonymize_client_ip && state.anonymize_existing();
        let shared = Arc::new(Shared {
            state: Mutex::new(state),
            settings: RwLock::new(Settings {
                config: config.clone(),
                query_log: query_log.clone(),
            }),
            path,
            saving: Mutex::new(()),
            pipeline: OnceLock::new(),
            notify: OnceLock::new(),
            notify_ready: OnceLock::new(),
            clock_ms: AtomicI64::new(0),
            #[cfg(test)]
            after_settings: OnceLock::new(),
        });
        if migrated {
            shared.save();
        }
        let (tx, rx) = sync_channel(QUEUE);
        let thread = {
            let shared = shared.clone();
            std::thread::Builder::new()
                .name("netronym-anomalies".into())
                .spawn(move || run(&shared, &rx))
                .ok()
        };
        if thread.is_none() {
            tracing::error!("the unusual activity thread did not start");
        }
        Arc::new(Self {
            tx,
            enabled: AtomicBool::new(config.enabled),
            dropped: AtomicU64::new(0),
            shared,
            thread: Mutex::new(thread),
        })
    }

    /// Whether queries need handing over at all.
    pub fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    /// Queues a query; never blocks (a full queue drops it and counts the loss).
    pub fn observe(&self, s: Seen) {
        if !self.enabled() {
            return;
        }
        if let Err(TrySendError::Full(_)) = self.tx.try_send(Msg::Seen(s)) {
            let n = self.dropped.fetch_add(1, Ordering::Relaxed);
            if n.is_power_of_two() {
                tracing::warn!(
                    lost = n + 1,
                    "unusual activity queue full; queries not observed"
                );
            }
        }
    }

    /// Applies new settings; returns whether `[anomalies]` changed. Learned state is kept, except
    /// that turning `anonymize_client_ip` on drops the devices that are addresses and turns the
    /// findings of an address into findings of its network.
    pub fn reconfigure(&self, config: &AnomaliesConfig, query_log: &QueryLogConfig) -> bool {
        let (changed, anonymized) = {
            let mut cur = self
                .shared
                .settings
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            let changed = cur.config != *config;
            let anonymized = !cur.query_log.anonymize_client_ip && query_log.anonymize_client_ip;
            let mut st = self.shared.lock();
            if changed {
                st.engine.set_settings(config.engine_settings());
                self.enabled.store(config.enabled, Ordering::Relaxed);
            }
            if anonymized {
                st.anonymize_existing();
            }
            st.anonymize = query_log.anonymize_client_ip;
            drop(st);
            cur.config = config.clone();
            cur.query_log = query_log.clone();
            (changed, anonymized)
        };
        if anonymized {
            self.shared.save();
        }
        changed
    }

    pub fn config(&self) -> AnomaliesConfig {
        self.shared.settings().config
    }

    /// Whether `[query_log] anonymize_client_ip` makes the devices networks.
    pub fn anonymized(&self) -> bool {
        self.shared.settings().query_log.anonymize_client_ip
    }

    /// Lets the service describe devices (client, group, name, type).
    pub fn set_pipeline(&self, pipeline: Weak<Pipeline>) {
        let _ = self.shared.pipeline.set(pipeline);
    }

    /// Installs what sends the notification of a new finding.
    pub fn set_notify(&self, hook: NotifyHook) {
        let _ = self.shared.notify.set(hook);
    }

    /// Installs what says whether a notification would reach a channel: only then does a new
    /// finding count against the hourly cap.
    pub fn set_notify_ready(&self, ready: NotifyReady) {
        let _ = self.shared.notify_ready.set(ready);
    }

    /// Who the devices are.
    pub fn describe_all(&self, ips: &[IpAddr]) -> Vec<DeviceInfo> {
        self.shared.describe_all(ips)
    }

    pub fn describe(&self, ip: IpAddr) -> DeviceInfo {
        self.describe_all(&[ip]).pop().unwrap_or_default()
    }

    /// The findings and the counters.
    pub fn list(&self) -> Snapshot {
        let now = self.shared.now_ms();
        let st = self.shared.lock();
        Snapshot {
            findings: st.findings.iter().cloned().collect(),
            devices: st.engine.devices(),
            learning: st.engine.learning_count(now),
            evicted: st.engine.evicted,
            dropped: self.dropped.load(Ordering::Relaxed),
            suppressed: st.suppressed,
        }
    }

    /// Acknowledges (`Some`) or un-acknowledges (`None`) the findings with these ids; returns how
    /// many changed.
    pub fn acknowledge(&self, ids: &[String], ack: Option<&Ack>) -> usize {
        let mut st = self.shared.lock();
        let mut changed = 0;
        for f in st.findings.iter_mut().filter(|f| ids.contains(&f.id)) {
            if f.acknowledged.is_some() != ack.is_some() {
                f.acknowledged = ack.cloned();
                changed += 1;
            }
        }
        if changed > 0 {
            if ack.is_none() {
                // An open finding with the same key may have started since: one, not two.
                // (acknowledged findings are told apart by their ids and never merged here)
                fold(&mut st.findings, |f| {
                    if f.acknowledged.is_none() {
                        (
                            Some((f.kind, f.device, f.domain.clone(), f.muted_by.is_some())),
                            None,
                        )
                    } else {
                        (None, Some(f.id.clone()))
                    }
                });
            }
            st.dirty_since.get_or_insert_with(Instant::now);
        }
        changed
    }

    /// When the device was first seen (Unix milliseconds).
    pub fn first_seen(&self, device: IpAddr) -> Option<i64> {
        self.shared.lock().engine.first_seen(device)
    }

    /// Makes a device learn its usual volume again; `None`: no state for it.
    pub fn relearn(&self, device: IpAddr) -> Option<Relearned> {
        let mut st = self.shared.lock();
        let done = st.engine.relearn(device)?;
        st.dirty_since.get_or_insert_with(Instant::now);
        Some(done)
    }

    /// Waits until everything queued so far is handled (and the windows without traffic closed).
    pub fn flush(&self) {
        let (tx, rx) = sync_channel(1);
        if self.tx.send(Msg::Flush(tx)).is_ok() {
            let _ = rx.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Saves the state and stops the thread.
    pub fn shutdown(&self) {
        let thread = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(t) = thread {
            let _ = self.tx.send(Msg::Shutdown);
            let _ = t.join();
        }
    }

    /// What the thread treats as now (tests).
    #[cfg(test)]
    fn set_clock(&self, ms: i64) {
        self.shared.clock_ms.store(ms, Ordering::Relaxed);
    }
}
