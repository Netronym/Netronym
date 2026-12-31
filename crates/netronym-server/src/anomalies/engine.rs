//! The detectors behind a device's "unusual activity": fixed-math streaming statistics over the
//! queries of each device, no trained models.
//!
//! Adapted from TelltaleDNS `crates/telltale-telemetry/src/anomaly.rs` (Apache-2.0 OR MIT; used
//! here under the MIT license, see NOTICE): the detectors, their formulas, thresholds and
//! bounds, and the registrable-domain approximation.
//!
//! Six detectors:
//! - **Rate spike:** a device's hourly query count against an exponentially weighted mean and
//!   mean absolute deviation for that hour of the day.
//! - **Domain volume:** hourly queries from one device to one registrable domain against that
//!   pair's own baseline (up to [`TRACKED`] domains per device).
//! - **Drift:** new registrable domains per day against the device's learned set and its own
//!   daily-new baseline.
//! - **Beaconing:** a tracked domain queried at a regular interval (low jitter) for at least
//!   [`BEACON_HOURS`] consecutive hours, when it wasn't periodic while the device was learning.
//! - **NXDOMAIN storm:** in one calendar minute, at least `nxdomain_per_minute` NXDOMAIN answers
//!   and `nxdomain_percent` of the device's queries. Absolute: no learning needed. It is raised
//!   as soon as both bars are met, at most once per device per UTC hour. Reverse names
//!   (`*.arpa`) never count: a TV sweeping the LAN looks up neighbours, which is not a storm.
//! - **Random-looking names:** first-seen registrable domains whose label looks generated
//!   ([`super::dga::score`]); one finding per device per hour with at least [`DGA_MIN_PER_HOUR`]
//!   of them.
//!
//! **Relearn:** a baseline is not updated by the window it reports, so a level that stays above
//! the bar is never learned by itself. [`Engine::relearn`] sets the sample count of one device's
//! volume baselines (rate, domain volume, drift) to zero, on a person's word: the next window
//! replaces them, and each is judged again once it has its samples again.
//!
//! **Deterministic:** time comes only from the arguments (event timestamps, and `now` for
//! [`Engine::advance`]), state is ordered (`BTreeMap`), hashing is FNV-1a, and the math is basic
//! IEEE-754 arithmetic (no `exp`/`ln`), so replaying the same events gives the same findings on
//! every architecture. **Explainable:** each finding carries the observed value, the baseline
//! (center ± spread), the threshold and the window. **Learn first:** a device alerts after
//! `learning_days` (storms excepted). **Bounded:** fixed-size per-device state, at most
//! `max_devices` devices (the least recently seen are evicted, and counted).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::dga;

/// Registrable domains tracked per device (volume and beaconing).
pub const TRACKED: usize = 16;
/// Learned registrable domains per device (drift), as 32-bit fingerprints.
pub const LEARNED: usize = 128;
/// Consecutive regular hours before a beacon is reported.
pub const BEACON_HOURS: u32 = 4;
/// Inter-arrival samples kept per tracked domain.
const INTERVALS: usize = 16;
/// Names kept per window as evidence.
const SAMPLES: usize = 5;
/// Longest domain text kept.
const MAX_DOMAIN: usize = 64;
/// Random-looking new domains in an hour before a device is reported.
pub const DGA_MIN_PER_HOUR: u32 = 2;
/// Samples a rate baseline needs before it is judged: one per day for each hour of the day.
pub const RATE_SAMPLES: u32 = 3;
/// Samples a tracked pair's volume baseline needs before it is judged: one per hour.
pub const DOMAIN_SAMPLES: u32 = 24;
/// Samples the daily new-domain baseline needs before it is judged: one per day.
pub const DRIFT_SAMPLES: u32 = 3;
/// Hours closed at most when events resume after a gap.
const MAX_CATCH_UP_HOURS: u64 = 48;
/// Hours an event may be behind the engine's hour and be dropped as late; further behind, the
/// clock has stepped back.
const LATE_HOURS: u64 = 2;

/// What a finding is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    RateSpike,
    DomainVolume,
    Drift,
    Beacon,
    NxdomainStorm,
    Dga,
}

impl AnomalyKind {
    pub const ALL: [Self; 6] = [
        Self::RateSpike,
        Self::DomainVolume,
        Self::Drift,
        Self::Beacon,
        Self::NxdomainStorm,
        Self::Dga,
    ];

    /// The name used in the configuration and the API.
    pub const fn label(self) -> &'static str {
        match self {
            Self::RateSpike => "rate_spike",
            Self::DomainVolume => "domain_volume",
            Self::Drift => "drift",
            Self::Beacon => "beacon",
            Self::NxdomainStorm => "nxdomain_storm",
            Self::Dga => "dga",
        }
    }

    /// What the finding says, for people.
    pub const fn title(self) -> &'static str {
        match self {
            Self::RateSpike => "Query rate spike",
            Self::DomainVolume => "Many queries to one domain",
            Self::Drift => "Many new domains",
            Self::Beacon => "Regular phone-home (beaconing)",
            Self::NxdomainStorm => "Many failed lookups (NXDOMAIN storm)",
            Self::Dga => "Random-looking domain names",
        }
    }

    pub fn from_label(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.label() == s)
    }

    const fn bit(self) -> u8 {
        1 << (self as u8)
    }

    /// The bits of a list of kinds (see [`EngineSettings::disabled`]).
    pub fn mask(kinds: &[Self]) -> u8 {
        kinds.iter().fold(0, |m, k| m | k.bit())
    }
}

/// Detector sensitivity: the spread multiplier for "observed > center + k × spread".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum Sensitivity {
    Low,
    #[default]
    Normal,
    High,
}

impl Sensitivity {
    fn mult(self) -> f32 {
        match self {
            Self::Low => 8.0,
            Self::Normal => 6.0,
            Self::High => 4.0,
        }
    }

    /// The DGA score a first-seen domain must reach.
    fn dga_threshold(self) -> f32 {
        match self {
            Self::Low => 0.75,
            Self::Normal => 0.6,
            Self::High => 0.5,
        }
    }
}

/// Engine settings.
#[derive(Debug, Clone, PartialEq)]
pub struct EngineSettings {
    /// Days a device is watched before it can alert (storms excepted).
    pub learning_days: u32,
    pub sensitivity: Sensitivity,
    /// Devices with state (least recently seen evicted first).
    pub max_devices: usize,
    /// Registrable domains never reported for the domain kinds, lower case.
    pub ignore_domains: Vec<String>,
    /// NXDOMAIN storm: answers per minute, and their share of the device's queries (percent).
    pub nxdomain_per_minute: u32,
    pub nxdomain_percent: u32,
    /// The kinds that make no finding, one bit each ([`AnomalyKind::mask`]).
    pub disabled: u8,
}

impl Default for EngineSettings {
    fn default() -> Self {
        Self {
            learning_days: 7,
            sensitivity: Sensitivity::Normal,
            max_devices: 1024,
            ignore_domains: Vec::new(),
            nxdomain_per_minute: 30,
            nxdomain_percent: 50,
            disabled: 0,
        }
    }
}

impl EngineSettings {
    /// Whether the kind makes no finding. It only removes findings: nothing about a detector's
    /// state depends on it, so replays are the same with or without it.
    const fn kind_off(&self, kind: AnomalyKind) -> bool {
        self.disabled & kind.bit() != 0
    }
}

/// One unusual thing, with its evidence, as the detectors report it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawFinding {
    pub kind: AnomalyKind,
    /// The device: an address, or the network when addresses are anonymized.
    pub device: IpAddr,
    /// The registrable domain, for domain findings.
    pub domain: Option<String>,
    /// Start of the window (Unix milliseconds) and its length.
    pub window_start_ms: i64,
    pub window_s: u32,
    /// Observed value and the baseline it was compared with (center ± spread).
    pub observed: f64,
    pub baseline: f64,
    pub spread: f64,
    /// The value it had to exceed.
    pub threshold: f64,
    /// More evidence in words (beacon period, sample new domains, ...).
    pub detail: String,
    /// The names `detail` mentions.
    pub samples: Vec<String>,
}

/// What a relearn reset: the volume baselines of one device that held samples.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relearned {
    /// Hour-of-day rate baselines (at most 24).
    pub hours: u32,
    /// Tracked (device, domain) volume baselines (at most [`TRACKED`]).
    pub domains: u32,
    /// The daily new-domain baseline (0 or 1).
    pub daily: u32,
}

/// Exponentially weighted mean and mean absolute deviation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
struct Ewm {
    mean: f32,
    dev: f32,
    n: u32,
}

impl Ewm {
    fn update(&mut self, x: f32, alpha: f32) {
        if self.n == 0 {
            self.mean = x;
            self.dev = 0.0;
        } else {
            let d = (x - self.mean).abs();
            self.mean += alpha * (x - self.mean);
            self.dev += alpha * (d - self.dev);
        }
        self.n = self.n.saturating_add(1);
    }

    /// `(spread, threshold)` with an absolute floor `min_spread` and a relative floor `rel`.
    fn bound(&self, mult: f32, min_spread: f32, rel: f32) -> (f32, f32) {
        let spread = self.dev.max(min_spread).max(rel * self.mean);
        (spread, self.mean + mult * spread)
    }
}

/// A count as `f32` (counts here stay far below 2^24).
fn count(n: u32) -> f32 {
    f32::from(u16::try_from(n).unwrap_or(u16::MAX))
}

/// A tracked (device, registrable domain) pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Tracked {
    fp: u64,
    domain: String,
    since_s: u64,
    hour: u32,
    volume: Ewm,
    last_s: u64,
    intervals: [u16; INTERVALS],
    n_intervals: u8,
    regular_hours: u32,
    /// Periodic during learning: its baseline, not an anomaly.
    known_periodic: bool,
    reported_beacon: bool,
}

impl Tracked {
    fn new(fp: u64, domain: String, ts_s: u64) -> Self {
        Self {
            fp,
            domain,
            since_s: ts_s,
            hour: 0,
            volume: Ewm::default(),
            last_s: 0,
            intervals: [0; INTERVALS],
            n_intervals: 0,
            regular_hours: 0,
            known_periodic: false,
            reported_beacon: false,
        }
    }

    fn gaps(&self) -> &[u16] {
        &self.intervals[..usize::from(self.n_intervals)]
    }

    fn push_gap(&mut self, gap: u16) {
        let n = usize::from(self.n_intervals);
        if n >= INTERVALS {
            self.intervals.copy_within(1.., 0);
            self.intervals[INTERVALS - 1] = gap;
        } else {
            self.intervals[n] = gap;
            self.n_intervals += 1;
        }
    }
}

/// Per-device state (fixed size).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Device {
    first_s: u64,
    last_s: u64,
    /// First seen while the clock was stepped back.
    #[serde(default)]
    suspect: bool,
    /// Queries this hour, and the baseline per hour of day.
    hour_count: u32,
    rate: Vec<Ewm>,
    tracked: Vec<Tracked>,
    /// Learned domain fingerprints and the day each was last seen.
    learned: Vec<(u32, u32)>,
    new_today: u32,
    new_samples: Vec<String>,
    daily_new: Ewm,
    /// NXDOMAIN storm: this minute's queries and NXDOMAIN answers, a few of the names, and the
    /// hour last reported.
    minute: u64,
    min_total: u32,
    min_nx: u32,
    nx_samples: Vec<String>,
    storm_hour: Option<u64>,
    /// Random-looking new domains this hour, with a few of them and their scores.
    dga_hour: u32,
    dga_samples: Vec<(String, f32)>,
}

impl Device {
    fn new(ts: u64) -> Self {
        Self {
            first_s: ts,
            last_s: ts,
            suspect: false,
            hour_count: 0,
            rate: vec![Ewm::default(); 24],
            tracked: Vec::with_capacity(TRACKED),
            learned: Vec::with_capacity(LEARNED),
            new_today: 0,
            new_samples: Vec::new(),
            daily_new: Ewm::default(),
            minute: 0,
            min_total: 0,
            min_nx: 0,
            nx_samples: Vec::new(),
            storm_hour: None,
            dga_hour: 0,
            dga_samples: Vec::new(),
        }
    }

    /// Counts one query in the device's minute and says whether it makes a storm (once per UTC
    /// hour): the finding is raised as soon as both bars are met.
    fn count_minute(
        &mut self,
        device: IpAddr,
        name: &str,
        nxdomain: bool,
        minute: u64,
        s: &EngineSettings,
    ) -> Option<RawFinding> {
        if self.minute != minute {
            self.minute = minute;
            self.min_total = 0;
            self.min_nx = 0;
            self.nx_samples.clear();
        }
        self.min_total = self.min_total.saturating_add(1);
        if nxdomain {
            self.min_nx = self.min_nx.saturating_add(1);
            if self.nx_samples.len() < SAMPLES {
                let shown = sample_text(name);
                if !self.nx_samples.contains(&shown) {
                    self.nx_samples.push(shown);
                }
            }
        }
        let hour = minute / 60;
        let (nx, total) = (self.min_nx, self.min_total);
        if nx >= s.nxdomain_per_minute
            && u64::from(nx) * 100 >= u64::from(s.nxdomain_percent) * u64::from(total)
            && self.storm_hour != Some(hour)
        {
            self.storm_hour = Some(hour);
            let pct = u64::from(nx) * 100 / u64::from(total);
            return Some(RawFinding {
                kind: AnomalyKind::NxdomainStorm,
                device,
                domain: None,
                window_start_ms: i64::try_from(minute * 60_000).unwrap_or(i64::MAX),
                window_s: 60,
                observed: f64::from(nx),
                baseline: f64::from(total),
                spread: 0.0,
                threshold: f64::from(s.nxdomain_per_minute),
                detail: format!(
                    "{nx} NXDOMAIN answers in a minute ({pct}% of {total} queries), e.g. {}",
                    self.nx_samples.join(", ")
                ),
                samples: self.nx_samples.clone(),
            });
        }
        None
    }

    /// The volume baselines that hold a sample.
    fn sampled_baselines(&self) -> Relearned {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        Relearned {
            hours: count(self.rate.iter().filter(|r| r.n > 0).count()),
            domains: count(self.tracked.iter().filter(|t| t.volume.n > 0).count()),
            daily: u32::from(self.daily_new.n > 0),
        }
    }

    /// Forgets how many samples the volume baselines have, so that the next window replaces each
    /// ([`Ewm::update`] at `n == 0`) and none is judged until it has its samples again. The first
    /// and last time seen, the learned domains, the beacon state and every counter of the
    /// current window stay as they are. Means stay until the next window replaces them, but a
    /// tracked pair that is quiet in that window then has a mean of 0: it counts as idle and,
    /// once all [`TRACKED`] places are taken, may make room for another domain
    /// ([`Device::track`]), its beacon history with it.
    fn relearn(&mut self) {
        for r in &mut self.rate {
            r.n = 0;
        }
        for t in &mut self.tracked {
            t.volume.n = 0;
        }
        self.daily_new.n = 0;
    }

    /// Drift: remembers the domain; counts it if it's new for the device (and says so).
    fn learn(&mut self, fp: u64, span: &str, day: u32) -> bool {
        let fp32 = u32::try_from((fp >> 32) ^ (fp & 0xffff_ffff)).unwrap_or(0);
        if let Some(e) = self.learned.iter_mut().find(|(f, _)| *f == fp32) {
            e.1 = day;
            return false;
        }
        if self.learned.len() >= LEARNED
            && let Some(i) = self
                .learned
                .iter()
                .enumerate()
                .min_by_key(|(_, (f, d))| (*d, *f))
                .map(|(i, _)| i)
        {
            self.learned.swap_remove(i);
        }
        self.learned.push((fp32, day));
        self.new_today += 1;
        if self.new_samples.len() < SAMPLES {
            self.new_samples.push(span_text(span));
        }
        true
    }

    /// Volume and beaconing: counts a query to a tracked pair (tracking it if there's room or
    /// an idle pair to replace).
    fn track(&mut self, fp: u64, span: &str, ts_s: u64) {
        let idx = match self.tracked.iter().position(|t| t.fp == fp) {
            Some(i) => Some(i),
            None if self.tracked.len() < TRACKED => {
                self.tracked.push(Tracked::new(fp, span_text(span), ts_s));
                Some(self.tracked.len() - 1)
            }
            None => {
                // Replace an idle pair (nothing this hour, baseline under 1 query an hour).
                let idle = self
                    .tracked
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| t.hour == 0 && t.volume.mean < 1.0)
                    .min_by(|(_, a), (_, b)| {
                        a.volume
                            .mean
                            .total_cmp(&b.volume.mean)
                            .then(a.fp.cmp(&b.fp))
                    })
                    .map(|(i, _)| i);
                if let Some(i) = idle {
                    self.tracked[i] = Tracked::new(fp, span_text(span), ts_s);
                }
                idle
            }
        };
        let Some(i) = idx else { return };
        let t = &mut self.tracked[i];
        t.hour = t.hour.saturating_add(1);
        if t.last_s > 0 {
            let gap = ts_s.saturating_sub(t.last_s);
            if (1..3600).contains(&gap) {
                t.push_gap(u16::try_from(gap).unwrap_or(u16::MAX));
            }
        }
        t.last_s = ts_s;
    }
}

/// `BTreeMap<IpAddr, Device>` as a list of pairs (JSON object keys must be strings).
mod as_pairs {
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<S: Serializer>(
        m: &BTreeMap<IpAddr, super::Device>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        m.iter().collect::<Vec<_>>().serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<BTreeMap<IpAddr, super::Device>, D::Error> {
        Ok(Vec::<(IpAddr, super::Device)>::deserialize(d)?
            .into_iter()
            .collect())
    }
}

/// The engine: feed it query events in timestamp order; read findings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Engine {
    /// From the configuration at every start, never saved.
    #[serde(skip)]
    settings: EngineSettings,
    #[serde(with = "as_pairs")]
    devices: BTreeMap<IpAddr, Device>,
    hour: u64,
    day: u64,
    /// Start (Unix seconds) of the earliest hour the engine stepped back to: the clock may be
    /// wrong from there until it steps forward again, and the devices first seen meanwhile
    /// (`Device::suspect`) have unreliable first-seen times.
    #[serde(default)]
    back_s: Option<u64>,
    pub evicted: u64,
    /// Fingerprints of `settings.ignore_domains` (rebuilt from the settings).
    #[serde(skip)]
    ignore_fps: Vec<u64>,
}

/// Second-level labels under which registrations sit one level deeper (`co.uk`, `com.au`).
const SECOND_LEVEL: [&str; 9] = ["co", "com", "net", "org", "gov", "ac", "edu", "ne", "or"];

/// A name's registrable domain (eTLD+1): the last two labels, or three under common
/// second-level public suffixes. An approximation of the Public Suffix List that needs no data
/// file. `name` is lower case without the trailing dot. `None` for the root, single labels,
/// empty labels and reverse-lookup names (`*.arpa`).
pub fn registrable(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let mut labels = name.rsplit('.');
    let tld = labels.next()?;
    let second = labels.next()?;
    if tld.eq_ignore_ascii_case("arpa") || tld.is_empty() || second.is_empty() {
        return None;
    }
    let third = labels.next();
    let take_third = tld.len() == 2
        && third.is_some_and(|t| !t.is_empty())
        && SECOND_LEVEL.iter().any(|s| second.eq_ignore_ascii_case(s));
    let len = if take_third {
        tld.len() + 1 + second.len() + 1 + third.map_or(0, str::len)
    } else {
        tld.len() + 1 + second.len()
    };
    name.get(name.len() - len..)
}

/// FNV-1a over the text, lowercased.
fn fp(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for x in text.bytes() {
        h ^= u64::from(x.to_ascii_lowercase());
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The domain as lower case text (at most [`MAX_DOMAIN`] characters).
fn span_text(span: &str) -> String {
    span.to_ascii_lowercase().chars().take(MAX_DOMAIN).collect()
}

/// A whole name for a finding's samples: at most [`MAX_DOMAIN`] bytes, ending on a character.
fn sample_text(name: &str) -> String {
    let mut end = MAX_DOMAIN.min(name.len());
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    name[..end].to_owned()
}

/// The fingerprint of a domain from the settings (for `ignore_domains`).
fn text_fp(domain: &str) -> u64 {
    fp(domain.trim().trim_end_matches('.'))
}

/// Mean and standard deviation of the gaps (at most [`INTERVALS`] of them).
fn mean_std(xs: &[u16]) -> (f64, f64) {
    let n = f64::from(u16::try_from(xs.len()).unwrap_or(u16::MAX).max(1));
    let mean = xs.iter().map(|x| f64::from(*x)).sum::<f64>() / n;
    let var = xs
        .iter()
        .map(|x| (f64::from(*x) - mean) * (f64::from(*x) - mean))
        .sum::<f64>()
        / n;
    (mean, var.sqrt())
}

/// What an hour's close reads from the settings: the spread multiplier and the kinds that are off.
#[derive(Debug, Clone, Copy)]
struct Rules {
    mult: f32,
    off: u8,
}

impl Rules {
    const fn on(self, kind: AnomalyKind) -> bool {
        self.off & kind.bit() == 0
    }
}

fn secs(ms: i64) -> u64 {
    u64::try_from(ms.max(0) / 1000).unwrap_or(0)
}

impl Default for Engine {
    fn default() -> Self {
        Self::new(EngineSettings::default())
    }
}

impl Engine {
    pub fn new(settings: EngineSettings) -> Self {
        let mut e = Self {
            settings: EngineSettings::default(),
            devices: BTreeMap::new(),
            hour: 0,
            day: 0,
            back_s: None,
            evicted: 0,
            ignore_fps: Vec::new(),
        };
        e.set_settings(settings);
        e
    }

    pub fn settings(&self) -> &EngineSettings {
        &self.settings
    }

    /// Replaces the settings (state is kept).
    pub fn set_settings(&mut self, s: EngineSettings) {
        self.ignore_fps = s.ignore_domains.iter().map(|d| text_fp(d)).collect();
        self.settings = s;
    }

    /// Puts loaded state back within the bounds the code relies on (a damaged or hand-edited
    /// file must not panic the thread or loop it): 24 hourly baselines per device, at most
    /// [`INTERVALS`] gaps, bounded lists, and an hour that hour arithmetic can't overflow.
    pub fn repair(&mut self) {
        for c in self.devices.values_mut() {
            c.rate.resize(24, Ewm::default());
            c.tracked.truncate(TRACKED);
            for t in &mut c.tracked {
                t.n_intervals = t
                    .n_intervals
                    .min(u8::try_from(INTERVALS).unwrap_or(u8::MAX));
            }
            c.learned.truncate(LEARNED);
            c.new_samples.truncate(SAMPLES);
            c.nx_samples.truncate(SAMPLES);
            c.dga_samples.truncate(SAMPLES);
        }
        if self.hour > u64::MAX / 86_400 {
            self.hour = 0;
            self.day = 0;
        }
    }

    /// Drops the devices that are addresses rather than networks, which they stay when
    /// `anonymize_client_ip` is turned on (they learn again as networks); returns how many.
    pub fn drop_addresses(&mut self) -> usize {
        let before = self.devices.len();
        self.devices
            .retain(|ip, _| netronym_stats::anonymize(*ip) == *ip);
        before - self.devices.len()
    }

    /// Devices with state.
    pub fn devices(&self) -> usize {
        self.devices.len()
    }

    /// When the device was first seen (Unix milliseconds).
    pub fn first_seen(&self, device: IpAddr) -> Option<i64> {
        self.devices
            .get(&device)
            .map(|c| i64::try_from(c.first_s.saturating_mul(1000)).unwrap_or(i64::MAX))
    }

    fn learning_for(&self, c: &Device, now_s: u64) -> bool {
        now_s.saturating_sub(c.first_s) < u64::from(self.settings.learning_days) * 86_400
    }

    /// How many domains a device tracks and has learned (tests).
    #[cfg(test)]
    pub(super) fn bounds(&self, device: IpAddr) -> Option<(usize, usize)> {
        self.devices
            .get(&device)
            .map(|c| (c.tracked.len(), c.learned.len()))
    }

    /// Whether the device is still in its learning period at `now_ms` (false for an unknown one).
    pub fn is_learning(&self, device: IpAddr, now_ms: i64) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|c| self.learning_for(c, secs(now_ms)))
    }

    /// Devices still in their learning period at `now_ms`.
    pub fn learning_count(&self, now_ms: i64) -> usize {
        let now_s = secs(now_ms);
        self.devices
            .values()
            .filter(|c| self.learning_for(c, now_s))
            .count()
    }

    /// Makes the device learn its usual volume again (rate, domain volume and drift; see
    /// [`Device::relearn`]). `None`: no state for this device. The detectors that keep no volume
    /// baseline (beacon, storm, random-looking names) go on as before.
    pub fn relearn(&mut self, device: IpAddr) -> Option<Relearned> {
        let c = self.devices.get_mut(&device)?;
        let done = c.sampled_baselines();
        c.relearn();
        Some(done)
    }

    /// Moves the engine's hour to the one `ts_s` is in, closing the hours (and days) between;
    /// the findings go to `out`. `false`: the event is from a window already closed.
    fn roll(&mut self, ts_s: u64, out: &mut Vec<RawFinding>) -> bool {
        let hour = ts_s / 3600;
        if self.hour == 0 {
            self.hour = hour;
            self.day = ts_s / 86_400;
        }
        // The clock stepped forward after a step back: it was wrong, and so are the first-seen
        // times of the devices that appeared meanwhile. They learn again from now.
        if self.back_s.is_some() && hour > self.hour + LATE_HOURS {
            self.back_s = None;
            for c in self.devices.values_mut().filter(|c| c.suspect) {
                *c = Device::new(ts_s);
            }
        }
        // A node that was down for long catches up a couple of days, not every hour since.
        if hour > self.hour + MAX_CATCH_UP_HOURS {
            self.hour = hour - MAX_CATCH_UP_HOURS;
            self.day = self.hour * 3600 / 86_400;
        }
        // An event well behind the engine's hour is a clock step back (or state saved ahead of
        // the clock), not a late event: follow it, closing nothing and keeping the baselines,
        // rather than dropping everything until the clock catches up.
        if self.hour > hour + LATE_HOURS {
            self.hour = hour;
            self.day = ts_s / 86_400;
            self.back_s = Some(self.back_s.map_or(hour * 3600, |b| b.min(hour * 3600)));
        }
        while hour > self.hour {
            self.close_hour(out);
        }
        // Once learning would be over by this clock, the window's first-seen times are as good
        // as any.
        if let Some(back) = self.back_s
            && self.hour * 3600 >= back + u64::from(self.settings.learning_days) * 86_400
        {
            self.back_s = None;
            for c in self.devices.values_mut() {
                c.suspect = false;
            }
        }
        hour >= self.hour
    }

    /// Closes every hour and day before the one `now_ms` is in, as an event at `now_ms` would,
    /// without counting anything.
    pub fn advance(&mut self, now_ms: i64) -> Vec<RawFinding> {
        let mut out = Vec::new();
        self.roll(secs(now_ms), &mut out);
        out
    }

    /// Folds in one query from `device` for `name` (lower case, no trailing dot) at `at_ms`
    /// (event time, non-decreasing); `nxdomain`: the answer was NXDOMAIN. Returns the findings
    /// this makes: those of the hours it closes, and a storm at once.
    pub fn observe(
        &mut self,
        at_ms: i64,
        device: IpAddr,
        name: &str,
        nxdomain: bool,
    ) -> Vec<RawFinding> {
        let ts_s = secs(at_ms);
        let mut out = Vec::new();
        if !self.roll(ts_s, &mut out) {
            return out; // late event from a closed window
        }
        if !self.devices.contains_key(&device) && self.devices.len() >= self.settings.max_devices {
            // The least recently seen device makes room (ties: lowest address).
            if let Some(k) = self
                .devices
                .iter()
                .min_by_key(|(k, c)| (c.last_s, **k))
                .map(|(k, _)| *k)
            {
                self.devices.remove(&k);
                self.evicted += 1;
            }
        }
        let day = u32::try_from(ts_s / 86_400).unwrap_or(u32::MAX);
        let learning = self.settings.learning_days;
        let suspect = self.back_s.is_some();
        let c = self.devices.entry(device).or_insert_with(|| Device {
            suspect,
            ..Device::new(ts_s)
        });
        c.last_s = ts_s;
        c.hour_count = c.hour_count.saturating_add(1);
        // Reverse names count for nothing: a sweep of the neighbours is not a storm.
        let reverse = name
            .rsplit('.')
            .next()
            .is_some_and(|l| l.eq_ignore_ascii_case("arpa"));
        if !reverse
            && let Some(f) = c.count_minute(device, name, nxdomain, ts_s / 60, &self.settings)
            && !self.settings.kind_off(f.kind)
        {
            out.push(f);
        }
        let learned = ts_s.saturating_sub(c.first_s) >= u64::from(learning) * 86_400;
        let past_first_day = ts_s.saturating_sub(c.first_s) >= 86_400;
        if let Some(span) = registrable(name) {
            let h = fp(span);
            if !self.ignore_fps.contains(&h) {
                if c.learn(h, span, day) && past_first_day {
                    let label = span.split('.').next().unwrap_or_default();
                    let score = dga::score(label.as_bytes());
                    if learned && score >= self.settings.sensitivity.dga_threshold() {
                        c.dga_hour = c.dga_hour.saturating_add(1);
                        if c.dga_samples.len() < SAMPLES {
                            c.dga_samples.push((span_text(span), score));
                        }
                    }
                }
                c.track(h, span, ts_s);
            }
        }
        out
    }

    /// Closes the current hour (and the day, at midnight UTC): evaluates and updates baselines.
    fn close_hour(&mut self, all: &mut Vec<RawFinding>) {
        let start = self.hour * 3600;
        let end = start + 3600;
        let hod = usize::try_from(self.hour % 24).unwrap_or(0);
        let rules = Rules {
            mult: self.settings.sensitivity.mult(),
            off: self.settings.disabled,
        };
        let mut out = Vec::new();
        let keys: Vec<IpAddr> = self.devices.keys().copied().collect();
        for key in keys {
            let learned = self
                .devices
                .get(&key)
                .is_some_and(|c| !self.learning_for(c, end));
            let Some(device) = self.devices.get_mut(&key) else {
                continue;
            };
            if device.dga_hour >= DGA_MIN_PER_HOUR {
                out.push(Self::dga_finding(
                    device,
                    key,
                    start,
                    self.settings.sensitivity,
                ));
            }
            device.dga_hour = 0;
            device.dga_samples.clear();
            // Domain volume first, so a rate spike one domain explains is reported once.
            let explained = Self::close_pairs(device, key, start, end, learned, rules, &mut out);
            if let Some(f) =
                Self::close_rate(device, key, start, hod, learned, rules.mult, explained)
            {
                out.push(f);
            }
        }
        all.extend(out.into_iter().filter(|f| !self.settings.kind_off(f.kind)));
        self.hour += 1;
        if self.hour * 3600 / 86_400 > self.day {
            self.close_day(all);
        }
    }

    /// Domain volume and beaconing for one device's tracked pairs. Returns how much of the
    /// hour's excess the reported volume findings explain.
    fn close_pairs(
        device: &mut Device,
        key: IpAddr,
        start: u64,
        end: u64,
        learned: bool,
        rules: Rules,
        out: &mut Vec<RawFinding>,
    ) -> f32 {
        let mut explained = 0.0;
        let first_s = device.first_s;
        for t in &mut device.tracked {
            let x = count(t.hour);
            let (spread, thr) = t.volume.bound(rules.mult, 5.0, 0.25);
            let mature = end.saturating_sub(t.since_s) >= 86_400 && t.volume.n >= DOMAIN_SAMPLES;
            if learned && mature && x >= 200.0 && x > thr && x >= 3.0 * t.volume.mean {
                explained += x - t.volume.mean;
                out.push(RawFinding {
                    kind: AnomalyKind::DomainVolume,
                    device: key,
                    domain: Some(t.domain.clone()),
                    window_start_ms: ms(start),
                    window_s: 3600,
                    observed: f64::from(x),
                    baseline: f64::from(t.volume.mean),
                    spread: f64::from(spread),
                    threshold: f64::from(thr),
                    detail: format!(
                        "{x:.0} queries in an hour; usually {:.0} ± {spread:.0}",
                        t.volume.mean
                    ),
                    samples: Vec::new(),
                });
                // An alerted spike doesn't become the new normal.
            } else {
                t.volume.update(x, 1.0 / 48.0);
            }
            // Beaconing: regular gaps this hour.
            let regular = t.n_intervals >= 10 && {
                let (m, s) = mean_std(t.gaps());
                (30.0..=3600.0).contains(&m) && s <= (0.05 * m).max(2.0)
            };
            // A clock behind the device's first-seen time can't tell a learned beacon from a new
            // one: neither mark it known nor report it; it counts again once the clock is right.
            if end <= first_s {
                t.regular_hours = 0;
            } else if regular && t.hour >= 1 {
                t.regular_hours += 1;
            } else if t.hour > 0 || end.saturating_sub(t.last_s) > 3600 {
                t.regular_hours = 0;
            }
            if t.regular_hours >= BEACON_HOURS {
                if !learned {
                    t.known_periodic = true;
                } else if !t.known_periodic && !t.reported_beacon && rules.on(AnomalyKind::Beacon) {
                    // A switched-off beacon sets no flag: it is reported at the next hour's
                    // close once it is switched back on.
                    t.reported_beacon = true;
                    let (m, s) = mean_std(t.gaps());
                    out.push(RawFinding {
                        kind: AnomalyKind::Beacon,
                        device: key,
                        domain: Some(t.domain.clone()),
                        window_start_ms: ms(end - u64::from(t.regular_hours) * 3600),
                        window_s: t.regular_hours * 3600,
                        observed: m,
                        baseline: 0.0,
                        spread: s,
                        threshold: (0.05 * m).max(2.0),
                        detail: format!(
                            "every {m:.0} s ± {s:.1} s for {} hours; it wasn't periodic before",
                            t.regular_hours
                        ),
                        samples: Vec::new(),
                    });
                }
            }
            t.hour = 0;
        }
        explained
    }

    /// Random-looking new domains this hour.
    fn dga_finding(device: &Device, key: IpAddr, start: u64, s: Sensitivity) -> RawFinding {
        let shown: Vec<String> = device
            .dga_samples
            .iter()
            .map(|(d, sc)| format!("{d} ({sc:.2})"))
            .collect();
        RawFinding {
            kind: AnomalyKind::Dga,
            device: key,
            domain: device.dga_samples.first().map(|(d, _)| d.clone()),
            window_start_ms: ms(start),
            window_s: 3600,
            observed: f64::from(device.dga_hour),
            baseline: 0.0,
            spread: 0.0,
            threshold: f64::from(DGA_MIN_PER_HOUR),
            detail: format!(
                "{} new domains this hour look machine-generated (score at least {:.2}), e.g. {}",
                device.dga_hour,
                s.dga_threshold(),
                shown.join(", ")
            ),
            samples: device.dga_samples.iter().map(|(d, _)| d.clone()).collect(),
        }
    }

    /// The rate-spike check for one device, unless domain findings explain most of it.
    fn close_rate(
        device: &mut Device,
        key: IpAddr,
        start: u64,
        hod: usize,
        learned: bool,
        mult: f32,
        explained: f32,
    ) -> Option<RawFinding> {
        let x = count(device.hour_count);
        device.hour_count = 0;
        let r = &mut device.rate[hod];
        let (spread, thr) = r.bound(mult, 10.0, 0.25);
        if learned && r.n >= RATE_SAMPLES && x >= 300.0 && x > thr && x >= 2.0 * r.mean {
            (explained < 0.5 * (x - r.mean)).then(|| RawFinding {
                kind: AnomalyKind::RateSpike,
                device: key,
                domain: None,
                window_start_ms: ms(start),
                window_s: 3600,
                observed: f64::from(x),
                baseline: f64::from(r.mean),
                spread: f64::from(spread),
                threshold: f64::from(thr),
                detail: format!(
                    "{x:.0} queries in an hour; usually {:.0} ± {spread:.0} at this hour",
                    r.mean
                ),
                samples: Vec::new(),
            })
        } else {
            r.update(x, 1.0 / 7.0);
            None
        }
    }

    fn close_day(&mut self, all: &mut Vec<RawFinding>) {
        let start = self.day * 86_400;
        let end = start + 86_400;
        let mult = self.settings.sensitivity.mult();
        let keys: Vec<IpAddr> = self.devices.keys().copied().collect();
        for key in keys {
            let learned = self
                .devices
                .get(&key)
                .is_some_and(|c| !self.learning_for(c, end));
            let Some(device) = self.devices.get_mut(&key) else {
                continue;
            };
            let x = count(device.new_today);
            let (spread, thr) = device.daily_new.bound(mult, 2.0, 0.25);
            // Day one teaches the whole set, so its count isn't part of the baseline.
            let first_day = device.first_s >= start;
            if learned && device.daily_new.n >= DRIFT_SAMPLES && x >= 20.0 && x > thr {
                if !self.settings.kind_off(AnomalyKind::Drift) {
                    all.push(RawFinding {
                        kind: AnomalyKind::Drift,
                        device: key,
                        domain: None,
                        window_start_ms: ms(start),
                        window_s: 86_400,
                        observed: f64::from(x),
                        baseline: f64::from(device.daily_new.mean),
                        spread: f64::from(spread),
                        threshold: f64::from(thr),
                        detail: format!(
                            "{x:.0} new domains today (usually {:.0} ± {spread:.0}), e.g. {}",
                            device.daily_new.mean,
                            device.new_samples.join(", ")
                        ),
                        samples: device.new_samples.clone(),
                    });
                }
            } else if !first_day {
                device.daily_new.update(x, 1.0 / 7.0);
            }
            device.new_today = 0;
            device.new_samples.clear();
        }
        self.day += 1;
    }
}

/// Unix seconds as milliseconds.
fn ms(s: u64) -> i64 {
    i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX)
}
