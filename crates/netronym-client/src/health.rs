//! Per-upstream health: circuit breakers, latency statistics and the registry of upstreams.
//!
//! Adapted from TelltaleDNS `crates/telltale-upstream/src/health.rs` and
//! `crates/telltale-upstream/src/upstream.rs` (Apache-2.0 OR MIT; used here under the MIT
//! license, see NOTICE): the breaker thresholds and backoff (a rolling window of the last 50
//! outcomes, open at three consecutive failures or when more than half of at least ten are
//! failures, open for 10 s doubling up to 300 s after each failed probe), the latency EWMA
//! (alpha 0.2) and the per-upstream health figures.
//!
//! Only transport failures (timeouts, network and TLS errors, malformed or mismatched
//! responses) count against an upstream. An answer with an error RCODE is still an answer: it
//! shows in the error-rate figures and never opens a breaker.
//!
//! Latency percentiles come from a log-bucket histogram (64 buckets from 100 µs to 30 s, each
//! bucket 22 % wider than the one before, so a percentile is within about 11 % of the true
//! value) kept in two rotating five-minute windows: they cover the last five to ten minutes.
//! Lifetime counters are kept apart for Prometheus.
//!
//! Every method that changes state takes the current `Instant`, so tests pass synthetic ones.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant};

use crate::quality::{Quality, QualitySnapshot};
use crate::strategy::UpstreamOptions;

/// Outcomes remembered for the failure rate.
const WINDOW: usize = 50;
/// Outcomes needed before the failure rate counts.
const MIN_SAMPLES: usize = 10;
const CONSECUTIVE_TO_OPEN: u32 = 3;
const BASE_BACKOFF: Duration = Duration::from_secs(10);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
const ALPHA: f64 = 0.2;

const BUCKETS: usize = 64;
const MIN_LATENCY_US: f64 = 100.0;
const MAX_LATENCY_US: f64 = 30_000_000.0;
const WINDOW_LENGTH: Duration = Duration::from_secs(300);
/// Seconds the statistics cover at most (two windows).
pub const STATS_WINDOW_SECONDS: u64 = 600;

/// The most upstreams the registry tracks.
pub const MAX_ENTRIES: usize = 1024;

/// Upper bound of histogram bucket `i`, in microseconds.
fn bound_us(i: usize) -> f64 {
    let r = (MAX_LATENCY_US / MIN_LATENCY_US).powf(1.0 / (BUCKETS - 1) as f64);
    MIN_LATENCY_US * r.powi(i as i32)
}

fn bucket_of(latency: Duration) -> usize {
    let us = latency.as_secs_f64() * 1e6;
    if us <= MIN_LATENCY_US {
        return 0;
    }
    let r = (MAX_LATENCY_US / MIN_LATENCY_US).powf(1.0 / (BUCKETS - 1) as f64);
    let i = (us / MIN_LATENCY_US).ln() / r.ln();
    (i.ceil() as usize).min(BUCKETS - 1)
}

/// The geometric midpoint of bucket `i`.
fn midpoint(i: usize) -> Duration {
    let upper = bound_us(i);
    let lower = if i == 0 {
        MIN_LATENCY_US / (bound_us(1) / bound_us(0))
    } else {
        bound_us(i - 1)
    };
    Duration::from_secs_f64((lower * upper).sqrt() / 1e6)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Breaker {
    Closed,
    Open,
    HalfOpen,
}

impl Breaker {
    pub fn as_str(self) -> &'static str {
        match self {
            Breaker::Closed => "closed",
            Breaker::Open => "open",
            Breaker::HalfOpen => "half_open",
        }
    }
}

/// What one attempt at an upstream came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A response arrived. `rcode_ok`: NOERROR, NXDOMAIN or YXDOMAIN.
    Answer {
        rcode_ok: bool,
    },
    Timeout,
    Network,
    BadResponse,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    Yes,
    No,
}

#[derive(Debug, Clone)]
struct Window {
    start: Instant,
    counts: [u32; BUCKETS],
    requests: u64,
    answers: u64,
    error_rcodes: u64,
    timeouts: u64,
    network: u64,
    bad: u64,
    wins: u64,
}

impl Window {
    fn new(start: Instant) -> Self {
        Window {
            start,
            counts: [0; BUCKETS],
            requests: 0,
            answers: 0,
            error_rcodes: 0,
            timeouts: 0,
            network: 0,
            bad: 0,
            wins: 0,
        }
    }
}

#[derive(Debug)]
struct Inner {
    /// Statistics only: the breaker never opens (conditional forwarders, which are never
    /// probed either).
    passive: bool,
    breaker: Breaker,
    open_until: Instant,
    backoff: Duration,
    probe_in_flight: bool,
    consecutive: u32,
    /// When the upstream last answered.
    last_answer: Option<Instant>,
    /// Failure flags of the last [`WINDOW`] outcomes, oldest first.
    recent: VecDeque<bool>,
    recent_failures: usize,
    ewma_us: Option<f64>,
    /// The current window, then the previous one.
    windows: [Window; 2],
    total_requests: u64,
    total_timeouts: u64,
    total_network: u64,
    total_bad: u64,
    total_error_rcodes: u64,
    total_wins: u64,
    last_used: Option<Instant>,
    last_failure: Option<Instant>,
}

impl Inner {
    fn new(now: Instant, passive: bool) -> Self {
        Inner {
            passive,
            breaker: Breaker::Closed,
            open_until: now,
            backoff: BASE_BACKOFF,
            probe_in_flight: false,
            consecutive: 0,
            last_answer: None,
            recent: VecDeque::with_capacity(WINDOW),
            recent_failures: 0,
            ewma_us: None,
            windows: [Window::new(now), Window::new(now)],
            total_requests: 0,
            total_timeouts: 0,
            total_network: 0,
            total_bad: 0,
            total_error_rcodes: 0,
            total_wins: 0,
            last_used: None,
            last_failure: None,
        }
    }

    fn rotate(&mut self, now: Instant) {
        let age = now.saturating_duration_since(self.windows[0].start);
        if age >= 2 * WINDOW_LENGTH {
            self.windows = [Window::new(now), Window::new(now)];
        } else if age >= WINDOW_LENGTH {
            let start = self.windows[0].start + WINDOW_LENGTH;
            self.windows.swap(0, 1);
            self.windows[0] = Window::new(start);
        }
    }

    fn push_recent(&mut self, failure: bool) {
        if self.recent.len() == WINDOW && self.recent.pop_front() == Some(true) {
            self.recent_failures -= 1;
        }
        self.recent.push_back(failure);
        if failure {
            self.recent_failures += 1;
        }
    }

    fn close(&mut self) {
        self.breaker = Breaker::Closed;
        self.backoff = BASE_BACKOFF;
        self.probe_in_flight = false;
        self.consecutive = 0;
        self.recent.clear();
        self.recent_failures = 0;
        for _ in 0..WINDOW {
            self.recent.push_back(false);
        }
    }
}

/// One upstream's breaker and statistics.
#[derive(Debug)]
pub struct Health {
    inner: Mutex<Inner>,
}

impl Health {
    pub fn new(now: Instant) -> Self {
        Health {
            inner: Mutex::new(Inner::new(now, false)),
        }
    }

    /// Statistics without a breaker: failures are counted, but the upstream stays closed.
    pub fn passive(now: Instant) -> Self {
        Health {
            inner: Mutex::new(Inner::new(now, true)),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a query may be sent. Open and half-open upstreams are left to the probe task.
    pub fn admit(&self, _now: Instant) -> Admission {
        if self.lock().breaker == Breaker::Closed {
            Admission::Yes
        } else {
            Admission::No
        }
    }

    pub fn is_closed(&self) -> bool {
        self.lock().breaker == Breaker::Closed
    }

    pub fn breaker(&self) -> Breaker {
        self.lock().breaker
    }

    /// For the probe task: whether an open breaker is due a probe, which then starts (half-open).
    pub fn take_probe(&self, now: Instant) -> bool {
        let mut i = self.lock();
        if i.breaker == Breaker::Open && now >= i.open_until && !i.probe_in_flight {
            i.breaker = Breaker::HalfOpen;
            i.probe_in_flight = true;
            true
        } else {
            false
        }
    }

    /// Records one attempt that was not a probe.
    pub fn record(&self, outcome: Outcome, latency: Duration, now: Instant) {
        self.record_attempt(outcome, latency, None, now);
    }

    /// Records one attempt that ran beside a query that was answered by another upstream, begun
    /// at `started`. A failure of it does not advance the consecutive-failure count when the
    /// upstream has answered since `started`: a datagram lost on a live upstream is not three in
    /// a row just because the timeouts are recorded late and together. It still counts in the
    /// failure rate.
    pub fn record_hedged(
        &self,
        outcome: Outcome,
        latency: Duration,
        started: Instant,
        now: Instant,
    ) {
        self.record_attempt(outcome, latency, Some(started), now);
    }

    fn record_attempt(
        &self,
        outcome: Outcome,
        latency: Duration,
        hedged_since: Option<Instant>,
        now: Instant,
    ) {
        let mut i = self.lock();
        i.rotate(now);
        i.last_used = Some(now);
        i.total_requests += 1;
        let w = &mut i.windows[0];
        w.requests += 1;
        match outcome {
            Outcome::Answer { rcode_ok } => {
                w.answers += 1;
                w.counts[bucket_of(latency)] += 1;
                if !rcode_ok {
                    w.error_rcodes += 1;
                    i.total_error_rcodes += 1;
                }
                let us = latency.as_secs_f64() * 1e6;
                i.ewma_us = Some(i.ewma_us.map_or(us, |e| ALPHA * us + (1.0 - ALPHA) * e));
                i.consecutive = 0;
                i.last_answer = Some(now);
                i.push_recent(false);
                if i.breaker != Breaker::Closed {
                    // It answered, whether or not it was meant to be asked: it is alive.
                    i.close();
                }
            }
            failure => {
                match failure {
                    Outcome::Timeout => {
                        w.timeouts += 1;
                        i.total_timeouts += 1;
                    }
                    Outcome::Network => {
                        w.network += 1;
                        i.total_network += 1;
                    }
                    _ => {
                        w.bad += 1;
                        i.total_bad += 1;
                    }
                }
                i.last_failure = Some(now);
                let alive_since =
                    hedged_since.is_some_and(|started| i.last_answer.is_some_and(|a| a > started));
                if !alive_since {
                    i.consecutive += 1;
                }
                i.push_recent(true);
                let filled = i.recent.len();
                if i.breaker == Breaker::Closed
                    && !i.passive
                    && (i.consecutive >= CONSECUTIVE_TO_OPEN
                        || (filled >= MIN_SAMPLES && i.recent_failures * 2 > filled))
                {
                    i.breaker = Breaker::Open;
                    i.open_until = now + i.backoff;
                }
            }
        }
    }

    /// Records a probe's result: success closes the breaker, failure doubles the backoff.
    pub fn record_probe(&self, success: bool, _latency: Duration, now: Instant) {
        let mut i = self.lock();
        i.probe_in_flight = false;
        if success {
            i.close();
        } else {
            i.breaker = Breaker::Open;
            i.backoff = (i.backoff * 2).min(MAX_BACKOFF);
            i.open_until = now + i.backoff;
            i.last_failure = Some(now);
        }
    }

    /// Counts the response that was returned to the client from this upstream.
    pub fn record_win(&self, now: Instant) {
        let mut i = self.lock();
        i.rotate(now);
        i.windows[0].wins += 1;
        i.total_wins += 1;
    }

    pub fn ewma(&self) -> Option<Duration> {
        self.lock()
            .ewma_us
            .map(|us| Duration::from_secs_f64(us / 1e6))
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.lock().consecutive
    }

    fn percentile(i: &Inner, q: f64) -> Option<Duration> {
        let n: u64 = i
            .windows
            .iter()
            .map(|w| w.counts.iter().map(|&c| u64::from(c)).sum::<u64>())
            .sum();
        if n == 0 {
            return None;
        }
        let rank = ((q * n as f64).ceil() as u64).clamp(1, n);
        let mut seen = 0;
        for b in 0..BUCKETS {
            seen += i
                .windows
                .iter()
                .map(|w| u64::from(w.counts[b]))
                .sum::<u64>();
            if seen >= rank {
                return Some(midpoint(b));
            }
        }
        None
    }

    /// The latency at quantile `q` (0 to 1) over the last five to ten minutes.
    pub fn quantile(&self, q: f64, now: Instant) -> Option<Duration> {
        let mut i = self.lock();
        i.rotate(now);
        Self::percentile(&i, q)
    }

    fn snapshot(&self, key: &str, entry: &UpstreamEntry, now: Instant) -> HealthSnapshot {
        let mut i = self.lock();
        i.rotate(now);
        let sum = |f: fn(&Window) -> u64| i.windows.iter().map(f).sum::<u64>();
        let options = entry.options();
        HealthSnapshot {
            key: key.to_string(),
            roles: entry.roles().into_iter().map(String::from).collect(),
            weight: options.weight,
            backup: options.backup,
            breaker: i.breaker,
            open_for: (i.breaker == Breaker::Open)
                .then(|| i.open_until.saturating_duration_since(now)),
            consecutive_failures: i.consecutive,
            ewma: i.ewma_us.map(|us| Duration::from_secs_f64(us / 1e6)),
            p50: Self::percentile(&i, 0.5),
            p95: Self::percentile(&i, 0.95),
            p99: Self::percentile(&i, 0.99),
            window_requests: sum(|w| w.requests),
            window_answers: sum(|w| w.answers),
            window_error_rcodes: sum(|w| w.error_rcodes),
            window_timeouts: sum(|w| w.timeouts),
            window_network: sum(|w| w.network),
            window_bad: sum(|w| w.bad),
            window_wins: sum(|w| w.wins),
            total_requests: i.total_requests,
            total_timeouts: i.total_timeouts,
            total_network: i.total_network,
            total_bad: i.total_bad,
            total_error_rcodes: i.total_error_rcodes,
            total_wins: i.total_wins,
            last_used: i.last_used.map(|t| now.saturating_duration_since(t)),
            last_failure: i.last_failure.map(|t| now.saturating_duration_since(t)),
            quality: entry.quality.snapshot(),
        }
    }
}

/// A snapshot of one upstream for the API and metrics. Durations of `*_ago` kind are how long
/// ago the event was.
#[derive(Debug, Clone)]
pub struct HealthSnapshot {
    pub key: String,
    pub roles: Vec<String>,
    pub weight: u32,
    pub backup: bool,
    pub breaker: Breaker,
    pub open_for: Option<Duration>,
    pub consecutive_failures: u32,
    pub ewma: Option<Duration>,
    pub p50: Option<Duration>,
    pub p95: Option<Duration>,
    pub p99: Option<Duration>,
    pub window_requests: u64,
    pub window_answers: u64,
    pub window_error_rcodes: u64,
    pub window_timeouts: u64,
    pub window_network: u64,
    pub window_bad: u64,
    pub window_wins: u64,
    pub total_requests: u64,
    pub total_timeouts: u64,
    pub total_network: u64,
    pub total_bad: u64,
    pub total_error_rcodes: u64,
    pub total_wins: u64,
    pub last_used: Option<Duration>,
    pub last_failure: Option<Duration>,
    /// DNSSEC verdicts, Extended DNS Errors and second-opinion results.
    pub quality: QualitySnapshot,
}

/// One upstream in the registry.
#[derive(Debug)]
pub struct UpstreamEntry {
    pub key: String,
    pub health: Health,
    /// What this upstream's answers have looked like.
    pub quality: Quality,
    roles: Mutex<BTreeSet<&'static str>>,
    options: Mutex<UpstreamOptions>,
}

impl UpstreamEntry {
    fn new(key: &str, now: Instant, passive: bool) -> Self {
        UpstreamEntry {
            key: key.to_string(),
            health: if passive {
                Health::passive(now)
            } else {
                Health::new(now)
            },
            quality: Quality::default(),
            roles: Mutex::new(BTreeSet::new()),
            options: Mutex::new(UpstreamOptions::default()),
        }
    }

    pub fn roles(&self) -> Vec<&'static str> {
        self.roles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .copied()
            .collect()
    }

    pub fn options(&self) -> UpstreamOptions {
        self.options
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// All upstreams seen, by their configured address.
#[derive(Debug, Default)]
pub struct HealthRegistry {
    entries: RwLock<HashMap<String, Arc<UpstreamEntry>>>,
    total_wins: AtomicU64,
}

impl HealthRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// The entry for `key`, created when new. Past [`MAX_ENTRIES`] the entries no client holds
    /// go first; when none can, the entry returned is not stored: its statistics are lost but
    /// nothing else breaks.
    pub fn entry(&self, key: &str) -> Arc<UpstreamEntry> {
        self.entry_at(key, Instant::now())
    }

    pub fn entry_at(&self, key: &str, now: Instant) -> Arc<UpstreamEntry> {
        self.entry_with(key, now, false)
    }

    /// The entry for `key` as a passive one when new: its outcomes are only counted, its
    /// breaker never opens and it is never probed.
    pub fn passive_entry(&self, key: &str, role: &'static str) -> Arc<UpstreamEntry> {
        let e = self.entry_with(key, Instant::now(), true);
        e.roles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(role);
        e
    }

    fn entry_with(&self, key: &str, now: Instant, passive: bool) -> Arc<UpstreamEntry> {
        if let Some(e) = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
        {
            return e.clone();
        }
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = entries.get(key) {
            return e.clone();
        }
        let entry = Arc::new(UpstreamEntry::new(key, now, passive));
        if entries.len() >= MAX_ENTRIES {
            Self::evict(&mut entries);
        }
        if entries.len() < MAX_ENTRIES {
            entries.insert(key.to_string(), entry.clone());
        }
        entry
    }

    /// Drops the entries no client holds: the upstream was removed from the configuration, so
    /// its statistics and breaker go too, whatever their state.
    fn evict(entries: &mut HashMap<String, Arc<UpstreamEntry>>) {
        entries.retain(|_, e| Arc::strong_count(e) > 1);
    }

    pub fn sweep(&self) {
        let mut entries = self.entries.write().unwrap_or_else(|e| e.into_inner());
        Self::evict(&mut entries);
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Notes that `key` serves `role` (`"forwarder"`, `"backup"`, `"fallback"`, `"private_ptr"`,
    /// `"group"`, `"conditional"`) and stores its options.
    pub fn register(&self, key: &str, role: &'static str, options: &UpstreamOptions) {
        let e = self.entry(key);
        e.roles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(role);
        *e.options.lock().unwrap_or_else(|e| e.into_inner()) = options.clone();
    }

    /// Counts a response returned from `entry` in the share of traffic.
    pub fn record_win(&self, entry: &UpstreamEntry, now: Instant) {
        entry.health.record_win(now);
        self.total_wins.fetch_add(1, Ordering::Relaxed);
    }

    /// Responses returned from any upstream since start.
    pub fn total_wins(&self) -> u64 {
        self.total_wins.load(Ordering::Relaxed)
    }

    /// Every upstream, sorted by roles then address.
    pub fn snapshot(&self, now: Instant) -> Vec<HealthSnapshot> {
        let entries: Vec<_> = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| Arc::strong_count(e) > 1)
            .cloned()
            .collect();
        let mut out: Vec<_> = entries
            .iter()
            .map(|e| e.health.snapshot(&e.key, e, now))
            .collect();
        out.sort_by(|a, b| (&a.roles, &a.key).cmp(&(&b.roles, &b.key)));
        out
    }

    /// Open upstreams a client still holds whose backoff has passed (the caller then calls
    /// [`Health::take_probe`]).
    pub fn due_probes(&self, now: Instant) -> Vec<Arc<UpstreamEntry>> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| {
                let i = e.health.lock();
                Arc::strong_count(e) > 1
                    && i.breaker == Breaker::Open
                    && now >= i.open_until
                    && !i.probe_in_flight
            })
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn fail(h: &Health, n: usize, t: Instant) {
        for _ in 0..n {
            h.record(Outcome::Timeout, 2000 * MS, t);
        }
    }

    #[test]
    fn three_consecutive_timeouts_open_the_breaker() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        fail(&h, 2, t0);
        assert_eq!(h.breaker(), Breaker::Closed);
        fail(&h, 1, t0);
        assert_eq!(h.breaker(), Breaker::Open);
        assert_eq!(h.admit(t0 + secs(9)), Admission::No);
        assert!(!h.take_probe(t0 + secs(9)));
        assert!(h.take_probe(t0 + secs(10)));
        assert_eq!(h.breaker(), Breaker::HalfOpen);
        assert!(!h.take_probe(t0 + secs(11)), "one probe at a time");
    }

    #[test]
    fn hedged_timeouts_of_an_upstream_that_answered_since_do_not_run_up_the_count() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        let ok = Outcome::Answer { rcode_ok: true };
        // Attempts begun at t0, the upstream answered other queries at t0 + 1 s, and their
        // timeouts are recorded together at t0 + 2 s.
        h.record(ok, 5 * MS, t0 + secs(1));
        for _ in 0..5 {
            h.record_hedged(Outcome::Timeout, 2000 * MS, t0, t0 + secs(2));
        }
        assert_eq!(h.consecutive_failures(), 0);
        assert_eq!(h.breaker(), Breaker::Closed);
        assert_eq!(h.lock().windows[0].timeouts, 5);
    }

    #[test]
    fn hedged_timeouts_of_a_silent_upstream_open_the_breaker() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        h.record_hedged(Outcome::Timeout, 2000 * MS, t0, t0 + secs(2));
        h.record_hedged(Outcome::Timeout, 2000 * MS, t0, t0 + secs(2));
        assert_eq!(h.breaker(), Breaker::Closed);
        h.record_hedged(Outcome::Timeout, 2000 * MS, t0, t0 + secs(2));
        assert_eq!(h.breaker(), Breaker::Open);
    }

    #[test]
    fn hedged_timeouts_still_open_the_breaker_by_failure_rate() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        let ok = Outcome::Answer { rcode_ok: true };
        for _ in 0..4 {
            h.record(ok, 5 * MS, t0 + secs(1));
        }
        for _ in 0..8 {
            h.record_hedged(Outcome::Timeout, 2000 * MS, t0, t0 + secs(2));
        }
        assert_eq!(h.consecutive_failures(), 0);
        assert_eq!(h.breaker(), Breaker::Open);
    }

    #[test]
    fn failed_probes_double_the_backoff_up_to_five_minutes() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        fail(&h, 3, t0);
        let mut t = t0 + secs(10);
        let mut waits = Vec::new();
        for _ in 0..7 {
            assert!(h.take_probe(t));
            h.record_probe(false, MS, t);
            let wait = h.lock().open_until - t;
            assert!(!h.take_probe(t + wait - MS));
            waits.push(wait.as_secs());
            t += wait;
        }
        assert_eq!(waits, [20, 40, 80, 160, 300, 300, 300]);
    }

    #[test]
    fn a_successful_probe_closes_and_resets_the_backoff() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        fail(&h, 3, t0);
        assert!(h.take_probe(t0 + secs(10)));
        h.record_probe(false, MS, t0 + secs(10));
        assert!(h.take_probe(t0 + secs(30)));
        h.record_probe(true, 5 * MS, t0 + secs(30));
        assert_eq!(h.breaker(), Breaker::Closed);
        assert_eq!(h.admit(t0 + secs(30)), Admission::Yes);
        let t = t0 + secs(31);
        fail(&h, 3, t);
        assert_eq!(h.breaker(), Breaker::Open);
        assert!(!h.take_probe(t + secs(9)));
        assert!(h.take_probe(t + secs(10)));
    }

    #[test]
    fn the_failure_rate_opens_the_breaker_from_ten_samples() {
        let t0 = Instant::now();
        let ok = |h: &Health| h.record(Outcome::Answer { rcode_ok: true }, 5 * MS, t0);
        let h = Health::new(t0);
        // 9 outcomes, 5 failures, never 3 in a row.
        for i in 0..9 {
            if i % 2 == 0 {
                fail(&h, 1, t0);
            } else {
                ok(&h);
            }
        }
        assert_eq!(h.breaker(), Breaker::Closed);
        let h = Health::new(t0);
        // 10 outcomes, 6 failures, not consecutive: f s f s f s f s f f
        for i in 0..8 {
            if i % 2 == 0 {
                fail(&h, 1, t0);
            } else {
                ok(&h);
            }
        }
        fail(&h, 1, t0);
        assert_eq!(h.breaker(), Breaker::Closed, "9 outcomes, 5 failures");
        ok(&h);
        assert_eq!(h.breaker(), Breaker::Closed, "10 outcomes, 5 failures");
        fail(&h, 1, t0);
        assert_eq!(h.breaker(), Breaker::Open, "11 outcomes, 6 failures");
    }

    #[test]
    fn six_failures_in_ten_outcomes_open_it() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        let pattern = [
            true, false, true, false, true, false, true, false, true, true,
        ];
        for (n, failed) in pattern.into_iter().enumerate() {
            if failed {
                fail(&h, 1, t0);
            } else {
                h.record(Outcome::Answer { rcode_ok: true }, MS, t0);
            }
            if n < 9 {
                assert_eq!(h.breaker(), Breaker::Closed, "outcome {n}");
            }
        }
        assert_eq!(h.breaker(), Breaker::Open);
    }

    #[test]
    fn error_rcodes_never_open_the_breaker() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        for _ in 0..20 {
            h.record(Outcome::Answer { rcode_ok: false }, 8 * MS, t0);
        }
        assert_eq!(h.breaker(), Breaker::Closed);
        let reg = HealthRegistry::new();
        let e = reg.entry_at("x", t0);
        for _ in 0..20 {
            e.health
                .record(Outcome::Answer { rcode_ok: false }, 8 * MS, t0);
        }
        let s = &reg.snapshot(t0)[0];
        assert_eq!((s.window_error_rcodes, s.window_requests), (20, 20));
        assert_eq!(s.total_error_rcodes, 20);
    }

    #[test]
    fn an_answer_closes_an_open_breaker() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        fail(&h, 3, t0);
        h.record(Outcome::Answer { rcode_ok: true }, MS, t0 + secs(1));
        assert_eq!(h.breaker(), Breaker::Closed);
    }

    #[test]
    fn the_ewma_follows_the_latency() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        assert_eq!(h.ewma(), None);
        h.record(Outcome::Answer { rcode_ok: true }, 100 * MS, t0);
        assert_eq!(h.ewma(), Some(100 * MS));
        h.record(Outcome::Answer { rcode_ok: true }, 200 * MS, t0);
        let e = h.ewma().unwrap().as_secs_f64();
        assert!((e - 0.12).abs() < 1e-6, "{e}");
    }

    fn near(d: Option<Duration>, want: Duration) -> bool {
        let got = d.unwrap().as_secs_f64();
        (got / want.as_secs_f64() - 1.0).abs() < 0.11
    }

    #[test]
    fn percentiles_come_from_the_histogram() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        assert_eq!(h.quantile(0.5, t0), None);
        for _ in 0..100 {
            h.record(Outcome::Answer { rcode_ok: true }, 10 * MS, t0);
        }
        h.record(Outcome::Answer { rcode_ok: true }, secs(1), t0);
        assert!(near(h.quantile(0.5, t0), 10 * MS));
        assert!(near(h.quantile(0.99, t0), 10 * MS));
        assert!(near(h.quantile(1.0, t0), secs(1)));
        assert!(near(h.quantile(0.0, t0), 10 * MS));
    }

    #[test]
    fn samples_age_out_after_two_windows() {
        let t0 = Instant::now();
        let h = Health::new(t0);
        h.record(Outcome::Answer { rcode_ok: true }, 10 * MS, t0);
        assert!(h.quantile(0.5, t0 + secs(299)).is_some());
        assert!(h.quantile(0.5, t0 + secs(301)).is_some(), "previous window");
        h.record(Outcome::Answer { rcode_ok: true }, 500 * MS, t0 + secs(301));
        assert!(near(h.quantile(0.0, t0 + secs(550)), 10 * MS));
        assert!(
            near(h.quantile(0.0, t0 + secs(601)), 500 * MS),
            "first window gone"
        );
        assert!(h.quantile(0.5, t0 + secs(1000)).is_none());
    }

    #[test]
    fn extremes_land_in_the_end_buckets() {
        assert_eq!(bucket_of(Duration::ZERO), 0);
        assert_eq!(bucket_of(secs(3600)), BUCKETS - 1);
        assert_eq!(bucket_of(secs(30)), BUCKETS - 1);
        assert!(bound_us(BUCKETS - 1) > 29_999_000.0);
    }

    #[test]
    fn the_registry_is_capped_and_evicts_unheld_entries() {
        let t0 = Instant::now();
        let reg = HealthRegistry::new();
        let held: Vec<_> = (0..MAX_ENTRIES)
            .map(|n| reg.entry_at(&format!("s{n}"), t0))
            .collect();
        assert_eq!(reg.len(), MAX_ENTRIES);
        // Full and every entry in use: the new entry is detached.
        let detached = reg.entry_at("new", t0);
        detached.health.record(Outcome::Timeout, MS, t0);
        assert_eq!(reg.len(), MAX_ENTRIES);
        assert!(reg.snapshot(t0).iter().all(|s| s.key != "new"));
        // Once no client holds them, they make room.
        drop(held);
        let _kept = reg.entry_at("fresh", t0);
        assert_eq!(reg.len(), 1);
    }

    #[test]
    fn unheld_entries_go_whatever_their_breaker_says() {
        let t0 = Instant::now();
        let reg = HealthRegistry::new();
        let down = reg.entry_at("down", t0);
        let removed = reg.entry_at("removed", t0);
        fail(&down.health, 3, t0);
        fail(&removed.health, 3, t0);
        drop(removed);
        // Not reported and not probed even before the sweep; the held one still is.
        let keys = |t| -> Vec<String> { reg.snapshot(t).into_iter().map(|s| s.key).collect() };
        assert_eq!(keys(t0), ["down"]);
        let due = reg.due_probes(t0 + secs(10));
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].key, "down");
        drop(due);
        reg.sweep();
        assert_eq!(reg.len(), 1);
        drop(down);
        reg.sweep();
        assert!(reg.is_empty());
    }

    #[test]
    fn passive_entries_count_failures_but_never_open() {
        let t0 = Instant::now();
        let reg = HealthRegistry::new();
        let e = reg.passive_entry("fwd", "conditional");
        fail(&e.health, 20, t0);
        assert_eq!(e.health.breaker(), Breaker::Closed);
        assert!(reg.due_probes(t0 + secs(3600)).is_empty());
        let s = &reg.snapshot(t0)[0];
        assert_eq!(s.total_timeouts, 20);
        assert_eq!(s.roles, ["conditional"]);
    }

    #[test]
    fn snapshots_carry_roles_options_and_wins() {
        let t0 = Instant::now();
        let reg = HealthRegistry::new();
        reg.register(
            "9.9.9.9",
            "backup",
            &UpstreamOptions {
                weight: 3,
                backup: true,
            },
        );
        reg.register("9.9.9.9", "group", &UpstreamOptions::default());
        let e = reg.entry_at("9.9.9.9", t0);
        reg.record_win(&e, t0);
        let s = &reg.snapshot(t0)[0];
        assert_eq!(s.roles, ["backup", "group"]);
        assert_eq!((s.window_wins, s.total_wins, reg.total_wins()), (1, 1, 1));
        assert_eq!(s.breaker, Breaker::Closed);
    }

    #[test]
    fn due_probes_lists_open_entries_after_their_backoff() {
        let t0 = Instant::now();
        let reg = HealthRegistry::new();
        let e = reg.entry_at("a", t0);
        let _ok = reg.entry_at("b", t0);
        fail(&e.health, 3, t0);
        assert!(reg.due_probes(t0 + secs(9)).is_empty());
        assert_eq!(reg.due_probes(t0 + secs(10)).len(), 1);
        assert!(e.health.take_probe(t0 + secs(10)));
        assert!(reg.due_probes(t0 + secs(11)).is_empty());
    }
}
