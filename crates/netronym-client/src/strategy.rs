//! Forwarder strategies, per-upstream options and attempt planning.
//!
//! Adapted from TelltaleDNS `crates/telltale-upstream/src/group.rs` and `spec/04-upstreams.md`
//! (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the strategies
//! (sequential, parallel, fastest with 5 % exploration, smooth weighted round robin and round
//! robin), backup upstreams that are asked only while no member is healthy, asking everyone when
//! every breaker is open, and failover inside one query's time budget by hedging: a candidate that
//! has not answered within a short adaptive timeout is not given up on, the next one is started
//! beside it.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient.cs`
//! (`GetOrderedNameServersToPreferPerformance`, the resolution's server ordering): the
//! performance ordering with 5 % exploration (a shuffle, then a sort by measured response time
//! unless the draw says to explore, IPv6 first when preferred), which the parallel strategy and
//! the `Legacy` plan, moved here from the client, use.
//!
//! A [`Plan`] is the ordered list of upstreams one resolution walks, with how many workers walk
//! it. [`plan`] is pure apart from the round robin and weighted counters in the [`Selector`], and
//! takes the random source as a parameter so tests are deterministic.
//!
//! Options follow an address in the configuration: `9.9.9.9;weight=3;backup`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::address::NameServerAddress;
use crate::client::Ipv6Mode;
use crate::health::UpstreamEntry;

/// How a client spreads queries over its upstreams.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Strategy {
    /// In configured order, the next one only when one fails.
    Sequential,
    /// Race several at once (`concurrency`), ranked by measured response time.
    #[default]
    Parallel,
    /// The one with the lowest recent latency.
    Fastest,
    /// Smooth weighted round robin.
    Weighted,
    RoundRobin,
    /// Technitium's ordering with no breaker filtering (FWD records, tools).
    Legacy,
}

impl Strategy {
    pub fn as_str(self) -> &'static str {
        match self {
            Strategy::Sequential => "sequential",
            Strategy::Parallel => "parallel",
            Strategy::Fastest => "fastest",
            Strategy::Weighted => "weighted",
            Strategy::RoundRobin => "round_robin",
            Strategy::Legacy => "legacy",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamOptions {
    /// Share for the weighted strategy (1 to 100).
    pub weight: u32,
    /// Asked only while no member is available.
    pub backup: bool,
}

impl Default for UpstreamOptions {
    fn default() -> Self {
        UpstreamOptions {
            weight: 1,
            backup: false,
        }
    }
}

/// Parses `<address>[;weight=N][;backup]`. Options are taken from the end, so a `;` inside the
/// address (a DoH path) stays part of it unless only options follow it.
pub fn parse_entry(s: &str) -> Result<(NameServerAddress, UpstreamOptions), String> {
    let mut rest = s.trim();
    let mut options = UpstreamOptions::default();
    while let Some((head, tail)) = rest.rsplit_once(';') {
        let tail = tail.trim().to_ascii_lowercase();
        if tail == "backup" {
            options.backup = true;
        } else if let Some(w) = tail.strip_prefix("weight=") {
            options.weight = w
                .trim()
                .parse::<u32>()
                .ok()
                .filter(|w| (1..=100).contains(w))
                .ok_or_else(|| format!("invalid weight {w:?}: expected 1 to 100"))?;
        } else {
            break;
        }
        rest = head.trim_end();
    }
    let unknown = || {
        let (_, tail) = rest.rsplit_once(';').unwrap_or_default();
        format!("unknown upstream option {:?}", tail.trim())
    };
    match NameServerAddress::parse(rest) {
        // The address parser takes any text as a host name; a `;` there is a mistyped option.
        Ok(address) if address.host().contains(';') => Err(unknown()),
        Ok(address) => Ok((address, options)),
        Err(_) if rest.contains(';') => Err(unknown()),
        Err(e) => Err(e.to_string()),
    }
}

/// One configured upstream: the address, its options and its health entry.
#[derive(Debug, Clone)]
pub struct Upstream {
    pub address: NameServerAddress,
    pub options: UpstreamOptions,
    entry: Option<Arc<UpstreamEntry>>,
}

impl Upstream {
    pub fn new(
        address: NameServerAddress,
        options: UpstreamOptions,
        entry: Option<Arc<UpstreamEntry>>,
    ) -> Self {
        Upstream {
            address,
            options,
            entry,
        }
    }

    pub fn entry(&self) -> Option<&Arc<UpstreamEntry>> {
        self.entry.as_ref()
    }

    /// Whether the breaker lets queries through (no health entry: always).
    pub fn available(&self, now: Instant) -> bool {
        self.closed(now)
    }

    pub(crate) fn closed(&self, now: Instant) -> bool {
        self.entry
            .as_ref()
            .is_none_or(|e| e.health.admit(now) == crate::health::Admission::Yes)
    }

    fn ewma(&self) -> Option<Duration> {
        self.entry.as_ref().and_then(|e| e.health.ewma())
    }
}

/// Counters the round robin and weighted strategies keep between resolutions.
#[derive(Debug, Default)]
pub(crate) struct Selector {
    rr: AtomicUsize,
    swrr: Mutex<Vec<i64>>,
}

/// The upstreams one resolution walks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Plan {
    /// Indexes into the upstream list, in the order they are tried.
    pub order: Vec<usize>,
    pub workers: usize,
    /// Every attempt but the last is hedged after a short timeout, to fail over within the query
    /// budget.
    pub adaptive: bool,
}

const EXPLORE_PERCENT: usize = 5;

/// Orders servers to prefer performance (epsilon-greedy, epsilon = 5%). Returns positions in
/// `servers`.
pub(crate) fn order_by_performance(
    servers: &[&NameServerAddress],
    ipv6: Ipv6Mode,
    rand: &mut dyn FnMut(usize) -> usize,
) -> Vec<usize> {
    let mut list: Vec<usize> = (0..servers.len()).collect();
    for i in (1..list.len()).rev() {
        list.swap(i, rand(i + 1));
    }
    if rand(100) >= EXPLORE_PERCENT {
        list.sort_by(|&a, &b| {
            servers[a]
                .metadata()
                .net_rtt()
                .total_cmp(&servers[b].metadata().net_rtt())
        });
    }
    if ipv6 == Ipv6Mode::Preferred {
        list.sort_by_key(|&i| !servers[i].ip_endpoint().is_some_and(|a| a.is_ipv6()));
    }
    list
}

/// How long an attempt that is not the last candidate runs alone before the next candidate is
/// started beside it: three times the upstream's EWMA plus 50 ms, between 100 ms and the full
/// timeout; 500 ms (at most the full timeout) while the upstream is unmeasured.
pub(crate) fn adaptive_timeout(ewma: Option<Duration>, full: Duration) -> Duration {
    match ewma {
        Some(e) => (3 * e + Duration::from_millis(50))
            .max(Duration::from_millis(100))
            .min(full),
        None => Duration::from_millis(500).min(full),
    }
}

pub(crate) fn plan(
    upstreams: &[Upstream],
    strategy: Strategy,
    concurrency: usize,
    ipv6: Ipv6Mode,
    sel: &Selector,
    now: Instant,
    rand: &mut dyn FnMut(usize) -> usize,
) -> Plan {
    let concurrency = concurrency.max(1);
    let n = upstreams.len();
    if strategy == Strategy::Legacy {
        let order = if n > concurrency {
            let addresses: Vec<&NameServerAddress> = upstreams.iter().map(|u| &u.address).collect();
            order_by_performance(&addresses, ipv6, rand)
        } else {
            (0..n).collect()
        };
        return Plan {
            order,
            workers: concurrency.min(n),
            adaptive: false,
        };
    }

    let closed: Vec<usize> = (0..n)
        .filter(|&i| !upstreams[i].options.backup && upstreams[i].closed(now))
        .collect();
    if !closed.is_empty() {
        return plan_members(upstreams, closed, strategy, concurrency, ipv6, sel, rand);
    }
    let backups: Vec<usize> = (0..n)
        .filter(|&i| upstreams[i].options.backup && upstreams[i].closed(now))
        .collect();
    if !backups.is_empty() {
        return Plan {
            order: backups,
            workers: 1,
            adaptive: strategy != Strategy::Sequential,
        };
    }
    // Never answer without trying: ask everyone at once.
    let mut order: Vec<usize> = (0..n).filter(|&i| !upstreams[i].options.backup).collect();
    order.extend((0..n).filter(|&i| upstreams[i].options.backup));
    Plan {
        workers: order.len(),
        order,
        adaptive: false,
    }
}

fn plan_members(
    upstreams: &[Upstream],
    mut c: Vec<usize>,
    strategy: Strategy,
    concurrency: usize,
    ipv6: Ipv6Mode,
    sel: &Selector,
    rand: &mut dyn FnMut(usize) -> usize,
) -> Plan {
    match strategy {
        Strategy::Sequential | Strategy::Legacy => Plan {
            order: c,
            workers: 1,
            adaptive: false,
        },
        Strategy::Parallel => {
            let workers = concurrency.min(c.len());
            if c.len() > workers {
                let addresses: Vec<&NameServerAddress> =
                    c.iter().map(|&i| &upstreams[i].address).collect();
                let ranked = order_by_performance(&addresses, ipv6, rand);
                c = ranked.into_iter().map(|p| c[p]).collect();
            }
            Plan {
                order: c,
                workers,
                adaptive: false,
            }
        }
        Strategy::Fastest => {
            // Unmeasured upstreams first, so they get measured.
            c.sort_by_key(|&i| upstreams[i].ewma());
            if c.len() > 1 && rand(100) < EXPLORE_PERCENT {
                let j = 1 + rand(c.len() - 1);
                c.swap(0, j);
            }
            Plan {
                order: c,
                workers: 1,
                adaptive: true,
            }
        }
        Strategy::RoundRobin => {
            let k = sel.rr.fetch_add(1, Ordering::Relaxed) % c.len();
            c.rotate_left(k);
            Plan {
                order: c,
                workers: 1,
                adaptive: true,
            }
        }
        Strategy::Weighted => {
            let weight = |i: usize| i64::from(upstreams[i].options.weight);
            let mut cur = sel.swrr.lock().unwrap_or_else(|e| e.into_inner());
            cur.resize(upstreams.len(), 0);
            let total: i64 = c.iter().map(|&i| weight(i)).sum();
            for &i in &c {
                cur[i] += weight(i);
            }
            let pick = *c
                .iter()
                .reduce(|best, i| if cur[*i] > cur[*best] { i } else { best })
                .unwrap_or(&c[0]);
            cur[pick] -= total;
            drop(cur);
            c.retain(|&i| i != pick);
            c.sort_by_key(|&i| std::cmp::Reverse(weight(i)));
            c.insert(0, pick);
            Plan {
                order: c,
                workers: 1,
                adaptive: true,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::health::{HealthRegistry, Outcome};

    const MS: Duration = Duration::from_millis(1);

    fn up(registry: &HealthRegistry, addr: &str, weight: u32, backup: bool) -> Upstream {
        let options = UpstreamOptions { weight, backup };
        Upstream::new(
            NameServerAddress::parse(addr).unwrap(),
            options,
            Some(registry.entry(addr)),
        )
    }

    /// Never explores, and leaves shuffles as they are.
    fn never(n: usize) -> usize {
        n - 1
    }

    fn run(u: &[Upstream], s: Strategy, conc: usize, sel: &Selector) -> Plan {
        plan(
            u,
            s,
            conc,
            Ipv6Mode::Disabled,
            sel,
            Instant::now(),
            &mut never,
        )
    }

    fn open(u: &Upstream) {
        for _ in 0..3 {
            u.entry()
                .unwrap()
                .health
                .record(Outcome::Timeout, MS, Instant::now());
        }
    }

    fn answer(u: &Upstream, latency: Duration) {
        u.entry().unwrap().health.record(
            Outcome::Answer { rcode_ok: true },
            latency,
            Instant::now(),
        );
    }

    #[test]
    fn parses_entries() {
        let (a, o) = parse_entry("9.9.9.9").unwrap();
        assert_eq!((a.original(), o), ("9.9.9.9", UpstreamOptions::default()));
        let (a, o) = parse_entry("9.9.9.9;weight=3").unwrap();
        assert_eq!(a.original(), "9.9.9.9");
        assert_eq!(
            o,
            UpstreamOptions {
                weight: 3,
                backup: false
            }
        );
        let (a, o) = parse_entry(" tls://x (1.2.3.4);BACKUP; Weight=2 ").unwrap();
        assert_eq!(a.original(), "tls://x (1.2.3.4)");
        assert_eq!(
            o,
            UpstreamOptions {
                weight: 2,
                backup: true
            }
        );
    }

    #[test]
    fn only_trailing_options_are_taken() {
        let (a, o) = parse_entry("https://dns.example/dns;v=1;backup").unwrap();
        assert_eq!(a.original(), "https://dns.example/dns;v=1");
        assert!(o.backup);
        // Without a trailing option the whole thing is the address.
        assert_eq!(
            parse_entry("https://dns.example/dns;v=1")
                .unwrap()
                .0
                .original(),
            "https://dns.example/dns;v=1"
        );
    }

    #[test]
    fn rejects_bad_options() {
        for bad in ["9.9.9.9;weight=0", "9.9.9.9;weight=101", "9.9.9.9;weight=x"] {
            let e = parse_entry(bad).unwrap_err();
            assert!(e.contains("invalid weight"), "{bad}: {e}");
        }
        assert_eq!(
            parse_entry("9.9.9.9;foo").unwrap_err(),
            "unknown upstream option \"foo\""
        );
        assert!(parse_entry("").is_err());
    }

    #[test]
    fn sequential_keeps_order_and_skips_open_members() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, false),
        ];
        let sel = Selector::default();
        let p = run(&u, Strategy::Sequential, 2, &sel);
        assert_eq!((p.order, p.workers, p.adaptive), (vec![0, 1, 2], 1, false));
        open(&u[0]);
        assert_eq!(run(&u, Strategy::Sequential, 2, &sel).order, [1, 2]);
    }

    #[test]
    fn parallel_races_up_to_the_concurrency_of_the_closed_members() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, false),
        ];
        let sel = Selector::default();
        assert_eq!(run(&u, Strategy::Parallel, 2, &sel).workers, 2);
        assert_eq!(run(&u, Strategy::Parallel, 8, &sel).workers, 3);
        open(&u[0]);
        open(&u[1]);
        let p = run(&u, Strategy::Parallel, 2, &sel);
        assert_eq!((p.order, p.workers), (vec![2], 1));
    }

    #[test]
    fn fastest_prefers_the_lowest_ewma_and_measures_new_members_first() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, false),
        ];
        let sel = Selector::default();
        answer(&u[0], 40 * MS);
        answer(&u[1], 5 * MS);
        let p = run(&u, Strategy::Fastest, 2, &sel);
        assert_eq!(p.order, [2, 1, 0], "unmeasured first, then by EWMA");
        assert!(p.adaptive && p.workers == 1);
        answer(&u[2], 90 * MS);
        assert_eq!(run(&u, Strategy::Fastest, 2, &sel).order, [1, 0, 2]);
        // Exploration: rand(100) < 5 swaps a random other member to the front.
        let mut calls = 0;
        let mut rand = |n: usize| {
            calls += 1;
            if calls == 1 { 0 } else { n - 1 }
        };
        let p = plan(
            &u,
            Strategy::Fastest,
            2,
            Ipv6Mode::Disabled,
            &sel,
            Instant::now(),
            &mut rand,
        );
        assert_eq!(p.order, [2, 0, 1]);
    }

    #[test]
    fn round_robin_rotates_across_plans() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, false),
        ];
        let sel = Selector::default();
        let firsts: Vec<usize> = (0..4)
            .map(|_| run(&u, Strategy::RoundRobin, 2, &sel).order[0])
            .collect();
        assert_eq!(firsts, [0, 1, 2, 0]);
        assert_eq!(run(&u, Strategy::RoundRobin, 2, &sel).order, [1, 2, 0]);
    }

    #[test]
    fn weighted_follows_smooth_weighted_round_robin() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 3, false),
            up(&reg, "192.0.2.2", 1, false),
        ];
        let sel = Selector::default();
        let picks: Vec<usize> = (0..8)
            .map(|_| run(&u, Strategy::Weighted, 2, &sel).order[0])
            .collect();
        assert_eq!(picks, [0, 0, 1, 0, 0, 0, 1, 0]);
        let p = run(&u, Strategy::Weighted, 2, &sel);
        assert_eq!(p.order.len(), 2, "the rest follow as failover");
    }

    #[test]
    fn backups_wait_until_every_member_is_open() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, true),
            up(&reg, "192.0.2.4", 1, true),
        ];
        let sel = Selector::default();
        for s in [Strategy::Sequential, Strategy::Parallel, Strategy::Fastest] {
            assert!(run(&u, s, 2, &sel).order.iter().all(|&i| i < 2), "{s:?}");
        }
        open(&u[0]);
        assert_eq!(run(&u, Strategy::Sequential, 2, &sel).order, [1]);
        open(&u[1]);
        let p = run(&u, Strategy::Parallel, 2, &sel);
        assert_eq!((p.order, p.workers, p.adaptive), (vec![2, 3], 1, true));
        let p = run(&u, Strategy::Sequential, 2, &sel);
        assert_eq!((p.order, p.adaptive), (vec![2, 3], false));
    }

    #[test]
    fn everyone_is_asked_at_once_when_all_are_open() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
            up(&reg, "192.0.2.3", 1, true),
        ];
        let sel = Selector::default();
        u.iter().for_each(open);
        for s in [Strategy::Sequential, Strategy::Fastest, Strategy::Weighted] {
            let p = run(&u, s, 1, &sel);
            assert_eq!((p.order, p.workers, p.adaptive), (vec![0, 1, 2], 3, false));
        }
    }

    #[test]
    fn legacy_ignores_breakers_and_options() {
        let reg = HealthRegistry::new();
        let u = [
            up(&reg, "192.0.2.1", 1, false),
            up(&reg, "192.0.2.2", 1, false),
        ];
        open(&u[0]);
        let p = run(&u, Strategy::Legacy, 2, &Selector::default());
        assert_eq!((p.order, p.workers, p.adaptive), (vec![0, 1], 2, false));
        let p = run(&u, Strategy::Legacy, 1, &Selector::default());
        assert_eq!(p.workers, 1);
        assert_eq!(p.order.len(), 2);
    }

    #[test]
    fn performance_ordering_prefers_fast_servers() {
        let fast = NameServerAddress::parse("192.0.2.1").unwrap();
        let slow = NameServerAddress::parse("192.0.2.2").unwrap();
        let v6 = NameServerAddress::parse("[2001:db8::1]").unwrap();
        fast.metadata().update_success(10.0);
        slow.metadata().update_failure(4000.0);
        v6.metadata().update_success(50.0);
        let mut rand = crate::random::random_below;
        let mut first_fast = 0;
        for _ in 0..200 {
            let o = order_by_performance(&[&slow, &fast, &v6], Ipv6Mode::Disabled, &mut rand);
            if o[0] == 1 {
                first_fast += 1;
            }
        }
        assert!(first_fast > 150, "{first_fast}");
        let o = order_by_performance(&[&fast, &v6], Ipv6Mode::Preferred, &mut rand);
        assert_eq!(o[0], 1);
    }

    #[test]
    fn adaptive_timeouts_follow_the_ewma() {
        let full = Duration::from_secs(2);
        assert_eq!(adaptive_timeout(None, full), 500 * MS);
        assert_eq!(adaptive_timeout(Some(5 * MS), full), 100 * MS);
        assert_eq!(adaptive_timeout(Some(100 * MS), full), 350 * MS);
        assert_eq!(adaptive_timeout(Some(secs(1)), full), full);
        assert_eq!(adaptive_timeout(None, 200 * MS), 200 * MS);
        assert_eq!(adaptive_timeout(Some(5 * MS), 50 * MS), 50 * MS);
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }
}
