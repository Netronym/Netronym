//! Is the cache the right size? An estimate from the cache's own counters.
//!
//! Adapted from TelltaleDNS `crates/telltale-cache/src/s3fifo.rs` and
//! `crates/telltale/src/cache_sizing.rs` (Apache-2.0 OR MIT; used here under the MIT license, see
//! NOTICE): spatial sampling of keys (one in 16 is followed), the ghost list of evicted sampled
//! keys bounded by reach and by count, the reuse-distance steps (a cache 25 %, 50 % and 100 %
//! larger) and the advice thresholds and wording.
//!
//! A sampled entry that is evicted for capacity is remembered with how many evictions had
//! happened by then. When the same key is looked up and missed later while its answer would still
//! have been servable, the evictions since say how much larger the cache had to be to keep it.
//! Only sampled keys are stored, so the estimate is scaled back up by the sampling rate. Nothing
//! here touches the hit path.

use std::collections::{HashMap, VecDeque};

/// Keys whose fingerprint has these bits clear (1 in 16) are followed after eviction.
pub const SAMPLE_SHIFT: u32 = 4;
/// The larger sizes estimated, in percent more than the current one.
pub const STEPS: [u64; 3] = [25, 50, 100];
/// Lookups needed before any advice.
pub const MIN_LOOKUPS: u64 = 10_000;
/// Lookups needed before suggesting a smaller cache (it must have had a chance to fill).
pub const MIN_LOOKUPS_SHRINK: u64 = 100_000;
/// Extra hits (percentage points of lookups) worth growing for.
pub const GROW_POINTS: f64 = 1.0;
/// Never suggest less than this.
const FLOOR_ENTRIES: u64 = 1_000;

/// A fingerprint in the sample.
pub(crate) const fn sampled(fp: u64) -> bool {
    (fp >> 32) & ((1 << SAMPLE_SHIFT) - 1) == 0
}

/// A fingerprint that is never in the sample, for evictions that only count.
pub(crate) const UNSAMPLED: u64 = 1 << 32;

/// Evicted sampled keys. Locked only during maintenance and for sampled misses.
#[derive(Debug, Default)]
pub(crate) struct Ghosts {
    /// Fingerprint to (capacity evictions so far when it was evicted, when its answer stops
    /// being servable, in seconds since the cache epoch).
    map: HashMap<u64, (u64, u32)>,
    /// The same, oldest first, to forget what is past every estimated size.
    order: VecDeque<(u64, u64)>,
    /// Capacity evictions since start (every key, sampled or not).
    evictions: u64,
    /// Sampled misses a larger cache would have answered, by the smallest step that would have.
    hits: [u64; 3],
}

impl Ghosts {
    /// One capacity eviction of any key. Remembers it when sampled, and forgets evictions past
    /// the largest size estimated, so the list stays bounded however the cache is used.
    pub(crate) fn evicted(&mut self, fp: u64, servable_until: u32, capacity: u64) {
        self.evictions += 1;
        if sampled(fp) {
            self.map.insert(fp, (self.evictions, servable_until));
            self.order.push_back((fp, self.evictions));
        }
        let reach = capacity.max(16) * STEPS[2] / 100;
        let cap = (capacity >> SAMPLE_SHIFT) * 2 + 16;
        while let Some(&(old, at)) = self.order.front() {
            if self.evictions.saturating_sub(at) <= reach && self.order.len() as u64 <= cap {
                break;
            }
            self.order.pop_front();
            if self.map.get(&old).is_some_and(|(e, _)| *e == at) {
                self.map.remove(&old);
            }
        }
    }

    /// A client-path miss for a sampled key at `now_s`: counted when a larger cache would still
    /// have held a servable answer.
    pub(crate) fn missed(&mut self, fp: u64, now_s: u32, capacity: u64) {
        let Some((at, servable_until)) = self.map.remove(&fp) else {
            return;
        };
        if servable_until <= now_s {
            return;
        }
        let distance = self.evictions.saturating_sub(at);
        if let Some(i) = STEPS
            .iter()
            .position(|step| distance * 100 <= capacity * step)
        {
            self.hits[i] += 1;
        }
    }

    pub(crate) fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    pub(crate) fn evictions(&self) -> u64 {
        self.evictions
    }

    pub(crate) fn hits(&self) -> [u64; 3] {
        self.hits
    }
}

/// The counters the advice is made from.
#[derive(Debug, Clone, Default)]
pub struct SizingStats {
    pub hits: u64,
    pub misses: u64,
    /// Entries evicted to stay under `maximum_entries`.
    pub evictions: u64,
    /// Estimated extra hits of a cache 25 %, 50 % and 100 % larger: scaled up by the sampling
    /// rate, and cumulative (a larger cache also answers what a smaller one would).
    pub extra_hits: [u64; 3],
    pub entries: u64,
    pub peak_entries: u64,
    pub maximum_entries: u64,
}

/// One larger size and what it would have gained.
#[derive(Debug, Clone)]
pub struct SizingStep {
    /// 125, 150 or 200.
    pub size_percent: u32,
    /// `maximum_entries` at that size.
    pub entries: u64,
    pub extra_hits: u64,
    /// `extra_hits` as a share of lookups, in percentage points.
    pub extra_hit_percent: f64,
}

/// What the counters say.
#[derive(Debug, Clone)]
pub struct SizingAdvice {
    /// `learning`, `grow`, `ok`, `shrink` or `unlimited`.
    pub verdict: &'static str,
    pub advice: String,
    pub lookups: u64,
    pub hit_percent: f64,
    pub steps: Vec<SizingStep>,
    pub suggested_maximum_entries: Option<u64>,
}

#[allow(clippy::cast_precision_loss)] // counts as shares
fn points(extra: u64, lookups: u64) -> f64 {
    if lookups == 0 {
        0.0
    } else {
        (extra as f64 * 1000.0 / lookups as f64).round() / 10.0
    }
}

/// `12345` as `12,345`.
fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The advice for a cache with these counters. Pure: nothing here touches the query path.
pub fn advise(s: &SizingStats) -> SizingAdvice {
    let lookups = s.hits + s.misses;
    let max = s.maximum_entries;
    let steps: Vec<SizingStep> = STEPS
        .iter()
        .zip(s.extra_hits)
        .map(|(pct, extra)| SizingStep {
            size_percent: 100 + u32::try_from(*pct).unwrap_or(0),
            entries: max + max * pct / 100,
            extra_hits: extra,
            extra_hit_percent: points(extra, lookups),
        })
        .collect();
    let hit_percent = points(s.hits, lookups);
    let peak = s.peak_entries;
    let (verdict, advice, suggested) = if max == 0 {
        (
            "unlimited",
            format!(
                "The cache has no size limit ([cache] maximum_entries = 0); at most {} entries were used.",
                thousands(peak)
            ),
            None,
        )
    } else if lookups < MIN_LOOKUPS {
        (
            "learning",
            format!(
                "Not enough lookups yet to judge ({} of {}): check back after some traffic.",
                thousands(lookups),
                thousands(MIN_LOOKUPS)
            ),
            None,
        )
    } else if let Some(step) = steps.iter().find(|x| x.extra_hit_percent >= GROW_POINTS) {
        let biggest = steps.last().map_or(0.0, |x| x.extra_hit_percent);
        let more = if step.size_percent < 200 {
            format!(" (doubling it: about {biggest:.1}% more)")
        } else {
            String::new()
        };
        (
            "grow",
            format!(
                "A cache {}% larger ({} entries) would have answered about {:.1}% more lookups from memory{more}. Raise [cache] maximum_entries to {} if the memory is there.",
                step.size_percent - 100,
                thousands(step.entries),
                step.extra_hit_percent,
                thousands(step.entries),
            ),
            Some(step.entries),
        )
    } else if s.evictions == 0 && lookups >= MIN_LOOKUPS_SHRINK && peak * 2 < max {
        let target = (peak + peak / 2).max(FLOOR_ENTRIES).next_multiple_of(1_000);
        (
            "shrink",
            format!(
                "The cache never filled: at most {} of its {} entries were used, and nothing was evicted. [cache] maximum_entries = {} would leave room to spare.",
                thousands(peak),
                thousands(max),
                thousands(target)
            ),
            Some(target),
        )
    } else {
        let biggest = steps.last().map_or(0.0, |x| x.extra_hit_percent);
        (
            "ok",
            format!(
                "The size fits: doubling the cache would answer about {biggest:.1}% more lookups from memory."
            ),
            None,
        )
    };
    SizingAdvice {
        verdict,
        advice,
        lookups,
        hit_percent,
        steps: if max == 0 { Vec::new() } else { steps },
        suggested_maximum_entries: suggested,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A sampled fingerprint: bits 32..36 are clear.
    fn fp(i: u64) -> u64 {
        i << 40
    }

    const FAR: u32 = u32::MAX;

    /// A fingerprint outside the sample.
    fn filler(i: u64) -> u64 {
        (i << 40) | (1 << 32)
    }

    #[test]
    fn distance_picks_the_step() {
        let cap = 100;
        for (gap, want) in [(10, 0), (24, 0), (40, 1), (60, 2), (99, 2)] {
            let mut g = Ghosts::default();
            g.evicted(fp(1), FAR, cap);
            for i in 0..gap {
                g.evicted(filler(i), FAR, cap);
            }
            g.missed(fp(1), 0, cap);
            let mut expect = [0; 3];
            expect[want] = 1;
            assert_eq!(g.hits(), expect, "gap {gap}");
        }
    }

    #[test]
    fn beyond_twice_the_size_counts_nothing() {
        let cap = 100;
        let mut g = Ghosts::default();
        g.evicted(fp(1), FAR, cap);
        for i in 0..150 {
            g.evicted(filler(i), FAR, cap);
        }
        g.missed(fp(1), 0, cap);
        assert_eq!(g.hits(), [0; 3]);
    }

    #[test]
    fn an_answer_that_had_expired_counts_nothing() {
        let mut g = Ghosts::default();
        g.evicted(fp(1), 50, 100);
        g.missed(fp(1), 50, 100);
        assert_eq!(g.hits(), [0; 3]);
        g.evicted(fp(2), 50, 100);
        g.missed(fp(2), 49, 100);
        assert_eq!(g.hits(), [1, 0, 0]);
    }

    #[test]
    fn unsampled_keys_are_never_stored() {
        let mut g = Ghosts::default();
        g.evicted(1 << 32, FAR, 100);
        g.evicted(UNSAMPLED, FAR, 100);
        assert_eq!(g.evictions(), 2);
        assert!(g.map.is_empty() && g.order.is_empty());
    }

    #[test]
    fn the_list_stays_bounded() {
        let cap = 10_000u64;
        let mut g = Ghosts::default();
        for i in 0..1_000_000u64 {
            g.evicted(fp(i), FAR, cap);
        }
        assert!(g.order.len() as u64 <= (cap >> SAMPLE_SHIFT) * 2 + 16);
        assert!(g.map.len() <= g.order.len());
    }

    fn stats(
        hits: u64,
        misses: u64,
        extra: [u64; 3],
        evictions: u64,
        peak: u64,
        max: u64,
    ) -> SizingStats {
        SizingStats {
            hits,
            misses,
            evictions,
            extra_hits: extra,
            entries: peak,
            peak_entries: peak,
            maximum_entries: max,
        }
    }

    #[test]
    fn learning_first() {
        let a = advise(&stats(100, 50, [10, 20, 30], 5, 1_000, 10_000));
        assert_eq!(a.verdict, "learning");
        assert_eq!(a.suggested_maximum_entries, None);
        assert!(a.advice.contains("(150 of 10,000)"), "{}", a.advice);
    }

    #[test]
    fn grow_to_the_smallest_step_that_helps() {
        // 100k lookups: +25% adds 0.5 points, +50% 1.5, +100% 4.
        let a = advise(&stats(
            60_000,
            40_000,
            [500, 1500, 4000],
            9000,
            10_000,
            10_000,
        ));
        assert_eq!(a.verdict, "grow");
        assert_eq!(a.steps[1].size_percent, 150);
        assert_eq!(a.steps[1].extra_hit_percent, 1.5);
        assert_eq!(
            a.steps.iter().map(|s| s.size_percent).collect::<Vec<_>>(),
            [125, 150, 200]
        );
        assert_eq!(a.suggested_maximum_entries, Some(15_000));
        assert_eq!(a.hit_percent, 60.0);
        assert!(
            a.advice.contains("50% larger (15,000 entries)"),
            "{}",
            a.advice
        );
        assert!(
            a.advice.contains("doubling it: about 4.0% more"),
            "{}",
            a.advice
        );
    }

    #[test]
    fn shrink_and_ok() {
        let a = advise(&stats(150_000, 50_000, [0, 0, 0], 0, 5_000, 64_000));
        assert_eq!(a.verdict, "shrink");
        assert_eq!(a.suggested_maximum_entries, Some(8_000));
        assert!(
            a.advice.contains("at most 5,000 of its 64,000"),
            "{}",
            a.advice
        );
        let a = advise(&stats(150_000, 50_000, [0, 0, 0], 0, 100, 64_000));
        assert_eq!(a.suggested_maximum_entries, Some(1_000), "the floor");
        // Too early to shrink: the cache may not have had time to fill.
        let a = advise(&stats(15_000, 5_000, [0, 0, 0], 0, 100, 64_000));
        assert_eq!(a.verdict, "ok");
        // Full, but a bigger size would not help.
        let a = advise(&stats(
            150_000,
            50_000,
            [100, 200, 300],
            70_000,
            64_000,
            64_000,
        ));
        assert_eq!(a.verdict, "ok");
        assert!(a.advice.contains("about 0.2% more"), "{}", a.advice);
    }

    #[test]
    fn unlimited() {
        let a = advise(&stats(150_000, 50_000, [0, 0, 0], 0, 1_234_567, 0));
        assert_eq!(a.verdict, "unlimited");
        assert!(a.steps.is_empty());
        assert!(a.advice.contains("1,234,567"), "{}", a.advice);
    }

    #[test]
    fn thousands_separators() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1_234_567), "1,234,567");
    }
}
