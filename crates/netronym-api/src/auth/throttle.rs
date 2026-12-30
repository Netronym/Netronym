//! Failed-login limits: five failures from an address (IPv6: its /64)
//! block it for five minutes. Failures older than the block time are
//! forgotten, so an occasional typo never adds up to a block.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Auth/AuthManager.cs` (the failed login limits)
//! (GPL-3.0), translated to Rust and modified.
//!
//! Each attempt is counted as a failure when it starts ([`LoginThrottle::begin`]) and refunded
//! only if it succeeds, so concurrent attempts cannot all pass the check before the first
//! failure is recorded, and a successful login (to any account) takes back only its own
//! attempt instead of clearing the address's failures. Wrong one-time codes are also counted
//! per user: after five, that user's second factor is locked for five minutes from every
//! address. Only someone who has the password can cause that lock.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const MAX_FAILURES: u32 = 5;
pub const BLOCK_TIME: Duration = Duration::from_secs(5 * 60);
/// Entries kept before stale ones are swept.
const SWEEP_AT: usize = 100_000;

struct Entry {
    failures: u32,
    first: Instant,
    blocked_until: Option<Instant>,
}

/// Failure counts by key, with the block rules.
struct Counter<K> {
    entries: Mutex<HashMap<K, Entry>>,
    max: u32,
    block: Duration,
}

impl<K> Counter<K> {
    fn new(max: u32, block: Duration) -> Self {
        Counter {
            entries: Mutex::new(HashMap::new()),
            max: max.max(1),
            block,
        }
    }
}

impl<K: Hash + Eq + Clone> Counter<K> {
    /// How long `key` stays blocked, if it is (counting failures recorded so far).
    fn blocked(&self, key: &K, now: Instant) -> Option<Duration> {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.check(&mut g, key, now)
    }

    fn check(&self, g: &mut HashMap<K, Entry>, key: &K, now: Instant) -> Option<Duration> {
        let e = g.get_mut(key)?;
        if let Some(until) = e.blocked_until {
            if until > now {
                return Some(until - now);
            }
            g.remove(key);
            return None;
        }
        if now.duration_since(e.first) > self.block {
            g.remove(key);
            return None;
        }
        if e.failures >= self.max {
            e.blocked_until = Some(now + self.block);
            return Some(self.block);
        }
        None
    }

    /// Checks `key` and, unless blocked, counts one failure. Atomic, so concurrent callers
    /// see each other's failures.
    fn check_and_count(&self, key: &K, now: Instant) -> Result<(), Duration> {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(wait) = self.check(&mut g, key, now) {
            return Err(wait);
        }
        self.count(&mut g, key, now);
        Ok(())
    }

    fn count(&self, g: &mut HashMap<K, Entry>, key: &K, now: Instant) {
        let block = self.block;
        if g.len() > SWEEP_AT {
            g.retain(|_, e| {
                e.blocked_until.is_some_and(|u| u > now) || now.duration_since(e.first) <= block
            });
        }
        let e = g.entry(key.clone()).or_insert(Entry {
            failures: 0,
            first: now,
            blocked_until: None,
        });
        if now.duration_since(e.first) > block {
            e.failures = 0;
            e.first = now;
        }
        e.failures += 1;
    }

    fn failed(&self, key: &K, now: Instant) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        self.count(&mut g, key, now);
    }

    /// Takes back one counted failure.
    fn refund(&self, key: &K) {
        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(key) {
            e.failures = e.failures.saturating_sub(1);
            if e.failures < self.max {
                e.blocked_until = None;
            }
            if e.failures == 0 {
                g.remove(key);
            }
        }
    }

    fn clear(&self, key: &K) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key);
    }
}

pub struct LoginThrottle {
    addresses: Counter<IpAddr>,
    second_factor: Counter<String>,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new(MAX_FAILURES, BLOCK_TIME)
    }
}

impl LoginThrottle {
    /// `max` failures from an address (or wrong codes for a user) block it for `block`.
    pub fn new(max: u32, block: Duration) -> Self {
        LoginThrottle {
            addresses: Counter::new(max, block),
            second_factor: Counter::new(max, block),
        }
    }
}

/// An attempt in progress, counted as a failure unless [`Attempt::succeeded`] is called.
#[must_use]
pub struct Attempt<'a> {
    throttle: &'a LoginThrottle,
    key: IpAddr,
}

impl Attempt<'_> {
    /// The attempt succeeded (or did not test a secret): its failure is taken back.
    pub fn succeeded(self) {
        self.throttle.addresses.refund(&self.key);
    }
}

fn network(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = a.segments();
                IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
            }
        },
    }
}

impl LoginThrottle {
    /// Starts an attempt from `ip`: `Err` with the remaining wait when the address is blocked.
    pub fn begin(&self, ip: IpAddr) -> Result<Attempt<'_>, Duration> {
        self.begin_at(ip, Instant::now())
    }

    fn begin_at(&self, ip: IpAddr, now: Instant) -> Result<Attempt<'_>, Duration> {
        let key = network(ip);
        self.addresses.check_and_count(&key, now)?;
        Ok(Attempt {
            throttle: self,
            key,
        })
    }

    /// How long `ip` stays blocked, if it is.
    pub fn blocked(&self, ip: IpAddr) -> Option<Duration> {
        self.addresses.blocked(&network(ip), Instant::now())
    }

    /// How long `username`'s second factor stays locked, if it is.
    pub fn second_factor_blocked(&self, username: &str) -> Option<Duration> {
        self.second_factor
            .blocked(&username.to_lowercase(), Instant::now())
    }

    pub fn second_factor_failed(&self, username: &str) {
        self.second_factor
            .failed(&username.to_lowercase(), Instant::now());
    }

    pub fn second_factor_succeeded(&self, username: &str) {
        self.second_factor.clear(&username.to_lowercase());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::from([0u8; 4]))
    }

    #[test]
    fn blocks_after_five_failures_per_network() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        let (a, b, other) = (
            ip("2001:db8:1:2::5"),
            ip("2001:db8:1:2::99"),
            ip("2001:db8:1:3::5"),
        );
        for _ in 0..4 {
            drop(t.begin_at(a, now));
        }
        drop(t.begin_at(b, now).expect("fifth attempt allowed"));
        assert!(t.begin_at(a, now).is_err(), "same /64, blocked");
        assert!(t.begin_at(other, now).is_ok());
        assert!(
            t.begin_at(a, now + BLOCK_TIME + Duration::from_secs(1))
                .is_ok(),
            "the block ends"
        );
    }

    #[test]
    fn old_failures_are_forgotten() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        let c = ip("192.0.2.7");
        for _ in 0..4 {
            drop(t.begin_at(c, now));
        }
        let later = now + BLOCK_TIME + Duration::from_secs(1);
        drop(t.begin_at(c, later));
        assert!(t.begin_at(c, later).is_ok());
    }

    #[test]
    fn a_success_takes_back_only_its_own_attempt() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        let c = ip("192.0.2.8");
        // Four guesses at someone else's password, then the attacker's own login, repeated:
        // the successes don't wipe the guesses, so the fifth guess is the last.
        for _ in 0..4 {
            drop(t.begin_at(c, now));
        }
        t.begin_at(c, now).expect("own login allowed").succeeded();
        drop(t.begin_at(c, now).expect("fifth guess allowed"));
        assert!(t.begin_at(c, now).is_err());
    }

    #[test]
    fn concurrent_attempts_count_before_they_finish() {
        let t = LoginThrottle::default();
        let now = Instant::now();
        let c = ip("192.0.2.9");
        let in_flight: Vec<_> = (0..MAX_FAILURES)
            .map(|_| t.begin_at(c, now).expect("allowed"))
            .collect();
        assert!(
            t.begin_at(c, now).is_err(),
            "a sixth attempt is refused while five are still being checked"
        );
        drop(in_flight);
    }

    #[test]
    fn second_factor_is_locked_per_user() {
        let t = LoginThrottle::default();
        for _ in 0..MAX_FAILURES {
            assert!(t.second_factor_blocked("Alice").is_none());
            t.second_factor_failed("alice");
        }
        assert!(t.second_factor_blocked("ALICE").is_some());
        assert!(t.second_factor_blocked("bob").is_none());
        t.second_factor_succeeded("alice");
        assert!(t.second_factor_blocked("alice").is_none());
    }
}
