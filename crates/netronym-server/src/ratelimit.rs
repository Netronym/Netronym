//! Query rate limits per client subnet.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/DnsServer.cs` (the per-subnet query rate
//! limits) (GPL-3.0), translated to Rust and modified.
//!
//! ```toml
//! [rate_limit]
//! ipv4 = [{ prefix = 32, udp = 600, tcp = 600 }, { prefix = 24, udp = 6000, tcp = 6000 }]
//! ipv6 = [{ prefix = 128, udp = 600, tcp = 600 }, { prefix = 64, udp = 1200, tcp = 1200 },
//!         { prefix = 56, udp = 6000, tcp = 6000 }]
//! sample_minutes = 5              # the rate is the average over this many minutes
//! udp_truncation_percent = 50     # limited UDP queries: this share gets TC (retry over TCP),
//!                                 #   the rest is dropped
//! bypass = ["192.0.2.0/24"]       # never limited (loopback never is)
//! ```
//!
//! A subnet over its limit (queries per minute, averaged over `sample_minutes`, counted
//! separately for UDP and TCP) gets its UDP queries truncated or dropped and its TCP connections
//! closed, until the average falls below the limit. `ipv4 = []` and `ipv6 = []` turn limiting
//! off.
//!
//! Each query is counted as it arrives, so a burst is limited at once. Every query counts,
//! limited ones too, so a client that keeps flooding stays limited.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use netronym_proto::net::{Subnet, canonical_ip};
use serde::Deserialize;

/// A limit for one prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixLimit {
    pub prefix: u8,
    /// Queries per minute over UDP; 0: no limit.
    pub udp: u32,
    /// Queries per minute over TCP; 0: no limit.
    pub tcp: u32,
}

/// The `[rate_limit]` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RateLimitConfig {
    pub ipv4: Vec<PrefixLimit>,
    pub ipv6: Vec<PrefixLimit>,
    pub sample_minutes: u32,
    pub udp_truncation_percent: u8,
    pub bypass: Vec<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        let l = |prefix, n| PrefixLimit {
            prefix,
            udp: n,
            tcp: n,
        };
        RateLimitConfig {
            ipv4: vec![l(32, 600), l(24, 6000)],
            ipv6: vec![l(128, 600), l(64, 1200), l(56, 6000)],
            sample_minutes: 5,
            udp_truncation_percent: 50,
            bypass: Vec::new(),
        }
    }
}

/// What to do with a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateDecision {
    Allow,
    /// Answer with TC set (UDP).
    Truncate,
    /// Drop it (UDP) or close the connection (TCP).
    Drop,
}

/// Counts per minute for one subnet.
#[derive(Debug, Default)]
struct Entry {
    /// (minute, udp, tcp), at most `sample_minutes` of them.
    buckets: Vec<(u64, u32, u32)>,
    limited: [bool; 2],
}

impl Entry {
    fn add(&mut self, minute: u64, window: u64, udp: bool) {
        self.buckets.retain(|b| b.0 + window > minute);
        match self.buckets.iter_mut().find(|b| b.0 == minute) {
            Some(b) if udp => b.1 = b.1.saturating_add(1),
            Some(b) => b.2 = b.2.saturating_add(1),
            None => self.buckets.push((minute, u32::from(udp), u32::from(!udp))),
        }
    }

    fn average(&self, minute: u64, window: u64, udp: bool) -> u64 {
        let sum: u64 = self
            .buckets
            .iter()
            .filter(|b| b.0 + window > minute)
            .map(|b| u64::from(if udp { b.1 } else { b.2 }))
            .sum();
        sum / window
    }
}

const SHARDS: usize = 16;
/// Subnets tracked per shard; beyond this (a flood from spoofed addresses), new subnets are not
/// counted until stale ones are swept.
const MAX_PER_SHARD: usize = 65_536;

#[derive(Debug, Default)]
struct Shard {
    entries: HashMap<(IpAddr, u8), Entry>,
}

/// The rate limiter.
#[derive(Debug)]
pub struct RateLimiter {
    v4: Vec<PrefixLimit>,
    v6: Vec<PrefixLimit>,
    window: u64,
    truncate_percent: u8,
    bypass: Vec<Subnet>,
    shards: Vec<Mutex<Shard>>,
    hasher: RandomState,
    start: Instant,
    swept: AtomicU64,
}

impl RateLimiter {
    pub fn new(c: &RateLimitConfig) -> Result<RateLimiter, String> {
        for (family, limits, max) in [("ipv4", &c.ipv4, 32), ("ipv6", &c.ipv6, 128)] {
            if let Some(l) = limits.iter().find(|l| l.prefix == 0 || l.prefix > max) {
                return Err(format!("rate_limit.{family}: invalid prefix {}", l.prefix));
            }
        }
        if c.sample_minutes == 0 || c.sample_minutes > 60 {
            return Err("rate_limit.sample_minutes must be 1 to 60".into());
        }
        if c.udp_truncation_percent > 100 {
            return Err("rate_limit.udp_truncation_percent must be 0 to 100".into());
        }
        let bypass = c
            .bypass
            .iter()
            .map(|b| {
                b.parse::<Subnet>()
                    .map_err(|e| format!("rate_limit.bypass {b:?}: {e}"))
            })
            .collect::<Result<_, _>>()?;
        Ok(RateLimiter {
            v4: c.ipv4.clone(),
            v6: c.ipv6.clone(),
            window: u64::from(c.sample_minutes),
            truncate_percent: c.udp_truncation_percent,
            bypass,
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            hasher: RandomState::new(),
            start: Instant::now(),
            swept: AtomicU64::new(0),
        })
    }

    /// No limits.
    pub fn disabled() -> RateLimiter {
        RateLimiter {
            v4: Vec::new(),
            v6: Vec::new(),
            window: 1,
            truncate_percent: 0,
            bypass: Vec::new(),
            shards: (0..SHARDS).map(|_| Mutex::default()).collect(),
            hasher: RandomState::new(),
            start: Instant::now(),
            swept: AtomicU64::new(0),
        }
    }

    /// Whether any limit is configured.
    pub fn enabled(&self) -> bool {
        self.v4
            .iter()
            .chain(&self.v6)
            .any(|l| l.udp > 0 || l.tcp > 0)
    }

    /// Counts a query from `ip` and decides it.
    /// The networks over their limit now (`address/prefix`), at most `max`.
    pub fn limited(&self, max: usize) -> Vec<String> {
        let mut out = Vec::new();
        for shard in &self.shards {
            let g = shard.lock().unwrap_or_else(|e| e.into_inner());
            for ((ip, len), e) in &g.entries {
                if e.limited.iter().any(|l| *l) {
                    out.push(format!("{ip}/{len}"));
                    if out.len() >= max {
                        return out;
                    }
                }
            }
        }
        out.sort();
        out
    }

    pub fn check(&self, ip: IpAddr, udp: bool) -> RateDecision {
        self.check_at(ip, udp, self.start.elapsed().as_secs() / 60)
    }

    fn check_at(&self, ip: IpAddr, udp: bool, minute: u64) -> RateDecision {
        let ip = canonical_ip(ip);
        if !self.enabled() || ip.is_loopback() || self.bypass.iter().any(|b| b.contains(ip)) {
            return RateDecision::Allow;
        }
        if self.swept.swap(minute, Ordering::Relaxed) != minute {
            for shard in &self.shards {
                self.sweep(&mut shard.lock().unwrap_or_else(|e| e.into_inner()), minute);
            }
        }
        let limits = if ip.is_ipv4() { &self.v4 } else { &self.v6 };
        let mut exceeded = false;
        for l in limits {
            let limit = u64::from(if udp { l.udp } else { l.tcp });
            let net = Subnet::new(ip, l.prefix);
            let key = (net.address(), l.prefix);
            let shard = &self.shards[(self.hasher.hash_one(key) as usize) % SHARDS];
            let mut s = shard.lock().unwrap_or_else(|e| e.into_inner());
            if s.entries.len() >= MAX_PER_SHARD && !s.entries.contains_key(&key) {
                continue;
            }
            let e = s.entries.entry(key).or_default();
            e.add(minute, self.window, udp);
            if limit == 0 {
                continue;
            }
            let avg = e.average(minute, self.window, udp);
            let over = avg >= limit;
            let slot = usize::from(!udp);
            if over != e.limited[slot] {
                e.limited[slot] = over;
                let proto = if udp { "UDP" } else { "TCP" };
                if over {
                    tracing::info!(subnet = %net, protocol = proto, qpm = avg, limit, "client subnet rate limited");
                } else {
                    tracing::info!(subnet = %net, protocol = proto, qpm = avg, limit, "client subnet no longer rate limited");
                }
            }
            exceeded |= over;
        }
        match (exceeded, udp) {
            (false, _) => RateDecision::Allow,
            (true, false) => RateDecision::Drop,
            (true, true) => {
                let p = self.truncate_percent;
                let truncate = p == 100 || (p > 0 && random_percent() < p);
                if truncate {
                    RateDecision::Truncate
                } else {
                    RateDecision::Drop
                }
            }
        }
    }

    fn sweep(&self, s: &mut Shard, minute: u64) {
        let window = self.window;
        s.entries.retain(|(addr, prefix), e| {
            let keep = e.buckets.iter().any(|b| b.0 + window > minute);
            if !keep && (e.limited[0] || e.limited[1]) {
                tracing::info!(subnet = %Subnet::new(*addr, *prefix), "client subnet no longer rate limited");
            }
            keep
        });
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.lock().map_or(0, |s| s.entries.len()))
            .sum()
    }
}

fn random_percent() -> u8 {
    let mut b = [0u8; 1];
    let _ = getrandom::fill(&mut b);
    (u16::from(b[0]) * 100 / 256) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(toml_text: &str) -> RateLimiter {
        RateLimiter::new(&toml::from_str(toml_text).unwrap()).unwrap()
    }

    #[test]
    fn limits_and_recovery() {
        let r = limiter(
            "ipv4 = [{ prefix = 32, udp = 10, tcp = 0 }, { prefix = 24, udp = 15, tcp = 2 }]\nsample_minutes = 2\nudp_truncation_percent = 100",
        );
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        // 20 queries in a 2-minute window = 10 qpm: the 20th reaches the /32 limit.
        for i in 0..19 {
            assert_eq!(r.check_at(a, true, 0), RateDecision::Allow, "query {i}");
        }
        assert_eq!(r.check_at(a, true, 0), RateDecision::Truncate);
        // The /24 holds a's 20; b's tenth query makes it 30 = 15 qpm.
        for _ in 0..9 {
            assert_eq!(r.check_at(b, true, 0), RateDecision::Allow);
        }
        assert_eq!(r.check_at(b, true, 0), RateDecision::Truncate);
        // TCP is counted on its own: the /24's TCP limit is 2 qpm (4 per window).
        for _ in 0..3 {
            assert_eq!(r.check_at(b, false, 0), RateDecision::Allow);
        }
        assert_eq!(r.check_at(b, false, 0), RateDecision::Drop);
        // Two minutes later the window is empty again.
        assert_eq!(r.check_at(a, true, 2), RateDecision::Allow);
        assert_eq!(r.check_at(b, false, 2), RateDecision::Allow);
        // Stale subnets are forgotten.
        r.check_at("198.51.100.1".parse().unwrap(), true, 10);
        assert_eq!(r.tracked(), 2);
    }

    #[test]
    fn exemptions_and_drops() {
        let r = limiter(
            "ipv4 = [{ prefix = 32, udp = 1, tcp = 1 }]\nsample_minutes = 1\nudp_truncation_percent = 0\nbypass = [\"10.0.0.0/8\"]",
        );
        for _ in 0..5 {
            assert_eq!(
                r.check_at("127.0.0.1".parse().unwrap(), true, 0),
                RateDecision::Allow
            );
            assert_eq!(
                r.check_at("10.1.2.3".parse().unwrap(), true, 0),
                RateDecision::Allow
            );
            assert_eq!(
                r.check_at("::1".parse().unwrap(), true, 0),
                RateDecision::Allow
            );
        }
        assert_eq!(
            r.check_at("192.0.2.9".parse().unwrap(), true, 0),
            RateDecision::Drop
        );
        assert_eq!(
            r.check_at("::ffff:192.0.2.9".parse().unwrap(), true, 0),
            RateDecision::Drop,
            "mapped addresses are IPv4"
        );
        let v6 = limiter("ipv6 = [{ prefix = 64, udp = 1, tcp = 1 }]\nsample_minutes = 1");
        assert_eq!(
            v6.check_at("2001:db8::1".parse().unwrap(), false, 0),
            RateDecision::Drop
        );
        assert_eq!(
            v6.check_at("2001:db8::2".parse().unwrap(), false, 0),
            RateDecision::Drop,
            "same /64"
        );
        assert_eq!(
            v6.check_at("2001:db8:0:1::2".parse().unwrap(), false, 0),
            RateDecision::Drop
        );
        let off = limiter("ipv4 = []\nipv6 = []");
        assert!(!off.enabled());
        let defaults = RateLimiter::new(&RateLimitConfig::default()).unwrap();
        assert!(defaults.enabled());
        for bad in [
            "ipv4 = [{ prefix = 33, udp = 1, tcp = 1 }]",
            "sample_minutes = 0",
            "udp_truncation_percent = 101",
            "bypass = [\"x\"]",
        ] {
            assert!(
                RateLimiter::new(&toml::from_str(bad).unwrap()).is_err(),
                "{bad}"
            );
        }
    }
}
