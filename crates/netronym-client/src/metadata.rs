//! Per-server performance tracking.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/NameServerMetadata.cs`: exponentially
//! weighted moving averages (alpha 0.25) of the round trip time of answered queries (SRTT) and of
//! the penalty time of failed ones (SPRTT), following draft-zhang-dnsop-ns-selection. Servers are
//! ranked by the answer-rate-weighted mix of the two.

use std::sync::Mutex;
use std::time::{Duration, Instant};

const ALPHA: f64 = 0.25;
/// RFC 9520 section 3.2 recommends at most five minutes.
const MISCONFIGURED_MARK_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Default)]
struct State {
    total: u64,
    answered: u64,
    srtt: f64,
    sprtt: f64,
    misconfigured_until: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct NameServerMetadata {
    state: Mutex<State>,
}

impl NameServerMetadata {
    fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    /// Records an answered query that took `rtt_ms` milliseconds.
    pub fn update_success(&self, rtt_ms: f64) {
        self.with(|s| {
            s.total += 1;
            s.answered += 1;
            s.srtt = ALPHA * rtt_ms + (1.0 - ALPHA) * s.srtt;
        });
    }

    /// Records a failed query with a penalty of `penalty_ms` milliseconds.
    pub fn update_failure(&self, penalty_ms: f64) {
        self.with(|s| {
            s.total += 1;
            s.sprtt = ALPHA * penalty_ms + (1.0 - ALPHA) * s.sprtt;
        });
    }

    pub fn total_queries(&self) -> u64 {
        self.with(|s| s.total)
    }

    pub fn answered_queries(&self) -> u64 {
        self.with(|s| s.answered)
    }

    /// Percentage of queries answered.
    pub fn answer_rate(&self) -> f64 {
        self.with(|s| {
            if s.total == 0 {
                0.0
            } else {
                s.answered as f64 / s.total as f64 * 100.0
            }
        })
    }

    pub fn srtt(&self) -> f64 {
        self.with(|s| s.srtt)
    }

    pub fn sprtt(&self) -> f64 {
        self.with(|s| s.sprtt)
    }

    /// The ranking value: lower is better.
    pub fn net_rtt(&self) -> f64 {
        self.with(|s| {
            if s.total == 0 {
                return 0.0;
            }
            let rate = s.answered as f64 / s.total as f64;
            rate * s.srtt + (1.0 - rate) * s.sprtt
        })
    }

    pub fn mark_misconfigured(&self) {
        self.with(|s| s.misconfigured_until = Some(Instant::now() + MISCONFIGURED_MARK_TTL));
    }

    pub fn is_misconfigured(&self) -> bool {
        self.with(|s| s.misconfigured_until.is_some_and(|t| Instant::now() < t))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ewma() {
        let m = NameServerMetadata::default();
        assert_eq!(m.net_rtt(), 0.0);
        m.update_success(100.0);
        assert_eq!(m.srtt(), 25.0);
        m.update_success(100.0);
        assert_eq!(m.srtt(), 43.75);
        m.update_failure(4000.0);
        assert_eq!(m.sprtt(), 1000.0);
        assert_eq!(m.total_queries(), 3);
        let rate = 2.0 / 3.0;
        assert!((m.net_rtt() - (rate * 43.75 + (1.0 - rate) * 1000.0)).abs() < 1e-9);
        assert!((m.answer_rate() - 200.0 / 3.0).abs() < 1e-9);
        m.mark_misconfigured();
        assert!(m.is_misconfigured());
    }
}
