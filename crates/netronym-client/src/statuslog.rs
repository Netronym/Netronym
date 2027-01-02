//! The log line for a DoH upstream that answers with an HTTP status other than 2xx.
//!
//! Adapted from TelltaleDNS `crates/telltale-upstream/src/doh.rs` (`StatusLog`) (Apache-2.0 OR
//! MIT, used under MIT, see NOTICE): the once-a-minute status line per upstream with the
//! held-back count, and none for probes.
//!
//! An upstream that is down answers every query with the same status, so the line is written
//! at most once a minute per upstream, with the number of answers held back since the last one.
//! The line names the upstream by host and port only: a DoH path can hold a ClientID or a token.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::address::NameServerAddress;

const EVERY: Duration = Duration::from_secs(60);
const MAX_KEYS: usize = 256;
const STALE: Duration = Duration::from_secs(600);

#[derive(Debug)]
struct Slot {
    last: Instant,
    held: u64,
    lines: u64,
}

#[derive(Debug, Default)]
struct StatusLog {
    slots: Mutex<HashMap<String, Slot>>,
}

impl StatusLog {
    /// `Some(held back)` when a line is due for `key` now (and it counts as written); `None`
    /// when this answer is held back.
    fn due(&self, key: &str, now: Instant) -> Option<u64> {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if slots.len() > MAX_KEYS && !slots.contains_key(key) {
            slots.retain(|_, s| now.saturating_duration_since(s.last) < STALE);
        }
        match slots.get_mut(key) {
            Some(s) if now.saturating_duration_since(s.last) < EVERY => {
                s.held += 1;
                None
            }
            Some(s) => {
                let held = std::mem::take(&mut s.held);
                s.last = now;
                s.lines += 1;
                Some(held)
            }
            None => {
                slots.insert(
                    key.to_string(),
                    Slot {
                        last: now,
                        held: 0,
                        lines: 1,
                    },
                );
                Some(0)
            }
        }
    }

    fn lines(&self, key: &str) -> u64 {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map_or(0, |s| s.lines)
    }
}

static LOG: LazyLock<StatusLog> = LazyLock::new(StatusLog::default);

/// `host:port`: no path, no query.
fn label(server: &NameServerAddress) -> String {
    format!("{}:{}", server.host(), server.port())
}

/// Logs a non-2xx status of a DoH upstream, at most once a minute per upstream. Returns whether
/// a line was written.
pub(crate) fn not_ok(server: &NameServerAddress, status: u16) -> bool {
    let upstream = label(server);
    let Some(not_logged) = LOG.due(&upstream, Instant::now()) else {
        return false;
    };
    tracing::warn!(
        upstream = %upstream,
        status,
        not_logged,
        "the DoH upstream answered with an HTTP status other than 2xx (logged at most once a minute)"
    );
    true
}

/// How many status lines were written for `host:port` (for tests).
#[doc(hidden)]
pub fn lines_written(upstream: &str) -> u64 {
    LOG.lines(upstream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn once_a_minute_with_the_held_back_count() {
        let log = StatusLog::default();
        let t0 = Instant::now();
        assert_eq!(log.due("a:443", t0), Some(0));
        assert_eq!(log.due("a:443", t0 + Duration::from_secs(1)), None);
        assert_eq!(log.due("a:443", t0 + Duration::from_secs(59)), None);
        assert_eq!(log.due("a:443", t0 + Duration::from_secs(60)), Some(2));
        assert_eq!(log.due("a:443", t0 + Duration::from_secs(61)), None);
        assert_eq!(log.lines("a:443"), 2);
    }

    #[test]
    fn upstreams_are_independent() {
        let log = StatusLog::default();
        let t0 = Instant::now();
        assert_eq!(log.due("a:443", t0), Some(0));
        assert_eq!(log.due("b:443", t0), Some(0));
        assert_eq!(log.due("a:443", t0), None);
        assert_eq!(log.lines("b:443"), 1);
    }

    #[test]
    fn stale_keys_are_dropped_when_the_map_is_full() {
        let log = StatusLog::default();
        let t0 = Instant::now();
        for i in 0..=MAX_KEYS {
            log.due(&format!("h{i}:443"), t0);
        }
        log.due("new:443", t0 + STALE + Duration::from_secs(1));
        assert_eq!(log.slots.lock().unwrap().len(), 1);
    }

    #[test]
    fn the_label_has_no_path() {
        let s =
            NameServerAddress::parse("https://dns.example:8443/dns-query/secret-id?t=1").unwrap();
        assert_eq!(label(&s), "dns.example:8443");
    }
}
