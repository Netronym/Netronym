//! Per-record metadata for hosted zones.
//!
//! Derived from Technitium DNS Server
//! `DnsServerCore/Dns/ResourceRecords/{AuthRecordInfo,GenericRecordInfo,NSRecordInfo,SOARecordInfo,SVCBRecordInfo,HistoryRecordInfo}.cs`.
//! Every RRset keeps a parallel list of [`RecordInfo`] (see [`crate::auth::RecordSet`]). Times
//! are Unix seconds.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use netronym_proto::ResourceRecord;

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// When a record was last served, updated from shared references during queries. Not
/// persisted and ignored by equality.
#[derive(Debug, Default)]
pub struct LastUsed(AtomicU64);

impl LastUsed {
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    pub(crate) fn set(&self, secs: u64) {
        self.0.store(secs, Ordering::Relaxed);
    }
}

impl Clone for LastUsed {
    fn clone(&self) -> Self {
        LastUsed(AtomicU64::new(self.get()))
    }
}

impl PartialEq for LastUsed {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

/// Metadata of one hosted record.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct RecordInfo {
    /// Disabled records are kept but never answered (SOA cannot be disabled).
    pub disabled: bool,
    pub comments: String,
    /// When the record was last added or changed.
    pub last_modified: u64,
    /// Delete the record this many seconds after `last_modified` (0: never). SOA cannot expire.
    pub expiry_ttl: u32,
    /// NS only: glue address records served with referrals instead of looking the target up in
    /// the zone.
    pub glue: Vec<ResourceRecord>,
    /// SOA only: serial numbers follow YYYYMMDDnn.
    pub soa_serial_date_scheme: bool,
    /// SVCB/HTTPS only: fill `ipv4hint`/`ipv6hint` from the target's A/AAAA records.
    pub auto_ipv4_hint: bool,
    pub auto_ipv6_hint: bool,
    pub last_used: LastUsed,
}

impl RecordInfo {
    /// Fresh metadata stamped now.
    pub fn new() -> Self {
        RecordInfo {
            last_modified: now_secs(),
            ..RecordInfo::default()
        }
    }

    pub fn with_comments(comments: impl Into<String>) -> Self {
        RecordInfo {
            comments: comments.into(),
            ..RecordInfo::new()
        }
    }

    pub(crate) fn touch(&self, now: u64) {
        self.last_used.set(now);
    }

    /// Seconds left before the record expires (0 when due).
    pub fn pending_expiry(&self, now: u64) -> u32 {
        let elapsed = now.saturating_sub(self.last_modified);
        u64::from(self.expiry_ttl)
            .saturating_sub(elapsed)
            .try_into()
            .unwrap_or(u32::MAX)
    }
}

/// A record removed from or added to a zone, with the time the change was recorded (only
/// meaningful on each difference sequence's first SOA).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord {
    pub record: ResourceRecord,
    pub deleted_on: u64,
}

pub fn next_serial(old: u32, update: u32, date_scheme: bool, now: u64) -> u32 {
    if date_scheme {
        let today = yyyymmdd(now);
        let old_s = old.to_string();
        if old_s.len() != 10 {
            // Moving to the date scheme keeps nothing of the old serial.
            return today.saturating_mul(100);
        }
        let old_date: u32 = old_s[..8].parse().unwrap_or(0);
        let counter: u32 = old_s[8..].parse().unwrap_or(0);
        if old_date == today {
            return if counter < 99 {
                today * 100 + counter + 1
            } else {
                // More than 100 changes in a day: keep counting past the date.
                (today * 100 + counter).wrapping_add(1)
            };
        }
        if today > old_date {
            return today * 100;
        }
    }
    if update > old {
        update
    } else if old < u32::MAX {
        old + 1
    } else {
        1
    }
}

/// The UTC date of `secs` as the number YYYYMMDD.
fn yyyymmdd(secs: u64) -> u32 {
    // Howard Hinnant's civil_from_days.
    let days = (secs / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y * 10_000 + m * 100 + d) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(yyyymmdd(0), 19_700_101);
        assert_eq!(yyyymmdd(951_782_400), 20_000_229);
        assert_eq!(yyyymmdd(1_798_675_200), 20_261_231);
    }

    #[test]
    fn serials() {
        // 2026-12-23 12:00 UTC
        let now = 1_798_027_200;
        assert_eq!(next_serial(5, 0, false, now), 6);
        assert_eq!(next_serial(5, 100, false, now), 100);
        assert_eq!(next_serial(u32::MAX, 0, false, now), 1);
        assert_eq!(next_serial(5, 0, true, now), 2_026_122_300);
        assert_eq!(next_serial(2_026_122_307, 0, true, now), 2_026_122_308);
        assert_eq!(next_serial(2_026_122_299, 0, true, now), 2_026_122_300);
        assert_eq!(next_serial(2_026_122_000, 0, true, now), 2_026_122_300);
        // A serial dated in the future just counts up.
        assert_eq!(next_serial(2_027_010_100, 0, true, now), 2_027_010_101);
    }

    #[test]
    fn expiry() {
        let info = RecordInfo {
            last_modified: 1000,
            expiry_ttl: 60,
            ..RecordInfo::default()
        };
        assert_eq!(info.pending_expiry(1000), 60);
        assert_eq!(info.pending_expiry(1059), 1);
        assert_eq!(info.pending_expiry(2000), 0);
    }
}
