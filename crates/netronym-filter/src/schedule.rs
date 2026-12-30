//! Weekly schedules (AdGuard Home `internal/schedule`), used to pause blocked services.
//!
//! Derived from AdGuard Home `internal/schedule/schedule.go` (GPL-3.0), translated to Rust and
//! modified.
//!
//! ```toml
//! time_zone = "Europe/Berlin"            # IANA name; default: the system's zone
//! mon = ["09:00-12:00", "13:00-17:00"]   # ranges per day, "HH:MM-HH:MM"
//! fri = ["22:00-02:00"]                  # a range may run past midnight into the next day
//! sat = ["00:00-24:00"]                  # the whole day
//! ```
//!
//! AdGuard Home allows one range per day that ends by midnight; Netronym allows several and
//! lets them cross midnight.

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::{Deserialize, Serialize};

const DAYS: [&str; 7] = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// The written form of a schedule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ScheduleConfig {
    /// IANA time zone; the system's zone when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sun: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mon: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tue: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub thu: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fri: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sat: Vec<String>,
}

impl ScheduleConfig {
    fn days(&self) -> [&Vec<String>; 7] {
        [
            &self.sun, &self.mon, &self.tue, &self.wed, &self.thu, &self.fri, &self.sat,
        ]
    }
}

/// A weekly schedule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ScheduleConfig", into = "ScheduleConfig")]
pub struct Schedule {
    config: ScheduleConfig,
    tz: TimeZone,
    /// Minutes from midnight, by weekday (Sunday first); `end` may exceed 1440.
    days: [Vec<(u32, u32)>; 7],
}

impl From<Schedule> for ScheduleConfig {
    fn from(s: Schedule) -> ScheduleConfig {
        s.config
    }
}

impl TryFrom<ScheduleConfig> for Schedule {
    type Error = String;

    fn try_from(config: ScheduleConfig) -> Result<Schedule, String> {
        let tz = match &config.time_zone {
            Some(name) => TimeZone::get(name).map_err(|e| format!("time zone {name:?}: {e}"))?,
            None => TimeZone::system(),
        };
        let mut days: [Vec<(u32, u32)>; 7] = Default::default();
        for (i, ranges) in config.days().into_iter().enumerate() {
            for r in ranges {
                days[i].push(parse_range(r).map_err(|e| format!("{}: {e}", DAYS[i]))?);
            }
        }
        Ok(Schedule { config, tz, days })
    }
}

fn parse_range(s: &str) -> Result<(u32, u32), String> {
    let (a, b) = s
        .split_once('-')
        .ok_or_else(|| format!("{s:?} is not HH:MM-HH:MM"))?;
    let minutes = |t: &str| -> Result<u32, String> {
        let (h, m) = t
            .trim()
            .split_once(':')
            .ok_or_else(|| format!("{t:?} is not HH:MM"))?;
        let (h, m): (u32, u32) = (
            h.parse().map_err(|_| format!("bad hour in {t:?}"))?,
            m.parse().map_err(|_| format!("bad minute in {t:?}"))?,
        );
        if m > 59 || h > 24 || (h == 24 && m != 0) {
            return Err(format!("{t:?} is not a time of day"));
        }
        Ok(h * 60 + m)
    };
    let (start, end) = (minutes(a)?, minutes(b)?);
    match start.cmp(&end) {
        std::cmp::Ordering::Less => Ok((start, end)),
        std::cmp::Ordering::Greater if start < 1440 => Ok((start, end + 1440)),
        _ => Err(format!("{s:?} is empty")),
    }
}

impl Schedule {
    /// Whether the schedule covers `t`.
    pub fn contains(&self, t: Timestamp) -> bool {
        let z = t.to_zoned(self.tz.clone());
        let day = z.weekday().to_sunday_zero_offset() as usize;
        let secs = (z.hour() as u32 * 60 + z.minute() as u32) * 60 + z.second() as u32;
        let yesterday = (day + 6) % 7;
        self.days[day]
            .iter()
            .any(|&(s, e)| s * 60 <= secs && secs < e * 60)
            || self.days[yesterday]
                .iter()
                .any(|&(_, e)| e > 1440 && secs < (e - 1440) * 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule(toml: &str) -> Result<Schedule, String> {
        let c: ScheduleConfig = toml::from_str(toml).map_err(|e| e.to_string())?;
        Schedule::try_from(c)
    }

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn ranges() {
        let s = schedule(
            r#"time_zone = "America/New_York"
               mon = ["09:00-12:00", "13:00-17:30"]
               fri = ["22:00-02:00"]
               sun = ["00:00-24:00"]"#,
        )
        .unwrap();
        // 2026-12-21 is a Monday; New York is UTC-5 in December.
        assert!(s.contains(at("2026-12-21T14:00:00Z")));
        assert!(!s.contains(at("2026-12-21T17:30:00Z")));
        assert!(s.contains(at("2026-12-21T22:29:59Z")));
        assert!(!s.contains(at("2026-12-21T22:30:00Z")));
        assert!(s.contains(at("2026-12-26T03:00:00Z"))); // Friday 22:00 local
        assert!(s.contains(at("2026-12-26T06:59:00Z"))); // Saturday 01:59 local
        assert!(!s.contains(at("2026-12-26T07:00:00Z")));
        assert!(s.contains(at("2026-12-27T23:59:59Z"))); // Sunday 18:59 local
        assert!(!s.contains(at("2026-12-22T15:00:00Z")));
        let back: ScheduleConfig = s.clone().into();
        assert_eq!(back.mon.len(), 2);
    }

    #[test]
    fn invalid() {
        assert!(schedule(r#"time_zone = "Mars/Olympus""#).is_err());
        for bad in [
            "09:00",
            "09:00-09:00",
            "25:00-26:00",
            "09:60-10:00",
            "24:00-01:00",
            "x-y",
        ] {
            assert!(schedule(&format!("mon = [{bad:?}]")).is_err(), "{bad}");
        }
        assert!(schedule("mon = [\"00:00-24:00\"]\nholiday = []").is_err());
    }
}
