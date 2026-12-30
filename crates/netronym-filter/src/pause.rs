//! Timed pauses of protection: for everyone, for a group or for a persistent client. They are
//! kept outside the configuration (the server saves them in `<data_dir>/pauses.json`), so pausing
//! doesn't rebuild the rule engines; expiry is checked against the clock at query time.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicI64, Ordering};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

/// Every pause, with absolute end times (names as configured; compared case-insensitively).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pauses {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub groups: BTreeMap<String, Timestamp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub clients: BTreeMap<String, Timestamp>,
}

/// What a pause covers.
#[derive(Debug, Clone, Copy)]
pub enum PauseTarget<'a> {
    Global,
    Group(&'a str),
    Client(&'a str),
}

/// Which pause stops blocking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "lowercase")]
pub enum PausedBy {
    Client,
    Group,
    Global,
}

/// A running pause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pause {
    pub by: PausedBy,
    pub until: Timestamp,
}

fn named<'a>(
    map: &'a BTreeMap<String, Timestamp>,
    name: &str,
) -> Option<(&'a String, &'a Timestamp)> {
    map.iter().find(|(k, _)| k.eq_ignore_ascii_case(name))
}

impl Pauses {
    pub fn is_empty(&self) -> bool {
        self.global.is_none() && self.groups.is_empty() && self.clients.is_empty()
    }

    /// When the pause of `t` ends, expired or not.
    pub fn get(&self, t: PauseTarget<'_>) -> Option<Timestamp> {
        match t {
            PauseTarget::Global => self.global,
            PauseTarget::Group(n) => named(&self.groups, n).map(|(_, v)| *v),
            PauseTarget::Client(n) => named(&self.clients, n).map(|(_, v)| *v),
        }
    }

    /// When the pause of `t` ends, if it is running at `now`.
    pub fn active(&self, t: PauseTarget<'_>, now: Timestamp) -> Option<Timestamp> {
        self.get(t).filter(|u| *u > now)
    }

    /// Pauses `t` until `until`; `None` resumes it.
    pub fn set(&mut self, t: PauseTarget<'_>, until: Option<Timestamp>) {
        let (map, name) = match t {
            PauseTarget::Global => {
                self.global = until;
                return;
            }
            PauseTarget::Group(n) => (&mut self.groups, n),
            PauseTarget::Client(n) => (&mut self.clients, n),
        };
        map.retain(|k, _| !k.eq_ignore_ascii_case(name));
        if let Some(u) = until {
            map.insert(name.to_string(), u);
        }
    }

    /// Moves the pause of a group or client to `new_name`, replacing what `new_name` had (it
    /// ends up unpaused if the old name had no pause).
    pub fn rename(&mut self, t: PauseTarget<'_>, new_name: &str) {
        let until = self.get(t);
        match t {
            PauseTarget::Global => {}
            PauseTarget::Group(_) => {
                self.set(t, None);
                self.set(PauseTarget::Group(new_name), until);
            }
            PauseTarget::Client(_) => {
                self.set(t, None);
                self.set(PauseTarget::Client(new_name), until);
            }
        }
    }

    /// Drops the pauses that ended by `now`.
    pub fn prune(&mut self, now: Timestamp) {
        if self.global.is_some_and(|u| u <= now) {
            self.global = None;
        }
        self.groups.retain(|_, u| *u > now);
        self.clients.retain(|_, u| *u > now);
    }

    /// The latest end of any pause, in Unix seconds; 0 without pauses.
    pub fn latest(&self) -> i64 {
        self.global
            .iter()
            .chain(self.groups.values())
            .chain(self.clients.values())
            .map(|t| t.as_second())
            .max()
            .unwrap_or(0)
    }
}

/// The pauses a [`crate::Filtering`] consults; shared by every rebuild of it.
#[derive(Debug, Default)]
pub struct PauseTable {
    pauses: RwLock<Pauses>,
    latest: AtomicI64,
}

impl PauseTable {
    pub fn new(p: Pauses) -> PauseTable {
        PauseTable {
            latest: AtomicI64::new(p.latest()),
            pauses: RwLock::new(p),
        }
    }

    /// A copy of the pauses.
    pub fn get(&self) -> Pauses {
        self.pauses
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn replace(&self, p: Pauses) {
        self.update(|cur| *cur = p);
    }

    /// Edits the pauses in memory.
    pub fn update<T>(&self, f: impl FnOnce(&mut Pauses) -> T) -> T {
        let mut g = self.pauses.write().unwrap_or_else(|e| e.into_inner());
        let out = f(&mut g);
        self.latest.store(g.latest(), Ordering::Relaxed);
        out
    }

    /// The pause that stops blocking for a client of `group` at `now`: the one that ends last
    /// among the client's, its group's and everyone's; on a tie the most specific.
    pub fn pause_of(
        &self,
        client: Option<&str>,
        group: Option<&str>,
        now: Timestamp,
    ) -> Option<Pause> {
        if now.as_second() >= self.latest.load(Ordering::Relaxed) {
            return None;
        }
        let p = self.pauses.read().unwrap_or_else(|e| e.into_inner());
        let mut best: Option<Pause> = None;
        let candidates = [
            client.and_then(|c| {
                p.active(PauseTarget::Client(c), now)
                    .map(|u| (PausedBy::Client, u))
            }),
            group.and_then(|g| {
                p.active(PauseTarget::Group(g), now)
                    .map(|u| (PausedBy::Group, u))
            }),
            p.active(PauseTarget::Global, now)
                .map(|u| (PausedBy::Global, u)),
        ];
        for (by, until) in candidates.into_iter().flatten() {
            if best.is_none_or(|b| until > b.until) {
                best = Some(Pause { by, until });
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> Timestamp {
        s.parse().unwrap()
    }

    #[test]
    fn set_get_prune_rename() {
        let mut p = Pauses::default();
        assert!(p.is_empty());
        let (t1, t2) = (at("2026-12-21T12:30:00Z"), at("2026-12-21T13:00:00Z"));
        p.set(PauseTarget::Group("kids"), Some(t1));
        p.set(PauseTarget::Group("Kids"), Some(t2));
        assert_eq!(p.groups.len(), 1);
        assert_eq!(p.groups.keys().next().unwrap(), "Kids");
        assert_eq!(p.get(PauseTarget::Group("KIDS")), Some(t2));
        assert_eq!(
            p.active(PauseTarget::Group("kids"), at("2026-12-21T12:59:59Z")),
            Some(t2)
        );
        assert_eq!(p.active(PauseTarget::Group("kids"), t2), None);
        p.set(PauseTarget::Client("Tablet"), Some(t1));
        p.set(PauseTarget::Global, Some(t1));
        assert_eq!(p.latest(), t2.as_second());

        p.rename(PauseTarget::Client("tablet"), "Pad");
        assert_eq!(p.get(PauseTarget::Client("Tablet")), None);
        assert_eq!(p.get(PauseTarget::Client("Pad")), Some(t1));
        p.rename(PauseTarget::Group("Nobody"), "X");
        assert!(p.groups.keys().all(|k| k == "Kids"));

        // A stale pause under the new name goes when the old name has none.
        p.set(PauseTarget::Client("Stale"), Some(t2));
        p.rename(PauseTarget::Client("Nobody"), "stale");
        assert_eq!(p.get(PauseTarget::Client("Stale")), None);

        p.prune(at("2026-12-21T12:30:00Z"));
        assert_eq!(p.global, None);
        assert!(p.clients.is_empty());
        assert_eq!(p.latest(), t2.as_second());
        p.set(PauseTarget::Group("kids"), None);
        assert!(p.is_empty());
        assert_eq!(p.latest(), 0);
    }

    #[test]
    fn serde_round_trip() {
        let text = r#"{"global":"2026-12-30T03:00:00Z","groups":{"Kids":"2026-12-30T01:00:00Z"},"clients":{"Tablet":"2026-12-30T02:00:00Z"}}"#;
        let p: Pauses = serde_json::from_str(text).unwrap();
        assert_eq!(p.global, Some(at("2026-12-30T03:00:00Z")));
        assert_eq!(serde_json::to_string(&p).unwrap(), text);
        assert!(serde_json::from_str::<Pauses>("{}").unwrap().is_empty());
        let p: Pauses = serde_json::from_str(r#"{"later":1}"#).unwrap();
        assert!(p.is_empty());
    }

    #[test]
    fn pause_of_picks_the_latest_end() {
        let now = at("2026-12-21T12:00:00Z");
        let (a, b) = (at("2026-12-21T12:30:00Z"), at("2026-12-21T13:00:00Z"));
        let table = PauseTable::default();
        assert_eq!(table.pause_of(Some("Tablet"), Some("Kids"), now), None);
        table.update(|p| {
            p.set(PauseTarget::Client("tablet"), Some(a));
            p.set(PauseTarget::Group("kids"), Some(b));
        });
        let got = table.pause_of(Some("Tablet"), Some("Kids"), now).unwrap();
        assert_eq!((got.by, got.until), (PausedBy::Group, b));
        assert_eq!(
            table.pause_of(Some("Tablet"), None, now).unwrap().by,
            PausedBy::Client
        );
        assert_eq!(table.pause_of(None, None, now), None);
        table.update(|p| p.set(PauseTarget::Client("Tablet"), Some(b)));
        assert_eq!(
            table
                .pause_of(Some("Tablet"), Some("Kids"), now)
                .unwrap()
                .by,
            PausedBy::Client
        );
        assert_eq!(table.pause_of(Some("Tablet"), Some("Kids"), b), None);
        table.update(|p| p.set(PauseTarget::Global, Some(a)));
        assert_eq!(
            table.pause_of(None, None, now).unwrap().by,
            PausedBy::Global
        );
        table.replace(Pauses::default());
        assert_eq!(table.pause_of(Some("Tablet"), Some("Kids"), now), None);
    }
}
