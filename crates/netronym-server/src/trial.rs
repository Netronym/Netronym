//! Trial ("shadow") lists and over-blocking suspects.
//!
//! A filter list with `mode = "trial"` never blocks: the filter engine tells which trial lists
//! would have blocked a query the real decision let through, and [`TrialTracker`] counts them per
//! list: the queries, the distinct devices, the most frequent names and the last hit.
//!
//! The tracker also watches real blocks by filter lists for names that look over-blocked: a
//! name one device asked for [`RETRY_BURST`] or more times within [`RETRY_WINDOW_MS`], or a name
//! a device got a normal answer for within [`ALLOWED_AFTER_MS`] of a block (someone paused or
//! allowed it). Suspects are always tracked, with or without trial lists.
//!
//! Everything is in memory, per node and since the start. All maps are bounded. Remembered
//! blocks are keyed by the real client address and forgotten after [`ALLOWED_AFTER_MS`]; with
//! `anonymize_client_ip` on, only the devices that are reported (per list, per suspect) are
//! reduced to their network.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/shadow.rs` (Apache-2.0 OR MIT; used here under
//! the MIT license, see NOTICE): the thresholds, the bounded bookkeeping and the detection
//! rules.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use netronym_filter::ListId;

use crate::filterlists::FilterListConfig;

/// Blocks of one name for one device within this window make a retry burst.
pub const RETRY_WINDOW_MS: i64 = 60_000;
/// The number of blocks within the window that make a retry burst.
pub const RETRY_BURST: u32 = 10;
/// An answer this soon after a block means the name was paused or allowed.
pub const ALLOWED_AFTER_MS: i64 = 600_000;
const MAX_RECENT: usize = 8192;
const MAX_SUSPECTS: usize = 512;
const MAX_DEVICES_PER_LIST: usize = 4096;
const MAX_DEVICES_PER_SUSPECT: usize = 64;
const MAX_NAMES_PER_SUSPECT: usize = 8;
const TOP_CAPACITY: usize = 256;
const TOP_REPORTED: usize = 20;

/// One query as seen by the tracker (the caller has applied the ignore rules).
pub struct Observation<'a> {
    pub now_ms: i64,
    /// The canonical client address. It is only used to tell devices apart in memory.
    pub device: IpAddr,
    /// Report the device as its network (the query log anonymizes client addresses).
    pub anonymize: bool,
    /// Lowercase, no trailing dot.
    pub name: &'a str,
    pub group: Option<&'a str>,
    /// The configured client's name.
    pub client: Option<&'a str>,
    /// The trial lists that would have blocked it.
    pub trial: &'a [ListId],
    pub outcome: Outcome,
}

/// What happened to a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Blocked by a filter list.
    Blocked { list: ListId },
    /// Answered normally (from the cache or recursively).
    Answered,
    /// Anything else.
    Other,
}

/// A trial list's counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialListView {
    pub list_id: ListId,
    pub since_ms: i64,
    pub queries: u64,
    pub devices: u64,
    pub devices_capped: bool,
    pub last_ms: Option<i64>,
    /// The most frequent names, most first.
    pub top: Vec<(String, u64)>,
}

/// A device a suspect was seen for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SuspectDevice {
    /// The address as reported: its network when `anonymized`.
    pub address: IpAddr,
    /// Whether `address` was reduced to its network, so it names no single device.
    pub anonymized: bool,
}

/// A name that looks over-blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuspectView {
    pub name: String,
    pub lists: Vec<ListId>,
    pub devices: u64,
    /// More devices than [`MAX_DEVICES_PER_SUSPECT`] were seen; the extra ones are not kept.
    pub devices_capped: bool,
    /// The devices as reported (their network when client addresses are anonymized), in
    /// address order.
    pub device_list: Vec<SuspectDevice>,
    pub groups: Vec<String>,
    pub clients: Vec<String>,
    pub retry_bursts: u64,
    pub allowed_after_block: u64,
    pub last_ms: i64,
}

#[derive(Debug)]
struct ListTrial {
    since_ms: i64,
    queries: u64,
    devices: HashSet<IpAddr>,
    devices_capped: bool,
    top: TopK,
    last_ms: i64,
}

impl ListTrial {
    fn new(since_ms: i64) -> ListTrial {
        ListTrial {
            since_ms,
            queries: 0,
            devices: HashSet::new(),
            devices_capped: false,
            top: TopK::default(),
            last_ms: 0,
        }
    }
}

#[derive(Debug)]
struct RecentBlock {
    /// Matches the entry of `State::order` that stands for this block.
    generation: u64,
    list: ListId,
    first_ms: i64,
    last_ms: i64,
    count: u32,
    burst_noted: bool,
}

#[derive(Debug, Default)]
struct Suspect {
    lists: BTreeSet<ListId>,
    /// Reported address to whether it was anonymized.
    devices: HashMap<IpAddr, bool>,
    devices_capped: bool,
    groups: BTreeSet<String>,
    clients: BTreeSet<String>,
    retry_bursts: u64,
    allowed_after_block: u64,
    last_ms: i64,
}

type Key = (IpAddr, Box<str>);

#[derive(Debug, Default)]
struct State {
    lists: HashMap<ListId, ListTrial>,
    recent: HashMap<Key, RecentBlock>,
    /// Insertion order of `recent`. An entry is live when its generation is the one the map
    /// holds for the key; the others are skipped.
    order: VecDeque<(Key, u64)>,
    next_generation: u64,
    suspects: HashMap<Box<str>, Suspect>,
}

impl State {
    /// Forgets the blocks too old to matter and the stale entries at the front of the order.
    fn expire(&mut self, now_ms: i64) {
        while let Some((k, generation)) = self.order.front() {
            match self.recent.get(k) {
                Some(r) if r.generation == *generation => {
                    if now_ms - r.last_ms <= ALLOWED_AFTER_MS {
                        break;
                    }
                    let k = k.clone();
                    self.recent.remove(&k);
                }
                _ => {}
            }
            self.order.pop_front();
        }
    }

    /// Drops the stale entries of the order when they outnumber the live ones.
    fn compact(&mut self) {
        if self.order.len() > 2 * MAX_RECENT {
            let recent = &self.recent;
            self.order
                .retain(|(k, g)| recent.get(k).is_some_and(|r| r.generation == *g));
        }
    }
}

/// Space-Saving: the most frequent names in bounded memory.
#[derive(Debug, Default)]
struct TopK {
    /// Name to (count, overestimate).
    counts: HashMap<Box<str>, (u64, u64)>,
}

impl TopK {
    fn offer(&mut self, name: &str) {
        if let Some(c) = self.counts.get_mut(name) {
            c.0 += 1;
        } else if self.counts.len() < TOP_CAPACITY {
            self.counts.insert(name.into(), (1, 0));
        } else if let Some((min_name, min)) = self
            .counts
            .iter()
            .min_by(|a, b| a.1.0.cmp(&b.1.0).then_with(|| a.0.cmp(b.0)))
            .map(|(n, c)| (n.clone(), c.0))
        {
            self.counts.remove(&min_name);
            self.counts.insert(name.into(), (min + 1, min));
        }
    }

    fn top(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<(&Box<str>, u64)> = self.counts.iter().map(|(k, c)| (k, c.0)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        v.into_iter()
            .take(n)
            .map(|(k, c)| (k.to_string(), c))
            .collect()
    }
}

/// Trial list counters and over-blocking suspects of this node.
#[derive(Debug)]
pub struct TrialTracker {
    state: Mutex<State>,
    started_ms: i64,
    /// When the last block was seen (`i64::MIN`: none), a lock-free hint for
    /// [`TrialTracker::wants`].
    newest_block_ms: AtomicI64,
}

impl TrialTracker {
    pub fn new(started_ms: i64) -> TrialTracker {
        TrialTracker {
            state: Mutex::new(State::default()),
            started_ms,
            newest_block_ms: AtomicI64::new(i64::MIN),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether a query needs [`TrialTracker::observe`]: a trial hit, a block, or an answer
    /// while a block is young enough to matter. Lock-free, so callers skip building the
    /// observation.
    pub fn wants(&self, trial_hit: bool, outcome: &Outcome) -> bool {
        self.wants_at(netronym_stats::now_ms(), trial_hit, outcome)
    }

    fn wants_at(&self, now_ms: i64, trial_hit: bool, outcome: &Outcome) -> bool {
        trial_hit
            || matches!(outcome, Outcome::Blocked { .. })
            || (*outcome == Outcome::Answered && {
                let newest = self.newest_block_ms.load(Ordering::Relaxed);
                newest != i64::MIN && now_ms.saturating_sub(newest) <= ALLOWED_AFTER_MS
            })
    }

    pub fn observe(&self, o: &Observation<'_>) {
        let mut guard = self.lock();
        let st = &mut *guard;
        let shown = if o.anonymize {
            netronym_stats::anonymize(o.device)
        } else {
            o.device
        };
        for id in o.trial {
            let l = st
                .lists
                .entry(*id)
                .or_insert_with(|| ListTrial::new(self.started_ms));
            l.queries += 1;
            l.last_ms = o.now_ms;
            if l.devices.len() < MAX_DEVICES_PER_LIST {
                l.devices.insert(shown);
            } else if !l.devices.contains(&shown) {
                l.devices_capped = true;
            }
            l.top.offer(o.name);
        }
        match o.outcome {
            Outcome::Blocked { list } => {
                st.expire(o.now_ms);
                let key: Key = (o.device, o.name.into());
                let mut burst = false;
                if let Some(r) = st.recent.get_mut(&key) {
                    if o.now_ms - r.first_ms <= RETRY_WINDOW_MS {
                        r.count += 1;
                        r.last_ms = o.now_ms;
                        r.list = list;
                        if r.count >= RETRY_BURST && !r.burst_noted {
                            r.burst_noted = true;
                            burst = true;
                        }
                    } else {
                        // A new window: the block moves to the back of the order.
                        let generation = st.next_generation;
                        st.next_generation += 1;
                        *r = RecentBlock {
                            generation,
                            list,
                            first_ms: o.now_ms,
                            last_ms: o.now_ms,
                            count: 1,
                            burst_noted: false,
                        };
                        st.order.push_back((key, generation));
                    }
                } else {
                    while st.recent.len() >= MAX_RECENT {
                        let Some((k, generation)) = st.order.pop_front() else {
                            break;
                        };
                        if st
                            .recent
                            .get(&k)
                            .is_some_and(|r| r.generation == generation)
                        {
                            st.recent.remove(&k);
                        }
                    }
                    let generation = st.next_generation;
                    st.next_generation += 1;
                    st.order.push_back((key.clone(), generation));
                    st.recent.insert(
                        key,
                        RecentBlock {
                            generation,
                            list,
                            first_ms: o.now_ms,
                            last_ms: o.now_ms,
                            count: 1,
                            burst_noted: false,
                        },
                    );
                }
                st.compact();
                self.newest_block_ms.fetch_max(o.now_ms, Ordering::Relaxed);
                if burst {
                    record(&mut st.suspects, o, shown, list, |s| s.retry_bursts += 1);
                }
            }
            Outcome::Answered => {
                st.expire(o.now_ms);
                let key: Key = (o.device, o.name.into());
                if let Some(r) = st.recent.remove(&key) {
                    // The common block-then-answer pair leaves nothing behind.
                    if st
                        .order
                        .back()
                        .is_some_and(|(k, g)| *g == r.generation && *k == key)
                    {
                        st.order.pop_back();
                    }
                    if o.now_ms - r.last_ms <= ALLOWED_AFTER_MS {
                        record(&mut st.suspects, o, shown, r.list, |s| {
                            s.allowed_after_block += 1;
                        });
                    }
                }
            }
            Outcome::Other => {}
        }
    }

    /// The counters of each of `trial_ids` (zeros for a list nothing was counted for).
    pub fn lists_view(&self, trial_ids: &[ListId]) -> Vec<TrialListView> {
        let st = self.lock();
        trial_ids
            .iter()
            .map(|&id| match st.lists.get(&id) {
                Some(l) => TrialListView {
                    list_id: id,
                    since_ms: l.since_ms,
                    queries: l.queries,
                    devices: l.devices.len() as u64,
                    devices_capped: l.devices_capped,
                    last_ms: (l.queries > 0).then_some(l.last_ms),
                    top: l.top.top(TOP_REPORTED),
                },
                None => TrialListView {
                    list_id: id,
                    since_ms: self.started_ms,
                    queries: 0,
                    devices: 0,
                    devices_capped: false,
                    last_ms: None,
                    top: Vec::new(),
                },
            })
            .collect()
    }

    /// The suspects, the most telling first.
    pub fn suspects_view(&self, limit: usize) -> Vec<SuspectView> {
        let st = self.lock();
        let mut v: Vec<SuspectView> = st
            .suspects
            .iter()
            .map(|(name, s)| SuspectView {
                name: name.to_string(),
                lists: s.lists.iter().copied().collect(),
                devices: s.devices.len() as u64,
                devices_capped: s.devices_capped,
                device_list: {
                    let mut d: Vec<SuspectDevice> = s
                        .devices
                        .iter()
                        .map(|(&address, &anonymized)| SuspectDevice {
                            address,
                            anonymized,
                        })
                        .collect();
                    d.sort_unstable();
                    d
                },
                groups: s.groups.iter().cloned().collect(),
                clients: s.clients.iter().cloned().collect(),
                retry_bursts: s.retry_bursts,
                allowed_after_block: s.allowed_after_block,
                last_ms: s.last_ms,
            })
            .collect();
        v.sort_by(|a, b| {
            (b.retry_bursts + b.allowed_after_block)
                .cmp(&(a.retry_bursts + a.allowed_after_block))
                .then_with(|| b.last_ms.cmp(&a.last_ms))
                .then_with(|| a.name.cmp(&b.name))
        });
        v.truncate(limit);
        v
    }

    /// Forgets the suspects (the remembered blocks stay).
    pub fn clear_suspects(&self) {
        self.lock().suspects.clear();
    }

    /// Drops the counters of lists that are gone or changed `url`, `kind`, `mode` or `enabled`,
    /// and starts counting for new trial lists.
    pub fn config_changed(&self, old: &[FilterListConfig], new: &[FilterListConfig]) {
        self.config_changed_at(netronym_stats::now_ms(), old, new);
    }

    fn config_changed_at(&self, now_ms: i64, old: &[FilterListConfig], new: &[FilterListConfig]) {
        let mut st = self.lock();
        st.lists.retain(|id, _| {
            let Some(n) = new.iter().find(|l| l.id == *id) else {
                return false;
            };
            // Counters start again when anything that decides what the list counts changed.
            old.iter().find(|l| l.id == *id).is_some_and(|o| {
                o.url == n.url && o.kind == n.kind && o.mode == n.mode && o.enabled == n.enabled
            })
        });
        for l in new {
            if l.enabled
                && l.kind == netronym_filter::ListKind::Block
                && l.mode == netronym_filter::ListMode::Trial
            {
                st.lists
                    .entry(l.id)
                    .or_insert_with(|| ListTrial::new(now_ms));
            }
        }
    }
}

/// Records a sign of over-blocking for `o.name` seen from `device` (as reported) and lets
/// `bump` count it.
fn record(
    suspects: &mut HashMap<Box<str>, Suspect>,
    o: &Observation<'_>,
    device: IpAddr,
    list: ListId,
    bump: impl FnOnce(&mut Suspect),
) {
    if !suspects.contains_key(o.name) && suspects.len() >= MAX_SUSPECTS {
        let oldest = suspects
            .iter()
            .min_by(|a, b| a.1.last_ms.cmp(&b.1.last_ms).then_with(|| a.0.cmp(b.0)))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest {
            suspects.remove(&k);
        }
    }
    let s = suspects.entry(o.name.into()).or_default();
    bump(s);
    s.lists.insert(list);
    s.last_ms = s.last_ms.max(o.now_ms);
    if o.anonymize {
        // Addresses recorded before anonymizing was turned on are not shown any more.
        let before = s.devices.len();
        s.devices.retain(|_, anonymized| *anonymized);
        if s.devices.len() < before {
            s.devices_capped = false;
        }
    }
    if let Some(anonymized) = s.devices.get_mut(&device) {
        *anonymized |= o.anonymize;
    } else if s.devices.len() < MAX_DEVICES_PER_SUSPECT {
        s.devices.insert(device, o.anonymize);
    } else {
        s.devices_capped = true;
    }
    for (set, v) in [(&mut s.groups, o.group), (&mut s.clients, o.client)] {
        if let Some(v) = v
            && (set.len() < MAX_NAMES_PER_SUSPECT || set.contains(v))
        {
            set.insert(v.to_string());
        }
    }
}

#[cfg(test)]
mod tests {
    use netronym_filter::{ListKind, ListMode};

    use super::*;

    fn dev(n: u32) -> IpAddr {
        IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + n))
    }

    fn obs<'a>(now_ms: i64, device: IpAddr, name: &'a str, outcome: Outcome) -> Observation<'a> {
        Observation {
            now_ms,
            device,
            anonymize: false,
            name,
            group: None,
            client: None,
            trial: &[],
            outcome,
        }
    }

    fn trial_obs<'a>(device: IpAddr, name: &'a str, lists: &'a [ListId]) -> Observation<'a> {
        Observation {
            trial: lists,
            ..obs(1000, device, name, Outcome::Other)
        }
    }

    fn blocked(list: ListId) -> Outcome {
        Outcome::Blocked { list }
    }

    #[test]
    fn counts_queries_devices_and_top_names() {
        let t = TrialTracker::new(5);
        for (d, n) in [(1, "a.test"), (1, "a.test"), (2, "a.test"), (2, "b.test")] {
            t.observe(&trial_obs(dev(d), n, &[7]));
        }
        t.observe(&trial_obs(dev(3), "c.test", &[7, 8]));
        let v = t.lists_view(&[7, 8, 9]);
        assert_eq!((v[0].queries, v[0].devices, v[0].since_ms), (5, 3, 5));
        assert_eq!(v[0].last_ms, Some(1000));
        assert_eq!(
            v[0].top,
            [
                ("a.test".to_string(), 3),
                ("b.test".to_string(), 1),
                ("c.test".to_string(), 1)
            ]
        );
        assert_eq!((v[1].queries, v[1].devices), (1, 1));
        assert_eq!(
            (v[2].queries, v[2].since_ms, v[2].last_ms, v[2].top.len()),
            (0, 5, None, 0)
        );
    }

    #[test]
    fn devices_are_capped() {
        let t = TrialTracker::new(0);
        for d in 0..=MAX_DEVICES_PER_LIST as u32 {
            t.observe(&trial_obs(dev(d), "a.test", &[1]));
        }
        let v = &t.lists_view(&[1])[0];
        assert_eq!(v.devices, MAX_DEVICES_PER_LIST as u64);
        assert!(v.devices_capped);
        assert_eq!(v.queries, MAX_DEVICES_PER_LIST as u64 + 1);
        let t = TrialTracker::new(0);
        t.observe(&trial_obs(dev(1), "a.test", &[1]));
        assert!(!t.lists_view(&[1])[0].devices_capped);
    }

    #[test]
    fn space_saving_keeps_heavy_hitters() {
        let t = TrialTracker::new(0);
        for i in 0..300 {
            t.observe(&trial_obs(dev(1), &format!("n{i}.test"), &[1]));
            if i % 6 == 0 {
                t.observe(&trial_obs(dev(1), "heavy.test", &[1]));
            }
        }
        for _ in 0..50 {
            t.observe(&trial_obs(dev(1), "heavy.test", &[1]));
        }
        let top = &t.lists_view(&[1])[0].top;
        assert_eq!(top.len(), TOP_REPORTED);
        assert_eq!(top[0].0, "heavy.test");
        assert!(top[0].1 >= 50);
    }

    fn suspect(t: &TrialTracker, name: &str) -> Option<SuspectView> {
        t.suspects_view(1000).into_iter().find(|s| s.name == name)
    }

    #[test]
    fn retry_bursts() {
        let t = TrialTracker::new(0);
        let d = dev(1);
        let block = |ms: i64| t.observe(&obs(ms, d, "x.test", blocked(1)));
        for i in 0..9 {
            block(i * 59_000 / 8);
        }
        assert!(suspect(&t, "x.test").is_none());
        block(59_000);
        assert_eq!(suspect(&t, "x.test").unwrap().retry_bursts, 1);
        block(59_500);
        assert_eq!(suspect(&t, "x.test").unwrap().retry_bursts, 1);
        // The window starts again 61 s after its first block.
        for _ in 0..10 {
            block(120_000);
        }
        let s = suspect(&t, "x.test").unwrap();
        assert_eq!((s.retry_bursts, s.lists, s.devices), (2, vec![1], 1));
    }

    #[test]
    fn answered_after_a_block() {
        let t = TrialTracker::new(0);
        t.observe(&obs(0, dev(1), "a.test", blocked(1)));
        t.observe(&obs(599_000, dev(1), "a.test", Outcome::Answered));
        let s = suspect(&t, "a.test").unwrap();
        assert_eq!((s.allowed_after_block, s.retry_bursts), (1, 0));

        t.observe(&obs(0, dev(1), "late.test", blocked(1)));
        t.observe(&obs(601_000, dev(1), "late.test", Outcome::Answered));
        assert!(suspect(&t, "late.test").is_none());

        t.observe(&obs(0, dev(1), "other.test", blocked(1)));
        t.observe(&obs(1000, dev(2), "other.test", Outcome::Answered));
        assert!(suspect(&t, "other.test").is_none());
    }

    #[test]
    fn suspects_remember_groups_and_clients_within_limits() {
        let t = TrialTracker::new(0);
        for i in 0..20 {
            let (g, c) = (format!("g{i}"), format!("c{i}"));
            let o = Observation {
                group: Some(&g),
                client: Some(&c),
                ..obs(i64::from(i), dev(i), "x.test", blocked(1))
            };
            t.observe(&o);
            t.observe(&Observation {
                outcome: Outcome::Answered,
                ..o
            });
        }
        let s = suspect(&t, "x.test").unwrap();
        assert_eq!(s.allowed_after_block, 20);
        assert_eq!((s.groups.len(), s.clients.len(), s.devices), (8, 8, 20));
    }

    #[test]
    fn suspect_devices_are_listed_in_order_and_capped() {
        let t = TrialTracker::new(0);
        let answered = |ms: i64, d: IpAddr| {
            t.observe(&obs(ms, d, "x.test", blocked(1)));
            t.observe(&obs(ms + 1, d, "x.test", Outcome::Answered));
        };
        for n in [9, 3, 7] {
            answered(i64::from(n) * 10, dev(n));
        }
        let s = suspect(&t, "x.test").unwrap();
        let addresses =
            |s: &SuspectView| s.device_list.iter().map(|d| d.address).collect::<Vec<_>>();
        assert_eq!(addresses(&s), [dev(3), dev(7), dev(9)]);
        assert!(s.device_list.iter().all(|d| !d.anonymized));
        assert!(!s.devices_capped);

        for n in 100..100 + MAX_DEVICES_PER_SUSPECT as u32 {
            answered(i64::from(n) * 10, dev(n));
        }
        let s = suspect(&t, "x.test").unwrap();
        assert_eq!(s.device_list.len(), MAX_DEVICES_PER_SUSPECT);
        assert!(s.devices_capped);
        assert!(s.device_list.windows(2).all(|w| w[0] < w[1]));

        // Reported as their network, and marked so.
        let u = TrialTracker::new(0);
        for d in [dev(5), dev(6)] {
            u.observe(&Observation {
                anonymize: true,
                ..obs(0, d, "x.test", blocked(1))
            });
            u.observe(&Observation {
                anonymize: true,
                ..obs(1, d, "x.test", Outcome::Answered)
            });
        }
        let s = suspect(&u, "x.test").unwrap();
        assert_eq!(s.devices, 1);
        assert_eq!(
            s.device_list,
            [SuspectDevice {
                address: netronym_stats::anonymize(dev(5)),
                anonymized: true
            }]
        );

        // Turned on later: the addresses seen before go, the network stays.
        let v = TrialTracker::new(0);
        v.observe(&obs(0, dev(5), "x.test", blocked(1)));
        v.observe(&obs(1, dev(5), "x.test", Outcome::Answered));
        v.observe(&Observation {
            anonymize: true,
            ..obs(10, dev(6), "x.test", blocked(1))
        });
        v.observe(&Observation {
            anonymize: true,
            ..obs(11, dev(6), "x.test", Outcome::Answered)
        });
        let s = suspect(&v, "x.test").unwrap();
        assert!(
            s.device_list.iter().all(|d| d.anonymized),
            "{:?}",
            s.device_list
        );
        assert_eq!((s.devices, s.devices_capped), (1, false));
        assert_eq!(addresses(&s), [netronym_stats::anonymize(dev(5))]);
    }

    #[test]
    fn memory_is_bounded() {
        let t = TrialTracker::new(0);
        for i in 0..=MAX_RECENT as u32 {
            t.observe(&obs(0, dev(i), "x.test", blocked(1)));
        }
        {
            let st = t.lock();
            assert_eq!(st.recent.len(), MAX_RECENT);
        }
        // The oldest block was forgotten, the newest remembered.
        t.observe(&obs(1, dev(0), "x.test", Outcome::Answered));
        assert!(suspect(&t, "x.test").is_none());
        t.observe(&obs(1, dev(MAX_RECENT as u32), "x.test", Outcome::Answered));
        assert_eq!(suspect(&t, "x.test").unwrap().allowed_after_block, 1);

        let t = TrialTracker::new(0);
        for i in 0..=MAX_SUSPECTS as i64 {
            let name = format!("n{i}.test");
            t.observe(&obs(i, dev(1), &name, blocked(1)));
            t.observe(&obs(i, dev(1), &name, Outcome::Answered));
        }
        let all = t.suspects_view(10_000);
        assert_eq!(all.len(), MAX_SUSPECTS);
        assert!(all.iter().all(|s| s.name != "n0.test"));
        assert!(all.iter().any(|s| s.name == "n512.test"));
        assert_eq!(t.suspects_view(5).len(), 5);
    }

    #[test]
    fn suspects_are_sorted_and_cleared() {
        let t = TrialTracker::new(0);
        for (name, answers, at) in [("a.test", 1, 10), ("b.test", 2, 5), ("c.test", 1, 20)] {
            for _ in 0..answers {
                t.observe(&obs(at, dev(1), name, blocked(1)));
                t.observe(&obs(at, dev(1), name, Outcome::Answered));
            }
        }
        let names: Vec<_> = t.suspects_view(10).into_iter().map(|s| s.name).collect();
        assert_eq!(names, ["b.test", "c.test", "a.test"]);
        t.clear_suspects();
        assert!(t.suspects_view(10).is_empty());
    }

    fn list(id: u32, url: &str, mode: ListMode) -> FilterListConfig {
        FilterListConfig {
            id,
            name: None,
            url: url.into(),
            kind: ListKind::Block,
            mode,
            enabled: true,
            comment: None,
            stale_after_days: None,
            mirrors: None,
        }
    }

    #[test]
    fn config_changes_reset_counters() {
        let t = TrialTracker::new(0);
        let old = vec![
            list(1, "a.txt", ListMode::Trial),
            list(2, "b.txt", ListMode::Trial),
            list(3, "c.txt", ListMode::Trial),
            list(4, "d.txt", ListMode::Enforce),
        ];
        t.config_changed_at(100, &[], &old);
        for id in [1, 2, 3] {
            t.observe(&trial_obs(dev(1), "a.test", &[id]));
        }
        let mut new = old.clone();
        new[0].url = "other.txt".into();
        new[1].name = Some("renamed".into());
        new[1].comment = Some("note".into());
        new.remove(2);
        new[2].mode = ListMode::Trial;
        t.config_changed_at(200, &old, &new);
        let v = t.lists_view(&[1, 2, 3, 4]);
        assert_eq!((v[0].queries, v[0].since_ms), (0, 200), "url change resets");
        assert_eq!((v[1].queries, v[1].since_ms), (1, 100), "rename keeps");
        assert_eq!(v[2].queries, 0, "deleted");
        assert_eq!(
            (v[3].queries, v[3].since_ms),
            (0, 200),
            "enforce to trial starts a new entry"
        );
        assert_eq!(t.lock().lists.len(), 3);
    }

    #[test]
    fn wants_skips_answers_when_no_block_is_young() {
        let t = TrialTracker::new(0);
        assert!(!t.wants_at(0, false, &Outcome::Answered));
        assert!(!t.wants_at(0, false, &Outcome::Other));
        assert!(t.wants_at(0, true, &Outcome::Other));
        assert!(t.wants_at(0, false, &blocked(1)));
        t.observe(&obs(1000, dev(1), "a.test", blocked(1)));
        assert!(t.wants_at(1000 + ALLOWED_AFTER_MS, false, &Outcome::Answered));
        assert!(!t.wants_at(1001 + ALLOWED_AFTER_MS, false, &Outcome::Answered));
        // An older block does not move the newest one back.
        t.observe(&obs(500, dev(2), "b.test", blocked(1)));
        assert!(t.wants_at(1000 + ALLOWED_AFTER_MS, false, &Outcome::Answered));
    }

    #[test]
    fn old_blocks_are_forgotten() {
        let t = TrialTracker::new(0);
        for i in 0..5 {
            t.observe(&obs(i, dev(i as u32), "a.test", blocked(1)));
        }
        {
            let st = t.lock();
            assert_eq!((st.recent.len(), st.order.len()), (5, 5));
        }
        // A block 10 minutes after the first ones drops them (and keeps the new one).
        t.observe(&obs(ALLOWED_AFTER_MS + 10, dev(9), "b.test", blocked(1)));
        {
            let st = t.lock();
            assert_eq!((st.recent.len(), st.order.len()), (1, 1));
        }
        t.observe(&obs(
            ALLOWED_AFTER_MS + 11,
            dev(0),
            "a.test",
            Outcome::Answered,
        ));
        assert!(suspect(&t, "a.test").is_none());
        t.observe(&obs(
            ALLOWED_AFTER_MS + 12,
            dev(9),
            "b.test",
            Outcome::Answered,
        ));
        assert_eq!(suspect(&t, "b.test").unwrap().allowed_after_block, 1);
    }

    #[test]
    fn order_stays_consistent_and_bounded() {
        let t = TrialTracker::new(0);
        // Cycles that leave stale entries in the middle of the order.
        t.observe(&obs(0, dev(0), "keep.test", blocked(1)));
        for i in 0..3 * MAX_RECENT as u32 {
            t.observe(&obs(1, dev(1), "k.test", blocked(1)));
            t.observe(&obs(1, dev(2), &format!("n{}.test", i % 3), blocked(1)));
            t.observe(&obs(1, dev(1), "k.test", Outcome::Answered));
            t.observe(&obs(
                1,
                dev(2),
                &format!("n{}.test", i % 3),
                Outcome::Answered,
            ));
            let st = t.lock();
            assert!(st.order.len() <= 2 * MAX_RECENT + 2, "{}", st.order.len());
        }
        // Block, answer and block again without the answers being at the back.
        for i in 0..3 * MAX_RECENT as u32 {
            t.observe(&obs(2, dev(5), "w.test", blocked(1)));
            t.observe(&obs(2, dev(6), &format!("m{}.test", i % 2), blocked(1)));
            t.observe(&obs(2, dev(5), "w.test", Outcome::Answered));
            t.observe(&obs(
                2,
                dev(6),
                &format!("m{}.test", i % 2),
                Outcome::Answered,
            ));
        }
        let st = t.lock();
        assert_eq!(st.recent.len(), 1);
        assert!(st.order.len() <= 2 * MAX_RECENT + 2);
        let live = st
            .order
            .iter()
            .filter(|(k, g)| st.recent.get(k).is_some_and(|r| r.generation == *g))
            .count();
        assert_eq!(live, st.recent.len());
    }

    #[test]
    fn a_stale_order_entry_does_not_evict_a_live_block() {
        let t = TrialTracker::new(0);
        let key = |t: &TrialTracker| t.observe(&obs(0, dev(0), "k.test", blocked(1)));
        key(&t);
        t.observe(&obs(0, dev(1), "a.test", blocked(1)));
        t.observe(&obs(0, dev(0), "k.test", Outcome::Answered));
        // The block of k.test again: its old order entry is stale.
        key(&t);
        for i in 2..MAX_RECENT as u32 {
            t.observe(&obs(0, dev(i), "f.test", blocked(1)));
        }
        assert_eq!(t.lock().recent.len(), MAX_RECENT);
        // One more block evicts the oldest live one (a.test), not k.test.
        t.observe(&obs(0, dev(MAX_RECENT as u32), "f.test", blocked(1)));
        let st = t.lock();
        assert_eq!(st.recent.len(), MAX_RECENT);
        assert!(st.recent.contains_key(&(dev(0), "k.test".into())));
        assert!(!st.recent.contains_key(&(dev(1), "a.test".into())));
    }

    #[test]
    fn anonymized_devices_are_still_told_apart() {
        let t = TrialTracker::new(0);
        // 10.0.0.1 and 10.0.0.2 share a /24.
        let (a, b) = (dev(1), dev(2));
        let o = |ms: i64, d: IpAddr, outcome: Outcome| Observation {
            anonymize: true,
            ..obs(ms, d, "x.test", outcome)
        };
        t.observe(&o(0, a, blocked(1)));
        t.observe(&o(1, b, Outcome::Answered));
        assert!(suspect(&t, "x.test").is_none(), "another device answered");
        t.observe(&o(2, a, Outcome::Answered));
        let s = suspect(&t, "x.test").unwrap();
        assert_eq!((s.allowed_after_block, s.devices), (1, 1));

        for i in 0..9 {
            t.observe(&o(10 + i, a, blocked(2)));
            t.observe(&o(10 + i, b, blocked(2)));
        }
        assert_eq!(suspect(&t, "x.test").unwrap().retry_bursts, 0);
        t.observe(&o(30, a, blocked(2)));
        let s = suspect(&t, "x.test").unwrap();
        assert_eq!(s.retry_bursts, 1);

        // Only the reported devices are reduced to their network.
        let lists = [3];
        for d in [a, b] {
            t.observe(&Observation {
                anonymize: true,
                ..trial_obs(d, "t.test", &lists)
            });
        }
        assert_eq!(t.lists_view(&[3])[0].devices, 1);
        let t2 = TrialTracker::new(0);
        for d in [a, b] {
            t2.observe(&trial_obs(d, "t.test", &lists));
        }
        assert_eq!(t2.lists_view(&[3])[0].devices, 2);
    }
}
