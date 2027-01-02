//! Previewing a filtering change against real traffic.
//!
//! A preview takes the logged queries the filter decided (kind `recursive`, `cached`, `blocked`
//! or `rewritten`) over a window and decides each of them again twice with
//! [`Filtering::decide_unpaused`] at the row's time: under the serving configuration and under
//! the candidate one. Only the differences are reported: *newly blocked*, *newly allowed* and
//! *changed answer*. The recorded decision is never compared, so lists refreshed since, CNAME
//! cloaking blocks, app blocks and pauses produce no noise; a change that changes nothing
//! reports zeros.
//!
//! The candidate shares the serving engines and compiles only the lists that changed (see
//! [`netronym_filter::Filtering::preview`]), so a preview costs little memory. Clients are
//! identified again for both sides from the logged address (plus the MAC address and host name
//! the server knows now), falling back to the client name the row was logged with. Pairs of
//! decisions are memoised, tallies are bounded and the replay stops at a row count or time
//! limit, so a preview is safe on a small node. It never touches the query path: it reads the
//! query log on a connection of its own and writes nothing.
//!
//! Out of scope: access lists, rate limiting, local zones, app (record type) blocking, CNAME
//! cloaking checks of answers, trial counting, rebinding, AAAA filtering and DNS64; queries the
//! log never held (clients with `query_log = false`, `[query_log] ignored` names).
//!
//! Adapted from TelltaleDNS `crates/telltale/src/simulate.rs` (Apache-2.0 OR MIT; used here under
//! the MIT license, see NOTICE): the memo of decision pairs, the classes, the bounded tallies and
//! the busy slot.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use netronym_filter::check::{HOSTS_LIST, REWRITES_LIST, SERVICES_LIST};
use netronym_filter::filtering::{GLOBAL_RULES, unalias};
use netronym_filter::{ClientInfo, Filtering, ListId, MatchedRule, Reason, Verdict};
use netronym_proto::{Rcode, Rtype};
use netronym_stats::{ReplayRow, Stats};
use serde::Serialize;

use crate::clients::ClientDirectory;
use crate::filterlists::{FilteringSection, build_preview};

/// Decision pairs remembered (cleared when full: only speed suffers).
const MEMO_ENTRIES: usize = 100_000;
/// Names and clients tallied per class (beyond, only the counts go on).
const MAX_NAMES: usize = 20_000;
const MAX_CLIENTS: usize = 4_096;
/// Clients told apart per name.
const CLIENTS_PER_NAME: usize = 16;
const TOP_NAMES: usize = 20;
const TOP_CLIENTS: usize = 20;
const SAMPLES: usize = 20;
/// Rows between looks at the clock.
const CHECK_EVERY: u64 = 1024;
/// Addresses whose MAC address and name are remembered.
const MAX_EXTRAS: usize = 4_096;
/// Rule texts are cut to this many characters in labels.
const RULE_CHARS: usize = 200;

/// The window and bounds of a preview.
#[derive(Debug, Clone)]
pub struct Limits {
    pub since: Timestamp,
    pub until: Timestamp,
    /// Logged rows read, newest first.
    pub max_rows: u64,
    /// For the replay (fetching and compiling lists are bounded by their own timeouts).
    pub time_budget: Duration,
}

/// Why a preview stopped before the window was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Partial {
    /// `max_rows` rows were read.
    Rows,
    /// The time budget ended.
    Time,
    /// The request went away.
    Cancelled,
}

/// What a change would have done to the queries of a window.
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PreviewReport {
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub since: Timestamp,
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub until: Timestamp,
    /// The change leaves the filtering configuration as it is: nothing was replayed.
    pub no_change: bool,
    /// Logged queries read (resolved, cached, blocked or rewritten ones).
    pub queries: u64,
    /// Distinct questions decided (client, logged client, name, type, schedule states).
    pub decided: u64,
    /// Rows with an address or type that can't be read.
    pub skipped: u64,
    /// Queries decided alike.
    pub unchanged: u64,
    /// Set when the window wasn't read to its start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub partial: Option<Partial>,
    pub elapsed_ms: u64,
    pub newly_blocked: PreviewClass,
    pub newly_allowed: PreviewClass,
    pub changed_answer: PreviewClass,
    /// `anonymized_clients`.
    pub notes: Vec<String>,
}

/// The queries one kind of difference touches.
#[derive(Debug, Clone, Default, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PreviewClass {
    pub queries: u64,
    /// Distinct names (at most 20 000 are counted).
    pub names: u64,
    pub names_capped: bool,
    /// Distinct clients (at most 4 096 are counted).
    pub clients: u64,
    pub clients_capped: bool,
    /// Most queried first.
    pub top_names: Vec<PreviewName>,
    pub top_clients: Vec<PreviewClient>,
    /// The newest queries.
    pub samples: Vec<PreviewSample>,
}

/// A name a change affects.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PreviewName {
    pub name: String,
    pub queries: u64,
    /// Distinct clients (at most 16 are told apart).
    pub clients: u64,
    /// How the first affected query was decided now.
    pub before: String,
    /// And with the change.
    pub after: String,
}

/// A client a change affects.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PreviewClient {
    /// The address as logged.
    pub client: String,
    pub client_name: Option<String>,
    pub queries: u64,
}

/// One affected query.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PreviewSample {
    /// The query log entry.
    pub id: i64,
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub time: Timestamp,
    pub client: String,
    pub client_name: Option<String>,
    /// Whether `client_name` is a configured (persistent) client's name.
    pub persistent: bool,
    /// The ClientID the query arrived with.
    pub dns_client_id: Option<String>,
    pub qname: String,
    pub qtype: String,
    pub before: String,
    pub after: String,
}

impl PreviewReport {
    /// The report of a change that changes nothing.
    pub fn no_change(since: Timestamp, until: Timestamp) -> PreviewReport {
        PreviewReport {
            since,
            until,
            no_change: true,
            ..PreviewReport::default()
        }
    }
}

/// How one side decided a query.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Passed(String),
    Blocked(String),
    Answered { label: String, answer: String },
}

impl Outcome {
    fn label(&self) -> &str {
        match self {
            Outcome::Passed(l) | Outcome::Blocked(l) => l,
            Outcome::Answered { label, .. } => label,
        }
    }

    fn is_blocked(&self) -> bool {
        matches!(self, Outcome::Blocked(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    NewlyBlocked,
    NewlyAllowed,
    ChangedAnswer,
}

/// A difference between two outcomes; blocked by one rule or another, or passed or answered
/// alike, is none.
fn classify(before: &Outcome, after: &Outcome) -> Option<Class> {
    match (before.is_blocked(), after.is_blocked()) {
        (false, true) => Some(Class::NewlyBlocked),
        (true, false) => Some(Class::NewlyAllowed),
        (true, true) => None,
        (false, false) => match (before, after) {
            (Outcome::Passed(_), Outcome::Answered { .. })
            | (Outcome::Answered { .. }, Outcome::Passed(_)) => Some(Class::ChangedAnswer),
            (Outcome::Answered { answer: a, .. }, Outcome::Answered { answer: b, .. })
                if a != b =>
            {
                Some(Class::ChangedAnswer)
            }
            _ => None,
        },
    }
}

fn cut(text: &str) -> String {
    let mut chars = text.chars();
    let head: String = chars.by_ref().take(RULE_CHARS).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

/// Where a rule came from, by the names of `section`.
fn source(side: &Filtering, section: &FilteringSection, list: ListId) -> String {
    let id = unalias(list);
    match id {
        GLOBAL_RULES => "custom rules".to_string(),
        SERVICES_LIST => "blocked services".to_string(),
        HOSTS_LIST => "hosts files".to_string(),
        REWRITES_LIST => "DNS rewrites".to_string(),
        _ => {
            if let Some((what, name)) = side.rules_owner(id) {
                return format!("rules of {what} {name}");
            }
            match section.lists.iter().find(|l| l.id == id) {
                Some(l) => crate::filterlists::list_label(l),
                None => format!("list {id}"),
            }
        }
    }
}

fn rule_label(side: &Filtering, section: &FilteringSection, rules: &[MatchedRule]) -> String {
    match rules.first() {
        Some(r) => format!("{} ({})", cut(&r.text), source(side, section, r.list)),
        None => "no rule".to_string(),
    }
}

fn outcome(v: &Verdict, side: &Filtering, section: &FilteringSection, qtype: Rtype) -> Outcome {
    let mechanism = match v.reason {
        Reason::NotFiltered => return Outcome::Passed("not filtered".into()),
        Reason::AllowList => {
            return Outcome::Passed(format!(
                "allowed by {}",
                rule_label(side, section, &v.rules)
            ));
        }
        Reason::BlockList => {
            return Outcome::Blocked(format!(
                "blocked by {}",
                rule_label(side, section, &v.rules)
            ));
        }
        Reason::BlockedService => {
            return Outcome::Blocked(format!(
                "blocked service {}",
                v.service.as_deref().unwrap_or("?")
            ));
        }
        Reason::Rewritten => "DNS rewrite",
        Reason::RewrittenRule => "$dnsrewrite rule",
        Reason::RewrittenHosts => "hosts file",
        Reason::SafeSearch => "safe search",
    };
    let mut parts: Vec<String> = Vec::new();
    if let Some(c) = &v.cname {
        parts.push(format!("CNAME {c}"));
    }
    if let Some(rw) = &v.rewrite {
        if rw.rcode != Rcode::NOERROR {
            parts.push(rw.rcode.to_string());
        }
        parts.extend(
            rw.records
                .iter()
                .filter(|(t, _)| *t == qtype)
                .map(|(_, d)| d.to_string()),
        );
    }
    parts.extend(v.addresses.iter().map(ToString::to_string));
    parts.extend(v.names.iter().cloned());
    let answer = if parts.is_empty() {
        "no records".to_string()
    } else {
        parts.join(", ")
    };
    Outcome::Answered {
        label: format!("{mechanism}: {answer}"),
        answer,
    }
}

/// A decided pair that differs.
#[derive(Debug)]
struct Change {
    class: Class,
    before: String,
    after: String,
}

type MemoKey = (
    IpAddr,
    Option<String>,
    Option<String>,
    String,
    Rtype,
    bool,
    bool,
);

struct NameTally {
    queries: u64,
    clients: Vec<IpAddr>,
    before: String,
    after: String,
}

struct ClientTally {
    client_name: Option<String>,
    queries: u64,
}

#[derive(Default)]
struct Tally {
    queries: u64,
    names: HashMap<String, NameTally>,
    names_capped: bool,
    clients: HashMap<String, ClientTally>,
    clients_capped: bool,
    samples: Vec<PreviewSample>,
}

impl Tally {
    fn add(
        &mut self,
        row: &ReplayRow,
        ip: IpAddr,
        qname: &str,
        time: Timestamp,
        (client_name, persistent): (Option<&str>, bool),
        change: &Change,
    ) {
        self.queries += 1;
        if let Some(n) = self.names.get_mut(qname) {
            n.queries += 1;
            if n.clients.len() < CLIENTS_PER_NAME && !n.clients.contains(&ip) {
                n.clients.push(ip);
            }
        } else if self.names.len() < MAX_NAMES {
            self.names.insert(
                qname.to_string(),
                NameTally {
                    queries: 1,
                    clients: vec![ip],
                    before: change.before.clone(),
                    after: change.after.clone(),
                },
            );
        } else {
            self.names_capped = true;
        }
        if let Some(c) = self.clients.get_mut(&row.client) {
            c.queries += 1;
        } else if self.clients.len() < MAX_CLIENTS {
            self.clients.insert(
                row.client.clone(),
                ClientTally {
                    client_name: client_name.map(String::from),
                    queries: 1,
                },
            );
        } else {
            self.clients_capped = true;
        }
        if self.samples.len() < SAMPLES {
            self.samples.push(PreviewSample {
                id: row.id,
                time,
                client: row.client.clone(),
                client_name: client_name.map(String::from),
                persistent,
                dns_client_id: row.dns_client_id.clone(),
                qname: qname.to_string(),
                qtype: row.qtype.clone(),
                before: change.before.clone(),
                after: change.after.clone(),
            });
        }
    }

    fn finish(self) -> PreviewClass {
        let mut names: Vec<(String, NameTally)> = self.names.into_iter().collect();
        names.sort_by(|a, b| b.1.queries.cmp(&a.1.queries).then_with(|| a.0.cmp(&b.0)));
        let mut clients: Vec<(String, ClientTally)> = self.clients.into_iter().collect();
        clients.sort_by(|a, b| b.1.queries.cmp(&a.1.queries).then_with(|| a.0.cmp(&b.0)));
        PreviewClass {
            queries: self.queries,
            names: names.len() as u64,
            names_capped: self.names_capped,
            clients: clients.len() as u64,
            clients_capped: self.clients_capped,
            top_names: names
                .into_iter()
                .take(TOP_NAMES)
                .map(|(name, n)| PreviewName {
                    name,
                    queries: n.queries,
                    clients: n.clients.len() as u64,
                    before: n.before,
                    after: n.after,
                })
                .collect(),
            top_clients: clients
                .into_iter()
                .take(TOP_CLIENTS)
                .map(|(client, c)| PreviewClient {
                    client,
                    client_name: c.client_name,
                    queries: c.queries,
                })
                .collect(),
            samples: self.samples,
        }
    }
}

/// The MAC address and host name the server knows for an address.
type Extras<'a> = &'a dyn Fn(IpAddr) -> (Option<Vec<u8>>, Option<String>);

/// Decides logged rows under two configurations and tallies the differences.
pub struct Replayer<'a> {
    base: &'a Filtering,
    base_section: &'a FilteringSection,
    cand: &'a Filtering,
    cand_section: &'a FilteringSection,
    extras: Extras<'a>,
    /// Whether either side identifies clients by MAC address or host name.
    wants_extras: bool,
    /// A client the candidate renames: `(old, new)`.
    rename: Option<(String, String)>,
    memo: HashMap<MemoKey, Option<Arc<Change>>>,
    extras_cache: HashMap<IpAddr, (Option<Vec<u8>>, Option<String>)>,
    queries: u64,
    decided: u64,
    skipped: u64,
    unchanged: u64,
    blocked: Tally,
    allowed: Tally,
    answers: Tally,
}

impl<'a> Replayer<'a> {
    pub fn new(
        base: &'a Filtering,
        base_section: &'a FilteringSection,
        cand: &'a Filtering,
        cand_section: &'a FilteringSection,
        extras: Extras<'a>,
        rename: Option<(String, String)>,
    ) -> Replayer<'a> {
        Replayer {
            base,
            base_section,
            cand,
            cand_section,
            extras,
            wants_extras: base.uses_mac()
                || base.uses_host_names()
                || cand.uses_mac()
                || cand.uses_host_names(),
            rename,
            memo: HashMap::new(),
            extras_cache: HashMap::new(),
            queries: 0,
            decided: 0,
            skipped: 0,
            unchanged: 0,
            blocked: Tally::default(),
            allowed: Tally::default(),
            answers: Tally::default(),
        }
    }

    /// Decides one logged row under both configurations.
    pub fn row(&mut self, r: &ReplayRow) {
        self.queries += 1;
        let (Ok(ip), Ok(rtype), Ok(time)) = (
            r.client.parse::<IpAddr>(),
            r.qtype.to_ascii_uppercase().parse::<Rtype>(),
            Timestamp::from_millisecond(r.time_ms),
        ) else {
            self.skipped += 1;
            return;
        };
        let ip = netronym_proto::net::canonical_ip(ip);
        let qname = r
            .qname
            .strip_suffix('.')
            .unwrap_or(&r.qname)
            .to_ascii_lowercase();
        let (mac, host) = if self.wants_extras {
            if self.extras_cache.len() >= MAX_EXTRAS {
                self.extras_cache.clear();
            }
            let extras = self.extras;
            self.extras_cache
                .entry(ip)
                .or_insert_with(|| extras(ip))
                .clone()
        } else {
            (None, None)
        };
        let info = ClientInfo {
            ip: Some(ip),
            client_id: r.dns_client_id.as_deref(),
            mac: mac.as_deref(),
            name: host.as_deref(),
        };
        // A name learned at run time could equal a persistent client's name without being it.
        let logged = r.client_name.as_deref().filter(|_| r.persistent);
        let cand_logged: Option<String> = match (&self.rename, logged) {
            (Some((old, new)), Some(n)) if n.eq_ignore_ascii_case(old) => Some(new.clone()),
            _ => logged.map(String::from),
        };
        let be = self.base.identify_logged(&info, logged);
        let ce = self.cand.identify_logged(&info, cand_logged.as_deref());
        let key: MemoKey = (
            ip,
            logged.map(String::from),
            r.dns_client_id.clone(),
            qname.clone(),
            rtype,
            self.base.services_paused_at(be, time),
            self.cand.services_paused_at(ce, time),
        );
        let change = match self.memo.get(&key) {
            Some(c) => c.clone(),
            None => {
                self.decided += 1;
                let bv = self.base.decide_unpaused(be, &info, &qname, rtype, time);
                let cv = self.cand.decide_unpaused(ce, &info, &qname, rtype, time);
                let bo = outcome(&bv, self.base, self.base_section, rtype);
                let co = outcome(&cv, self.cand, self.cand_section, rtype);
                let change = classify(&bo, &co).map(|class| {
                    Arc::new(Change {
                        class,
                        before: bo.label().to_string(),
                        after: co.label().to_string(),
                    })
                });
                if self.memo.len() >= MEMO_ENTRIES {
                    self.memo.clear();
                }
                self.memo.insert(key, change.clone());
                change
            }
        };
        let Some(change) = change else {
            self.unchanged += 1;
            return;
        };
        let name = ce.client.clone().or_else(|| r.client_name.clone());
        let tally = match change.class {
            Class::NewlyBlocked => &mut self.blocked,
            Class::NewlyAllowed => &mut self.allowed,
            Class::ChangedAnswer => &mut self.answers,
        };
        let persistent = ce.client.is_some();
        tally.add(r, ip, &qname, time, (name.as_deref(), persistent), &change);
    }

    /// The report; the caller sets the window, `partial`, `elapsed_ms` and `notes`.
    pub fn finish(self) -> PreviewReport {
        PreviewReport {
            queries: self.queries,
            decided: self.decided,
            skipped: self.skipped,
            unchanged: self.unchanged,
            newly_blocked: self.blocked.finish(),
            newly_allowed: self.allowed.finish(),
            changed_answer: self.answers.finish(),
            ..PreviewReport::default()
        }
    }
}

/// Everything a preview needs, moved onto its thread.
pub struct Job {
    /// The serving state.
    pub base: Arc<Filtering>,
    /// The serving section and the candidate.
    pub current: FilteringSection,
    pub candidate: FilteringSection,
    /// The text of the lists the candidate needs compiled.
    pub texts: BTreeMap<u32, String>,
    pub stats: Arc<Stats>,
    pub clients: Arc<ClientDirectory>,
    pub limits: Limits,
    /// A client the change renames: `(old, new)`.
    pub rename: Option<(String, String)>,
    /// The query log holds networks instead of addresses.
    pub anonymized: bool,
}

/// Why a preview failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreviewError {
    /// The candidate doesn't build.
    Build(String),
    /// The query log couldn't be read.
    Replay(String),
}

impl std::fmt::Display for PreviewError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (PreviewError::Build(e) | PreviewError::Replay(e)) = self;
        f.write_str(e)
    }
}

/// The MAC address and host name the server knows for an address, for a replay of the past: it
/// only reads the tables and never queues a lookup (the addresses are historical).
fn replay_extras<'a>(
    clients: &'a ClientDirectory,
    base: &'a Filtering,
    want_mac: bool,
    want_host: bool,
) -> impl Fn(IpAddr) -> (Option<Vec<u8>>, Option<String>) + 'a {
    move |ip| {
        (
            want_mac
                .then(|| clients.known_mac(ip))
                .flatten()
                .map(|m| m.as_slice().to_vec()),
            want_host
                .then(|| clients.known_host_name(ip, Some(base)))
                .flatten(),
        )
    }
}

/// Builds the candidate and replays the window; `cancel` is looked at before the candidate is
/// built and after every row (a compile can't be interrupted).
pub fn run(job: Job, cancel: &AtomicBool) -> Result<PreviewReport, PreviewError> {
    let started = Instant::now();
    let cancelled = || PreviewReport {
        since: job.limits.since,
        until: job.limits.until,
        partial: Some(Partial::Cancelled),
        ..PreviewReport::default()
    };
    if cancel.load(Ordering::Relaxed) {
        return Ok(cancelled());
    }
    let cand = build_preview(&job.base, &job.current, &job.candidate, &job.texts)
        .map_err(PreviewError::Build)?;
    if cancel.load(Ordering::Relaxed) {
        return Ok(cancelled());
    }
    let want_mac = job.base.uses_mac() || cand.uses_mac();
    let want_host = job.base.uses_host_names() || cand.uses_host_names();
    let base = &*job.base;
    let extras = replay_extras(&job.clients, base, want_mac, want_host);
    let mut replayer = Replayer::new(
        base,
        &job.current,
        &cand,
        &job.candidate,
        &extras,
        job.rename.clone(),
    );
    let deadline = Instant::now() + job.limits.time_budget;
    let mut partial = None;
    let mut n = 0u64;
    let read = job
        .stats
        .replay(
            job.limits.since.as_millisecond(),
            job.limits.until.as_millisecond(),
            job.limits.max_rows,
            |row| {
                if cancel.load(Ordering::Relaxed) {
                    partial = Some(Partial::Cancelled);
                    return false;
                }
                replayer.row(&row);
                n += 1;
                if n.is_multiple_of(CHECK_EVERY) && Instant::now() >= deadline {
                    partial = Some(Partial::Time);
                    return false;
                }
                true
            },
        )
        .map_err(PreviewError::Replay)?;
    if partial.is_none() && read >= job.limits.max_rows {
        partial = Some(Partial::Rows);
    }
    let mut report = replayer.finish();
    report.since = job.limits.since;
    report.until = job.limits.until;
    report.partial = partial;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    if job.anonymized {
        report.notes.push("anonymized_clients".into());
    }
    Ok(report)
}

#[cfg(test)]
mod tests;
