//! Statistics and the query log.
//!
//! The DNS pipeline hands every answered (or dropped) query to [`Stats::record`], which only
//! queues it; one writer thread stores queries in SQLite (`<data_dir>/querylog.db`, WAL) in
//! batches and keeps the counters:
//!
//! - per minute for the last hour, in memory;
//! - per hour, kept for `[statistics] retention_days` and written to the same database every
//!   minute, so a restart loses at most a minute.
//!
//! Each counter set has the totals by outcome and the top clients, domains, blocked domains,
//! record types and protocols. Queries a client's policy keeps out of the log or the statistics
//! are left out of that one only.
//!
//! ```toml
//! [query_log]
//! enabled = true
//! retention_days = 30        # 0: keep until max_entries
//! max_entries = 1000000      # optional
//! ignored = ["example.lan"]  # names (with their subdomains) left out of log and statistics
//! anonymize_client_ip = false  # log and count clients by network (/24, /48)
//!
//! [statistics]
//! enabled = true
//! retention_days = 90
//! ```

mod counts;
pub mod merge;
mod store;
pub mod visuals;

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{
    Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel,
};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub use counts::{Counts, FLOW_SEP, ListCount, Top, UpstreamTop, parse_flow};
pub use store::{ClientActivity, ClientBin, LogMatcher, LogRow, Page, Search};
pub use visuals::{FlowCount, FlowReport, HeatScope, Heatmap, TimelineRows};

/// The queries each filter list decided over a window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListHits {
    pub lists: BTreeMap<u32, ListCount>,
    /// When counting began (Unix ms); none when statistics are off.
    pub counted_since_ms: Option<i64>,
}

/// A rule and the logged queries it decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleHits {
    pub rule: String,
    /// The first list recorded for the rule.
    pub list: u32,
    pub count: u64,
}

/// One logged query, as a preview replays it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayRow {
    pub id: i64,
    pub time_ms: i64,
    pub client: String,
    pub client_name: Option<String>,
    /// Whether `client_name` is a configured (persistent) client's name.
    pub persistent: bool,
    pub dns_client_id: Option<String>,
    pub qname: String,
    pub qtype: String,
}

/// How a query was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = QueryKind))]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// From a zone hosted here (or an app answering for one).
    Authoritative,
    /// Resolved (recursion or forwarders).
    Recursive,
    /// From the cache.
    Cached,
    /// Blocked by filtering.
    Blocked,
    /// Answered by a rewrite, hosts file or safe search.
    Rewritten,
    /// Refused (recursion not allowed, an app, `[access]` is `Dropped`).
    Refused,
    /// Dropped without an answer (`[access]`, an app).
    Dropped,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Authoritative => "authoritative",
            Kind::Recursive => "recursive",
            Kind::Cached => "cached",
            Kind::Blocked => "blocked",
            Kind::Rewritten => "rewritten",
            Kind::Refused => "refused",
            Kind::Dropped => "dropped",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "authoritative" => Kind::Authoritative,
            "recursive" => Kind::Recursive,
            "cached" => Kind::Cached,
            "blocked" => Kind::Blocked,
            "rewritten" => Kind::Rewritten,
            "refused" => Kind::Refused,
            "dropped" => Kind::Dropped,
            _ => return None,
        })
    }
}

/// One query as recorded.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// Unix milliseconds.
    pub time_ms: i64,
    pub client: IpAddr,
    /// The client's name: the persistent client's, else the name learned at run time (DHCP,
    /// hosts, router, PTR, mDNS).
    pub client_name: Option<String>,
    /// Whether `client_name` is a configured (persistent) client's name; false for a name
    /// learned at run time.
    pub persistent: bool,
    /// The ClientID the query arrived with (`<id>.server_name`, `/dns-query/<id>`), as sent.
    pub dns_client_id: Option<String>,
    pub group: Option<String>,
    /// The ids of the persistent client and of the group (counted, not stored in the log).
    pub client_id: Option<Arc<str>>,
    pub group_id: Option<Arc<str>>,
    /// `udp`, `tcp`, `tls`, `https`, `quic`.
    pub protocol: String,
    /// Lower case, without the trailing dot (`.` for the root).
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub kind: Kind,
    /// The filtering decision (`block_list`, `allow_list`, `rewritten`, ...), when filtered.
    pub reason: Option<String>,
    pub rule: Option<String>,
    pub list: Option<u32>,
    /// The deciding rule's other lists that the client uses (the same rule in several lists);
    /// `list` is the first.
    pub also_lists: Vec<u32>,
    pub service: Option<String>,
    /// The answer records, shortened.
    pub answer: Option<String>,
    pub elapsed_us: u32,
    /// The server that answered a recursive query (a forwarder, or the last authoritative
    /// server asked).
    pub upstream: Option<String>,
    /// Whether a recursive answer was DNSSEC-validated (AD); none when not resolved here.
    pub dnssec: Option<bool>,
    /// Whether the client's policy lets the query into the log and into the statistics.
    pub log: bool,
    pub count: bool,
}

/// The client address with its host part zeroed: IPv4 to /24, IPv6 to /48.
pub fn anonymize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::from([a, b, c, 0])
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], 0, 0, 0, 0, 0])
        }
    }
}

/// `[query_log]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct QueryLogConfig {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: Option<u64>,
    pub ignored: Vec<String>,
    /// Log clients by network only: the last octet of IPv4 addresses and the last 80 bits of
    /// IPv6 addresses become zero (AdGuard Home `anonymize_client_ip`).
    pub anonymize_client_ip: bool,
}

impl Default for QueryLogConfig {
    fn default() -> QueryLogConfig {
        QueryLogConfig {
            enabled: true,
            retention_days: 30,
            max_entries: None,
            ignored: Vec::new(),
            anonymize_client_ip: false,
        }
    }
}

/// `[statistics]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StatisticsConfig {
    pub enabled: bool,
    pub retention_days: u32,
}

impl Default for StatisticsConfig {
    fn default() -> StatisticsConfig {
        StatisticsConfig {
            enabled: true,
            retention_days: 90,
        }
    }
}

/// Both sections.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Settings {
    pub query_log: QueryLogConfig,
    pub statistics: StatisticsConfig,
}

impl QueryLogConfig {
    /// Whether `qname` (lower case, no trailing dot) is in `ignored`.
    pub fn ignored(&self, qname: &str) -> bool {
        self.ignored.iter().any(|d| {
            let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
            qname == d
                || (qname.len() > d.len()
                    && qname.ends_with(&d)
                    && qname.as_bytes()[qname.len() - d.len() - 1] == b'.')
        })
    }
}

impl Settings {
    /// Whether `qname` (lower case, no trailing dot) is in `[query_log] ignored`.
    pub fn ignored(&self, qname: &str) -> bool {
        self.query_log.ignored(qname)
    }
}

/// The time span of a summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Span {
    /// The last 60 minutes, per minute.
    Hour,
    /// The last 24 hours, per hour.
    Day,
    /// The last 7 days, per hour.
    Week,
    /// The last 30 days, per day.
    Month,
    /// The last 365 days (as far as kept), per day.
    Year,
}

/// One point of a summary's series.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Point {
    /// Start of the interval, Unix milliseconds.
    pub time_ms: i64,
    pub total: u64,
    pub blocked: u64,
    pub cached: u64,
    pub authoritative: u64,
    pub recursive: u64,
    pub rewritten: u64,
    pub dropped: u64,
    pub refused: u64,
    pub server_failure: u64,
    pub nx_domain: u64,
}

/// Counters over a span, with a series and the top lists.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Summary {
    pub totals: Point,
    /// Average time to answer, milliseconds.
    pub average_ms: f64,
    /// Distinct clients (as far as the top lists know them).
    pub clients: u64,
    pub series: Vec<Point>,
    pub top_clients: Vec<Top>,
    pub top_domains: Vec<Top>,
    pub top_blocked: Vec<Top>,
    pub query_types: Vec<Top>,
    pub protocols: Vec<Top>,
    pub top_blocked_clients: Vec<Top>,
    /// Upstream servers by recursive answers (cache hits not included).
    pub top_upstreams: Vec<UpstreamTop>,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

const QUEUE: usize = 65_536;
const BATCH: usize = 1_000;
const FLUSH_EVERY: Duration = Duration::from_millis(500);
const COALESCE: Duration = Duration::from_millis(5);
const SAVE_HOUR_EVERY: Duration = Duration::from_secs(60);
/// The pause before the first retry of a failed build of the rollup, and the longest one.
const BACKFILL_RETRY_FIRST: Duration = Duration::from_secs(5);
/// Chunks of the per-client totals built per pass of the writer (20k ids each, a few ms).
const BACKFILL_STEPS: u64 = 4;
/// Under constant load, the longest wait between two passes of that build.
const BACKFILL_EVERY: Duration = Duration::from_millis(50);
const BACKFILL_RETRY_LAST: Duration = Duration::from_secs(600);

const CLEAN_EVERY: Duration = Duration::from_secs(3600);
/// Top list entries shown by default, and at most.
pub const TOP_SHOWN: usize = 10;
pub const TOP_MAX: usize = 100;

enum Msg {
    Entry(Box<Entry>),
    Settings(Settings),
    ClearLog(SyncSender<()>),
    ClearStats(SyncSender<()>),
    ForgetLists(Vec<u32>),
    Flush(SyncSender<()>),
    Stop,
}

/// The in-memory counters.
#[derive(Default)]
struct Live {
    /// Minute start (Unix ms) → counts, the last 60 minutes.
    minutes: Vec<(i64, Counts)>,
    /// The hour in progress.
    hour: Option<(i64, Counts)>,
}

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 3_600_000;
const DAY_MS: i64 = 86_400_000;

fn floor(t: i64, unit: i64) -> i64 {
    t - t.rem_euclid(unit)
}

/// The interval size, first interval and number of intervals of a custom range: per hour up to
/// 7 days, else per day, at most a year.
fn range_between(since: i64, until: i64) -> Result<(i64, i64, i64), String> {
    if until < since {
        return Err("until is before since".into());
    }
    let unit = if until - since <= 7 * DAY_MS {
        HOUR_MS
    } else {
        DAY_MS
    };
    let start = floor(since, unit);
    let points = (floor(until, unit) - start) / unit + 1;
    if points > 366 * 24 {
        return Err("the range is longer than a year".into());
    }
    Ok((unit, start, points))
}

/// The interval, first interval start, number of intervals and source (hours, else minutes) of
/// `span`, up to now.
pub(crate) fn span_range(span: Span) -> (i64, i64, i64, bool) {
    let (unit, points, source_hours) = match span {
        Span::Hour => (MINUTE_MS, 60, false),
        Span::Day => (HOUR_MS, 24, true),
        Span::Week => (HOUR_MS, 24 * 7, true),
        Span::Month => (DAY_MS, 30, true),
        Span::Year => (DAY_MS, 365, true),
    };
    let end = floor(now_ms(), unit);
    (unit, end - (points - 1) * unit, points, source_hours)
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

impl Live {
    fn add(&mut self, e: &Entry) {
        let minute = floor(e.time_ms, MINUTE_MS);
        match self.minutes.last_mut() {
            Some((m, c)) if *m == minute => c.add(e),
            _ => {
                let mut c = Counts::default();
                c.add(e);
                self.minutes.push((minute, c));
                let cutoff = minute - 59 * MINUTE_MS;
                self.minutes.retain(|(m, _)| *m >= cutoff);
            }
        }
        let hour = floor(e.time_ms, HOUR_MS);
        match &mut self.hour {
            Some((h, c)) if *h == hour => c.add(e),
            _ => {
                let mut c = Counts::default();
                c.add(e);
                self.hour = Some((hour, c));
            }
        }
    }
}

/// Receives the rows the writer stored, as stored (ids, anonymized), in id order.
pub trait LiveSink: Send + Sync {
    /// Whether anyone listens (rows are only built then).
    fn wanted(&self) -> bool;
    fn publish(&self, rows: Vec<LogRow>);
    /// The query log was cleared: what a listener showed is gone (new ids continue above the old).
    fn cleared(&self);
}

/// The statistics and query log service.
pub struct Stats {
    tx: SyncSender<Msg>,
    live: Arc<Mutex<Live>>,
    sink: Arc<OnceLock<Arc<dyn LiveSink>>>,
    readers: Mutex<Vec<rusqlite::Connection>>,
    settings: Mutex<Settings>,
    dropped: std::sync::atomic::AtomicU64,
    path: PathBuf,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
}

/// Idle read connections kept for reuse.
const READERS_KEPT: usize = 4;

/// A read connection checked out of the pool; it goes back when dropped.
pub(crate) struct Reader<'a> {
    stats: &'a Stats,
    conn: Option<rusqlite::Connection>,
}

impl std::ops::Deref for Reader<'_> {
    type Target = rusqlite::Connection;
    #[allow(clippy::expect_used)] // the connection is only taken in `drop`
    fn deref(&self) -> &rusqlite::Connection {
        self.conn.as_ref().expect("connection is held until drop")
    }
}

impl Drop for Reader<'_> {
    fn drop(&mut self) {
        if let Some(c) = self.conn.take() {
            let mut idle = self.stats.readers.lock().unwrap_or_else(|e| e.into_inner());
            if idle.len() < READERS_KEPT {
                idle.push(c);
            }
        }
    }
}

impl std::fmt::Debug for Stats {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stats").field("path", &self.path).finish()
    }
}

/// The query log of a server, read beside it (`netronymd querylog`).
pub struct LogReader(rusqlite::Connection);

impl LogReader {
    /// Opens `<dir>/querylog.db` read-only.
    pub fn open(dir: &Path) -> Result<LogReader, String> {
        store::open_read_only(&dir.join("querylog.db")).map(LogReader)
    }

    /// Searches the query log, newest first.
    pub fn search(&self, q: &Search) -> Result<Page, String> {
        store::search(&self.0, q)
    }
}

/// A consistent copy of `<dir>/querylog.db` (taken beside a running server) as one file at
/// `out`; without `queries`, only the statistics are kept. `Ok(false)` when there is no
/// database.
pub fn snapshot(dir: &Path, out: &Path, queries: bool) -> Result<bool, String> {
    let path = dir.join("querylog.db");
    if !path.exists() {
        return Ok(false);
    }
    let c = store::open_read_only(&path)?;
    let target = out
        .to_str()
        .ok_or_else(|| format!("{}: not a UTF-8 path", out.display()))?;
    c.execute("VACUUM INTO ?1", [target])
        .map_err(|e| format!("copying the query log: {e}"))?;
    if !queries {
        let copy = rusqlite::Connection::open(out).map_err(|e| e.to_string())?;
        copy.execute_batch(
            "DELETE FROM queries; DELETE FROM client_hours;
             DELETE FROM stats_meta WHERE key = 'client_hours_below'; VACUUM;",
        )
        .map_err(|e| format!("trimming the copy: {e}"))?;
    }
    Ok(true)
}

/// Raises the id floor of the query log copy at `staged` to the newest id `current` ever
/// stored, so that restoring an older log never lowers the next id: a reader that remembers
/// an id would otherwise miss the new rows. Without a `current` database there is nothing to do.
pub fn carry_id_floor(current: &Path, staged: &Path) -> Result<(), String> {
    if !current.exists() {
        return Ok(());
    }
    let newest = store::newest_id(&store::open_read_only(current)?)?;
    let copy = rusqlite::Connection::open(staged).map_err(|e| e.to_string())?;
    copy.execute_batch(
        "CREATE TABLE IF NOT EXISTS stats_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL)",
    )
    .map_err(|e| e.to_string())?;
    let kept = store::newest_id(&copy)?;
    if newest > kept {
        copy.execute(
            "INSERT OR REPLACE INTO stats_meta (key, value) VALUES ('last_id', ?1)",
            [newest],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

impl Stats {
    /// Opens (or creates) `<dir>/querylog.db` and starts the writer.
    pub fn open(dir: &Path, settings: Settings) -> Result<Arc<Stats>, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("querylog.db");
        let writer = store::open(&path)?;
        let reader = store::open_read_only(&path)?;
        store::init_list_hits_since(&writer, floor(now_ms(), HOUR_MS))?;
        let live = Arc::new(Mutex::new(Live::default()));
        if let Some((h, c)) = store::load_hour(&writer, floor(now_ms(), HOUR_MS))? {
            live.lock().unwrap_or_else(|e| e.into_inner()).hour = Some((h, c));
        }
        let (tx, rx) = sync_channel(QUEUE);
        let sink: Arc<OnceLock<Arc<dyn LiveSink>>> = Arc::default();
        let thread = {
            let live = live.clone();
            let sink = sink.clone();
            let settings = settings.clone();
            std::thread::Builder::new()
                .name("netronym-stats".into())
                .spawn(move || writer_loop(writer, rx, live, sink, settings))
                .map_err(|e| e.to_string())?
        };
        Ok(Arc::new(Stats {
            tx,
            live,
            sink,
            readers: Mutex::new(vec![reader]),
            settings: Mutex::new(settings),
            dropped: Default::default(),
            path,
            thread: Mutex::new(Some(thread)),
        }))
    }

    /// Hands the stored rows to `s` from now on; the first call wins.
    pub fn set_live_sink(&self, s: Arc<dyn LiveSink>) {
        let _ = self.sink.set(s);
    }

    /// The database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A read connection: an idle one, else a new one. Readers never wait for each other (WAL),
    /// so a long read holds up no other.
    pub(crate) fn reader(&self) -> Result<Reader<'_>, String> {
        let idle = self.readers.lock().unwrap_or_else(|e| e.into_inner()).pop();
        let conn = match idle {
            Some(c) => c,
            None => store::open_read_only(&self.path)?,
        };
        Ok(Reader {
            stats: self,
            conn: Some(conn),
        })
    }

    /// Queues a query; never blocks (a full queue drops it and counts the loss).
    pub fn record(&self, e: Entry) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(Msg::Entry(Box::new(e))) {
            let n = self
                .dropped
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if n.is_power_of_two() {
                tracing::warn!(lost = n + 1, "statistics queue full; queries not recorded");
            }
        }
    }

    /// Queries not recorded because the writer could not keep up.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether queries need recording at all.
    pub fn wanted(&self) -> bool {
        let s = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        s.query_log.enabled || s.statistics.enabled
    }

    pub fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// For observers outside the log (trial lists, over-blocking): `None` when `qname` is on the
    /// ignored list, else whether client addresses are anonymized. Reads the settings without
    /// cloning them.
    pub fn trial_privacy(&self, qname: &str) -> Option<bool> {
        let s = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        (!s.ignored(qname)).then_some(s.query_log.anonymize_client_ip)
    }

    /// Applies new settings; returns whether they changed.
    pub fn reconfigure(&self, s: Settings) -> bool {
        let mut cur = self.settings.lock().unwrap_or_else(|e| e.into_inner());
        if *cur == s {
            return false;
        }
        *cur = s.clone();
        let _ = self.tx.send(Msg::Settings(s));
        true
    }

    fn roundtrip(&self, make: impl FnOnce(SyncSender<()>) -> Msg) {
        let (done, wait) = sync_channel(1);
        if self.tx.send(make(done)).is_ok() {
            let _ = wait.recv_timeout(Duration::from_secs(30));
        }
    }

    /// Waits until everything queued so far is stored.
    pub fn flush(&self) {
        self.roundtrip(Msg::Flush);
    }

    /// Deletes the query log.
    pub fn clear_log(&self) {
        self.roundtrip(Msg::ClearLog);
    }

    /// Deletes the statistics.
    pub fn clear_stats(&self) {
        self.roundtrip(Msg::ClearStats);
    }

    /// Drops the hits counted for filter lists that no longer exist, so a list given one of
    /// their ids later starts from zero. Applied in order with the entries queued.
    pub fn forget_lists(&self, ids: Vec<u32>) {
        if !ids.is_empty() {
            let _ = self.tx.send(Msg::ForgetLists(ids));
        }
    }

    /// Stores what is queued and stops the writer.
    pub fn shutdown(&self) {
        let _ = self.tx.send(Msg::Stop);
        if let Some(t) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = t.join();
        }
    }

    /// Every client in the query log since `since` (Unix ms), most recently seen first; from
    /// the hourly totals kept beside the log, so it reads at most an hour of the log itself;
    /// blocking.
    pub fn client_activity(&self, since: i64, limit: u32) -> Result<Vec<ClientActivity>, String> {
        self.flush();
        let conn = self.reader()?;
        store::client_activity(&conn, since, limit.clamp(1, 10_000))
    }

    /// The names each of `clients` asked for since `since` (Unix ms), counted, from its
    /// `max_rows` latest logged queries; blocking, for `spawn_blocking`.
    pub fn client_names(
        &self,
        clients: &[String],
        since: i64,
        max_rows: u32,
    ) -> Result<HashMap<String, Vec<(String, u64)>>, String> {
        self.flush();
        let conn = self.reader()?;
        let Some(min_id) = store::first_id_since(&conn, since)? else {
            return Ok(clients.iter().map(|c| (c.clone(), Vec::new())).collect());
        };
        clients
            .iter()
            .map(|c| {
                Ok((
                    c.clone(),
                    store::client_names(&conn, c, since, min_id, max_rows)?,
                ))
            })
            .collect()
    }

    /// The queries each filter list decided since `since` (Unix ms, from the start of its hour);
    /// blocking, for `spawn_blocking`.
    pub fn list_hits(&self, since_ms: i64) -> Result<ListHits, String> {
        let from = floor(since_ms, HOUR_MS);
        let live = self
            .live
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .hour
            .clone();
        let conn = self.reader()?;
        let mut lists = store::list_hits(&conn, from, live.as_ref().map(|(h, _)| *h))?;
        if let Some((h, c)) = live
            && h >= from
        {
            for (id, n) in &c.lists {
                let m = lists.entry(*id).or_default();
                m.hits += n.hits;
                m.sole += n.sole;
            }
        }
        let counted_since_ms = if self.settings().statistics.enabled {
            store::list_hits_since(&conn)?
        } else {
            None
        };
        Ok(ListHits {
            lists,
            counted_since_ms,
        })
    }

    /// The rules that decided the most logged queries since `since` (Unix ms); blocking.
    pub fn rule_hits(&self, since_ms: i64, limit: u32) -> Result<Vec<RuleHits>, String> {
        let conn = self.reader()?;
        store::rule_hits(&conn, since_ms, limit)
    }

    /// The logged queries the filter decided (kind recursive, cached, blocked or rewritten) from
    /// `since` to `until` (Unix ms), newest first, at most `max`; `each` returns false to stop. Returns the rows read.
    pub fn replay(
        &self,
        since: i64,
        until: i64,
        max: u64,
        each: impl FnMut(ReplayRow) -> bool,
    ) -> Result<u64, String> {
        self.flush();
        let conn = self.reader()?;
        store::replay(&conn, since, until, max, each)
    }

    /// Every entry matching `q` (ignoring `before` and `limit`), newest first, at most `max`.
    pub fn export(&self, q: &Search, max: usize) -> Result<Vec<LogRow>, String> {
        let mut q = Search {
            before: None,
            limit: Some(1000),
            ..q.clone()
        };
        let mut out = Vec::new();
        loop {
            let page = self.search(&q)?;
            out.extend(page.entries);
            match page.next {
                Some(n) if out.len() < max => q.before = Some(n),
                _ => break,
            }
        }
        out.truncate(max);
        Ok(out)
    }

    /// Searches the query log, newest first.
    pub fn search(&self, q: &Search) -> Result<Page, String> {
        let conn = self.reader()?;
        store::search(&conn, q)
    }

    /// The counters over `span`, up to now.
    pub fn summary(&self, span: Span) -> Result<Summary, String> {
        self.summary_with(span, TOP_SHOWN)
    }

    /// A summary with `top` entries in each top list (at most [`TOP_MAX`]).
    pub fn summary_with(&self, span: Span, top: usize) -> Result<Summary, String> {
        let (unit, start, points, source_hours) = span_range(span);
        self.summary_over(unit, start, points, source_hours, top)
    }

    /// A summary of the hours from `since` to `until` (Unix milliseconds, rounded out to whole
    /// hours), per hour up to 7 days, else per day.
    pub fn summary_between(&self, since: i64, until: i64, top: usize) -> Result<Summary, String> {
        let (unit, start, points) = range_between(since, until)?;
        self.summary_over(unit, start, points, true, top)
    }

    /// The counters of the hours from `since` to `until` (as for [`Stats::summary_between`]),
    /// summed, with the range they cover (start and end of the whole intervals, Unix
    /// milliseconds).
    pub fn counts_between(&self, since: i64, until: i64) -> Result<(Counts, i64, i64), String> {
        let (unit, start, points) = range_between(since, until)?;
        let mut total = Counts::default();
        for (_, c) in self.buckets(unit, start, points, true)? {
            total.merge(&c);
        }
        Ok((total, start, start + points * unit))
    }

    /// [`Stats::span_counts`] with the range it covers (as for [`Stats::counts_between`]).
    pub fn span_counts_in(&self, span: Span) -> Result<(Counts, i64, i64), String> {
        let (unit, start, points, _) = span_range(span);
        Ok((self.span_counts(span)?, start, start + points * unit))
    }

    /// The counter sets of the intervals from `start` (`points` of `unit`): the stored hours and
    /// the hour in progress, or the minutes held in memory.
    fn buckets(
        &self,
        unit: i64,
        start: i64,
        points: i64,
        source_hours: bool,
    ) -> Result<Vec<(i64, Counts)>, String> {
        let end = start + (points - 1) * unit;
        let (minutes, hour) = {
            let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
            (live.minutes.clone(), live.hour.clone())
        };
        let mut buckets: Vec<(i64, Counts)> = Vec::new();
        if source_hours {
            let mut rows = {
                let conn = self.reader()?;
                store::hours(&conn, floor(start, HOUR_MS), end + unit)?
            };
            if let Some((h, c)) = hour
                && h >= floor(start, HOUR_MS)
                && h <= end + unit
            {
                rows.retain(|(t, _)| *t != h);
                rows.push((h, c));
            }
            buckets = rows;
        } else {
            buckets.extend(minutes.into_iter().filter(|(m, _)| *m >= start));
        }
        Ok(buckets)
    }

    fn summary_over(
        &self,
        unit: i64,
        start: i64,
        points: i64,
        source_hours: bool,
        top: usize,
    ) -> Result<Summary, String> {
        let top = top.clamp(1, TOP_MAX);
        let buckets = self.buckets(unit, start, points, source_hours)?;
        let mut total = Counts::default();
        let mut series: Vec<Point> = (0..points)
            .map(|i| Point {
                time_ms: start + i * unit,
                ..Point::default()
            })
            .collect();
        for (t, c) in &buckets {
            let i = (floor(*t, unit) - start) / unit;
            if let Some(p) = usize::try_from(i).ok().and_then(|i| series.get_mut(i)) {
                c.add_to_point(p);
            }
            total.merge(c);
        }
        let mut totals = Point::default();
        total.add_to_point(&mut totals);
        Ok(Summary {
            average_ms: if total.answered() == 0 {
                0.0
            } else {
                total.elapsed_us as f64 / total.answered() as f64 / 1000.0
            },
            clients: total.clients.len() as u64,
            totals,
            series,
            top_clients: counts::top(&total.clients, top),
            top_domains: counts::top(&total.domains, top),
            top_blocked: counts::top(&total.blocked_domains, top),
            query_types: counts::top(&total.qtypes, top),
            protocols: counts::top(&total.protocols, top),
            top_blocked_clients: counts::top(&total.blocked_clients, top),
            top_upstreams: counts::top_upstreams(&total, top),
            unreachable_nodes: Vec::new(),
        })
    }
}

impl Drop for Stats {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn writer_loop(
    mut conn: rusqlite::Connection,
    rx: Receiver<Msg>,
    live: Arc<Mutex<Live>>,
    sink: Arc<OnceLock<Arc<dyn LiveSink>>>,
    mut settings: Settings,
) {
    let mut batch: Vec<Box<Entry>> = Vec::new();
    let mut last_save = Instant::now();
    let mut last_flush = Instant::now();
    let mut last_clean = Instant::now() - CLEAN_EVERY + Duration::from_secs(10);
    let save_hour = |conn: &rusqlite::Connection, live: &Mutex<Live>| {
        let hour = live.lock().unwrap_or_else(|e| e.into_inner()).hour.clone();
        if let Some((h, c)) = hour
            && let Err(e) = store::save_hour(conn, h, &c)
        {
            tracing::warn!(error = %e, "statistics not saved");
        }
    };
    // The build of the per-client hourly totals; when it fails part way, the remaining chunks
    // are tried again after a growing pause (the mark in the log says where it stands).
    let mut backfill = Some((Instant::now(), BACKFILL_RETRY_FIRST));
    let mut last_pass: Option<Instant> = None;
    let mut coalesce = false;
    loop {
        // After a busy spell, pause before waiting again: entries queue up meanwhile, and a
        // sender only wakes this thread (a futex call) while it waits. Waking it for every
        // query cost about a tenth of the query path's CPU under load.
        let msg = match rx.try_recv() {
            Ok(m) => Ok(m),
            Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
            Err(TryRecvError::Empty) => {
                if std::mem::take(&mut coalesce) {
                    std::thread::sleep(COALESCE);
                }
                // While the per-client totals are being built, only look for waiting entries.
                let wait = match backfill {
                    Some((at, _)) if Instant::now() >= at => Duration::ZERO,
                    _ => FLUSH_EVERY,
                };
                rx.recv_timeout(wait)
            }
        };
        if matches!(msg, Ok(Msg::Entry(_))) {
            coalesce = true;
        }
        let idle = matches!(msg, Err(RecvTimeoutError::Timeout));
        let mut stop = false;
        let mut ack = None;
        match msg {
            Ok(Msg::Entry(mut e)) => {
                if settings.query_log.anonymize_client_ip {
                    e.client = anonymize(e.client);
                }
                if !settings.ignored(&e.qname) {
                    if settings.statistics.enabled && e.count {
                        let mut l = live.lock().unwrap_or_else(|e| e.into_inner());
                        let rolled = l
                            .hour
                            .as_ref()
                            .is_some_and(|(h, _)| *h != floor(e.time_ms, HOUR_MS));
                        if rolled {
                            let old = l.hour.clone();
                            drop(l);
                            if let Some((h, c)) = old
                                && let Err(err) = store::save_hour(&conn, h, &c)
                            {
                                tracing::warn!(error = %err, "statistics not saved");
                            }
                            l = live.lock().unwrap_or_else(|e| e.into_inner());
                        }
                        l.add(&e);
                    }
                    if settings.query_log.enabled && e.log {
                        batch.push(e);
                    }
                }
            }
            Ok(Msg::Settings(s)) => {
                // Nothing was counted while statistics were off.
                if s.statistics.enabled
                    && !settings.statistics.enabled
                    && let Err(e) = store::restart_list_hits(&conn)
                {
                    tracing::warn!(error = %e, "list hits start not stored");
                }
                settings = s;
            }
            Ok(Msg::ClearLog(done)) => {
                batch.clear();
                match store::clear_log(&conn) {
                    Ok(()) => {
                        if let Some(s) = sink.get() {
                            s.cleared();
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "query log not cleared"),
                }
                ack = Some(done);
            }
            Ok(Msg::ClearStats(done)) => {
                *live.lock().unwrap_or_else(|e| e.into_inner()) = Live::default();
                if let Err(e) = store::clear_stats(&conn) {
                    tracing::warn!(error = %e, "statistics not cleared");
                }
                ack = Some(done);
            }
            Ok(Msg::ForgetLists(ids)) => {
                {
                    let mut l = live.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some((_, c)) = &mut l.hour {
                        c.lists.retain(|id, _| !ids.contains(id));
                    }
                }
                if let Err(e) = store::forget_lists(&conn, &ids) {
                    tracing::warn!(error = %e, "list hits not removed");
                }
            }
            Ok(Msg::Flush(done)) => ack = Some(done),
            Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => stop = true,
            Err(RecvTimeoutError::Timeout) => {}
        }
        if !batch.is_empty()
            && (stop
                || ack.is_some()
                || batch.len() >= BATCH
                || last_flush.elapsed() >= FLUSH_EVERY)
        {
            match store::insert(&mut conn, &batch) {
                Ok(ids) => {
                    if let Some(s) = sink.get()
                        && s.wanted()
                    {
                        s.publish(
                            ids.iter()
                                .zip(&batch)
                                .map(|(id, e)| LogRow::from_entry(*id, e))
                                .collect(),
                        );
                    }
                }
                Err(e) => {
                    tracing::warn!(error = %e, lost = batch.len(), "query log entries not stored");
                }
            }
            batch.clear();
            last_flush = Instant::now();
        }
        if stop || ack.is_some() || last_save.elapsed() >= SAVE_HOUR_EVERY {
            save_hour(&conn, &live);
            last_save = Instant::now();
        }
        // A pass of the build when the queue is empty, or at least every BACKFILL_EVERY under
        // constant load: entries keep flowing at full speed between passes.
        if let Some((at, pause)) = backfill
            && Instant::now() >= at
            && (idle || last_pass.is_none_or(|t| t.elapsed() >= BACKFILL_EVERY))
        {
            // A few chunks per pass, so entries, flushes and clears are served in between.
            backfill =
                match store::backfill_chunks(&mut conn, store::BACKFILL_CHUNK, BACKFILL_STEPS) {
                    Ok(Some(_)) if store::backfill_pending(&conn).unwrap_or(false) => {
                        Some((Instant::now(), BACKFILL_RETRY_FIRST))
                    }
                    Ok(Some(_)) => {
                        tracing::info!("per-client hourly totals built from the query log");
                        None
                    }
                    Ok(None) => None,
                    Err(e) => {
                        tracing::warn!(error = %e, retry_in_seconds = pause.as_secs(),
                        "per-client hourly totals not built");
                        Some((Instant::now() + pause, (pause * 2).min(BACKFILL_RETRY_LAST)))
                    }
                };
            // Counted from the end of the pass: the queue always gets BACKFILL_EVERY to drain.
            last_pass = Some(Instant::now());
        }
        if last_clean.elapsed() >= CLEAN_EVERY {
            if let Err(e) = store::clean(&conn, &settings, now_ms()) {
                tracing::warn!(error = %e, "old query log entries not removed");
            }
            last_clean = Instant::now();
        }
        if let Some(done) = ack {
            let _ = done.send(());
        }
        if stop {
            break;
        }
    }
}

/// Totals per key, used for the top lists.
pub type Tally = HashMap<String, u64>;

#[cfg(test)]
mod tests;
