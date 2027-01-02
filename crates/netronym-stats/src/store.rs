//! SQLite storage: the query log and the hourly counters.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::counts::ListCount;
use crate::{Counts, Entry, Kind, RuleHits, Settings};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS queries (
    id INTEGER PRIMARY KEY,
    time INTEGER NOT NULL,
    client TEXT NOT NULL,
    client_name TEXT,
    persistent INTEGER NOT NULL DEFAULT 0,
    dns_client_id TEXT,
    grp TEXT,
    protocol TEXT NOT NULL,
    qname TEXT NOT NULL,
    qtype TEXT NOT NULL,
    rcode TEXT NOT NULL,
    kind TEXT NOT NULL,
    reason TEXT,
    rule TEXT,
    list INTEGER,
    service TEXT,
    answer TEXT,
    elapsed_us INTEGER NOT NULL,
    upstream TEXT,
    dnssec INTEGER
);
CREATE INDEX IF NOT EXISTS queries_time ON queries(time);
CREATE INDEX IF NOT EXISTS queries_client ON queries(client, id);
CREATE INDEX IF NOT EXISTS queries_qname ON queries(qname, id);
CREATE TABLE IF NOT EXISTS stats_hours (
    hour INTEGER PRIMARY KEY,
    counts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS list_hours (
    hour INTEGER NOT NULL,
    list INTEGER NOT NULL,
    hits INTEGER NOT NULL,
    sole INTEGER NOT NULL,
    PRIMARY KEY (hour, list)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS stats_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS queries_listed ON queries(time) WHERE list IS NOT NULL;
CREATE TABLE IF NOT EXISTS client_hours (
    hour INTEGER NOT NULL,
    client TEXT NOT NULL,
    queries INTEGER NOT NULL,
    blocked INTEGER NOT NULL,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    last_name TEXT,
    PRIMARY KEY (hour, client)
) WITHOUT ROWID;
";

/// Top-list entries kept per stored hour.
pub(crate) const HOUR_KEEP: usize = 1_000;

fn err(e: rusqlite::Error) -> String {
    e.to_string()
}

/// A read-only connection to an existing database (for the command line, beside a running
/// server).
pub fn open_read_only(path: &Path) -> Result<Connection, String> {
    let c = Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("{}: {e}", path.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(err)?;
    Ok(c)
}

/// Columns that a log created by an older build lacks, each with its `ALTER TABLE` definition.
const ADDED_COLUMNS: [(&str, &str); 2] = [
    ("persistent", "INTEGER NOT NULL DEFAULT 0"),
    ("dns_client_id", "TEXT"),
];

fn add_missing_columns(c: &Connection) -> Result<(), String> {
    let mut st = c.prepare("PRAGMA table_info(queries)").map_err(err)?;
    let have = st
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(err)?;
    for (name, definition) in ADDED_COLUMNS {
        if !have.iter().any(|h| h == name) {
            c.execute_batch(&format!(
                "ALTER TABLE queries ADD COLUMN {name} {definition}"
            ))
            .map_err(err)?;
        }
    }
    Ok(())
}

pub fn open(path: &Path) -> Result<Connection, String> {
    let mut c = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    c.busy_timeout(std::time::Duration::from_secs(5))
        .map_err(err)?;
    c.pragma_update(None, "journal_mode", "WAL").map_err(err)?;
    c.pragma_update(None, "synchronous", "NORMAL")
        .map_err(err)?;
    c.execute_batch(SCHEMA)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    add_missing_columns(&c).map_err(|e| format!("{}: {e}", path.display()))?;
    check_client_hours(&mut c)?;
    Ok(c)
}

/// Starts the rollup build when the rollup is not known to match the log: a log from a build
/// without the rollup, or rows stored by such a build after a downgrade (the log has ids above
/// `client_hours_id`). The rollup is emptied, the mark and `client_hours_id` are stored together
/// in one transaction, and the writer then builds it from the rows below the newest one (see
/// [`backfill_client_hours`]).
fn check_client_hours(c: &mut Connection) -> Result<(), String> {
    let tx = c.transaction().map_err(err)?;
    let newest: Option<i64> = tx
        .query_row("SELECT MAX(id) FROM queries", [], |r| r.get(0))
        .map_err(err)?;
    let built: Option<i64> = tx
        .query_row(
            "SELECT value FROM stats_meta WHERE key = ?1",
            [BUILT_KEY],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    let stale = match (built, newest) {
        (None, _) => true,
        (Some(built), Some(newest)) => newest > built,
        // An empty log (an older build cleared it): whatever the rollup holds is gone too.
        (Some(_), None) => {
            tx.execute("DELETE FROM client_hours", []).map_err(err)?;
            false
        }
    };
    if stale {
        tx.execute("DELETE FROM client_hours", []).map_err(err)?;
        tx.execute("DELETE FROM stats_meta WHERE key = ?1", [BACKFILL_KEY])
            .map_err(err)?;
        if let Some(newest) = newest {
            tx.execute(
                "INSERT OR REPLACE INTO stats_meta (key, value) VALUES (?1, ?2)",
                params![BACKFILL_KEY, newest + 1],
            )
            .map_err(err)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO stats_meta (key, value) VALUES (?1, ?2)",
            params![BUILT_KEY, newest.unwrap_or(0)],
        )
        .map_err(err)?;
    }
    tx.commit().map_err(err)
}

/// The mark of a rollup build in progress, if any.
fn backfill_mark(conn: &Connection) -> Result<Option<i64>, String> {
    conn.query_row(
        "SELECT value FROM stats_meta WHERE key = ?1",
        [BACKFILL_KEY],
        |r| r.get(0),
    )
    .optional()
    .map_err(err)
}

/// The `stats_meta` key that marks a rollup still being built: rows with a lower id are not in
/// it yet.
const BACKFILL_KEY: &str = "client_hours_below";

/// The `stats_meta` key with the newest log id the rollup is consistent with (every insert
/// commit moves it). A log with a larger id was written by a build without the rollup.
const BUILT_KEY: &str = "client_hours_id";

/// Ids read per step of the build.
pub(crate) const BACKFILL_CHUNK: i64 = 20_000;

/// What one client did in one hour (or, merged, over several).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Acc {
    queries: i64,
    blocked: i64,
    first_ms: i64,
    last_ms: i64,
    /// The name of the row with the largest time (ties: the later row).
    last_name: Option<String>,
}

type HourAccs = HashMap<(i64, String), Acc>;

impl Acc {
    fn of(time: i64, blocked: bool, name: Option<&str>) -> Acc {
        Acc {
            queries: 1,
            blocked: i64::from(blocked),
            first_ms: time,
            last_ms: time,
            last_name: name.map(str::to_string),
        }
    }

    /// Adds `o`, which is not older than what is already here (so it wins a tie).
    fn merge(&mut self, o: Acc) {
        self.queries += o.queries;
        self.blocked += o.blocked;
        self.first_ms = self.first_ms.min(o.first_ms);
        if o.last_ms >= self.last_ms {
            self.last_ms = o.last_ms;
            self.last_name = o.last_name;
        }
    }
}

/// Folds one row into `acc`; rows come in id order.
fn fold(acc: &mut HourAccs, client: &str, time: i64, blocked: bool, name: Option<&str>) {
    let row = Acc::of(time, blocked, name);
    match acc.entry((crate::floor(time, crate::HOUR_MS), client.to_string())) {
        std::collections::hash_map::Entry::Occupied(mut o) => o.get_mut().merge(row),
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(row);
        }
    }
}

/// Adds `acc` to the rollup. `newer`: the rows come after those already counted (stored
/// batches); otherwise they come before (the build, newest first), and win no tie.
fn upsert_client_hours(conn: &Connection, acc: &HourAccs, newer: bool) -> Result<(), String> {
    let mut st = conn
        .prepare_cached(if newer {
            UPSERT_NEWER_SQL
        } else {
            UPSERT_OLDER_SQL
        })
        .map_err(err)?;
    for ((hour, client), a) in acc {
        st.execute(params![
            hour,
            client,
            a.queries,
            a.blocked,
            a.first_ms,
            a.last_ms,
            a.last_name
        ])
        .map_err(err)?;
    }
    Ok(())
}

macro_rules! upsert_sql {
    ($newer:literal) => {
        concat!(
            "INSERT INTO client_hours (hour, client, queries, blocked, first_ms, last_ms, last_name)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(hour, client) DO UPDATE SET
               queries = queries + excluded.queries,
               blocked = blocked + excluded.blocked,
               first_ms = MIN(first_ms, excluded.first_ms),
               last_name = CASE WHEN excluded.last_ms ",
            $newer,
            " last_ms THEN excluded.last_name ELSE last_name END,
               last_ms = MAX(last_ms, excluded.last_ms)"
        )
    };
}

const UPSERT_NEWER_SQL: &str = upsert_sql!(">=");
const UPSERT_OLDER_SQL: &str = upsert_sql!(">");

/// Builds the rollup from the rows of a log that had none, in chunks of [`BACKFILL_CHUNK`] ids,
/// newest first (recent hours are complete first); each chunk and the mark that says where the
/// build stands are stored together, so it resumes after a restart. Returns the rows read and the
/// chunks, or `None` when nothing was to build.
/// Whether the build of the per-client hourly totals has chunks left.
pub(crate) fn backfill_pending(conn: &Connection) -> Result<bool, String> {
    Ok(backfill_mark(conn)?.is_some())
}

#[cfg(test)]
pub fn backfill_client_hours(conn: &mut Connection) -> Result<Option<(u64, u64)>, String> {
    backfill_chunks(conn, BACKFILL_CHUNK, u64::MAX)
}

/// [`backfill_client_hours`] with `chunk` ids per step and at most `steps` steps.
pub(crate) fn backfill_chunks(
    conn: &mut Connection,
    chunk: i64,
    steps: u64,
) -> Result<Option<(u64, u64)>, String> {
    let Some(mut hi) = backfill_mark(conn)? else {
        return Ok(None);
    };
    let oldest: i64 = conn
        .query_row("SELECT COALESCE(MIN(id), 0) FROM queries", [], |r| r.get(0))
        .map_err(err)?;
    let (mut rows, mut chunks) = (0u64, 0u64);
    while hi > oldest && chunks < steps {
        let lo = (hi - chunk).max(oldest);
        let tx = conn.transaction().map_err(err)?;
        let mut acc = HourAccs::new();
        {
            let mut st = tx
                .prepare_cached(
                    "SELECT time, client, kind, client_name FROM queries NOT INDEXED
                     WHERE id >= ?1 AND id < ?2 ORDER BY id",
                )
                .map_err(err)?;
            let mut it = st.query(params![lo, hi]).map_err(err)?;
            while let Some(r) = it.next().map_err(err)? {
                let kind: String = r.get(2).map_err(err)?;
                let name: Option<String> = r.get(3).map_err(err)?;
                fold(
                    &mut acc,
                    &r.get::<_, String>(1).map_err(err)?,
                    r.get(0).map_err(err)?,
                    kind == "blocked",
                    name.as_deref(),
                );
                rows += 1;
            }
        }
        upsert_client_hours(&tx, &acc, false)?;
        if lo <= oldest {
            tx.execute("DELETE FROM stats_meta WHERE key = ?1", [BACKFILL_KEY])
                .map_err(err)?;
        } else {
            tx.execute(
                "UPDATE stats_meta SET value = ?2 WHERE key = ?1",
                params![BACKFILL_KEY, lo],
            )
            .map_err(err)?;
        }
        tx.commit().map_err(err)?;
        chunks += 1;
        hi = lo;
    }
    if hi <= oldest {
        conn.execute("DELETE FROM stats_meta WHERE key = ?1", [BACKFILL_KEY])
            .map_err(err)?;
    }
    Ok(Some((rows, chunks)))
}

/// After rows were deleted from the log: drops the hours that no row is left in and rebuilds
/// the oldest one and `hours` (the hours of rows deleted by id, which need not be the oldest when
/// time is not monotonic in id), which may have lost some of their rows. While the rollup is
/// being built (the mark is set), only the rows above the mark are in it, so only those count.
fn trim_client_hours(conn: &Connection, hours: &[i64]) -> Result<(), String> {
    let oldest: Option<i64> = conn
        .query_row("SELECT MIN(time) FROM queries", [], |r| r.get(0))
        .map_err(err)?;
    let Some(oldest) = oldest else {
        conn.execute("DELETE FROM client_hours", []).map_err(err)?;
        return Ok(());
    };
    let h0 = crate::floor(oldest, crate::HOUR_MS);
    conn.execute("DELETE FROM client_hours WHERE hour < ?1", [h0])
        .map_err(err)?;
    let mut rebuild: Vec<i64> = hours.iter().copied().filter(|h| *h >= h0).collect();
    rebuild.push(h0);
    rebuild.sort_unstable();
    rebuild.dedup();
    let from_id = backfill_mark(conn)?.unwrap_or(0);
    for hour in rebuild {
        rebuild_client_hour(conn, hour, from_id)?;
    }
    Ok(())
}

/// Recounts one hour of the rollup from the rows of the log with an id of at least `from_id`.
fn rebuild_client_hour(conn: &Connection, hour: i64, from_id: i64) -> Result<(), String> {
    conn.execute("DELETE FROM client_hours WHERE hour = ?1", [hour])
        .map_err(err)?;
    let mut acc = HourAccs::new();
    {
        let mut st = conn
            .prepare_cached(
                "SELECT time, client, kind, client_name FROM queries INDEXED BY queries_time
                 WHERE time >= ?1 AND time < ?2 AND id >= ?3 ORDER BY time, id",
            )
            .map_err(err)?;
        let mut it = st
            .query(params![hour, hour + crate::HOUR_MS, from_id])
            .map_err(err)?;
        while let Some(r) = it.next().map_err(err)? {
            let kind: String = r.get(2).map_err(err)?;
            let name: Option<String> = r.get(3).map_err(err)?;
            fold(
                &mut acc,
                &r.get::<_, String>(1).map_err(err)?,
                r.get(0).map_err(err)?,
                kind == "blocked",
                name.as_deref(),
            );
        }
    }
    upsert_client_hours(conn, &acc, true)
}

/// The newest id ever stored: the larger of the newest row and the remembered `last_id`.
pub fn newest_id(conn: &Connection) -> Result<i64, String> {
    let rows = conn
        .query_row("SELECT COALESCE(MAX(id), 0) FROM queries", [], |r| {
            r.get::<_, i64>(0)
        })
        .map_err(err)?;
    let meta = conn
        .query_row(
            "SELECT value FROM stats_meta WHERE key = 'last_id'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .map_err(err)?
        .unwrap_or(0);
    Ok(rows.max(meta))
}

/// Stores `batch`; the ids of the new rows, in order. Ids only grow: they continue above the
/// newest id ever stored (kept in `stats_meta`), also after the log was cleared or pruned empty,
/// so a reader that remembers an id never sees a newer row under a lower one.
pub fn insert(conn: &mut Connection, batch: &[Box<Entry>]) -> Result<Vec<i64>, String> {
    if batch.is_empty() {
        return Ok(Vec::new());
    }
    let tx = conn.transaction().map_err(err)?;
    let mut ids = Vec::with_capacity(batch.len());
    let mut hours: HourAccs = HashMap::new();
    let mut next = tx
        .query_row(
            "SELECT MAX(COALESCE((SELECT MAX(id) FROM queries), 0),
                        COALESCE((SELECT value FROM stats_meta WHERE key = 'last_id'), 0)) + 1",
            [],
            |r| r.get::<_, i64>(0),
        )
        .map_err(err)?;
    {
        let mut st = tx
            .prepare_cached(
                "INSERT INTO queries (time, client, client_name, persistent, dns_client_id, grp,
                 protocol, qname, qtype, rcode, kind, reason, rule, list, service, answer,
                 elapsed_us, upstream, dnssec, id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 ?17, ?18, ?19, ?20)",
            )
            .map_err(err)?;
        for e in batch {
            let client = e.client.to_string();
            fold(
                &mut hours,
                &client,
                e.time_ms,
                e.kind == Kind::Blocked,
                e.client_name.as_deref(),
            );
            st.execute(params![
                e.time_ms,
                client,
                e.client_name,
                e.persistent,
                e.dns_client_id,
                e.group,
                e.protocol,
                e.qname,
                e.qtype,
                e.rcode,
                e.kind.as_str(),
                e.reason,
                e.rule,
                e.list,
                e.service,
                e.answer,
                e.elapsed_us,
                e.upstream,
                e.dnssec,
                next,
            ])
            .map_err(err)?;
            ids.push(next);
            next += 1;
        }
    }
    upsert_client_hours(&tx, &hours, true)?;
    if let Some(last) = ids.last() {
        tx.execute(
            "INSERT OR REPLACE INTO stats_meta (key, value) VALUES ('last_id', ?1)",
            [last],
        )
        .map_err(err)?;
        tx.execute(
            "INSERT OR REPLACE INTO stats_meta (key, value) VALUES (?1, ?2)",
            params![BUILT_KEY, last],
        )
        .map_err(err)?;
    }
    tx.commit().map_err(err)?;
    Ok(ids)
}

pub fn save_hour(conn: &Connection, hour: i64, counts: &Counts) -> Result<(), String> {
    let mut c = counts.clone();
    c.compact(HOUR_KEEP);
    let json = serde_json::to_string(&c).map_err(|e| e.to_string())?;
    let tx = conn.unchecked_transaction().map_err(err)?;
    tx.execute(
        "INSERT INTO stats_hours (hour, counts) VALUES (?1, ?2)
         ON CONFLICT(hour) DO UPDATE SET counts = excluded.counts",
        params![hour, json],
    )
    .map_err(err)?;
    tx.execute("DELETE FROM list_hours WHERE hour = ?1", [hour])
        .map_err(err)?;
    {
        let mut st = tx
            .prepare_cached(
                "INSERT INTO list_hours (hour, list, hits, sole) VALUES (?1, ?2, ?3, ?4)",
            )
            .map_err(err)?;
        for (list, c) in &counts.lists {
            st.execute(params![hour, list, c.hits as i64, c.sole as i64])
                .map_err(err)?;
        }
    }
    tx.commit().map_err(err)
}

pub fn load_hour(conn: &Connection, hour: i64) -> Result<Option<(i64, Counts)>, String> {
    let json: Option<String> = conn
        .query_row(
            "SELECT counts FROM stats_hours WHERE hour = ?1",
            [hour],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    let Some(mut counts) = json.and_then(|j| serde_json::from_str::<Counts>(&j).ok()) else {
        return Ok(None);
    };
    let mut st = conn
        .prepare_cached("SELECT list, hits, sole FROM list_hours WHERE hour = ?1")
        .map_err(err)?;
    let rows = st
        .query_map([hour], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                ListCount {
                    hits: r.get::<_, i64>(1)? as u64,
                    sole: r.get::<_, i64>(2)? as u64,
                },
            ))
        })
        .map_err(err)?;
    for r in rows {
        let (list, c) = r.map_err(err)?;
        counts.lists.insert(list, c);
    }
    Ok(Some((hour, counts)))
}

/// The stored hours in `[from, to)`.
pub fn hours(conn: &Connection, from: i64, to: i64) -> Result<Vec<(i64, Counts)>, String> {
    let mut st = conn
        .prepare_cached(
            "SELECT hour, counts FROM stats_hours WHERE hour >= ?1 AND hour < ?2 ORDER BY hour",
        )
        .map_err(err)?;
    let rows = st
        .query_map([from, to], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })
        .map_err(err)?;
    let mut out = Vec::new();
    for r in rows {
        let (h, j) = r.map_err(err)?;
        match serde_json::from_str(&j) {
            Ok(c) => out.push((h, c)),
            Err(e) => tracing::warn!(hour = h, error = %e, "unreadable statistics hour skipped"),
        }
    }
    Ok(out)
}

pub fn clear_log(conn: &Connection) -> Result<(), String> {
    let tx = conn.unchecked_transaction().map_err(err)?;
    tx.execute("DELETE FROM queries", []).map_err(err)?;
    tx.execute("DELETE FROM client_hours", []).map_err(err)?;
    tx.execute("DELETE FROM stats_meta WHERE key = ?1", [BACKFILL_KEY])
        .map_err(err)?;
    tx.commit().map_err(err)?;
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
        .map_err(err)
}

pub fn clear_stats(conn: &Connection) -> Result<(), String> {
    conn.execute("DELETE FROM stats_hours", []).map_err(err)?;
    conn.execute("DELETE FROM list_hours", []).map_err(err)?;
    restart_list_hits(conn)
}

/// Counts list hits from the current hour on (counting restarted, or was off meanwhile).
pub fn restart_list_hits(conn: &Connection) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO stats_meta (key, value) VALUES ('list_hits_since', ?1)",
        [crate::floor(crate::now_ms(), crate::HOUR_MS)],
    )
    .map_err(err)?;
    Ok(())
}

/// Removes the stored hits of `ids`.
pub fn forget_lists(conn: &Connection, ids: &[u32]) -> Result<(), String> {
    let mut st = conn
        .prepare_cached("DELETE FROM list_hours WHERE list = ?1")
        .map_err(err)?;
    for id in ids {
        st.execute([id]).map_err(err)?;
    }
    Ok(())
}

/// Remembers the hour list hits are counted from, unless it is known already.
pub fn init_list_hits_since(conn: &Connection, hour: i64) -> Result<(), String> {
    conn.execute(
        "INSERT OR IGNORE INTO stats_meta (key, value) VALUES ('list_hits_since', ?1)",
        [hour],
    )
    .map_err(err)?;
    Ok(())
}

/// The hits per list from `from_hour` on (the stored hours, except `skip_hour`).
pub fn list_hits(
    conn: &Connection,
    from_hour: i64,
    skip_hour: Option<i64>,
) -> Result<BTreeMap<u32, ListCount>, String> {
    let mut st = conn
        .prepare_cached(
            "SELECT list, SUM(hits), SUM(sole) FROM list_hours
             WHERE hour >= ?1 AND hour != ?2 GROUP BY list",
        )
        .map_err(err)?;
    let rows = st
        .query_map(params![from_hour, skip_hour.unwrap_or(-1)], |r| {
            Ok((
                r.get::<_, u32>(0)?,
                ListCount {
                    hits: r.get::<_, i64>(1)? as u64,
                    sole: r.get::<_, i64>(2)? as u64,
                },
            ))
        })
        .map_err(err)?;
    rows.collect::<Result<BTreeMap<_, _>, _>>().map_err(err)
}

/// The first hour whose list hits are complete: when counting began, or later when older hours
/// have been removed.
pub fn list_hits_since(conn: &Connection) -> Result<Option<i64>, String> {
    let meta: Option<i64> = conn
        .query_row(
            "SELECT value FROM stats_meta WHERE key = 'list_hits_since'",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(err)?;
    let oldest: Option<i64> = conn
        .query_row("SELECT MIN(hour) FROM stats_hours", [], |r| r.get(0))
        .map_err(err)?;
    Ok(match (meta, oldest) {
        (Some(m), Some(o)) => Some(m.max(o)),
        (m, _) => m,
    })
}

/// The rules that decided the most logged queries since `since` (Unix ms), with the first list
/// recorded for each.
pub fn rule_hits(conn: &Connection, since_ms: i64, limit: u32) -> Result<Vec<RuleHits>, String> {
    let mut st = conn
        .prepare_cached(
            "SELECT rule, MIN(list), COUNT(*) FROM queries
             WHERE list IS NOT NULL AND time >= ?1 AND rule IS NOT NULL
             GROUP BY rule ORDER BY COUNT(*) DESC, rule LIMIT ?2",
        )
        .map_err(err)?;
    let rows = st
        .query_map(params![since_ms, limit], |r| {
            Ok(RuleHits {
                rule: r.get(0)?,
                list: r.get(1)?,
                count: r.get::<_, i64>(2)? as u64,
            })
        })
        .map_err(err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(err)
}

/// Removes queries and hours past their retention.
pub fn clean(conn: &Connection, s: &Settings, now: i64) -> Result<(), String> {
    const DAY: i64 = 86_400_000;
    let tx = conn.unchecked_transaction().map_err(err)?;
    let mut removed = 0;
    if s.query_log.retention_days > 0 {
        let cutoff = now - i64::from(s.query_log.retention_days) * DAY;
        removed += tx
            .execute("DELETE FROM queries WHERE time < ?1", [cutoff])
            .map_err(err)?;
    }
    let mut hours = Vec::new();
    if let Some(max) = s.query_log.max_entries {
        let max = i64::try_from(max).unwrap_or(i64::MAX);
        // Time is not always in id order (the clock stepped), so the rows pruned by id can lie
        // in hours above the oldest one.
        let mut st = tx
            .prepare(
                "SELECT DISTINCT time - ((time % 3600000) + 3600000) % 3600000 FROM queries
                 WHERE id <= (SELECT MAX(id) FROM queries) - ?1",
            )
            .map_err(err)?;
        hours = st
            .query_map([max], |r| r.get::<_, i64>(0))
            .map_err(err)?
            .collect::<Result<_, _>>()
            .map_err(err)?;
        drop(st);
        removed += tx
            .execute(
                "DELETE FROM queries WHERE id <= (SELECT MAX(id) FROM queries) - ?1",
                [max],
            )
            .map_err(err)?;
    }
    if removed > 0 {
        trim_client_hours(&tx, &hours)?;
    }
    tx.commit().map_err(err)?;
    let cutoff = now - i64::from(s.statistics.retention_days.max(1)) * DAY;
    conn.execute("DELETE FROM stats_hours WHERE hour < ?1", [cutoff])
        .map_err(err)?;
    conn.execute("DELETE FROM list_hours WHERE hour < ?1", [cutoff])
        .map_err(err)?;
    Ok(())
}

/// A query log search; every filter is optional.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema, utoipa::IntoParams))]
#[cfg_attr(feature = "openapi", into_params(parameter_in = Query))]
#[serde(default)]
pub struct Search {
    /// Entries older than this id (the previous page's `next`).
    pub before: Option<i64>,
    /// Entries newer than this id (for following the log; still newest first).
    pub after: Option<i64>,
    /// At most this many (default 100, at most 1000).
    pub limit: Option<u32>,
    /// From this time (Unix milliseconds).
    pub since: Option<i64>,
    /// Up to this time (Unix milliseconds).
    pub until: Option<i64>,
    /// The client's address or name, exactly, or a pattern with `*` (any characters) and `?`
    /// (one character): `192.0.2.*`, `*laptop*`.
    pub client: Option<String>,
    /// The group's name (any case), or a pattern with `*` and `?`: `kids`, `lab-*`.
    pub group: Option<String>,
    /// Part of the name asked for, or a whole-name pattern with `*` and `?`: `*.google.com`.
    pub name: Option<String>,
    pub qtype: Option<String>,
    pub rcode: Option<String>,
    /// `blocked`, `cached`, ...; `filtered`: blocked or rewritten; `allowed`: an allow rule.
    pub kind: Option<String>,
    /// `udp`, `tcp`, `tls`, `https`, `quic`.
    pub protocol: Option<String>,
    /// Part of the upstream server's name or address, or a pattern with `*` and `?`.
    pub upstream: Option<String>,
    /// `validated`: DNSSEC-validated answers; `unvalidated`: resolved answers without AD.
    pub dnssec: Option<String>,
}

/// One logged query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct LogRow {
    pub id: i64,
    pub time_ms: i64,
    pub client: String,
    pub client_name: Option<String>,
    /// Whether `client_name` is a configured (persistent) client's name; false for a name
    /// learned at run time. Absent in a row from a node that does not know it yet.
    #[serde(default)]
    pub persistent: bool,
    /// The ClientID the query arrived with (DoT/DoH/DoQ), when it carried one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_client_id: Option<String>,
    pub group: Option<String>,
    pub protocol: String,
    pub qname: String,
    pub qtype: String,
    pub rcode: String,
    pub kind: Kind,
    pub reason: Option<String>,
    pub rule: Option<String>,
    pub list: Option<u32>,
    pub service: Option<String>,
    pub answer: Option<String>,
    pub elapsed_us: u32,
    pub upstream: Option<String>,
    pub dnssec: Option<bool>,
    /// For the whole cluster: the node that answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

impl LogRow {
    /// The row as `insert` stores `e` under `id`.
    pub fn from_entry(id: i64, e: &Entry) -> LogRow {
        LogRow {
            id,
            time_ms: e.time_ms,
            client: e.client.to_string(),
            client_name: e.client_name.clone(),
            persistent: e.persistent,
            dns_client_id: e.dns_client_id.clone(),
            group: e.group.clone(),
            protocol: e.protocol.clone(),
            qname: e.qname.clone(),
            qtype: e.qtype.clone(),
            rcode: e.rcode.clone(),
            kind: e.kind,
            reason: e.reason.clone(),
            rule: e.rule.clone(),
            list: e.list,
            service: e.service.clone(),
            answer: e.answer.clone(),
            elapsed_us: e.elapsed_us,
            upstream: e.upstream.clone(),
            dnssec: e.dnssec,
            node: None,
        }
    }
}

/// What the query log knows about one client address.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ClientActivity {
    pub client: String,
    /// The name of its latest query.
    pub client_name: Option<String>,
    pub queries: u64,
    pub blocked: u64,
    /// Unix milliseconds.
    pub first_ms: i64,
    pub last_ms: i64,
}

/// The head of the window, before its first whole hour: the rows of the log.
pub(crate) const ACTIVITY_HEAD_SQL: &str =
    "SELECT client, kind, time, client_name FROM queries INDEXED BY queries_time
     WHERE time >= ?1 AND time < ?2 ORDER BY time, id";

/// The whole hours of the window, from the rollup.
pub(crate) const ACTIVITY_HOURS_SQL: &str =
    "SELECT client, queries, blocked, first_ms, last_ms, last_name FROM client_hours
     WHERE hour >= ?1 ORDER BY hour";

/// Every client address in the log since `since` (Unix ms), most recently seen first (ties:
/// by address), at most `limit`: the whole hours from `client_hours`, the part of the hour
/// `since` falls in from the log.
pub fn client_activity(
    conn: &Connection,
    since: i64,
    limit: u32,
) -> Result<Vec<ClientActivity>, String> {
    let first_hour = crate::floor(since.saturating_add(crate::HOUR_MS - 1), crate::HOUR_MS);
    let mut clients: HashMap<String, Acc> = HashMap::new();
    let mut add = |client: String, a: Acc| match clients.entry(client) {
        std::collections::hash_map::Entry::Occupied(mut o) => o.get_mut().merge(a),
        std::collections::hash_map::Entry::Vacant(v) => {
            v.insert(a);
        }
    };
    if first_hour > since {
        let mut st = conn.prepare_cached(ACTIVITY_HEAD_SQL).map_err(err)?;
        let mut it = st.query(params![since, first_hour]).map_err(err)?;
        while let Some(r) = it.next().map_err(err)? {
            let kind: String = r.get(1).map_err(err)?;
            let name: Option<String> = r.get(3).map_err(err)?;
            add(
                r.get(0).map_err(err)?,
                Acc::of(r.get(2).map_err(err)?, kind == "blocked", name.as_deref()),
            );
        }
    }
    let mut st = conn.prepare_cached(ACTIVITY_HOURS_SQL).map_err(err)?;
    let mut it = st.query(params![first_hour]).map_err(err)?;
    while let Some(r) = it.next().map_err(err)? {
        add(
            r.get(0).map_err(err)?,
            Acc {
                queries: r.get(1).map_err(err)?,
                blocked: r.get(2).map_err(err)?,
                first_ms: r.get(3).map_err(err)?,
                last_ms: r.get(4).map_err(err)?,
                last_name: r.get(5).map_err(err)?,
            },
        );
    }
    let mut out: Vec<ClientActivity> = clients
        .into_iter()
        .map(|(client, a)| ClientActivity {
            client,
            client_name: a.last_name,
            queries: a.queries as u64,
            blocked: a.blocked as u64,
            first_ms: a.first_ms,
            last_ms: a.last_ms,
        })
        .collect();
    out.sort_by(|a, b| {
        b.last_ms
            .cmp(&a.last_ms)
            .then_with(|| a.client.cmp(&b.client))
    });
    out.truncate(limit as usize);
    Ok(out)
}

/// `+id` keeps SQLite from using its min/max shortcut, which walks the table from the oldest row
/// until one matches; this reads the `queries_time` index from `since` on, and only that.
pub(crate) const FIRST_ID_SINCE_SQL: &str = "SELECT MIN(+id) FROM queries WHERE time >= ?1";

/// The lowest row id logged at or after `since` (Unix ms), if any; reads only the part of
/// `queries_time` from `since` on. Every row below it is older than `since`, so a per-client read
/// can start there.
pub fn first_id_since(conn: &Connection, since: i64) -> Result<Option<i64>, String> {
    conn.query_row(FIRST_ID_SINCE_SQL, params![since], |r| r.get(0))
        .map_err(err)
}

pub(crate) const CLIENT_NAMES_SQL: &str = "SELECT qname, COUNT(*) FROM
       (SELECT qname FROM queries WHERE client = ?1 AND id >= ?4 AND time >= ?2
        ORDER BY id DESC LIMIT ?3)
     GROUP BY qname";

/// The names `client` asked for since `since` (Unix ms), counted, from its `max_rows` latest
/// logged queries. `min_id` is [`first_id_since`] for `since`: it bounds the walk down the
/// `(client, id)` index to the window, instead of the device's whole history.
pub fn client_names(
    conn: &Connection,
    client: &str,
    since: i64,
    min_id: i64,
    max_rows: u32,
) -> Result<Vec<(String, u64)>, String> {
    let mut st = conn.prepare_cached(CLIENT_NAMES_SQL).map_err(err)?;
    let rows = st
        .query_map(params![client, since, max_rows, min_id], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64))
        })
        .map_err(err)?;
    rows.collect::<Result<Vec<_>, _>>().map_err(err)
}

/// Answers at least this slow (microseconds) count as slow in the device timeline.
pub(crate) const SLOW_US: i64 = 500_000;

pub(crate) const CLIENT_BINS_SQL: &str = "SELECT qname, (time - ?2) / ?5 AS b, COUNT(*),
        SUM(kind = 'blocked'), SUM(elapsed_us >= ?6), MIN(time)
   FROM (SELECT qname, time, kind, elapsed_us FROM queries
         WHERE client = ?1 AND id >= ?4 AND time >= ?2 ORDER BY id DESC LIMIT ?3)
   GROUP BY qname, b";

/// One (name, bin) of a device's timeline: the queries, the blocked and the slow ones.
pub type ClientBin = (String, i64, u64, u64, u64);

/// What `client` asked since `since` (Unix ms), per name and bin of `bin_ms` from `since`, from
/// its `max_rows` latest logged queries; `min_id` is [`first_id_since`] for `since`. Returns the
/// bins, the rows read, and when the read was cut short by `max_rows`, the time of the oldest
/// row read.
pub fn client_bins(
    conn: &Connection,
    client: &str,
    since: i64,
    min_id: i64,
    max_rows: u32,
    bin_ms: i64,
) -> Result<(Vec<ClientBin>, u64, Option<i64>), String> {
    let mut st = conn.prepare_cached(CLIENT_BINS_SQL).map_err(err)?;
    let rows = st
        .query_map(
            params![client, since, max_rows, min_id, bin_ms, SLOW_US],
            |r| {
                Ok((
                    (
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)? as u64,
                        r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
                        r.get::<_, Option<i64>>(4)?.unwrap_or(0) as u64,
                    ),
                    r.get::<_, i64>(5)?,
                ))
            },
        )
        .map_err(err)?;
    let mut bins = Vec::new();
    let mut read = 0u64;
    let mut oldest = i64::MAX;
    for r in rows {
        let (bin, first) = r.map_err(err)?;
        read += bin.2;
        oldest = oldest.min(first);
        bins.push(bin);
    }
    let cut = (read >= u64::from(max_rows)).then_some(oldest);
    Ok((bins, read, cut))
}

/// The time of the oldest logged query, if any.
pub fn oldest_time(conn: &Connection) -> Result<Option<i64>, String> {
    conn.query_row("SELECT MIN(time) FROM queries", [], |r| r.get(0))
        .map_err(err)
}

/// The logged queries the filter decided, newest first; see [`crate::Stats::replay`].
pub fn replay(
    conn: &Connection,
    since: i64,
    until: i64,
    max: u64,
    mut each: impl FnMut(crate::ReplayRow) -> bool,
) -> Result<u64, String> {
    let mut st = conn
        .prepare(
            "SELECT id, time, client, client_name, qname, qtype, persistent, dns_client_id FROM queries
             WHERE time >= ?1 AND time <= ?2
               AND kind IN ('recursive', 'cached', 'blocked', 'rewritten')
             ORDER BY time DESC, id DESC LIMIT ?3",
        )
        .map_err(err)?;
    let limit = i64::try_from(max).unwrap_or(i64::MAX);
    let mut rows = st.query(params![since, until, limit]).map_err(err)?;
    let mut read = 0;
    while let Some(r) = rows.next().map_err(err)? {
        read += 1;
        let row = crate::ReplayRow {
            id: r.get(0).map_err(err)?,
            time_ms: r.get(1).map_err(err)?,
            client: r.get(2).map_err(err)?,
            client_name: r.get(3).map_err(err)?,
            qname: r.get(4).map_err(err)?,
            qtype: r.get(5).map_err(err)?,
            persistent: r.get(6).map_err(err)?,
            dns_client_id: r.get(7).map_err(err)?,
        };
        if !each(row) {
            break;
        }
    }
    Ok(read)
}

/// A page of results.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Page {
    pub entries: Vec<LogRow>,
    /// The `before` for the next page; none at the end.
    pub next: Option<i64>,
    /// For the whole cluster: the `cursor` for the next page (instead of `next`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A search term with `*` (any characters) or `?` (one character) as a whole-value LIKE
/// pattern; `None` without wildcards.
fn wildcard_like(s: &str) -> Option<String> {
    if !s.contains(['*', '?']) {
        return None;
    }
    Some(
        escape_like(s)
            .chars()
            .map(|c| match c {
                '*' => '%',
                '?' => '_',
                c => c,
            })
            .collect(),
    )
}

/// SQLite's `LIKE ... ESCAPE '\'`: `%` any run, `_` one character, `\` takes the next
/// character literally; ASCII letters compare without case.
pub(crate) fn like(pattern: &str, text: &str) -> bool {
    enum Tok {
        Any,
        One,
        Lit(char),
    }
    let mut toks = Vec::new();
    let mut it = pattern.chars();
    while let Some(c) = it.next() {
        toks.push(match c {
            '%' => Tok::Any,
            '_' => Tok::One,
            '\\' => Tok::Lit(it.next().unwrap_or('\\')),
            c => Tok::Lit(c),
        });
    }
    let text: Vec<char> = text.chars().collect();
    let (mut t, mut p) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match toks.get(p) {
            Some(Tok::Any) => {
                star = Some((p, t));
                p += 1;
                continue;
            }
            Some(Tok::One) => {
                t += 1;
                p += 1;
                continue;
            }
            Some(Tok::Lit(c)) if c.eq_ignore_ascii_case(&text[t]) => {
                t += 1;
                p += 1;
                continue;
            }
            _ => {}
        }
        match star {
            Some((sp, st)) => {
                star = Some((sp, st + 1));
                p = sp + 1;
                t = st + 1;
            }
            None => return false,
        }
    }
    while matches!(toks.get(p), Some(Tok::Any)) {
        p += 1;
    }
    p == toks.len()
}

#[derive(Debug, Clone)]
enum Term {
    Like(String),
    Exact(String),
}

impl Term {
    fn matches(&self, v: &str) -> bool {
        match self {
            Term::Like(p) => like(p, v),
            Term::Exact(e) => v == e,
        }
    }
}

/// A [`Search`]'s filters as a predicate over stored rows; it accepts what `search` returns
/// (leaving out the paging and time bounds).
#[derive(Debug, Clone)]
pub struct LogMatcher {
    client: Option<Term>,
    group: Option<Term>,
    name: Option<String>,
    qtype: Option<String>,
    rcode: Option<String>,
    protocol: Option<String>,
    upstream: Option<String>,
    dnssec: Option<bool>,
    kind: Option<KindFilter>,
}

#[derive(Debug, Clone, Copy)]
enum KindFilter {
    Filtered,
    Allowed,
    Is(Kind),
}

impl Search {
    /// The filters as a matcher; errors as `search` does for an unknown `kind` or `dnssec`.
    pub fn matcher(&self) -> Result<LogMatcher, String> {
        let client = self
            .client
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .map(|c| match wildcard_like(c) {
                Some(p) => Term::Like(p),
                None => Term::Exact(c.to_string()),
            });
        let group = self
            .group
            .as_deref()
            .map(str::trim)
            .filter(|g| !g.is_empty())
            .map(|g| match wildcard_like(g) {
                Some(p) => Term::Like(p),
                None => Term::Exact(g.to_string()),
            });
        let pattern = |v: &str| wildcard_like(v).unwrap_or_else(|| format!("%{}%", escape_like(v)));
        let name = self
            .name
            .as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(|n| pattern(&n.trim_end_matches('.').to_ascii_lowercase()));
        let upstream = self
            .upstream
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(pattern);
        let dnssec = match self.dnssec.as_deref().filter(|d| !d.is_empty()) {
            None => None,
            Some("validated") => Some(true),
            Some("unvalidated") => Some(false),
            Some(d) => return Err(format!("unknown dnssec filter {d:?}")),
        };
        let kind = match self.kind.as_deref().filter(|k| !k.is_empty()) {
            None => None,
            Some("filtered") => Some(KindFilter::Filtered),
            Some("allowed") => Some(KindFilter::Allowed),
            Some(k) => Some(KindFilter::Is(
                Kind::parse(k).ok_or_else(|| format!("unknown kind {k:?}"))?,
            )),
        };
        Ok(LogMatcher {
            client,
            group,
            name,
            qtype: self
                .qtype
                .as_deref()
                .filter(|t| !t.is_empty())
                .map(str::to_ascii_uppercase),
            rcode: self
                .rcode
                .as_deref()
                .filter(|r| !r.is_empty())
                .map(str::to_ascii_uppercase),
            protocol: self
                .protocol
                .as_deref()
                .filter(|p| !p.is_empty())
                .map(str::to_ascii_lowercase),
            upstream,
            dnssec,
            kind,
        })
    }
}

impl LogMatcher {
    /// Whether `search` with the same filters would return `r`.
    pub fn matches(&self, r: &LogRow) -> bool {
        if let Some(t) = &self.client
            && !(t.matches(&r.client)
                || r.client_name.as_deref().is_some_and(|n| t.matches(n))
                || r.dns_client_id.as_deref().is_some_and(|n| t.matches(n)))
        {
            return false;
        }
        if let Some(g) = &self.group {
            let ok = r.group.as_deref().is_some_and(|v| match g {
                Term::Like(p) => like(p, v),
                Term::Exact(e) => v.eq_ignore_ascii_case(e),
            });
            if !ok {
                return false;
            }
        }
        if let Some(p) = &self.name
            && !like(p, &r.qname)
        {
            return false;
        }
        if self.qtype.as_ref().is_some_and(|t| *t != r.qtype)
            || self.rcode.as_ref().is_some_and(|c| *c != r.rcode)
            || self.protocol.as_ref().is_some_and(|p| *p != r.protocol)
        {
            return false;
        }
        if let Some(p) = &self.upstream
            && !r.upstream.as_deref().is_some_and(|u| like(p, u))
        {
            return false;
        }
        if self.dnssec.is_some_and(|d| r.dnssec != Some(d)) {
            return false;
        }
        match self.kind {
            None => true,
            Some(KindFilter::Filtered) => matches!(r.kind, Kind::Blocked | Kind::Rewritten),
            Some(KindFilter::Allowed) => r.reason.as_deref() == Some("allow_list"),
            Some(KindFilter::Is(k)) => r.kind == k,
        }
    }
}

pub fn search(conn: &Connection, q: &Search) -> Result<Page, String> {
    let limit = q.limit.unwrap_or(100).clamp(1, 1000);
    let mut sql = String::from(
        "SELECT id, time, client, client_name, grp, protocol, qname, qtype, rcode, kind, reason,
         rule, list, service, answer, elapsed_us, upstream, dnssec, persistent, dns_client_id
         FROM queries WHERE 1=1",
    );
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    let mut arg = |sql: &mut String, clause: &str, v: rusqlite::types::Value| {
        args.push(v);
        sql.push_str(&clause.replace('?', &format!("?{}", args.len())));
    };
    use rusqlite::types::Value::{Integer, Text};
    if let Some(b) = q.before {
        arg(&mut sql, " AND id < ?", Integer(b));
    }
    if let Some(a) = q.after {
        arg(&mut sql, " AND id > ?", Integer(a));
    }
    if let Some(t) = q.since {
        arg(&mut sql, " AND time >= ?", Integer(t));
    }
    if let Some(t) = q.until {
        arg(&mut sql, " AND time <= ?", Integer(t));
    }
    if let Some(c) = q.client.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        match wildcard_like(c) {
            Some(p) => {
                arg(&mut sql, " AND (client LIKE ? ESCAPE '\\'", Text(p.clone()));
                arg(
                    &mut sql,
                    " OR client_name LIKE ? ESCAPE '\\'",
                    Text(p.clone()),
                );
                arg(&mut sql, " OR dns_client_id LIKE ? ESCAPE '\\')", Text(p));
            }
            None => {
                arg(&mut sql, " AND (client = ?", Text(c.to_string()));
                arg(&mut sql, " OR client_name = ?", Text(c.to_string()));
                arg(&mut sql, " OR dns_client_id = ?)", Text(c.to_string()));
            }
        }
    }
    if let Some(g) = q.group.as_deref().map(str::trim).filter(|g| !g.is_empty()) {
        match wildcard_like(g) {
            Some(p) => arg(&mut sql, " AND grp LIKE ? ESCAPE '\\'", Text(p)),
            None => arg(&mut sql, " AND grp = ? COLLATE NOCASE", Text(g.to_string())),
        }
    }
    if let Some(n) = q.name.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
        let n = n.trim_end_matches('.').to_ascii_lowercase();
        let pattern = wildcard_like(&n).unwrap_or_else(|| format!("%{}%", escape_like(&n)));
        arg(&mut sql, " AND qname LIKE ? ESCAPE '\\'", Text(pattern));
    }
    if let Some(t) = q.qtype.as_deref().filter(|t| !t.is_empty()) {
        arg(&mut sql, " AND qtype = ?", Text(t.to_ascii_uppercase()));
    }
    if let Some(r) = q.rcode.as_deref().filter(|r| !r.is_empty()) {
        arg(&mut sql, " AND rcode = ?", Text(r.to_ascii_uppercase()));
    }
    if let Some(p) = q.protocol.as_deref().filter(|p| !p.is_empty()) {
        arg(&mut sql, " AND protocol = ?", Text(p.to_ascii_lowercase()));
    }
    if let Some(u) = q
        .upstream
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        let pattern = wildcard_like(u).unwrap_or_else(|| format!("%{}%", escape_like(u)));
        arg(&mut sql, " AND upstream LIKE ? ESCAPE '\\'", Text(pattern));
    }
    match q.dnssec.as_deref().filter(|d| !d.is_empty()) {
        None => {}
        Some("validated") => sql.push_str(" AND dnssec = 1"),
        Some("unvalidated") => sql.push_str(" AND dnssec = 0"),
        Some(d) => return Err(format!("unknown dnssec filter {d:?}")),
    }
    match q.kind.as_deref().filter(|k| !k.is_empty()) {
        None => {}
        Some("filtered") => sql.push_str(" AND kind IN ('blocked', 'rewritten')"),
        Some("allowed") => sql.push_str(" AND reason = 'allow_list'"),
        Some(k) => {
            let k = Kind::parse(k).ok_or_else(|| format!("unknown kind {k:?}"))?;
            arg(&mut sql, " AND kind = ?", Text(k.as_str().into()));
        }
    }
    args.push(Integer(i64::from(limit) + 1));
    sql.push_str(&format!(" ORDER BY id DESC LIMIT ?{}", args.len()));
    let mut st = conn.prepare(&sql).map_err(err)?;
    let rows = st
        .query_map(params_from_iter(args.iter()), |r| {
            let kind: String = r.get(9)?;
            Ok(LogRow {
                id: r.get(0)?,
                time_ms: r.get(1)?,
                client: r.get(2)?,
                client_name: r.get(3)?,
                group: r.get(4)?,
                protocol: r.get(5)?,
                qname: r.get(6)?,
                qtype: r.get(7)?,
                rcode: r.get(8)?,
                kind: Kind::parse(&kind).unwrap_or(Kind::Recursive),
                reason: r.get(10)?,
                rule: r.get(11)?,
                list: r.get(12)?,
                service: r.get(13)?,
                answer: r.get(14)?,
                elapsed_us: r.get(15)?,
                upstream: r.get(16)?,
                dnssec: r.get(17)?,
                persistent: r.get(18)?,
                dns_client_id: r.get(19)?,
                node: None,
            })
        })
        .map_err(err)?;
    let mut entries = rows.collect::<Result<Vec<_>, _>>().map_err(err)?;
    let next = if entries.len() > limit as usize {
        entries.truncate(limit as usize);
        entries.last().map(|e| e.id)
    } else {
        None
    };
    Ok(Page {
        entries,
        next,
        ..Page::default()
    })
}
