//! The SQLite file behind the change history.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value};

use super::{Actor, AuditConfig, Change, Entry, Page, Query, Via};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS entries (
  id INTEGER PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,
  time INTEGER NOT NULL,
  actor_kind TEXT NOT NULL, actor TEXT NOT NULL, token TEXT, address TEXT, via TEXT NOT NULL,
  origin_node TEXT,
  action TEXT NOT NULL, target TEXT NOT NULL,
  changes TEXT NOT NULL,
  details TEXT NOT NULL
);
DROP INDEX IF EXISTS entries_time;
CREATE INDEX IF NOT EXISTS entries_time_id ON entries(time, id);
CREATE INDEX IF NOT EXISTS entries_action ON entries(action, id);
CREATE INDEX IF NOT EXISTS entries_actor ON entries(actor, id);
CREATE TABLE IF NOT EXISTS snapshots (name TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS entries_append_only BEFORE UPDATE ON entries
  BEGIN SELECT RAISE(ABORT, 'audit entries cannot be changed'); END;
";

/// What a search looks at; the (large) `changes` and `details` are read for the matches only.
const COLUMNS: &str =
    "id, uid, time, actor_kind, actor, token, address, via, origin_node, action, target";
const BATCH: usize = 500;
const SCAN_LIMIT: usize = 20_000;
const PRUNE_EVERY: Duration = Duration::from_secs(3600);

fn err(e: rusqlite::Error) -> String {
    e.to_string()
}

pub struct Db {
    conn: Connection,
    path: PathBuf,
    last_prune: Instant,
}

fn connect(path: &Path) -> Result<Connection, String> {
    let c = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The command line may write beside a running server.
    c.busy_timeout(Duration::from_secs(5)).map_err(err)?;
    c.pragma_update(None, "journal_mode", "WAL").map_err(err)?;
    c.pragma_update(None, "synchronous", "NORMAL")
        .map_err(err)?;
    c.execute_batch(SCHEMA)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(c)
}

pub fn open(path: &Path) -> Result<Db, String> {
    Ok(Db {
        conn: connect(path)?,
        path: path.to_path_buf(),
        last_prune: Instant::now(),
    })
}

/// A consistent copy of `<data_dir>/audit.db`; false when there is none.
pub fn backup_copy_file(data_dir: &Path, to: &Path) -> Result<bool, String> {
    let path = data_dir.join(super::FILE);
    if !path.exists() {
        return Ok(false);
    }
    let c = Connection::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    c.busy_timeout(Duration::from_secs(5)).map_err(err)?;
    copy_to(&c, to)?;
    Ok(true)
}

fn copy_to(c: &Connection, to: &Path) -> Result<(), String> {
    let _ = std::fs::remove_file(to);
    let target = to.to_str().ok_or("the backup path is not text")?;
    c.execute("VACUUM INTO ?1", [target]).map_err(err)?;
    Ok(())
}

/// Adds the entries of the history file `from` that `target` doesn't have (by `uid`) to
/// `target`, which is created when missing. Snapshots are not merged. Returns how many were
/// added.
pub fn merge_into(target: &Path, from: &Path) -> Result<usize, String> {
    let c = connect(target)?;
    let from = from.to_str().ok_or("the history path is not text")?;
    c.execute("ATTACH DATABASE ?1 AS src", [from])
        .map_err(err)?;
    let has: i64 = c
        .query_row(
            "SELECT count(*) FROM src.sqlite_master WHERE type = 'table' AND name = 'entries'",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("not a change history: {e}"))?;
    if has == 0 {
        return Err("not a change history".into());
    }
    let n = c
        .execute(
            "INSERT OR IGNORE INTO entries (uid, time, actor_kind, actor, token, address, via,
             origin_node, action, target, changes, details)
             SELECT uid, time, actor_kind, actor, token, address, via, origin_node, action,
             target, changes, details FROM src.entries ORDER BY time, id",
            [],
        )
        .map_err(err)?;
    Ok(n)
}

fn text<T: serde::Serialize>(v: &T) -> String {
    match serde_json::to_value(v) {
        Ok(Value::String(s)) => s,
        _ => String::new(),
    }
}

fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, String> {
    serde_json::from_value(Value::String(s.to_string())).map_err(|e| e.to_string())
}

impl Db {
    pub fn append(&mut self, e: &Entry, config: &AuditConfig) -> Result<i64, String> {
        let changes = serde_json::to_string(&e.changes).map_err(|e| e.to_string())?;
        let details = serde_json::to_string(&e.details).map_err(|e| e.to_string())?;
        self.conn
            .execute(
                "INSERT INTO entries (uid, time, actor_kind, actor, token, address, via,
                 origin_node, action, target, changes, details)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    e.uid,
                    e.time_ms,
                    text(&e.actor.kind),
                    e.actor.name,
                    e.actor.token,
                    e.actor.address.map(|a| a.to_string()),
                    text(&e.actor.via),
                    e.actor.origin_node,
                    e.action,
                    e.target,
                    changes,
                    details,
                ],
            )
            .map_err(err)?;
        let id = self.conn.last_insert_rowid();
        if id % 256 == 0 || self.last_prune.elapsed() > PRUNE_EVERY {
            self.prune(config, e.time_ms);
        }
        Ok(id)
    }

    /// Deletes what retention says is too old or too many.
    pub fn prune(&mut self, config: &AuditConfig, now_ms: i64) {
        self.last_prune = Instant::now();
        let result = (|| {
            if config.retention_days > 0 {
                let cutoff = now_ms - i64::from(config.retention_days) * 86_400_000;
                self.conn
                    .execute("DELETE FROM entries WHERE time < ?1", [cutoff])?;
            }
            // The oldest by time go first: entries merged or restored later have newer ids.
            self.conn.execute(
                "DELETE FROM entries WHERE (time, id) <= (SELECT time, id FROM entries
                 ORDER BY time DESC, id DESC LIMIT 1 OFFSET ?1)",
                [i64::try_from(config.max_entries).unwrap_or(i64::MAX)],
            )?;
            Ok::<_, rusqlite::Error>(())
        })();
        if let Err(e) = result {
            tracing::warn!(error = %e, "the change history could not be pruned");
        }
    }

    pub fn snapshot(&self, name: &str) -> Option<Value> {
        let s: String = self
            .conn
            .query_row("SELECT value FROM snapshots WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .ok()?;
        serde_json::from_str(&s).ok()
    }

    pub fn set_snapshot(&self, name: &str, v: &Value) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT INTO snapshots (name, value) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                params![name, v.to_string()],
            )
            .map_err(err)?;
        Ok(())
    }

    pub fn backup_copy(&self, to: &Path) -> Result<bool, String> {
        if !self.path.exists() {
            return Ok(false);
        }
        copy_to(&self.conn, to)?;
        Ok(true)
    }
}

/// A read-only connection for searches, so they never hold up the writer (WAL lets both work
/// at once).
pub struct Reader {
    conn: Connection,
}

/// Opens a reader on a history the writer has already created.
pub fn open_reader(path: &Path) -> Result<Reader, String> {
    let conn = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    conn.busy_timeout(Duration::from_secs(5)).map_err(err)?;
    Ok(Reader { conn })
}

/// An entry as stored, without its `changes` and `details`.
struct Head {
    id: i64,
    uid: String,
    time: i64,
    kind: String,
    actor: String,
    token: Option<String>,
    address: Option<String>,
    via: String,
    origin_node: Option<String>,
    action: String,
    target: String,
}

fn head(r: &rusqlite::Row<'_>) -> rusqlite::Result<Head> {
    Ok(Head {
        id: r.get(0)?,
        uid: r.get(1)?,
        time: r.get(2)?,
        kind: r.get(3)?,
        actor: r.get(4)?,
        token: r.get(5)?,
        address: r.get(6)?,
        via: r.get(7)?,
        origin_node: r.get(8)?,
        action: r.get(9)?,
        target: r.get(10)?,
    })
}

impl Head {
    fn matches(&self, m: &Matcher) -> bool {
        m.matches(
            &self.actor,
            self.token.as_deref(),
            &self.target,
            &self.action,
        )
    }

    /// The whole entry; an error names what could not be read.
    fn load(self, conn: &Connection) -> Result<Entry, String> {
        let (changes, details): (String, String) = conn
            .prepare_cached("SELECT changes, details FROM entries WHERE id = ?1")
            .and_then(|mut st| st.query_row([self.id], |r| Ok((r.get(0)?, r.get(1)?))))
            .map_err(err)?;
        let mut changes =
            serde_json::from_str::<Vec<Change>>(&changes).map_err(|e| e.to_string())?;
        for change in &mut changes {
            if let Change::Settings { ops, .. }
            | Change::Filtering { ops, .. }
            | Change::Users { ops, .. }
            | Change::ZoneState { ops, .. } = change
            {
                super::diff::redact_list_urls(ops);
            }
        }
        Ok(Entry {
            id: self.id,
            uid: self.uid,
            time_ms: self.time,
            actor: Actor {
                kind: parse(&self.kind)?,
                name: self.actor,
                token: self.token,
                address: self.address.and_then(|a| a.parse().ok()),
                via: parse::<Via>(&self.via)?,
                origin_node: self.origin_node,
            },
            action: self.action,
            target: self.target,
            changes,
            details: serde_json::from_str::<Map<String, Value>>(&details)
                .map_err(|e| e.to_string())?,
            node: None,
        })
    }
}

impl Reader {
    /// Entries newest first by (time, id). `before` is the id of the entry to continue after:
    /// its place is found by time, so entries merged or restored later (with newer ids) page
    /// correctly. An entry that no longer exists was pruned together with everything older.
    pub fn query(&self, q: &Query) -> Result<Page, String> {
        let limit = match q.limit {
            0 => 100,
            n => n.min(1000),
        };
        let matcher = Matcher::new(q);
        let via = q.via.map(|v| text(&v)).unwrap_or_default();
        // Strictly before this (time, id).
        let mut bound = (i64::MAX, i64::MAX);
        if let Some(id) = q.before.filter(|b| *b != i64::MAX) {
            let time = self
                .conn
                .query_row("SELECT time FROM entries WHERE id = ?1", [id], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()
                .map_err(err)?;
            match time {
                Some(t) => bound = (t, id),
                None => return Ok(Page::default()),
            }
        }
        let mut scanned = 0usize;
        let mut entries: Vec<Entry> = Vec::new();
        let mut next = None;
        let mut st = self
            .conn
            .prepare_cached(&format!(
                "SELECT {COLUMNS} FROM entries
                 WHERE (time, id) < (?1, ?2) AND time >= ?3 AND time < ?4
                   AND (?5 = '' OR via = ?5) AND (?6 = 1 OR action <> 'cluster.sync')
                 ORDER BY time DESC, id DESC LIMIT {BATCH}"
            ))
            .map_err(err)?;
        'scan: loop {
            let rows: Vec<Head> = st
                .query_map(
                    params![
                        bound.0,
                        bound.1,
                        q.since_ms.unwrap_or(i64::MIN),
                        q.until_ms.unwrap_or(i64::MAX),
                        via,
                        i64::from(q.include_sync),
                    ],
                    head,
                )
                .map_err(err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(err)?;
            let n = rows.len();
            for h in rows {
                scanned += 1;
                bound = (h.time, h.id);
                if !h.matches(&matcher) {
                    continue;
                }
                if entries.len() == limit {
                    next = entries.last().map(|l| l.id);
                    break 'scan;
                }
                let id = h.id;
                match h.load(&self.conn) {
                    Ok(e) => entries.push(e),
                    Err(e) => {
                        tracing::warn!(id, error = %e, "a change history entry could not be read; left out");
                    }
                }
            }
            if n < BATCH {
                break;
            }
            if scanned >= SCAN_LIMIT {
                // Continue from the last entry looked at (it may not be one that matched).
                next = Some(bound.1);
                break;
            }
        }
        Ok(Page { entries, next })
    }
}

/// Case-insensitive glob with `*` and `?` over lowercase text.
fn glob(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A pattern with `*` and `?` matches the whole text; one without matches a part of it.
fn like(pattern: &str, text: &str) -> bool {
    let text = text.to_lowercase();
    if pattern.contains(['*', '?']) {
        let p: Vec<char> = pattern.chars().collect();
        let t: Vec<char> = text.chars().collect();
        glob(&p, &t)
    } else {
        text.contains(pattern)
    }
}

enum ActionItem {
    Prefix(String),
    Exact(String),
    Pattern(String),
}

/// The filters SQL doesn't do.
struct Matcher {
    actor: Option<String>,
    target: Option<String>,
    actions: Vec<ActionItem>,
}

impl Matcher {
    fn new(q: &Query) -> Matcher {
        let lower = |s: &Option<String>| {
            s.as_deref()
                .map(|s| s.trim().to_lowercase())
                .filter(|s| !s.is_empty())
        };
        let actions = q
            .action
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .map(|s| {
                if s.contains(['*', '?']) {
                    ActionItem::Pattern(s)
                } else if s.ends_with('.') {
                    ActionItem::Prefix(s)
                } else {
                    ActionItem::Exact(s)
                }
            })
            .collect();
        Matcher {
            actor: lower(&q.actor),
            target: lower(&q.target),
            actions,
        }
    }

    fn matches(&self, actor: &str, token: Option<&str>, target: &str, action: &str) -> bool {
        if let Some(p) = &self.actor
            && !like(p, actor)
            && !token.is_some_and(|t| like(p, t))
        {
            return false;
        }
        if let Some(p) = &self.target
            && !like(p, target)
        {
            return false;
        }
        if !self.actions.is_empty() {
            let a = action.to_lowercase();
            let hit = self.actions.iter().any(|i| match i {
                ActionItem::Prefix(p) => a.starts_with(p.as_str()),
                ActionItem::Exact(x) => a == *x,
                ActionItem::Pattern(p) => {
                    let pc: Vec<char> = p.chars().collect();
                    let ac: Vec<char> = a.chars().collect();
                    glob(&pc, &ac)
                }
            });
            if !hit {
                return false;
            }
        }
        true
    }
}
