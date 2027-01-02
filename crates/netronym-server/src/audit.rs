//! The change history: who changed what and when, with the difference.
//!
//! Entries go into an SQLite file in the data directory (`audit.db`). Nothing edits or deletes
//! them except retention. Changes are captured where they are made (the settings file, the
//! filtering section, the zones, the users file), so no route can forget to record one: the
//! request that causes a change opens a [`Context`], the hooks add what they see to it, and the
//! API writes one entry when the request is done. Secrets are never stored: a changed secret is
//! shown as changed, its value never.
//!
//! ```toml
//! [audit]
//! enabled = true          # record changes
//! retention_days = 365    # 0 keeps entries until max_entries is reached
//! max_entries = 100000    # the oldest entries go beyond this
//! dns_updates = false     # also record applied DNS UPDATE messages (RFC 2136)
//! ```
//!
//! Every entry is also written to the server log as one line (target `netronym::audit`, without
//! the difference), which can be shipped off the machine.

use std::cell::RefCell;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

mod diff;
mod key;
mod store;
#[cfg(test)]
mod tests;

pub use diff::{
    cap, diff, diff_at, fingerprint_secrets, fingerprint_url, mask, records, url_shown,
};
pub use key::{KEY_FILE, UrlKey};
pub use store::{backup_copy_file, merge_into};

/// The database's file name in the data directory.
pub const FILE: &str = "audit.db";

/// `[audit]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConfig {
    pub enabled: bool,
    pub retention_days: u32,
    pub max_entries: u64,
    pub dns_updates: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: 365,
            max_entries: 100_000,
            dns_updates: false,
        }
    }
}

impl AuditConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(100..=10_000_000).contains(&self.max_entries) {
            return Err(format!(
                "audit.max_entries: {} is not between 100 and 10000000",
                self.max_entries
            ));
        }
        Ok(())
    }
}

/// Who made a change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ActorKind {
    /// A person or API token.
    User,
    /// The command line (`netronymd`).
    Cli,
    /// Another node of the cluster.
    Cluster,
    /// A DNS UPDATE message.
    DnsUpdate,
    /// A file edited outside the server.
    File,
    /// The server itself.
    System,
}

/// How a change was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Via {
    Web,
    Api,
    Mcp,
    Cli,
    Cluster,
    Dns,
    File,
    Startup,
}

/// Who changed something, and how.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Actor {
    pub kind: ActorKind,
    /// The user name; the operating system user for the command line; the node for the cluster;
    /// the key for a DNS UPDATE; the file for a file; empty for the server.
    pub name: String,
    /// The API token's name, when one was used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address: Option<IpAddr>,
    pub via: Via,
    /// The secondary that forwarded the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_node: Option<String>,
}

impl Actor {
    pub fn new(kind: ActorKind, name: impl Into<String>, via: Via) -> Actor {
        Actor {
            kind,
            name: name.into(),
            token: None,
            address: None,
            via,
            origin_node: None,
        }
    }

    /// The server itself, at start up.
    pub fn system() -> Actor {
        Actor::new(ActorKind::System, "", Via::Startup)
    }
}

/// One difference.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Op {
    /// `forwarding.upstreams`, `filtering.client[laptop].groups`, `users.alice.password`.
    pub path: String,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<serde_json::Value>))]
    pub old: Option<Value>,
    #[serde(
        default,
        deserialize_with = "some",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<serde_json::Value>))]
    pub new: Option<Value>,
    /// Items an array of plain values gained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<serde_json::Value>))]
    pub added: Vec<Value>,
    /// Items an array of plain values lost.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<serde_json::Value>))]
    pub removed: Vec<Value>,
    /// A secret changed (the values are `********`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
    /// The same items in another order.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reordered: bool,
}

/// A present `null` is a value (`Some(Null)`), not an absent one.
fn some<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// What a request changed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Change {
    Settings {
        ops: Vec<Op>,
        #[serde(default, skip_serializing_if = "is_zero")]
        truncated: usize,
    },
    Filtering {
        ops: Vec<Op>,
        #[serde(default, skip_serializing_if = "is_zero")]
        truncated: usize,
    },
    Users {
        ops: Vec<Op>,
        #[serde(default, skip_serializing_if = "is_zero")]
        truncated: usize,
    },
    /// A zone's kind, state and options; created: no `old`, deleted: no `new`.
    ZoneState {
        zone: String,
        ops: Vec<Op>,
        #[serde(default, skip_serializing_if = "is_zero")]
        truncated: usize,
    },
    /// Record lines (master file text) a zone gained and lost.
    Zone {
        zone: String,
        added: Vec<String>,
        removed: Vec<String>,
        #[serde(default, skip_serializing_if = "is_zero")]
        truncated: usize,
    },
    Note {
        text: String,
    },
}

impl Change {
    /// Settings ops under `[audit]` (a change that must be recorded even when it turns the
    /// history off).
    fn touches_audit(&self) -> bool {
        match self {
            Change::Settings { ops, .. } => ops
                .iter()
                .any(|o| o.path == "audit" || o.path.starts_with("audit.")),
            _ => false,
        }
    }

    fn is_empty(&self) -> bool {
        match self {
            Change::Settings { ops, .. }
            | Change::Filtering { ops, .. }
            | Change::Users { ops, .. }
            | Change::ZoneState { ops, .. } => ops.is_empty(),
            Change::Zone { added, removed, .. } => added.is_empty() && removed.is_empty(),
            Change::Note { .. } => false,
        }
    }
}

/// One recorded change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Entry {
    pub id: i64,
    pub uid: String,
    /// Unix milliseconds.
    pub time_ms: i64,
    pub actor: Actor,
    /// `zones.records.add`, `settings.update`, ...
    pub action: String,
    pub target: String,
    pub changes: Vec<Change>,
    /// The masked request body (`request`), the MCP `tool`, the response `status`, ...
    #[cfg_attr(feature = "openapi", schema(value_type = Object))]
    pub details: Map<String, Value>,
    /// The node that recorded it (set when read).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

/// What to look for.
#[derive(Debug, Clone, Default)]
pub struct Query {
    /// A pattern on the actor's name or the token's name.
    pub actor: Option<String>,
    /// Comma-separated: an item ending in `.` is a prefix, else exact or a `*`/`?` pattern.
    pub action: Option<String>,
    pub target: Option<String>,
    pub via: Option<Via>,
    pub since_ms: Option<i64>,
    pub until_ms: Option<i64>,
    /// 0 means 100.
    pub limit: usize,
    /// Only entries older than the one with this id (by time, then id).
    pub before: Option<i64>,
    /// `cluster.sync` entries are left out when false.
    pub include_sync: bool,
}

/// A page of entries, newest first.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Page {
    pub entries: Vec<Entry>,
    /// Continue with `before = next`.
    pub next: Option<i64>,
}

/// The change history.
pub struct AuditLog {
    db: Mutex<store::Db>,
    /// Searches use their own connection, so a long one never holds up a write.
    reader: Mutex<store::Reader>,
    config: RwLock<AuditConfig>,
    restored: AtomicBool,
    data_dir: PathBuf,
    url_key: OnceLock<UrlKey>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog").finish_non_exhaustive()
    }
}

impl AuditLog {
    pub fn open(data_dir: &Path, config: &AuditConfig) -> Result<Arc<AuditLog>, String> {
        let path = data_dir.join(FILE);
        let mut db = store::open(&path)?;
        db.prune(config, now_ms());
        let reader = store::open_reader(&path)?;
        Ok(Arc::new(AuditLog {
            db: Mutex::new(db),
            reader: Mutex::new(reader),
            config: RwLock::new(config.clone()),
            restored: AtomicBool::new(false),
            data_dir: data_dir.to_path_buf(),
            url_key: OnceLock::new(),
        }))
    }

    /// The key of the list URL fingerprints, read (or made) on first use.
    pub fn url_key(&self) -> &UrlKey {
        self.url_key.get_or_init(|| UrlKey::load(&self.data_dir))
    }

    fn config(&self) -> AuditConfig {
        self.config
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Applies a new `[audit]`; true when it changed.
    pub fn reconfigure(&self, c: &AuditConfig) -> bool {
        let changed = {
            let mut cur = self.config.write().unwrap_or_else(|e| e.into_inner());
            let changed = *cur != *c;
            *cur = c.clone();
            changed
        };
        if changed {
            self.lock().prune(c, now_ms());
        }
        changed
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, store::Db> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether applied DNS UPDATE messages are recorded.
    pub fn dns_updates(&self) -> bool {
        let c = self.config();
        c.enabled && c.dns_updates
    }

    /// A change by whoever acts now: added to the current context; without one, written as its
    /// own entry (`fallback_action`, by the server).
    pub fn change(&self, change: Change, fallback_action: &str) {
        match current() {
            Some(ctx) => ctx.push(change),
            None => self.record(
                Actor::system(),
                fallback_action,
                "",
                vec![change],
                Map::new(),
            ),
        }
    }

    /// Writes the entry of a finished context: when it holds changes, or always when `always`.
    pub fn finish(&self, ctx: &Context, always: bool) {
        let mut changes = ctx.take_changes();
        changes.retain(|c| !c.is_empty());
        if changes.is_empty() && !always {
            return;
        }
        let actor = ctx.actor().unwrap_or_else(Actor::system);
        self.record(
            actor,
            &ctx.action,
            &ctx.target(),
            changes,
            ctx.take_details(),
        );
    }

    /// Writes an entry. Failures are logged and never fail the change.
    pub fn record(
        &self,
        actor: Actor,
        action: &str,
        target: &str,
        changes: Vec<Change>,
        details: Map<String, Value>,
    ) {
        let config = self.config();
        let changes: Vec<Change> = changes.into_iter().filter(|c| !c.is_empty()).collect();
        if !config.enabled && !changes.iter().any(Change::touches_audit) {
            return;
        }
        tracing::info!(
            target: "netronym::audit",
            actor = %actor.name,
            kind = ?actor.kind,
            via = ?actor.via,
            address = ?actor.address,
            action = %action,
            target = %target,
            "change recorded"
        );
        let entry = Entry {
            id: 0,
            uid: new_uid(),
            time_ms: now_ms(),
            actor,
            action: action.to_string(),
            target: target.to_string(),
            changes,
            details,
            node: None,
        };
        if let Err(e) = self.lock().append(&entry, &config) {
            tracing::warn!(error = %e, "the change history could not be written");
        }
    }

    pub fn query(&self, q: &Query) -> Result<Page, String> {
        self.reader
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .query(q)
    }

    pub fn snapshot(&self, name: &str) -> Option<Value> {
        self.lock().snapshot(name)
    }

    pub fn set_snapshot(&self, name: &str, v: &Value) {
        if let Err(e) = self.lock().set_snapshot(name, v) {
            tracing::warn!(error = %e, "the change history snapshot could not be stored");
        }
    }

    /// A consistent copy of the history; false when there is none yet.
    pub fn backup_copy(&self, to: &Path) -> Result<bool, String> {
        self.lock().backup_copy(to)
    }

    /// A staged restore was applied at this start: what differs from the snapshots came from it.
    pub fn mark_restored(&self) {
        self.restored.store(true, Ordering::SeqCst);
    }

    pub fn restored_pending(&self) -> bool {
        self.restored.load(Ordering::SeqCst)
    }

    pub fn clear_restored(&self) {
        self.restored.store(false, Ordering::SeqCst);
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn new_uid() -> String {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        // Still unique within this process.
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        b[..8].copy_from_slice(&now_ms().to_be_bytes());
        b[8..].copy_from_slice(&N.fetch_add(1, Ordering::Relaxed).to_be_bytes());
    }
    data_encoding::HEXLOWER.encode(&b)
}

/// The operating system user running the command line, as a safe name: `$SUDO_USER`, else
/// `$USER`, else `unknown`.
pub fn os_user() -> String {
    let name = std::env::var("SUDO_USER")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("USER").ok().filter(|s| !s.is_empty()))
        .unwrap_or_default();
    sanitize_name(&name).unwrap_or_else(|| "unknown".into())
}

/// `name` limited to 64 characters of `[A-Za-z0-9._@-]`; `None` when nothing is left.
pub fn sanitize_name(name: &str) -> Option<String> {
    let s: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-'))
        .take(64)
        .collect();
    (!s.is_empty()).then_some(s)
}

/// What a request or other operation is doing, collected while it runs.
pub struct Context {
    pub action: String,
    target: Mutex<String>,
    actor: Mutex<Option<Actor>>,
    changes: Mutex<Vec<Change>>,
    details: Mutex<Map<String, Value>>,
    /// Canonical names of the zones the request is about.
    pub zone_hints: Vec<String>,
    /// Writes the entry when the last holder lets go of an unfinished context (a request that
    /// was dropped while its blocking work still applied a change).
    on_abandon: Mutex<Option<Abandoned>>,
}

type Abandoned = Box<dyn FnOnce(&Context) + Send>;

impl Drop for Context {
    fn drop(&mut self) {
        let pending = self
            .on_abandon
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(write) = pending
            && self.has_changes()
        {
            write(self);
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Context {
    pub fn new(action: &str, target: &str, zone_hints: Vec<String>) -> Arc<Context> {
        Arc::new(Context {
            action: action.to_string(),
            target: Mutex::new(target.to_string()),
            actor: Mutex::new(None),
            changes: Mutex::new(Vec::new()),
            details: Mutex::new(Map::new()),
            zone_hints,
            on_abandon: Mutex::new(None),
        })
    }

    /// Calls `write` with this context if it is dropped (by every holder, the blocking work
    /// included) before [`Context::completed`] and holds changes. `write` must not hold the
    /// context.
    pub fn on_abandon(&self, write: impl FnOnce(&Context) + Send + 'static) {
        *lock(&self.on_abandon) = Some(Box::new(write));
    }

    /// The entry is being written the normal way: nothing is left to do if it is dropped.
    pub fn completed(&self) {
        lock(&self.on_abandon).take();
    }

    pub fn target(&self) -> String {
        lock(&self.target).clone()
    }

    pub fn set_target(&self, t: &str) {
        *lock(&self.target) = t.to_string();
    }

    pub fn actor(&self) -> Option<Actor> {
        lock(&self.actor).clone()
    }

    pub fn set_actor(&self, a: Actor) {
        *lock(&self.actor) = Some(a);
    }

    pub fn set_actor_if_empty(&self, a: Actor) {
        lock(&self.actor).get_or_insert(a);
    }

    pub fn push(&self, c: Change) {
        lock(&self.changes).push(c);
    }

    pub fn note(&self, text: &str) {
        self.push(Change::Note { text: text.into() });
    }

    pub fn set_detail(&self, k: &str, v: Value) {
        lock(&self.details).insert(k.to_string(), v);
    }

    /// Whether a hook captured a difference (notes don't count).
    pub fn has_changes(&self) -> bool {
        lock(&self.changes)
            .iter()
            .any(|c| !matches!(c, Change::Note { .. }) && !c.is_empty())
    }

    /// The changes captured so far.
    pub fn changes(&self) -> Vec<Change> {
        lock(&self.changes).clone()
    }

    fn take_changes(&self) -> Vec<Change> {
        std::mem::take(&mut *lock(&self.changes))
    }

    fn take_details(&self) -> Map<String, Value> {
        std::mem::take(&mut *lock(&self.details))
    }
}

tokio::task_local! {
    static TASK: Arc<Context>;
}

thread_local! {
    static THREAD: RefCell<Option<Arc<Context>>> = const { RefCell::new(None) };
}

/// The context of whatever is running now.
pub fn current() -> Option<Arc<Context>> {
    THREAD
        .with(|t| t.borrow().clone())
        .or_else(|| TASK.try_with(Arc::clone).ok())
}

/// Runs `f` with `ctx` as the context of everything it awaits (nested scopes shadow outer ones).
pub async fn scope<F: Future>(ctx: Arc<Context>, f: F) -> F::Output {
    TASK.scope(ctx, f).await
}

/// Runs `f` with `ctx` as this thread's context.
pub fn with_context<T>(ctx: Arc<Context>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<Context>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let previous = self.0.take();
            THREAD.with(|t| *t.borrow_mut() = previous);
        }
    }
    let previous = THREAD.with(|t| t.borrow_mut().replace(ctx));
    let _restore = Restore(previous);
    f()
}

/// `tokio::task::spawn_blocking` that carries the current context into the blocking thread.
pub fn spawn_blocking<T: Send + 'static>(
    f: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let ctx = current();
    tokio::task::spawn_blocking(move || match ctx {
        Some(ctx) => with_context(ctx, f),
        None => f(),
    })
}
