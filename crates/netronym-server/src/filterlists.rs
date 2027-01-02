//! Filter lists and the `[filtering]` configuration (AdGuard Home
//! `internal/filtering/{filter.go,rulelist/*}`).
//!
//! Derived from AdGuard Home `internal/filtering/filter.go` and `internal/filtering/rulelist/*`
//! (GPL-3.0), translated to Rust and modified, and, after AdGuard Home
//! `internal/filtering/filter.go`, lists are logged by id rather than URL. The fallback flow
//! (another address only when the list's own fails, and the served-from state) is adapted from
//! TelltaleDNS `crates/telltale-filter/src/fetch/mod.rs` (Apache-2.0 OR MIT, used under MIT, see
//! NOTICE).
//!
//! ```toml
//! [filtering]
//! update_interval_hours = 24       # how often lists are checked; 0: only on request
//! max_list_size_mb = 256           # larger downloads fail
//! stale_after_days = 30            # message for downloaded lists unchanged this long; 0: never
//! hosts_files = ["/etc/hosts"]     # answered by the filter (default: /etc/hosts); [] for none
//! rules = ["||ads.example^"]       # global settings: see netronym-filter's Policy
//!
//! [[filtering.filter_list]]
//! id = 1                           # referenced by `lists = [...]` in groups and clients
//! name = "AdGuard DNS filter"
//! url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
//! kind = "block"                   # block | allow
//! mode = "enforce"                 # enforce | trial (counts what it would block, never blocks)
//! enabled = true
//!
//! [[filtering.group]]              # and [[filtering.client]]: see netronym-filter
//! name = "kids"
//! networks = ["192.168.50.0/24"]
//! ```
//!
//! Downloads are cleaned (comments dropped, HTML pages and binary data refused) and kept in
//! `<data_dir>/filters/<id>.txt` with `<id>.json` holding the validators (`ETag`,
//! `Last-Modified`) for conditional requests, the times and the last error. A list that fails to
//! refresh keeps its previous copy. `url` may also be a local file (relative to the
//! configuration file), read on every refresh.
//!
//! When `url` fails, the list's `mirrors` (or, with `[filtering] catalog_mirrors`, the other
//! address of its catalog entry) are tried; see [`mirrors`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use netronym_client::ClientError;
use netronym_client::http::{
    Download, HttpSettings, Validators, download, redact_url, redact_urls,
};
use netronym_filter::catalog::ListCatalog;
use netronym_filter::listfile::{ParsedList, parse_list};
use netronym_filter::{
    Filtering, FilteringConfig, HostsTable, ListContent, ListKind, ListMode, PauseTable,
    PauseTarget, Pauses, PreviewList, PreviewSource,
};
use serde::{Deserialize, Serialize};

use crate::events::{
    EventHub, EventKind, FilteringEvent, PauseCause, PauseEvent, ProtectionCause, ProtectionEvent,
    pause_events, pause_events_at,
};

pub mod mirrors;

/// The `[filtering]` section.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FilteringSection {
    #[serde(
        default = "default_interval",
        skip_serializing_if = "is_default_interval"
    )]
    pub update_interval_hours: u32,
    #[serde(
        default = "default_max_size",
        skip_serializing_if = "is_default_max_size"
    )]
    pub max_list_size_mb: u64,
    /// A downloaded list whose content hasn't changed for this many days raises a message; 0:
    /// never.
    #[serde(
        default = "default_stale_days",
        skip_serializing_if = "is_default_stale_days"
    )]
    pub stale_after_days: u32,
    /// `None`: the system's hosts file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hosts_files: Option<Vec<PathBuf>>,
    #[serde(default, rename = "filter_list", skip_serializing_if = "Vec::is_empty")]
    pub lists: Vec<FilterListConfig>,
    /// Answer Firefox's DoH canary (`use-application-dns.net`) NXDOMAIN, so Firefox keeps using
    /// this server instead of its own DNS-over-HTTPS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_firefox_doh: bool,
    /// Answer iCloud Private Relay's names NXDOMAIN, so Apple devices use this server.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_icloud_private_relay: bool,
    /// Lists that name no `mirrors` fall back to the other address of their catalog entry.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub catalog_mirrors: bool,
    #[serde(flatten)]
    pub config: FilteringConfig,
}

/// The rules the special-domain switches add (they apply with protection off, as `$dnsrewrite`
/// rules do).
fn special_domain_rules(section: &FilteringSection) -> Vec<String> {
    let mut out = Vec::new();
    if section.block_firefox_doh {
        out.push("|use-application-dns.net^$dnsrewrite=NXDOMAIN".to_string());
    }
    if section.block_icloud_private_relay {
        out.push("|mask.icloud.com^$dnsrewrite=NXDOMAIN".to_string());
        out.push("|mask-h2.icloud.com^$dnsrewrite=NXDOMAIN".to_string());
    }
    out
}

impl Default for FilteringSection {
    fn default() -> FilteringSection {
        FilteringSection {
            update_interval_hours: default_interval(),
            max_list_size_mb: default_max_size(),
            stale_after_days: default_stale_days(),
            hosts_files: None,
            lists: Vec::new(),
            block_firefox_doh: false,
            block_icloud_private_relay: false,
            catalog_mirrors: true,
            config: FilteringConfig::default(),
        }
    }
}

fn default_interval() -> u32 {
    24
}

fn default_max_size() -> u64 {
    256
}

fn default_stale_days() -> u32 {
    30
}

fn is_default_stale_days(v: &u32) -> bool {
    *v == default_stale_days()
}

fn is_default_interval(v: &u32) -> bool {
    *v == default_interval()
}

fn is_default_max_size(v: &u64) -> bool {
    *v == default_max_size()
}

fn is_block(k: &ListKind) -> bool {
    *k == ListKind::Block
}

fn is_true(b: &bool) -> bool {
    *b
}

/// One filter list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FilterListConfig {
    pub id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// `http://`, `https://`, or a local path. Shown with credentials and query as `********`;
    /// sending it back unchanged keeps them.
    pub url: String,
    #[serde(default = "block", skip_serializing_if = "is_block")]
    pub kind: ListKind,
    /// A trial list never blocks: it counts what it would have blocked.
    #[serde(default, skip_serializing_if = "is_enforce")]
    pub mode: ListMode,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// A note for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// Overrides `[filtering] stale_after_days` for this list; 0: never.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after_days: Option<u32>,
    /// Other addresses of the list, tried in order when `url` fails (at most 4, `http(s)`;
    /// credentials and query shown as `********`, like `url`). Absent: the other address of the
    /// list's catalog entry, when there is one; `[]`: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirrors: Option<Vec<String>>,
}

fn is_enforce(m: &ListMode) -> bool {
    *m == ListMode::Enforce
}

fn block() -> ListKind {
    ListKind::Block
}

fn yes() -> bool {
    true
}

impl FilteringSection {
    /// Makes local paths absolute against `base` (the configuration file's directory).
    pub fn resolve_paths(&mut self, base: &Path) {
        for l in &mut self.lists {
            if !is_remote(&l.url) {
                let p = Path::new(l.url.strip_prefix("file://").unwrap_or(&l.url));
                if p.is_relative() {
                    l.url = base.join(p).to_string_lossy().into_owned();
                }
            }
        }
        if let Some(files) = &mut self.hosts_files {
            for f in files.iter_mut().filter(|f| f.is_relative()) {
                *f = base.join(&*f);
            }
        }
    }

    /// The hosts files to read.
    pub fn hosts_paths(&self) -> Vec<PathBuf> {
        match &self.hosts_files {
            Some(f) => f.clone(),
            None if cfg!(unix) => vec![PathBuf::from("/etc/hosts")],
            None => Vec::new(),
        }
    }
}

pub fn is_remote(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

/// What names a list in messages: its name, else its URL with credentials and query hidden (a
/// local path as it is).
pub fn list_label(l: &FilterListConfig) -> String {
    l.name
        .clone()
        .unwrap_or_else(|| redact_url(&l.url).unwrap_or_else(|| l.url.clone()))
}

/// Whether two list URLs name the same list: the same after trimming, with the scheme and host
/// compared case-insensitively (the path's case and a trailing `/` can matter to a server).
pub fn same_list_url(a: &str, b: &str) -> bool {
    let key = |u: &str| -> String {
        let u = u.trim();
        match url::Url::parse(u) {
            Ok(p) if is_remote(u) => p.to_string(),
            _ => u.to_string(),
        }
    };
    key(a) == key(b)
}

/// Groups of lists with the same URL, kind and mode (more than one each), by id, lowest first.
/// The same URL as a trial list and as an enforced list is deliberate, not a duplicate.
pub fn duplicate_lists(lists: &[FilterListConfig]) -> Vec<Vec<u32>> {
    let mut groups: Vec<Vec<&FilterListConfig>> = Vec::new();
    for l in lists {
        match groups.iter_mut().find(|g| {
            g[0].kind == l.kind && g[0].mode == l.mode && same_list_url(&g[0].url, &l.url)
        }) {
            Some(g) => g.push(l),
            None => groups.push(vec![l]),
        }
    }
    groups
        .into_iter()
        .filter(|g| g.len() > 1)
        .map(|g| {
            let mut ids: Vec<u32> = g.iter().map(|l| l.id).collect();
            ids.sort_unstable();
            ids
        })
        .collect()
}

/// What is remembered about a list between refreshes.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ListMeta {
    /// The URL the copy came from; a changed URL refreshes from scratch.
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
    /// Unix seconds of the last refresh attempt.
    #[serde(default)]
    pub checked: u64,
    /// Unix seconds of the last change of content.
    #[serde(default)]
    pub updated: u64,
    #[serde(default)]
    pub rule_lines: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default)]
    pub checksum: u32,
    /// The last refresh's error, if it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Unix seconds since the list's rules have been in use: the first download, enabling it,
    /// or a change of URL, kind or mode.
    #[serde(default)]
    pub loaded_since: u64,
    /// The mirror the stored copy came from, while `url` does not give the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_from: Option<String>,
    /// Unix seconds since the copy has come from a mirror; 0 when it comes from `url`.
    #[serde(default)]
    pub fallback_since: u64,
    /// Why `url` did not give the list the last time a mirror answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_error: Option<String>,
    /// Rule lines of the last copy from `url`: what a mirror's copy is compared with.
    #[serde(default)]
    pub url_rule_lines: usize,
    /// When the stored copy says it was published (unix seconds), if its header does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published: Option<u64>,
}

/// Forgets the mirror a copy came from when `addresses` no longer has it (the validators and the
/// date belong to that address). Whether it did.
fn drop_stale_mirror(meta: &mut ListMeta, addresses: &[mirrors::Address]) -> bool {
    let Some(from) = &meta.served_from else {
        return false;
    };
    if addresses.iter().any(|a| a.url == *from) {
        return false;
    }
    meta.served_from = None;
    meta.fallback_since = 0;
    meta.url_error = None;
    meta.etag = None;
    meta.last_modified = None;
    true
}

/// The outcome of refreshing one list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshOutcome {
    /// Not due yet.
    Skipped,
    /// The server answered 304, or the content is the same.
    Unchanged,
    /// New content.
    Updated { rule_lines: usize },
    /// The previous copy (if any) stays.
    Failed(String),
}

/// Where a [`ListStore`] finds the list catalog, for the other address of a catalog entry. The
/// catalog service is set after the store exists.
#[derive(Default)]
pub struct CatalogLink(RwLock<Option<Arc<crate::catalog::CatalogService>>>);

impl std::fmt::Debug for CatalogLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CatalogLink")
    }
}

impl CatalogLink {
    pub fn set(&self, catalog: Arc<crate::catalog::CatalogService>) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(catalog);
    }

    /// The list catalog now in use (empty until a catalog service is set).
    pub fn lists(&self) -> Arc<ListCatalog> {
        match self.0.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(c) => c.lists(),
            None => Arc::default(),
        }
    }
}

/// Keeps the copies of the filter lists.
#[derive(Debug)]
pub struct ListStore {
    dir: PathBuf,
    lists: Vec<FilterListConfig>,
    interval: Option<Duration>,
    max_size: usize,
    catalog_mirrors: bool,
    catalog: Arc<CatalogLink>,
}

/// Why a fetch failed, and whether another address of the list could give it.
struct FetchError {
    text: String,
    /// Not for a size limit, a local file or a write error: another address would not help.
    elsewhere: bool,
}

impl FetchError {
    fn here(text: impl Into<String>) -> FetchError {
        FetchError {
            text: text.into(),
            elsewhere: false,
        }
    }
}

type Fetched = Option<(Vec<u8>, Validators)>;

const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(3600);
/// Lists downloaded at once.
const PARALLEL_DOWNLOADS: usize = 4;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Rejects a list URL that is neither `http(s)://`, `file://` nor a plain path.
pub fn check_list_url(l: &FilterListConfig) -> Result<(), String> {
    if l.url.contains("://") && !is_remote(&l.url) && !l.url.starts_with("file://") {
        return Err(format!(
            "filter list {}: unsupported URL {:?}",
            l.id,
            redact_url(&l.url).unwrap_or_else(|| l.url.clone())
        ));
    }
    Ok(())
}

impl ListStore {
    pub fn new(data_dir: &Path, section: &FilteringSection) -> Result<ListStore, String> {
        let mut ids = std::collections::HashSet::new();
        for l in &section.lists {
            if !ids.insert(l.id) {
                return Err(format!("filter list id {} is used twice", l.id));
            }
            if l.id == 0 || l.id >= netronym_filter::filtering::MAX_LIST_ID {
                return Err(format!("filter list id {} is out of range", l.id));
            }
            check_list_url(l)?;
            mirrors::check_mirrors(l)?;
        }
        Ok(ListStore {
            dir: data_dir.join("filters"),
            lists: section.lists.clone(),
            interval: (section.update_interval_hours > 0)
                .then(|| Duration::from_secs(u64::from(section.update_interval_hours) * 3600)),
            max_size: usize::try_from(section.max_list_size_mb.saturating_mul(1 << 20))
                .unwrap_or(usize::MAX),
            catalog_mirrors: section.catalog_mirrors,
            catalog: Arc::default(),
        })
    }

    /// Looks up catalog mirrors through `link`.
    pub fn with_catalog(mut self, link: Arc<CatalogLink>) -> ListStore {
        self.catalog = link;
        self
    }

    /// The addresses list `l` is fetched from after its `url`.
    pub fn addresses(&self, l: &FilterListConfig) -> Vec<mirrors::Address> {
        mirrors::addresses(l, &self.catalog.lists(), self.catalog_mirrors)
    }

    /// The configured lists.
    pub fn lists(&self) -> &[FilterListConfig] {
        &self.lists
    }

    /// The download size limit, bytes.
    pub fn max_size(&self) -> usize {
        self.max_size
    }

    fn text_path(&self, id: u32) -> PathBuf {
        self.dir.join(format!("{id}.txt"))
    }

    fn meta_path(&self, id: u32) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// What is remembered about list `id`. An error stored by an earlier version may hold the
    /// list's URL in full: its credentials and query are hidden here.
    pub fn meta(&self, id: u32) -> Option<ListMeta> {
        let text = std::fs::read_to_string(self.meta_path(id)).ok()?;
        let mut meta: ListMeta = serde_json::from_str(&text).ok()?;
        meta.error = meta.error.map(|e| redact_urls(&e));
        meta.url_error = meta.url_error.map(|e| redact_urls(&e));
        Some(meta)
    }

    /// After a change of the lists or the catalog: a list whose copy came from an address it no
    /// longer has goes back to its own address at the next round. Whether any did.
    pub fn drop_stale_mirrors(&self) -> bool {
        let mut any = false;
        for l in &self.lists {
            let Some(mut meta) = self.meta(l.id).filter(|m| m.source == l.url) else {
                continue;
            };
            if drop_stale_mirror(&mut meta, &self.addresses(l)) {
                meta.checked = 0;
                self.save_meta(l.id, &meta);
                any = true;
            }
        }
        any
    }

    /// Notes that list `l`'s rules came into use now (it was enabled, or its URL, kind or mode
    /// changed), if a copy of it is stored.
    pub fn mark_loaded(&self, l: &FilterListConfig) {
        if let Some(mut meta) = self.meta(l.id).filter(|m| m.source == l.url) {
            meta.loaded_since = now_secs();
            self.save_meta(l.id, &meta);
        }
    }

    /// The cached copies, by id (empty for lists never downloaded).
    /// The cached copies of the enabled lists (disabled lists are not read: no rules use them).
    pub fn cached(&self) -> BTreeMap<u32, String> {
        self.lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| {
                (
                    l.id,
                    std::fs::read_to_string(self.text_path(l.id)).unwrap_or_default(),
                )
            })
            .collect()
    }

    fn write_atomic(&self, path: &Path, data: &[u8]) -> std::io::Result<()> {
        static WRITES: AtomicU64 = AtomicU64::new(0);
        std::fs::create_dir_all(&self.dir)?;
        // A name of its own per write: `1.txt` and `1.json` shared `1.tmp<pid>` once, and two
        // refreshes of one list (the API's and the updater's) could swap their contents.
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(format!(
            ".tmp{}-{}",
            std::process::id(),
            WRITES.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = path.with_file_name(name);
        let result = std::fs::write(&tmp, data).and_then(|()| std::fs::rename(&tmp, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        result
    }

    fn save_meta(&self, id: u32, meta: &ListMeta) {
        let json = serde_json::to_vec_pretty(meta).unwrap_or_default();
        if let Err(e) = self.write_atomic(&self.meta_path(id), &json) {
            tracing::warn!(list = id, error = %e, "cannot save filter list state");
        }
    }

    /// Refreshes the enabled lists that are due (all of them with `force`), or only `only`,
    /// a few at a time. The report keeps the lists' order.
    pub async fn refresh(
        &self,
        http: &HttpSettings,
        force: bool,
        only: Option<&[u32]>,
    ) -> Vec<(u32, RefreshOutcome)> {
        use futures_util::stream::{self, StreamExt};
        let mut work = Vec::new();
        for l in &self.lists {
            if only.is_some_and(|ids| !ids.contains(&l.id)) || (only.is_none() && !l.enabled) {
                continue;
            }
            work.push(self.refresh_logged(l, http, force));
        }
        stream::iter(work)
            .buffered(PARALLEL_DOWNLOADS)
            .collect()
            .await
    }

    async fn refresh_logged(
        &self,
        l: &FilterListConfig,
        http: &HttpSettings,
        force: bool,
    ) -> (u32, RefreshOutcome) {
        let outcome = self.refresh_one(l, http, force).await;
        match &outcome {
            RefreshOutcome::Failed(e) => {
                tracing::warn!(list = l.id, name = ?l.name, error = %e, "filter list refresh failed")
            }
            RefreshOutcome::Updated { rule_lines } => {
                tracing::info!(list = l.id, rule_lines, "filter list updated")
            }
            _ => {}
        }
        (l.id, outcome)
    }

    /// The body at `url` (a download, or a local file within the size limit); `None` when the
    /// server says the copy with `validators` is current.
    async fn fetch_body(
        &self,
        url: &str,
        validators: &Validators,
        http: &HttpSettings,
    ) -> Result<Fetched, FetchError> {
        if is_remote(url) {
            match download(url, validators, http).await {
                Ok(Download::NotModified) => Ok(None),
                Ok(Download::Body { body, validators }) => Ok(Some((body, validators))),
                Err(e) => Err(FetchError {
                    elsewhere: !matches!(e, ClientError::BodyTooLarge { .. }),
                    text: redact_urls(&e.to_string()),
                }),
            }
        } else {
            let path = url.strip_prefix("file://").unwrap_or(url).to_string();
            let max_size = self.max_size;
            tokio::task::spawn_blocking(move || match std::fs::metadata(&path) {
                Ok(m) if m.len() as usize > max_size => {
                    Err(FetchError::here(format!("{path} exceeds {max_size} bytes")))
                }
                Ok(_) => std::fs::read(&path)
                    .map(|b| Some((b, Validators::default())))
                    .map_err(|e| FetchError::here(format!("{path}: {e}"))),
                Err(e) => Err(FetchError::here(format!("{path}: {e}"))),
            })
            .await
            .map_err(|e| FetchError::here(e.to_string()))?
        }
    }

    /// The stored copy of list `id` when it was downloaded from `url`.
    pub fn stored_text(&self, id: u32, url: &str) -> Option<String> {
        self.meta(id).filter(|m| m.source == url)?;
        std::fs::read_to_string(self.text_path(id)).ok()
    }

    /// List `l` fetched into memory and cleaned, without storing it.
    pub async fn fetch_text(
        &self,
        l: &FilterListConfig,
        http: &HttpSettings,
    ) -> Result<String, String> {
        let (body, _) = self
            .fetch_body(&l.url, &Validators::default(), http)
            .await
            .map_err(|e| e.text)?
            .ok_or_else(|| "the server sent no content".to_string())?;
        tokio::task::spawn_blocking(move || {
            parse_list(&body).map(|p| p.text).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn refresh_one(
        &self,
        l: &FilterListConfig,
        http: &HttpSettings,
        force: bool,
    ) -> RefreshOutcome {
        let mut meta = self
            .meta(l.id)
            .filter(|m| m.source == l.url)
            .unwrap_or(ListMeta {
                source: l.url.clone(),
                ..Default::default()
            });
        let have_copy = self.text_path(l.id).exists();
        let addresses = self.addresses(l);
        let stale_mirror = drop_stale_mirror(&mut meta, &addresses);
        let elapsed = now_secs().saturating_sub(meta.checked);
        let due = force
            || stale_mirror
            || match (have_copy, &meta.error) {
                (false, None) => true,
                // After a failure, retry hourly (sooner than a long interval).
                (_, Some(_)) => elapsed >= RETRY_AFTER_FAILURE.as_secs(),
                // Served by a mirror: look hourly whether the list's own address is back.
                (true, None) if meta.served_from.is_some() => {
                    elapsed >= RETRY_AFTER_FAILURE.as_secs()
                }
                (true, None) => {
                    meta.checked == 0 || self.interval.is_some_and(|iv| elapsed >= iv.as_secs())
                }
            };
        if !due {
            return RefreshOutcome::Skipped;
        }
        meta.checked = now_secs();
        let stored = if have_copy {
            Validators {
                etag: meta.etag.clone(),
                last_modified: meta.last_modified.clone(),
            }
        } else {
            Validators::default()
        };
        // The stored validators belong to the address the copy came from.
        let own = if meta.served_from.is_none() {
            stored.clone()
        } else {
            Validators::default()
        };
        let outcome = match self
            .try_url(l, &mut meta, &own, have_copy, !addresses.is_empty(), http)
            .await
        {
            Ok(done) => done,
            Err(url_error) if addresses.is_empty() => RefreshOutcome::Failed(url_error),
            Err(url_error) => {
                self.try_mirrors(
                    l, &mut meta, &addresses, &stored, &url_error, have_copy, force, http,
                )
                .await
            }
        };
        meta.error = match &outcome {
            RefreshOutcome::Failed(e) => Some(e.clone()),
            _ => None,
        };
        self.save_meta(l.id, &meta);
        outcome
    }

    /// Fetches `l.url`. `Err` carries why it gave no list, when another address may: a fetch
    /// error worth a retry elsewhere, a body that is no list, or (with `others`) one without rules.
    async fn try_url(
        &self,
        l: &FilterListConfig,
        meta: &mut ListMeta,
        validators: &Validators,
        have_copy: bool,
        others: bool,
        http: &HttpSettings,
    ) -> Result<RefreshOutcome, String> {
        let (body, fetched) = match self.fetch_body(&l.url, validators, http).await {
            Ok(None) => {
                self.back_on_url(l, meta);
                return Ok(RefreshOutcome::Unchanged);
            }
            Ok(Some(got)) => got,
            Err(e) if e.elsewhere => return Err(e.text),
            Err(e) => return Ok(RefreshOutcome::Failed(e.text)),
        };
        let parsed = match parse_list(&body) {
            Ok(p) => p,
            Err(e) if others => return Err(e.to_string()),
            Err(e) => return Ok(RefreshOutcome::Failed(e.to_string())),
        };
        if others && parsed.rule_lines == 0 {
            return Err("the list has no rules".into());
        }
        let published = mirrors::publication(&body, now_secs());
        self.back_on_url(l, meta);
        meta.url_rule_lines = parsed.rule_lines;
        Ok(self.store_copy(l, meta, parsed, fetched, published, have_copy))
    }

    /// The list comes from its own address again.
    fn back_on_url(&self, l: &FilterListConfig, meta: &mut ListMeta) {
        if let Some(from) = meta.served_from.take() {
            tracing::info!(
                list = l.id,
                from = mirrors::host_of(&from),
                "filter list is back on its own address"
            );
        }
        meta.fallback_since = 0;
        meta.url_error = None;
    }

    /// Tries the other addresses in order until one gives a copy that passes the checks.
    #[allow(clippy::too_many_arguments)]
    async fn try_mirrors(
        &self,
        l: &FilterListConfig,
        meta: &mut ListMeta,
        addresses: &[mirrors::Address],
        stored: &Validators,
        url_error: &str,
        have_copy: bool,
        force: bool,
        http: &HttpSettings,
    ) -> RefreshOutcome {
        let mut failures = vec![url_error.to_owned()];
        for a in addresses {
            let host = mirrors::host_of(&a.url);
            let validators = if have_copy && meta.served_from.as_deref() == Some(a.url.as_str()) {
                stored.clone()
            } else {
                Validators::default()
            };
            let (body, fetched) = match self.fetch_body(&a.url, &validators, http).await {
                Ok(None) => {
                    self.on_mirror(l, meta, a, url_error);
                    return RefreshOutcome::Unchanged;
                }
                Ok(Some(got)) => got,
                Err(e) => {
                    failures.push(format!("mirror {host}: {}", e.text));
                    continue;
                }
            };
            let parsed = match parse_list(&body) {
                Ok(p) if p.rule_lines > 0 => p,
                Ok(_) => {
                    failures.push(format!("mirror {host}: the list has no rules"));
                    continue;
                }
                Err(e) => {
                    failures.push(format!("mirror {host}: {e}"));
                    continue;
                }
            };
            if a.origin.derived()
                && let Err(why) = mirrors::plain_block_only(&parsed.text)
            {
                failures.push(format!("mirror {host}: {why}"));
                continue;
            }
            let published = mirrors::publication(&body, now_secs());
            if let mirrors::Judged::KeepStored(why) =
                mirrors::judge(parsed.rule_lines, published, meta, have_copy, force)
            {
                failures.push(format!("mirror {host}: {why}"));
                continue;
            }
            self.on_mirror(l, meta, a, url_error);
            return self.store_copy(l, meta, parsed, fetched, published, have_copy);
        }
        RefreshOutcome::Failed(failures.join("; "))
    }

    /// The stored copy now comes from mirror `a`.
    fn on_mirror(
        &self,
        l: &FilterListConfig,
        meta: &mut ListMeta,
        a: &mirrors::Address,
        url_error: &str,
    ) {
        if meta.served_from.as_deref() != Some(a.url.as_str()) {
            tracing::info!(
                list = l.id,
                from = mirrors::host_of(&a.url),
                "filter list copy taken from a mirror"
            );
        }
        if meta.fallback_since == 0 {
            meta.fallback_since = meta.checked;
        }
        meta.served_from = Some(a.url.clone());
        meta.url_error = Some(redact_urls(url_error));
    }

    /// Stores `parsed` as the copy of `l` (or notes that it is the one stored).
    fn store_copy(
        &self,
        l: &FilterListConfig,
        meta: &mut ListMeta,
        parsed: ParsedList,
        validators: Validators,
        published: Option<u64>,
        have_copy: bool,
    ) -> RefreshOutcome {
        if have_copy && parsed.checksum == meta.checksum && parsed.rule_lines == meta.rule_lines {
            meta.etag = validators.etag;
            meta.last_modified = validators.last_modified;
            meta.published = published;
            return RefreshOutcome::Unchanged;
        }
        match self.write_atomic(&self.text_path(l.id), parsed.text.as_bytes()) {
            Err(e) => RefreshOutcome::Failed(format!("saving: {e}")),
            Ok(()) => {
                meta.etag = validators.etag;
                meta.last_modified = validators.last_modified;
                meta.updated = meta.checked;
                if meta.loaded_since == 0 {
                    meta.loaded_since = meta.checked;
                }
                meta.rule_lines = parsed.rule_lines;
                meta.title = parsed.title;
                meta.checksum = parsed.checksum;
                meta.published = published;
                RefreshOutcome::Updated {
                    rule_lines: parsed.rule_lines,
                }
            }
        }
    }
}

/// Where a preview gets the rules of a list its candidate needs compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListNeed {
    /// The stored copy (fetching when there is none for the list's URL).
    Stored,
    /// A fresh fetch.
    Fetch,
}

/// Where the preview of `candidate` gets each list's rules (decision 6): lists the serving
/// state already holds as needed, and lists that aren't enabled, are not in the map.
pub fn preview_needs(
    current: &FilteringSection,
    candidate: &FilteringSection,
) -> BTreeMap<u32, ListNeed> {
    let mut needs = BTreeMap::new();
    for l in candidate.lists.iter().filter(|l| l.enabled) {
        match current.lists.iter().find(|c| c.id == l.id) {
            Some(c) if c.url == l.url && c.enabled && c.kind == l.kind => {}
            Some(c) if c.url == l.url => {
                needs.insert(l.id, ListNeed::Stored);
            }
            _ => {
                needs.insert(l.id, ListNeed::Fetch);
            }
        }
    }
    needs
}

/// The candidate state for a preview: `base` (the serving state of `current`) reused, the lists
/// in `texts` compiled beside it, the special-domain rules added as [`build`] does, the hosts
/// files re-read only when they differ.
pub fn build_preview(
    base: &Filtering,
    current: &FilteringSection,
    candidate: &FilteringSection,
    texts: &BTreeMap<u32, String>,
) -> Result<Filtering, String> {
    validate_upstreams(&candidate.config)?;
    let lists: Vec<PreviewList<'_>> = candidate
        .lists
        .iter()
        .map(|l| PreviewList {
            id: l.id,
            kind: l.kind,
            mode: l.mode,
            enabled: l.enabled,
            source: match texts.get(&l.id) {
                Some(t) => PreviewSource::Text(t),
                None => PreviewSource::Base,
            },
        })
        .collect();
    let hosts = (candidate.hosts_paths() != current.hosts_paths())
        .then(|| read_hosts(&candidate.hosts_paths()).0);
    let special = special_domain_rules(candidate);
    if special.is_empty() {
        Filtering::preview(base, &candidate.config, &lists, hosts)
    } else {
        let mut config = candidate.config.clone();
        config.global.rules.extend(special);
        Filtering::preview(base, &config, &lists, hosts)
    }
}

/// Reads the hosts files (missing ones are skipped with a warning).
pub fn read_hosts(paths: &[PathBuf]) -> (HostsTable, Vec<String>) {
    let mut table = HostsTable::default();
    let mut texts = Vec::new();
    for p in paths {
        match std::fs::read_to_string(p) {
            Ok(t) => {
                table.add(&t);
                texts.push(t);
            }
            Err(e) => tracing::warn!(path = %p.display(), error = %e, "cannot read hosts file"),
        }
    }
    (table, texts)
}

/// Checks the custom upstream server addresses of every level.
fn validate_upstreams(config: &FilteringConfig) -> Result<(), String> {
    let levels = std::iter::once(("global settings".to_string(), &config.global))
        .chain(
            config
                .groups
                .iter()
                .map(|g| (format!("group {:?}", g.name), &g.policy)),
        )
        .chain(
            config
                .clients
                .iter()
                .map(|c| (format!("client {:?}", c.name), &c.policy)),
        );
    for (what, p) in levels {
        if let Some(servers) = &p.upstreams {
            if servers.is_empty() {
                return Err(format!("{what}: upstreams is empty"));
            }
            crate::recursion::parse_upstreams(servers).map_err(|e| format!("{what}: {e}"))?;
        }
    }
    Ok(())
}

static RETURN_FREED_MEMORY: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();

/// Sets how to give freed memory back to the operating system after a rebuild (the allocator
/// keeps it otherwise, so each rebuild left the server bigger). netronymd sets it.
pub fn set_return_freed_memory(f: fn()) {
    let _ = RETURN_FREED_MEMORY.set(f);
}

/// The pauses saved in `<data_dir>/pauses.json`, without the ended ones. A missing or unreadable
/// file means no pauses.
fn load_pauses(data_dir: &Path) -> Pauses {
    let path = data_dir.join(PAUSES_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Pauses::default(),
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "pauses not loaded");
            return Pauses::default();
        }
    };
    let mut pauses: Pauses = serde_json::from_str(&text).unwrap_or_else(|e| {
        tracing::warn!(path = %path.display(), error = %e, "pauses file ignored");
        Pauses::default()
    });
    pauses.prune(Timestamp::now());
    pauses
}

/// Saves the pauses (atomically), or removes the file when there are none.
fn save_pauses(data_dir: &Path, pauses: &Pauses) -> Result<(), String> {
    let path = data_dir.join(PAUSES_FILE);
    if pauses.is_empty() {
        return match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("cannot remove {}: {e}", path.display()))
            }
            _ => Ok(()),
        };
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("cannot create {}: {e}", data_dir.display()))?;
    let mut text = serde_json::to_vec_pretty(pauses).map_err(|e| e.to_string())?;
    text.push(b'\n');
    crate::reload::write_atomic(&path, &text)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// [`build`] on a thread of its own: the lists' text and the building's scratch space go to
/// that thread's heap, which the allocator gives back when the thread ends, instead of staying
/// in a server thread's heap after every rebuild.
fn build_off_thread(config: &Arc<(FilteringSection, ListStore)>) -> Result<Filtering, String> {
    let config = config.clone();
    std::thread::Builder::new()
        .name("filter-build".into())
        .spawn(move || build(&config.0, &config.1))
        .map_err(|e| format!("cannot start the filter build: {e}"))?
        .join()
        .map_err(|_| "the filter build panicked".to_string())?
}

/// Builds the filtering state from the cached lists and the hosts files.
pub fn build(section: &FilteringSection, store: &ListStore) -> Result<Filtering, String> {
    let cached = store.cached();
    let contents: Vec<ListContent<'_>> = store
        .lists()
        .iter()
        .map(|l| ListContent {
            id: l.id,
            kind: l.kind,
            mode: l.mode,
            enabled: l.enabled,
            text: cached.get(&l.id).map_or("", String::as_str),
        })
        .collect();
    let (hosts, _) = read_hosts(&section.hosts_paths());
    let special = special_domain_rules(section);
    let f = if special.is_empty() {
        Filtering::new(&section.config, &contents, hosts)?
    } else {
        let mut config = section.config.clone();
        config.global.rules.extend(special);
        Filtering::new(&config, &contents, hosts)?
    };
    for (id, stats) in &f.filter().block.stats().lists {
        if stats.invalid > 0 && *id < netronym_filter::filtering::MAX_LIST_ID && *id != 0 {
            tracing::debug!(
                list = id,
                invalid = stats.invalid,
                "filter list has invalid lines"
            );
        }
    }
    Ok(f)
}

/// The list store of a [`FilterService`] configuration.
#[derive(Debug)]
pub struct StoreRef(Arc<(FilteringSection, ListStore)>);

impl std::ops::Deref for StoreRef {
    type Target = ListStore;

    fn deref(&self) -> &ListStore {
        &self.0.1
    }
}

const PAUSES_FILE: &str = "pauses.json";

fn with_revision(k: EventKind, revision: u64) -> EventKind {
    match k {
        EventKind::Protection(p) => EventKind::Protection(ProtectionEvent { revision, ..p }),
        EventKind::Pause(p) => EventKind::Pause(PauseEvent { revision, ..p }),
        other => other,
    }
}

/// What the compiled lists depend on: the section without the staleness thresholds and the
/// mirrors.
fn build_inputs(s: &FilteringSection) -> FilteringSection {
    let mut s = s.clone();
    s.stale_after_days = 0;
    s.catalog_mirrors = true;
    for l in &mut s.lists {
        l.stale_after_days = None;
        l.mirrors = None;
    }
    s
}

/// The current filtering state, rebuilt when lists or hosts files change.
#[derive(Debug)]
pub struct FilterService {
    server_domain: netronym_proto::Name,
    data_dir: PathBuf,
    /// The configuration and its list store, replaced together by [`FilterService::reconfigure`].
    config: RwLock<Arc<(FilteringSection, ListStore)>>,
    current: RwLock<Arc<Filtering>>,
    /// The timed pauses: every rebuild of the state shares this table.
    pauses: Arc<PauseTable>,
    /// Serialises changes of the pauses (and their file).
    pause_write: Mutex<()>,
    rebuilding: Mutex<()>,
    /// Wakes the updater (after a reconfiguration, to fetch new lists at once).
    wake: tokio::sync::Notify,
    /// Trial list counters and over-blocking suspects.
    trial: Arc<crate::trial::TrialTracker>,
    /// The preview that is running (one at a time).
    preview: Arc<PreviewState>,
    /// Changes on every filtering change of this node; see [`FilterService::revision`].
    revision: AtomicU64,
    /// Where the list stores find the list catalog (for mirrors).
    catalog: Arc<CatalogLink>,
    events: OnceLock<Arc<EventHub>>,
    /// Wakes the pause expiry watcher when a pause changed.
    pause_changed: Arc<tokio::sync::Notify>,
}

/// Whether a preview runs, and the cancel flag of the one that does.
#[derive(Debug, Default)]
struct PreviewState {
    busy: AtomicBool,
    cancel: Mutex<Option<Arc<AtomicBool>>>,
}

/// How long a request waits for a cancelled preview to let go of the slot.
pub const PREVIEW_HANDOVER: Duration = Duration::from_secs(3);

/// The right to run a preview; the next one can start when it is dropped.
#[derive(Debug)]
pub struct PreviewSlot {
    state: Arc<PreviewState>,
    cancel: Arc<AtomicBool>,
}

impl PreviewSlot {
    /// Set to stop the preview that holds the slot (its request went away).
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }
}

impl Drop for PreviewSlot {
    fn drop(&mut self) {
        *self.state.cancel.lock().unwrap_or_else(|e| e.into_inner()) = None;
        self.state.busy.store(false, Ordering::Release);
    }
}

impl FilterService {
    /// `server_domain` names the SOA of blocked answers.
    pub fn new(
        data_dir: &Path,
        section: FilteringSection,
        server_domain: netronym_proto::Name,
    ) -> Result<FilterService, String> {
        let catalog = Arc::new(CatalogLink::default());
        let store = ListStore::new(data_dir, &section)?.with_catalog(catalog.clone());
        validate_upstreams(&section.config)?;
        let pauses = Arc::new(PauseTable::new(load_pauses(data_dir)));
        let current = RwLock::new(Arc::new(
            build(&section, &store)?.with_pauses(pauses.clone()),
        ));
        Ok(FilterService {
            server_domain,
            data_dir: data_dir.to_path_buf(),
            config: RwLock::new(Arc::new((section, store))),
            current,
            pauses,
            pause_write: Mutex::new(()),
            rebuilding: Mutex::new(()),
            wake: tokio::sync::Notify::new(),
            trial: Arc::new(crate::trial::TrialTracker::new(netronym_stats::now_ms())),
            preview: Arc::new(PreviewState::default()),
            revision: AtomicU64::new(netronym_stats::now_ms() as u64),
            catalog,
            events: OnceLock::new(),
            pause_changed: Arc::new(tokio::sync::Notify::new()),
        })
    }

    /// The catalog whose list entries give lists their other addresses.
    pub fn set_catalog(&self, catalog: Arc<crate::catalog::CatalogService>) {
        self.catalog.set(catalog);
    }

    /// Where filtering changes are announced.
    pub fn set_events(&self, events: Arc<EventHub>) {
        let _ = self.events.set(events);
    }

    /// Changes whenever the filtering configuration or a pause changes on this node (it
    /// starts at the startup time in milliseconds, so it differs after a restart); clients
    /// compare it for equality. List content refreshes do not change it.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::SeqCst)
    }

    fn bump(&self) -> u64 {
        self.revision.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn publish(&self, kinds: Vec<EventKind>) {
        if let Some(hub) = self.events.get() {
            for k in kinds {
                hub.publish(k);
            }
        }
    }

    /// The slot for a preview, or `None` while another one runs.
    pub fn try_preview(&self) -> Option<PreviewSlot> {
        self.preview
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()?;
        let cancel = Arc::new(AtomicBool::new(false));
        *self
            .preview
            .cancel
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(cancel.clone());
        Some(PreviewSlot {
            state: self.preview.clone(),
            cancel,
        })
    }

    /// Like [`try_preview`](Self::try_preview), but when the slot is held by a preview whose
    /// request has been cancelled, waits up to `wait` for it to stop. A preview that is still
    /// wanted is never waited for.
    pub async fn preview_slot(&self, wait: Duration) -> Option<PreviewSlot> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(slot) = self.try_preview() {
                return Some(slot);
            }
            let cancelled = self
                .preview
                .cancel
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_ref()
                .is_some_and(|c| c.load(Ordering::Relaxed));
            if !cancelled || tokio::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Trial list counters and over-blocking suspects.
    pub fn trial(&self) -> &crate::trial::TrialTracker {
        &self.trial
    }

    /// The name used in the SOA of blocked answers.
    pub fn server_domain(&self) -> &netronym_proto::Name {
        &self.server_domain
    }

    /// The filtering state for new queries.
    pub fn current(&self) -> Arc<Filtering> {
        self.current
            .read()
            .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
    }

    fn config(&self) -> Arc<(FilteringSection, ListStore)> {
        self.config
            .read()
            .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
    }

    /// The pauses as saved (expired ones included until the next change).
    pub fn pauses(&self) -> Pauses {
        self.pauses.get()
    }

    /// When the pause of `target` ends, if it is running.
    pub fn pause_until(&self, target: PauseTarget<'_>, now: Timestamp) -> Option<Timestamp> {
        self.pauses.get().active(target, now)
    }

    /// Pauses `target` until `until` (`None` resumes), saving `<data_dir>/pauses.json`. Returns
    /// the end now in effect for `target`.
    pub fn set_pause(
        &self,
        target: PauseTarget<'_>,
        until: Option<Timestamp>,
    ) -> Result<Option<Timestamp>, String> {
        let until = until.and_then(|t| Timestamp::from_second(t.as_second()).ok());
        self.change_pauses(|p| p.set(target, until))?;
        Ok(self.pause_until(target, Timestamp::now()))
    }

    /// Moves a group's or client's pause to its new name.
    pub fn rename_pause(&self, target: PauseTarget<'_>, new_name: &str) -> Result<(), String> {
        self.change_pauses(|p| p.rename(target, new_name))
    }

    /// Replaces every pause (a cluster secondary taking the primary's). Whether anything
    /// changed.
    pub fn replace_pauses(&self, new: Pauses) -> Result<bool, String> {
        let _w = self.pause_write.lock().unwrap_or_else(|e| e.into_inner());
        if self.pauses.get() == new {
            return Ok(false);
        }
        let old = self.pauses.get();
        save_pauses(&self.data_dir, &new)?;
        self.pauses.replace(new.clone());
        self.pauses_changed(&old, &new);
        Ok(true)
    }

    /// Bumps the revision and announces the pauses that started or ended.
    fn pauses_changed(&self, old: &Pauses, new: &Pauses) {
        let rev = self.bump();
        self.publish(pause_events(
            old,
            new,
            Timestamp::now(),
            self.section().config.protection,
            rev,
            None,
        ));
        self.pause_changed.notify_one();
    }

    /// Edits a copy of the pauses, drops the ended ones and, when the edit changed anything
    /// (against the old pauses without their ended ones), saves it before the shared table takes
    /// it. An edit that changes nothing leaves an ended pause for the expiry watcher to announce.
    fn change_pauses(&self, f: impl FnOnce(&mut Pauses)) -> Result<(), String> {
        let _w = self.pause_write.lock().unwrap_or_else(|e| e.into_inner());
        let old = self.pauses.get();
        let now = Timestamp::now();
        let mut live_old = old.clone();
        live_old.prune(now);
        let mut new = old.clone();
        f(&mut new);
        new.prune(now);
        if new == live_old {
            return Ok(());
        }
        save_pauses(&self.data_dir, &new)?;
        self.pauses.replace(new.clone());
        self.pauses_changed(&old, &new);
        Ok(())
    }

    /// The current configuration.
    pub fn section(&self) -> FilteringSection {
        self.config().0.clone()
    }

    /// The serving section and the state built from it, as one consistent pair: a
    /// reconfiguration replaces both under both locks.
    pub fn serving(&self) -> (FilteringSection, Arc<Filtering>) {
        let config = self.config.read().unwrap_or_else(|e| e.into_inner());
        let current = self.current.read().unwrap_or_else(|e| e.into_inner());
        (config.0.clone(), current.clone())
    }

    /// The list store of the current configuration.
    pub fn store(&self) -> StoreRef {
        StoreRef(self.config())
    }

    /// Replaces the configuration (a reload): the new state is built from the cached lists at
    /// once (pauses are kept outside the state: every rebuild shares the same pause table), and
    /// lists not downloaded yet are fetched by the updater right away. On an error nothing
    /// changes.
    pub fn reconfigure(&self, section: FilteringSection) -> Result<bool, String> {
        let old = self.config();
        if old.0 == section {
            return Ok(false);
        }
        let was_on = old.0.config.protection;
        if build_inputs(&old.0) == build_inputs(&section) {
            // Only the staleness thresholds changed: the compiled lists stay.
            let _one = self.rebuilding.lock().unwrap_or_else(|e| e.into_inner());
            let store =
                ListStore::new(&self.data_dir, &section)?.with_catalog(self.catalog.clone());
            let stale = store.drop_stale_mirrors();
            let mut config = self.config.write().unwrap_or_else(|e| e.into_inner());
            *config = Arc::new((section, store));
            drop(config);
            if stale {
                self.wake.notify_one();
            }
            self.announce_change(was_on);
            return Ok(true);
        }
        let store = ListStore::new(&self.data_dir, &section)?.with_catalog(self.catalog.clone());
        validate_upstreams(&section.config)?;
        let config = Arc::new((section, store));
        let f = build_off_thread(&config)?.with_pauses(self.pauses.clone());
        let (section, store) = Arc::try_unwrap(config).map_err(|_| "filtering busy".to_string())?;
        let new_lists = section.lists.clone();
        let (old_config, old) = {
            let mut config = self.config.write().unwrap_or_else(|e| e.into_inner());
            let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
            (
                std::mem::replace(&mut *config, Arc::new((section, store))),
                std::mem::replace(&mut *current, Arc::new(f)),
            )
        };
        let old_lists = old_config.0.lists.clone();
        self.trial.config_changed(&old_lists, &new_lists);
        let store = self.store();
        store.drop_stale_mirrors();
        for l in new_lists.iter().filter(|l| l.enabled) {
            let was_active = old_lists.iter().any(|o| {
                o.id == l.id && o.enabled && o.url == l.url && o.kind == l.kind && o.mode == l.mode
            });
            if !was_active {
                store.mark_loaded(l);
            }
        }
        drop(old);
        if let Some(f) = RETURN_FREED_MEMORY.get() {
            f();
        }
        self.wake.notify_one();
        self.announce_change(was_on);
        Ok(true)
    }

    /// After a configuration change: bumps the revision and tells about it (and about the
    /// protection switch when it moved).
    fn announce_change(&self, was_on: bool) {
        let rev = self.bump();
        let (section, f) = self.serving();
        let mut kinds = Vec::new();
        if section.config.protection != was_on {
            let now = Timestamp::now();
            kinds.push(EventKind::Protection(ProtectionEvent {
                protection: section.config.protection,
                active: f.protection_at(now),
                paused_until: f.paused_until().filter(|t| *t > now).map(|t| t.to_string()),
                revision: rev,
                cause: ProtectionCause::Switch,
            }));
        }
        kinds.push(EventKind::Filtering(FilteringEvent { revision: rev }));
        self.publish(kinds);
    }

    /// Refreshes the lists that are due and rebuilds the state if anything changed (the pauses
    /// carry over).
    pub async fn refresh(
        self: &Arc<Self>,
        http: &HttpSettings,
        force: bool,
    ) -> Vec<(u32, RefreshOutcome)> {
        let config = self.config();
        let report = config.1.refresh(http, force, None).await;
        if report
            .iter()
            .any(|(_, o)| matches!(o, RefreshOutcome::Updated { .. }))
        {
            self.rebuild_async().await;
        }
        report
    }

    /// [`rebuild`](Self::rebuild) on a blocking thread, for callers on the async runtime: a
    /// rebuild takes seconds with large lists and would keep a runtime worker from serving.
    pub async fn rebuild_async(self: &Arc<Self>) {
        let this = self.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || this.rebuild()).await {
            tracing::warn!(error = %e, "filtering not reloaded");
        }
    }

    /// Rebuilds from the cached lists and the hosts files. Blocks: async callers use
    /// [`rebuild_async`](Self::rebuild_async).
    pub fn rebuild(&self) {
        // One rebuild at a time: each holds the lists' text and a new engine next to the
        // current one.
        let _one = self.rebuilding.lock().unwrap_or_else(|e| e.into_inner());
        let config = self.config();
        match build_off_thread(&config) {
            Ok(f) => {
                let f = f.with_pauses(self.pauses.clone());
                let old = {
                    // A reconfiguration in between built its own state: keep it.
                    let cfg = self.config.read().unwrap_or_else(|e| e.into_inner());
                    if !Arc::ptr_eq(&cfg, &config) {
                        return;
                    }
                    let mut current = self.current.write().unwrap_or_else(|e| e.into_inner());
                    std::mem::replace(&mut *current, Arc::new(f))
                };
                drop(old);
                if let Some(f) = RETURN_FREED_MEMORY.get() {
                    f();
                }
                tracing::info!(
                    rules = self.current().filter().block.rule_count(),
                    "filtering rules reloaded"
                );
            }
            Err(e) => tracing::warn!(error = %e, "filtering not reloaded"),
        }
    }

    /// Announces pauses as they end: sleeps until the earliest running pause ends (or a pause
    /// changes), then publishes `expired` events and bumps the revision.
    pub fn spawn_pause_expiry(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let Some(svc) = Weak::upgrade(&this) else {
                    return;
                };
                let (snap, t0) = (svc.pauses(), Timestamp::now());
                let end = snap
                    .global
                    .iter()
                    .chain(snap.groups.values())
                    .chain(snap.clients.values())
                    .filter(|u| **u > t0)
                    .min()
                    .copied();
                let wait = end.map(|u| {
                    Duration::from_millis((u.as_millisecond() - t0.as_millisecond()).max(0) as u64)
                });
                // Not holding the service while asleep lets it be dropped.
                let changed = svc.pause_changed.clone();
                drop(svc);
                let changed = match wait {
                    Some(w) => tokio::select! {
                        _ = tokio::time::sleep(w) => false,
                        _ = changed.notified() => true,
                    },
                    None => {
                        changed.notified().await;
                        true
                    }
                };
                if changed {
                    continue;
                }
                let Some(svc) = Weak::upgrade(&this) else {
                    return;
                };
                let kinds = pause_events_at(
                    &snap,
                    t0,
                    &snap,
                    Timestamp::now(),
                    svc.section().config.protection,
                    0,
                    Some(PauseCause::Expired),
                );
                if !kinds.is_empty() {
                    let rev = svc.bump();
                    svc.publish(kinds.into_iter().map(|k| with_revision(k, rev)).collect());
                }
            }
        })
    }

    /// Refreshes on the configured interval (checking every 10 minutes which lists are due, and
    /// at once after a reconfiguration) and re-reads changed hosts files.
    pub fn spawn_updater(self: &Arc<Self>, http: HttpSettings) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut hosts_seen = read_hosts(&this.config().0.hosts_paths()).1;
            let mut tick = tokio::time::interval(Duration::from_secs(600));
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = this.wake.notified() => {}
                }
                let config = this.config();
                let http = HttpSettings {
                    max_size: config.1.max_size(),
                    ..http.clone()
                };
                let report = config.1.refresh(&http, false, None).await;
                let lists_changed = report
                    .iter()
                    .any(|(_, o)| matches!(o, RefreshOutcome::Updated { .. }));
                let hosts_now = read_hosts(&config.0.hosts_paths()).1;
                if lists_changed || hosts_now != hosts_seen {
                    hosts_seen = hosts_now;
                    this.rebuild_async().await;
                }
            }
        })
    }
}

/// A new random object id (UUID v4, lowercase) for a client or a group.
pub fn new_object_id() -> String {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        panic!("the operating system's random number generator failed");
    }
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = data_encoding::HEXLOWER.encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Gives every group and client whose id is empty, invalid or repeated a new id; returns how many
/// it changed. A repeated id keeps its first owner (a copied TOML block gets a new one).
pub fn assign_ids(section: &mut FilteringSection) -> usize {
    let mut seen = std::collections::HashSet::new();
    let mut changed = 0;
    let ids = section
        .config
        .groups
        .iter_mut()
        .map(|g| &mut g.id)
        .chain(section.config.clients.iter_mut().map(|c| &mut c.id));
    for id in ids {
        if !netronym_filter::is_object_id(&id.to_ascii_lowercase())
            || !seen.insert(id.to_ascii_lowercase())
        {
            *id = new_object_id();
            seen.insert(id.clone());
            changed += 1;
        }
    }
    changed
}

#[cfg(test)]
mod tests;
