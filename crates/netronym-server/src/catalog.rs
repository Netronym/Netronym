//! The list and service catalogs at run time: stored copies, downloads and the layering over
//! the built-in copy.
//!
//! The catalogs live in Netronym/Catalog on GitHub (an index plus source documents; see
//! `netronym_filter::catalog`). The binary has a copy compiled in; this service downloads the
//! current one (daily by default, through the forwarders and proxy like filter lists), validates
//! it, keeps it in `<data_dir>/catalog/` and layers it over the built-in copy: downloaded
//! entries add to and replace built-in ones with the same key, so a download never removes a
//! service. A bad download changes nothing.
//!
//! ```toml
//! [catalog]
//! enabled = true               # download the catalogs (the built-in copy is used otherwise)
//! lists_url = "https://raw.githubusercontent.com/Netronym/Catalog/main/lists.json"
//! services_url = "https://raw.githubusercontent.com/Netronym/Catalog/main/services.json"
//! update_interval_hours = 24   # 1 to 720
//! ```
//!
//! A URL may also be a local path (or `file://`), for tests and air-gapped use; the sources are
//! then relative to the index file.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use netronym_client::http::{Download, HttpSettings, Validators, download};
use netronym_filter::catalog::{
    Bundle, CatalogKind, Index, IndexSource, ListCatalog, MAX_INDEX_BYTES, built_in, merge_lists,
    validate_source,
};
use netronym_filter::services::{self, merge_services};
use serde::{Deserialize, Serialize};

use crate::filterlists::FilterService;

pub use netronym_filter::catalog::MAX_SOURCE_BYTES;

pub const DEFAULT_LISTS_URL: &str =
    "https://raw.githubusercontent.com/Netronym/Catalog/main/lists.json";
pub const DEFAULT_SERVICES_URL: &str =
    "https://raw.githubusercontent.com/Netronym/Catalog/main/services.json";

const FIRST_DELAY: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(3600);
const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// A stored bundle holds the index and every source.
const MAX_STORED_BYTES: u64 = 16 * MAX_SOURCE_BYTES as u64;

/// `[catalog]` in `netronym.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    /// Download the catalogs; off: only the built-in copy is used.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The list catalog's index: an `http(s)` URL, a `file://` URL or an absolute path.
    #[serde(default = "default_lists_url")]
    pub lists_url: String,
    /// The service catalog's index.
    #[serde(default = "default_services_url")]
    pub services_url: String,
    /// Hours between downloads, 1 to 720.
    #[serde(default = "default_interval")]
    pub update_interval_hours: u32,
}

fn yes() -> bool {
    true
}

fn default_lists_url() -> String {
    DEFAULT_LISTS_URL.into()
}

fn default_services_url() -> String {
    DEFAULT_SERVICES_URL.into()
}

fn default_interval() -> u32 {
    24
}

impl Default for CatalogConfig {
    fn default() -> Self {
        CatalogConfig {
            enabled: true,
            lists_url: default_lists_url(),
            services_url: default_services_url(),
            update_interval_hours: default_interval(),
        }
    }
}

impl CatalogConfig {
    pub fn validate(&self) -> Result<(), String> {
        for (key, value) in [
            ("lists_url", &self.lists_url),
            ("services_url", &self.services_url),
        ] {
            let ok = if is_remote(value) {
                url::Url::parse(value).is_ok_and(|u| u.host_str().is_some())
            } else {
                value.starts_with('/') || value.starts_with("file://")
            };
            if !ok {
                return Err(format!(
                    "catalog.{key}: {value:?} is not an http(s) URL, a file:// URL or an absolute path"
                ));
            }
        }
        if !(1..=720).contains(&self.update_interval_hours) {
            return Err("catalog.update_interval_hours: must be 1 to 720".into());
        }
        Ok(())
    }

    fn url(&self, kind: CatalogKind) -> &str {
        match kind {
            CatalogKind::Lists => &self.lists_url,
            CatalogKind::Services => &self.services_url,
        }
    }

    fn interval(&self) -> Duration {
        Duration::from_secs(u64::from(self.update_interval_hours) * 3600)
    }
}

fn is_remote(url: &str) -> bool {
    url.starts_with("http://") || url.starts_with("https://")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Where a part's entries come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Only the copy compiled into the binary.
    BuiltIn,
    /// The downloaded copy on top of the built-in one.
    Downloaded,
}

/// A catalog source, for display.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct SourceInfo {
    pub id: String,
    pub name: String,
    pub homepage: Option<String>,
    pub license: Option<String>,
}

impl From<&IndexSource> for SourceInfo {
    fn from(s: &IndexSource) -> SourceInfo {
        SourceInfo {
            id: s.id.clone(),
            name: s.name.clone(),
            homepage: s.homepage.clone(),
            license: s.license.clone(),
        }
    }
}

/// The state of one catalog (lists or services).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PartStatus {
    pub origin: Origin,
    /// The configured index URL.
    pub url: String,
    /// Unix time of the copy on top (built into the binary or downloaded).
    pub updated_at: u64,
    /// Unix time of the built-in copy.
    pub built_in_at: u64,
    /// Unix time of the last download attempt since the server started.
    pub checked_at: Option<u64>,
    /// Why the last attempt failed.
    pub error: Option<String>,
    /// Entries in use.
    pub entries: usize,
    /// Entries left out as invalid.
    pub skipped: usize,
    /// The sources of the copy on top.
    pub sources: Vec<SourceInfo>,
}

/// The state of both catalogs.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CatalogStatus {
    pub enabled: bool,
    pub lists: PartStatus,
    pub services: PartStatus,
}

struct Part {
    /// The downloaded copy and the sources whose lists may be local paths.
    overlay: Option<(Bundle, BTreeSet<String>)>,
    checked_at: Option<u64>,
    error: Option<String>,
    entries: usize,
    skipped: usize,
    next_due: Instant,
}

struct State {
    lists: Part,
    services: Part,
    config_seen: CatalogConfig,
}

impl State {
    fn part(&mut self, kind: CatalogKind) -> &mut Part {
        match kind {
            CatalogKind::Lists => &mut self.lists,
            CatalogKind::Services => &mut self.services,
        }
    }
}

/// The catalogs in use and their downloads.
pub struct CatalogService {
    data_dir: PathBuf,
    state: Mutex<State>,
    lists: RwLock<Arc<ListCatalog>>,
    wake: tokio::sync::Notify,
}

fn file_of(data_dir: &Path, kind: CatalogKind) -> PathBuf {
    data_dir
        .join("catalog")
        .join(format!("{}.json", kind.name()))
}

/// The stored copy of `kind` when it is usable with `url`.
fn read_stored(data_dir: &Path, kind: CatalogKind, url: &str) -> Option<Bundle> {
    let path = file_of(data_dir, kind);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "cannot read the stored catalog");
            return None;
        }
    };
    if meta.len() > MAX_STORED_BYTES {
        tracing::warn!(path = %path.display(), "the stored catalog is too large; ignored");
        return None;
    }
    let bundle = match std::fs::read(&path)
        .map_err(|e| e.to_string())
        .and_then(|b| Bundle::parse(&b, kind, |b| local_sources(&b.index_url, &b.index)))
    {
        Ok(b) => b,
        Err(e) => {
            tracing::warn!(path = %path.display(), error = %e, "the stored catalog is corrupt; ignored");
            return None;
        }
    };
    if bundle.index_url != url {
        tracing::info!(
            kind = kind.name(),
            "the stored catalog is from another URL; ignored"
        );
        return None;
    }
    if bundle.fetched_at < built_in(kind).fetched_at {
        tracing::info!(
            kind = kind.name(),
            "the stored catalog is older than the built-in one; ignored"
        );
        return None;
    }
    Some(bundle)
}

/// The stored copy of `kind` as an overlay.
fn stored_overlay(
    data_dir: &Path,
    kind: CatalogKind,
    url: &str,
) -> Option<(Bundle, BTreeSet<String>)> {
    read_stored(data_dir, kind, url).map(|b| {
        let paths = local_sources(&b.index_url, &b.index);
        (b, paths)
    })
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    static WRITES: AtomicU64 = AtomicU64::new(0);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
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

impl CatalogService {
    /// Reads the stored copies. The service catalog is built but not installed (see
    /// [`CatalogService::install_services`]).
    pub fn new(data_dir: &Path, config: &CatalogConfig) -> Arc<CatalogService> {
        let part = |kind| {
            let local = !is_remote(config.url(kind));
            let overlay = config
                .enabled
                .then(|| stored_overlay(data_dir, kind, config.url(kind)))
                .flatten();
            Part {
                overlay,
                checked_at: None,
                error: None,
                entries: 0,
                skipped: 0,
                next_due: Instant::now() + if local { Duration::ZERO } else { FIRST_DELAY },
            }
        };
        let service = Arc::new(CatalogService {
            data_dir: data_dir.to_path_buf(),
            state: Mutex::new(State {
                lists: part(CatalogKind::Lists),
                services: part(CatalogKind::Services),
                config_seen: config.clone(),
            }),
            lists: RwLock::new(Arc::new(ListCatalog::default())),
            wake: tokio::sync::Notify::new(),
        });
        service.rebuild_lists();
        service.count_services();
        service
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Merges the lists of the built-in copy and the overlay.
    fn rebuild_lists(&self) {
        let mut st = self.state();
        let built = built_in(CatalogKind::Lists);
        let none = BTreeSet::new();
        let merged = st
            .lists
            .overlay
            .as_ref()
            .and_then(|(b, paths)| merge_lists(&[(built, &none), (b, paths)]).ok())
            .or_else(|| merge_lists(&[(built, &none)]).ok())
            .unwrap_or_default();
        st.lists.entries = merged.lists.len();
        st.lists.skipped = merged.skipped;
        drop(st);
        *self.lists.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(merged);
    }

    fn merged_services(&self) -> (services::ServiceCatalog, usize) {
        let st = self.state();
        let built = built_in(CatalogKind::Services);
        st.services
            .overlay
            .as_ref()
            .and_then(|(b, _)| merge_services(&[(built, false), (b, false)]).ok())
            .or_else(|| merge_services(&[(built, false)]).ok())
            .unwrap_or_default()
    }

    fn count_services(&self) {
        let (catalog, skipped) = self.merged_services();
        let mut st = self.state();
        st.services.entries = catalog.len();
        st.services.skipped = skipped;
    }

    /// Makes the service catalog (built-in plus downloaded) the one in use. Returns whether
    /// the blocking rules changed.
    pub fn install_services(&self) -> bool {
        let (catalog, skipped) = self.merged_services();
        {
            let mut st = self.state();
            st.services.entries = catalog.len();
            st.services.skipped = skipped;
        }
        services::install(catalog)
    }

    /// The list catalog in use.
    pub fn lists(&self) -> Arc<ListCatalog> {
        self.lists.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Makes the update task look at the configuration again (after a reload).
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// The state of both catalogs.
    pub fn status(&self, cfg: &CatalogConfig) -> CatalogStatus {
        let st = self.state();
        let part = |kind: CatalogKind, p: &Part| {
            let built = built_in(kind);
            let top = p.overlay.as_ref().map_or(built, |(b, _)| b);
            PartStatus {
                origin: if p.overlay.is_some() {
                    Origin::Downloaded
                } else {
                    Origin::BuiltIn
                },
                url: cfg.url(kind).to_owned(),
                updated_at: top.fetched_at,
                built_in_at: built.fetched_at,
                checked_at: p.checked_at,
                error: p.error.clone(),
                entries: p.entries,
                skipped: p.skipped,
                sources: top.index.sources.iter().map(SourceInfo::from).collect(),
            }
        };
        CatalogStatus {
            enabled: cfg.enabled,
            lists: part(CatalogKind::Lists, &st.lists),
            services: part(CatalogKind::Services, &st.services),
        }
    }

    /// Downloads both catalogs. A catalog that fails keeps its previous copy and records the
    /// error. When the services' rules changed the filters are rebuilt.
    pub async fn refresh(
        &self,
        cfg: &CatalogConfig,
        http: &HttpSettings,
        filters: &Arc<FilterService>,
    ) -> CatalogStatus {
        let mut kept = false;
        for kind in [CatalogKind::Lists, CatalogKind::Services] {
            let url = cfg.url(kind);
            let outcome = match fetch_bundle(kind, url, http).await {
                Ok(bundle) => self.keep(kind, bundle),
                Err(e) => Err(e),
            };
            let mut st = self.state();
            let p = st.part(kind);
            match outcome {
                // The configuration changed during the download: the bundle was dropped and
                // `follow` takes care of the catalog.
                Ok(false) => {}
                Ok(true) => {
                    kept = true;
                    p.checked_at = Some(now());
                    p.error = None;
                    p.next_due = Instant::now() + cfg.interval();
                }
                Err(e) => {
                    tracing::warn!(kind = kind.name(), url, error = %e, "cannot download the catalog");
                    p.checked_at = Some(now());
                    p.error = Some(e);
                    p.next_due = Instant::now() + RETRY;
                }
            }
        }
        if kept {
            self.rebuild_lists();
            if self.install_services() {
                filters.rebuild_async().await;
            }
        }
        let st = self.state();
        tracing::info!(
            lists = st.lists.entries,
            services = st.services.entries,
            "catalogs refreshed"
        );
        drop(st);
        self.status(cfg)
    }

    /// Stores a downloaded bundle and makes it the overlay. Returns `false`, and drops the
    /// bundle, when the catalogs were turned off or this one's URL changed since the download.
    fn keep(&self, kind: CatalogKind, bundle: Bundle) -> Result<bool, String> {
        let current =
            |st: &State| st.config_seen.enabled && st.config_seen.url(kind) == bundle.index_url;
        if !current(&self.state()) {
            return Ok(false);
        }
        let bytes = serde_json::to_vec(&bundle).map_err(|e| e.to_string())?;
        let path = file_of(&self.data_dir, kind);
        write_atomic(&path, &bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        let paths = local_sources(&bundle.index_url, &bundle.index);
        let mut st = self.state();
        if !current(&st) {
            return Ok(false);
        }
        st.part(kind).overlay = Some((bundle, paths));
        Ok(true)
    }

    /// Downloads when due, and follows changes of `[catalog]`.
    pub fn spawn(
        self: &Arc<Self>,
        config: impl Fn() -> CatalogConfig + Send + 'static,
        http: impl Fn() -> HttpSettings + Send + 'static,
        filters: Arc<FilterService>,
    ) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                let cfg = config();
                let (changed, seen) = {
                    let st = this.state();
                    (st.config_seen != cfg, st.config_seen.clone())
                };
                if changed {
                    this.follow(&seen, &cfg, &filters).await;
                }
                if cfg.enabled {
                    let due = {
                        let st = this.state();
                        let now = Instant::now();
                        st.lists.next_due <= now || st.services.next_due <= now
                    };
                    if due {
                        this.refresh(&cfg, &http(), &filters).await;
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_secs(60)) => {}
                    () = this.wake.notified() => {}
                }
            }
        })
    }

    /// Applies a changed `[catalog]`: off drops the downloaded copies from use, another URL
    /// drops that catalog's copy. A stored copy that fits the new settings (turned on again,
    /// or back to its URL) is read again; otherwise the built-in one applies until the next
    /// download.
    async fn follow(&self, old: &CatalogConfig, new: &CatalogConfig, filters: &Arc<FilterService>) {
        {
            let mut st = self.state();
            for kind in [CatalogKind::Lists, CatalogKind::Services] {
                let p = st.part(kind);
                if !new.enabled || old.url(kind) != new.url(kind) {
                    p.overlay = None;
                    p.error = None;
                }
                if new.enabled && (!old.enabled || old.url(kind) != new.url(kind)) {
                    p.overlay = stored_overlay(&self.data_dir, kind, new.url(kind));
                    p.next_due = Instant::now();
                }
            }
            st.config_seen = new.clone();
        }
        self.rebuild_lists();
        if self.install_services() {
            filters.rebuild_async().await;
        }
    }
}

/// Where a source of the index at `index_url` is: a URL, or a local path.
pub fn resolve_source(index_url: &str, source_url: &str) -> Result<String, String> {
    if is_remote(index_url) {
        let base = url::Url::parse(index_url).map_err(|e| format!("{index_url}: {e}"))?;
        let joined = base
            .join(source_url)
            .map_err(|e| format!("{source_url}: {e}"))?;
        if !matches!(joined.scheme(), "http" | "https") {
            return Err("only http(s) sources from a remote index".into());
        }
        return Ok(joined.to_string());
    }
    if is_remote(source_url) {
        return Ok(source_url.to_owned());
    }
    let path = source_url.strip_prefix("file://").unwrap_or(source_url);
    if path.starts_with('/') {
        return Ok(path.to_owned());
    }
    let index = index_url.strip_prefix("file://").unwrap_or(index_url);
    let dir = Path::new(index).parent().unwrap_or(Path::new("."));
    Ok(dir.join(path).to_string_lossy().into_owned())
}

/// The ids of the sources that are local files, whose lists may be local paths. A remote
/// source never is, whatever the index is.
fn local_sources(index_url: &str, index: &Index) -> BTreeSet<String> {
    index
        .sources
        .iter()
        .filter(|s| resolve_source(index_url, &s.url).is_ok_and(|l| !is_remote(&l)))
        .map(|s| s.id.clone())
        .collect()
}

async fn fetch(location: &str, max_size: usize, http: &HttpSettings) -> Result<Vec<u8>, String> {
    if is_remote(location) {
        let settings = HttpSettings {
            max_size,
            timeout: FETCH_TIMEOUT,
            ..http.clone()
        };
        return match download(location, &Validators::default(), &settings).await {
            Ok(Download::Body { body, .. }) => Ok(body),
            Ok(Download::NotModified) => Err(format!("{location}: unexpected 304")),
            Err(e) => Err(format!("{location}: {e}")),
        };
    }
    let path = location
        .strip_prefix("file://")
        .unwrap_or(location)
        .to_owned();
    tokio::task::spawn_blocking(move || match std::fs::metadata(&path) {
        Ok(m) if m.len() as usize > max_size => Err(format!("{path} exceeds {max_size} bytes")),
        Ok(_) => std::fs::read(&path).map_err(|e| format!("{path}: {e}")),
        Err(e) => Err(format!("{path}: {e}")),
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Downloads the index at `index_url` and every source, and checks them.
async fn fetch_bundle(
    kind: CatalogKind,
    index_url: &str,
    http: &HttpSettings,
) -> Result<Bundle, String> {
    let index = Index::parse(&fetch(index_url, MAX_INDEX_BYTES, http).await?)?;
    let mut sources = std::collections::BTreeMap::new();
    for src in &index.sources {
        let location =
            resolve_source(index_url, &src.url).map_err(|e| format!("source {}: {e}", src.id))?;
        let body = fetch(&location, MAX_SOURCE_BYTES, http).await?;
        let doc: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|e| format!("source {}: invalid JSON: {e}", src.id))?;
        validate_source(kind, &doc, !is_remote(&location))
            .map_err(|e| format!("source {}: {e}", src.id))?;
        sources.insert(src.id.clone(), doc);
    }
    let bundle = Bundle {
        format: 1,
        kind,
        fetched_at: now(),
        index_url: index_url.to_owned(),
        commit: None,
        index,
        sources,
    };
    bundle.validate_with(&local_sources(index_url, &bundle.index))?;
    Ok(bundle)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use netronym_client::{Ipv6Mode, SystemResolver, TlsSettings};
    use serde_json::json;

    use super::*;

    fn http() -> HttpSettings {
        HttpSettings {
            tls: TlsSettings::system(),
            resolver: Arc::new(SystemResolver),
            ipv6_mode: Ipv6Mode::Disabled,
            proxy: None,
            timeout: Duration::from_secs(5),
            max_size: 1 << 20,
            user_agent: "test".into(),
        }
    }

    /// A local catalog: indexes and one own source each.
    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Fixture {
            let f = Fixture {
                dir: tempfile::tempdir().unwrap(),
            };
            f.write(
                "lists.json",
                &json!({"version": 1, "sources": [{"id": "own", "name": "Own", "url": "own-lists.json"}]}),
            );
            f.write(
                "own-lists.json",
                &json!({"filters": [
                    {"filterKey": "my_list", "filterId": 1, "name": "My List", "groupId": 1, "tags": [1],
                     "downloadUrl": "/srv/my-list.txt"},
                ], "groups": [{"groupId": 1, "groupName": "Mine", "displayNumber": 1}],
                   "tags": [{"tagId": 1, "keyword": "lang:de"}]}),
            );
            f.write(
                "services.json",
                &json!({"version": 1, "sources": [{"id": "own", "name": "Own", "url": "own-services.json"}]}),
            );
            f.write(
                "own-services.json",
                &json!({"blocked_services": [
                    {"id": "my_service", "name": "My Service", "group": "other", "rules": ["||my.example^"]},
                ], "groups": []}),
            );
            f
        }

        fn path(&self, name: &str) -> String {
            self.dir.path().join(name).to_string_lossy().into_owned()
        }

        fn write(&self, name: &str, v: &serde_json::Value) {
            std::fs::write(self.path(name), serde_json::to_vec(v).unwrap()).unwrap();
        }

        fn config(&self) -> CatalogConfig {
            CatalogConfig {
                lists_url: self.path("lists.json"),
                services_url: self.path("services.json"),
                ..Default::default()
            }
        }

        fn data(&self) -> PathBuf {
            self.dir.path().join("data")
        }
    }

    fn filters(dir: &Path) -> Arc<FilterService> {
        let config = crate::Config::from_toml(
            "[filtering]\nhosts_files = []\n",
            Path::new("/etc/netronym/netronym.toml"),
        )
        .unwrap();
        Arc::new(FilterService::new(dir, config.filtering, netronym_proto::Name::root()).unwrap())
    }

    fn keys(c: &CatalogService) -> Vec<String> {
        c.lists().lists.iter().map(|l| l.key.clone()).collect()
    }

    #[test]
    fn defaults_and_validation() {
        let c = CatalogConfig::default();
        assert!(c.enabled && c.update_interval_hours == 24);
        assert_eq!(c.lists_url, DEFAULT_LISTS_URL);
        assert_eq!(c.services_url, DEFAULT_SERVICES_URL);
        assert!(c.validate().is_ok());
        let parsed: CatalogConfig = toml::from_str("enabled = false").unwrap();
        assert!(!parsed.enabled && parsed.services_url == DEFAULT_SERVICES_URL);
        assert!(toml::from_str::<CatalogConfig>("bogus = 1").is_err());
        let bad = |c: CatalogConfig| c.validate().unwrap_err();
        let with = |f: &dyn Fn(&mut CatalogConfig)| {
            let mut c = CatalogConfig::default();
            f(&mut c);
            c
        };
        assert!(
            bad(with(&|c| c.lists_url = "ftp://example.org/x.json".into())).contains("lists_url")
        );
        assert!(
            bad(with(&|c| c.services_url = "relative/path.json".into())).contains("services_url")
        );
        assert!(bad(with(&|c| c.update_interval_hours = 0)).contains("update_interval_hours"));
        assert!(bad(with(&|c| c.update_interval_hours = 721)).contains("update_interval_hours"));
        assert!(
            with(&|c| c.lists_url = "file:///srv/lists.json".into())
                .validate()
                .is_ok()
        );
        assert!(
            with(&|c| c.services_url = "/srv/services.json".into())
                .validate()
                .is_ok()
        );
        assert!(with(&|c| c.update_interval_hours = 720).validate().is_ok());
    }

    #[test]
    fn sources_resolve_against_the_index() {
        let r = resolve_source;
        let idx = "https://example.org/cat/lists.json";
        assert_eq!(
            r(idx, "mirror/a.json").unwrap(),
            "https://example.org/cat/mirror/a.json"
        );
        assert_eq!(
            r(idx, "https://other.example/a.json").unwrap(),
            "https://other.example/a.json"
        );
        assert_eq!(r(idx, "/abs.json").unwrap(), "https://example.org/abs.json");
        assert!(
            r(idx, "file:///etc/passwd")
                .unwrap_err()
                .contains("http(s)")
        );
        assert_eq!(
            r("/srv/cat/lists.json", "mirror/a.json").unwrap(),
            "/srv/cat/mirror/a.json"
        );
        assert_eq!(
            r("file:///srv/cat/lists.json", "a.json").unwrap(),
            "/srv/cat/a.json"
        );
        assert_eq!(
            r("/srv/cat/lists.json", "/other/a.json").unwrap(),
            "/other/a.json"
        );
        assert_eq!(
            r("/srv/cat/lists.json", "https://example.org/a.json").unwrap(),
            "https://example.org/a.json"
        );
    }

    fn stored(data: &Path, url: &str, edit: impl FnOnce(&mut Bundle)) {
        let mut b = built_in(CatalogKind::Lists).clone();
        b.fetched_at += 100;
        b.index_url = url.into();
        edit(&mut b);
        let path = file_of(data, CatalogKind::Lists);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, serde_json::to_vec(&b).unwrap()).unwrap();
    }

    #[test]
    fn stored_copies_are_used_only_when_they_fit() {
        let url = "https://example.org/lists.json";
        let config = CatalogConfig {
            lists_url: url.into(),
            ..Default::default()
        };
        let origin = |data: &Path, config: &CatalogConfig| {
            CatalogService::new(data, config)
                .status(config)
                .lists
                .origin
        };
        let dir = tempfile::tempdir().unwrap();
        stored(dir.path(), url, |_| ());
        assert_eq!(origin(dir.path(), &config), Origin::Downloaded);
        let off = CatalogConfig {
            enabled: false,
            ..config.clone()
        };
        assert_eq!(origin(dir.path(), &off), Origin::BuiltIn);
        stored(dir.path(), "https://example.org/other.json", |_| ());
        assert_eq!(origin(dir.path(), &config), Origin::BuiltIn);
        stored(dir.path(), url, |b| b.fetched_at = 0);
        assert_eq!(origin(dir.path(), &config), Origin::BuiltIn);
        std::fs::write(file_of(dir.path(), CatalogKind::Lists), "{").unwrap();
        assert_eq!(origin(dir.path(), &config), Origin::BuiltIn);
        let c = CatalogService::new(dir.path(), &config);
        assert!(keys(&c).iter().any(|k| k == "adguard:adguard_dns_filter"));
    }

    #[test]
    fn local_paths_follow_each_source_s_own_location() {
        let fx = Fixture::new();
        let config = fx.config();
        let doc = |key: &str| {
            json!({"filters": [
                {"filterKey": key, "filterId": 1, "name": key, "groupId": 1, "tags": [],
                 "downloadUrl": format!("/srv/{key}.txt")},
                {"filterKey": "web", "filterId": 2, "name": "web", "groupId": 1, "tags": [],
                 "downloadUrl": "https://example.org/web.txt"},
            ], "groups": [{"groupId": 1, "groupName": "G", "displayNumber": 1}], "tags": []})
        };
        let source = |id: &str, url: &str| IndexSource {
            id: id.into(),
            name: id.into(),
            url: url.into(),
            homepage: None,
            license: None,
        };
        let mut b = built_in(CatalogKind::Lists).clone();
        b.fetched_at += 100;
        b.index_url = config.lists_url.clone();
        b.commit = None;
        b.index.sources = vec![
            source("mine", "mine.json"),
            source("theirs", "https://example.org/theirs.json"),
        ];
        b.sources = [("mine", doc("m")), ("theirs", doc("t"))]
            .into_iter()
            .map(|(id, d)| (id.to_owned(), d))
            .collect();
        assert_eq!(
            local_sources(&b.index_url, &b.index),
            BTreeSet::from(["mine".to_owned()])
        );
        let path = file_of(&fx.data(), CatalogKind::Lists);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&b).unwrap()).unwrap();

        let service = CatalogService::new(&fx.data(), &config);
        let keys = keys(&service);
        assert!(keys.iter().any(|k| k == "mine:m"));
        assert!(!keys.iter().any(|k| k == "theirs:t"));
        assert!(keys.iter().any(|k| k == "theirs:web"));
        assert_eq!(service.lists().skipped, 1);
    }

    #[tokio::test]
    async fn refresh_stores_and_layers_over_the_built_in_copy() {
        let fx = Fixture::new();
        let config = fx.config();
        let filters = filters(fx.dir.path());
        let service = CatalogService::new(&fx.data(), &config);
        let built_in_count = service.lists().lists.len();
        assert_eq!(service.status(&config).lists.origin, Origin::BuiltIn);

        let status = service.refresh(&config, &http(), &filters).await;
        assert_eq!(status.lists.origin, Origin::Downloaded);
        assert_eq!(status.services.origin, Origin::Downloaded);
        assert!(status.lists.error.is_none() && status.lists.checked_at.is_some());
        assert_eq!(status.lists.sources.len(), 1);
        assert!(file_of(&fx.data(), CatalogKind::Lists).is_file());
        let keys = keys(&service);
        assert!(keys.iter().any(|k| k == "own:my_list"));
        assert!(keys.iter().any(|k| k == "adguard:adguard_dns_filter"));
        assert_eq!(keys.len(), built_in_count + 1);
        let mine = service
            .lists()
            .lists
            .iter()
            .find(|l| l.key == "own:my_list")
            .cloned()
            .unwrap();
        assert_eq!(
            (mine.languages, mine.url.as_str()),
            (vec!["de".to_string()], "/srv/my-list.txt")
        );
        let (services, _) = service.merged_services();
        assert!(services.contains_key("my_service") && services.contains_key("youtube"));

        // A new process reads the stored copy.
        let again = CatalogService::new(&fx.data(), &config);
        assert_eq!(again.status(&config).lists.origin, Origin::Downloaded);
        assert!(self::keys(&again).iter().any(|k| k == "own:my_list"));
    }

    #[tokio::test]
    async fn a_bad_download_keeps_the_previous_copy() {
        let fx = Fixture::new();
        let config = fx.config();
        let filters = filters(fx.dir.path());
        let service = CatalogService::new(&fx.data(), &config);
        service.refresh(&config, &http(), &filters).await;
        let stored = file_of(&fx.data(), CatalogKind::Lists);
        let before = std::fs::read(&stored).unwrap();

        for (case, expected) in ["invalid JSON", "exceeds", "version"]
            .into_iter()
            .enumerate()
        {
            match case {
                0 => std::fs::write(fx.path("own-lists.json"), "{").unwrap(),
                1 => std::fs::write(fx.path("own-lists.json"), vec![b' '; MAX_SOURCE_BYTES + 1])
                    .unwrap(),
                _ => fx.write(
                    "lists.json",
                    &json!({"version": 2, "sources": [{"id": "own", "name": "Own", "url": "own-lists.json"}]}),
                ),
            }
            let status = service.refresh(&config, &http(), &filters).await;
            let error = status.lists.error.unwrap_or_default();
            assert!(error.contains(expected), "{expected}: {error}");
            assert_eq!(status.lists.origin, Origin::Downloaded);
            assert_eq!(std::fs::read(&stored).unwrap(), before);
            assert!(keys(&service).iter().any(|k| k == "own:my_list"));
            // The services catalog is independent and still fine.
            assert!(status.services.error.is_none());
            // Restore the index for the next case.
            fx.write(
                "lists.json",
                &json!({"version": 1, "sources": [{"id": "own", "name": "Own", "url": "own-lists.json"}]}),
            );
        }
    }

    #[tokio::test]
    async fn following_the_configuration_drops_copies() {
        let fx = Fixture::new();
        let config = fx.config();
        let filters = filters(fx.dir.path());
        let service = CatalogService::new(&fx.data(), &config);
        service.refresh(&config, &http(), &filters).await;
        let off = CatalogConfig {
            enabled: false,
            ..config.clone()
        };
        service.follow(&config, &off, &filters).await;
        assert_eq!(service.status(&off).lists.origin, Origin::BuiltIn);
        assert!(!keys(&service).iter().any(|k| k == "own:my_list"));
        assert!(!service.status(&off).enabled);

        // Turned on again: the stored copy is in use before the next download.
        service.follow(&off, &config, &filters).await;
        assert_eq!(service.status(&config).lists.origin, Origin::Downloaded);
        assert_eq!(service.status(&config).services.origin, Origin::Downloaded);
        assert!(keys(&service).iter().any(|k| k == "own:my_list"));
        assert!(service.state().lists.next_due <= Instant::now());
    }

    #[tokio::test]
    async fn a_download_finished_after_a_configuration_change_is_dropped() {
        let fx = Fixture::new();
        let config = fx.config();
        let filters = filters(fx.dir.path());
        let service = CatalogService::new(&fx.data(), &config);
        let settings = http();
        let bundle = |kind| fetch_bundle(kind, config.url(kind), &settings);

        // Turned off while the download ran.
        let lists = bundle(CatalogKind::Lists).await.unwrap();
        let off = CatalogConfig {
            enabled: false,
            ..config.clone()
        };
        service.follow(&config, &off, &filters).await;
        assert_eq!(service.keep(CatalogKind::Lists, lists), Ok(false));
        assert_eq!(service.status(&off).lists.origin, Origin::BuiltIn);
        assert!(!file_of(&fx.data(), CatalogKind::Lists).exists());

        // Another URL while the download ran.
        service.follow(&off, &config, &filters).await;
        let services = bundle(CatalogKind::Services).await.unwrap();
        fx.write("other-services.json", &json!({"version": 1, "sources": []}));
        let moved = CatalogConfig {
            services_url: fx.path("other-services.json"),
            ..config.clone()
        };
        service.follow(&config, &moved, &filters).await;
        assert_eq!(service.keep(CatalogKind::Services, services), Ok(false));
        assert_eq!(service.status(&moved).services.origin, Origin::BuiltIn);
        assert!(!file_of(&fx.data(), CatalogKind::Services).exists());

        // A refresh with the old URL installs nothing for that catalog.
        let status = service.refresh(&config, &http(), &filters).await;
        assert_eq!(status.lists.origin, Origin::Downloaded);
        assert_eq!(status.services.origin, Origin::BuiltIn);
        assert!(status.services.error.is_none() && status.services.checked_at.is_none());
    }
}
