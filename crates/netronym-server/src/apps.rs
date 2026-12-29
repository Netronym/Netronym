//! DNS apps.
//!
//! Apps are compiled in (the `netronym-apps` crate supplies the catalog) and always run: there is
//! no installation. An app's configuration is its `<data_dir>/apps/<app name>/dnsApp.config`
//! (Technitium's layout, so configurations copied from Technitium work as they are) when that
//! file exists, else the descriptor's default. The folder is created when a configuration is
//! saved or a file uploaded. An app's classes keep Technitium's class paths
//! (`SplitHorizon.SimpleAddress`), which APP records in zones refer to.
//!
//! A configuration change builds fresh class instances with the new text and swaps them in only
//! when they initialize, so a bad configuration leaves the running app as it was.
//!
//! Secrets in configurations (SMTP passwords and the like) are shown as
//! [`REDACTED`](crate::reload::REDACTED) by [`AppManager::config_redacted`] and put back by
//! [`AppManager::set_config`] when sent back unchanged.

mod secrets;

pub use secrets::{redact_url, redact_urls};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use netronym_proto::Name;
use serde::Serialize;

use crate::Pipeline;
use crate::pipeline::{AppHooks, AppHost, ClassHooks, HookFuture};

pub const CONFIG_FILE: &str = "dnsApp.config";

/// One class of an app.
pub trait AppClass: Send + Sync {
    /// The class path, `<namespace>.<class>`.
    fn class_path(&self) -> &'static str;

    /// The preference (lower runs first); 100 by default.
    fn preference(&self) -> u8 {
        100
    }

    /// Initializes the class with the app's configuration text.
    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>>;

    /// The pipeline hooks this class offers.
    fn hooks(self: Arc<Self>) -> ClassHooks;
}

/// A compiled-in app.
pub struct AppDescriptor {
    /// The app's name (also its folder name).
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,
    /// The configuration the app runs with while it has no `dnsApp.config` (also shown as the
    /// starting point in the settings forms).
    pub default_config: Option<&'static str>,
    /// Not offered for new APP records in the web UI; existing records keep working.
    pub retired: bool,
    /// New instances of the app's classes.
    pub classes: fn() -> Vec<Arc<dyn AppClass>>,
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("no app named {0:?} in this build")]
    NotAvailable(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
}

/// What a class does, for the API.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ClassInfo {
    pub class_path: String,
    /// Hook kinds: `request_controller`, `authoritative`, `blocking`, `post_processor`,
    /// `query_logger`, `app_record`.
    pub kinds: Vec<String>,
    pub preference: u8,
    /// For APP record classes: a template of the record data.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_data_template: Option<String>,
}

/// An app of this build (or a folder of one that is not).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AppInfo {
    /// The app's name; for a folder of an app not in this build, the folder's name.
    pub name: String,
    pub version: String,
    pub description: String,
    /// Deprecated, always true (every app of the build runs); kept for compatibility for one
    /// release.
    pub installed: bool,
    /// Compiled into this build (a folder without a matching app is not).
    pub available: bool,
    /// A `dnsApp.config` exists (otherwise the app runs with its default configuration).
    pub configured: bool,
    /// The configuration the app runs with while it has no `dnsApp.config`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_config: Option<String>,
    /// Not offered for new APP records in the web UI; existing records keep working.
    pub retired: bool,
    /// Why the app is not running, if it failed to start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub classes: Vec<ClassInfo>,
}

struct Loaded {
    /// The folder under `<data_dir>/apps` (the app's name when there is none yet).
    folder: String,
    descriptor: Option<&'static AppDescriptor>,
    classes: Vec<Arc<dyn AppClass>>,
    error: Option<String>,
}

pub struct AppManager {
    dir: PathBuf,
    catalog: &'static [AppDescriptor],
    pipeline: Weak<Pipeline>,
    server_domain: Name,
    /// By lowercase app name; folders that are not an app of this build (other apps, duplicates
    /// of an app's folder in another case) by [`folder_key`].
    apps: tokio::sync::Mutex<BTreeMap<String, Loaded>>,
}

/// The key of a folder that is not the folder of an app of this build: unique per folder (the
/// folders `Failover` and `failover` can both exist), and never an app's own key.
fn folder_key(folder: &str) -> String {
    format!("{}\0{folder}", folder.to_lowercase())
}

fn io(path: &Path, e: std::io::Error) -> AppError {
    AppError::Io(format!("{}: {e}", path.display()))
}

fn class_info(c: &Arc<dyn AppClass>) -> ClassInfo {
    let hooks = c.clone().hooks();
    let mut kinds = Vec::new();
    for (present, name) in [
        (hooks.controller.is_some(), "request_controller"),
        (hooks.authoritative.is_some(), "authoritative"),
        (hooks.blocking.is_some(), "blocking"),
        (hooks.post.is_some(), "post_processor"),
        (hooks.logger.is_some(), "query_logger"),
        (hooks.record.is_some(), "app_record"),
    ] {
        if present {
            kinds.push(name.to_string());
        }
    }
    ClassInfo {
        class_path: c.class_path().to_string(),
        kinds,
        preference: c.preference(),
        record_data_template: hooks
            .record
            .as_ref()
            .and_then(|r| r.record_data_template().map(str::to_string)),
    }
}

impl AppManager {
    /// Apps under `<data_dir>/apps`, from `catalog`, hooked into `pipeline`.
    pub fn new(
        data_dir: &Path,
        catalog: &'static [AppDescriptor],
        pipeline: &Arc<Pipeline>,
        server_domain: Name,
    ) -> AppManager {
        AppManager {
            dir: data_dir.join("apps"),
            catalog,
            pipeline: Arc::downgrade(pipeline),
            server_domain,
            apps: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn descriptor(&self, name: &str) -> Option<&'static AppDescriptor> {
        self.catalog
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name.trim()))
    }

    fn host(&self, app: &str, folder: &str) -> AppHost {
        AppHost::new(
            self.pipeline.clone(),
            app,
            self.dir.join(folder),
            self.server_domain.clone(),
        )
    }

    fn read_config(&self, folder: &str) -> Result<Option<String>, AppError> {
        let path = self.dir.join(folder).join(CONFIG_FILE);
        match std::fs::read_to_string(&path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&path, e)),
        }
    }

    /// New, initialized instances of the app's classes.
    async fn start(
        &self,
        folder: &str,
        d: &'static AppDescriptor,
        config: Option<&str>,
    ) -> Result<Vec<Arc<dyn AppClass>>, String> {
        let host = self.host(d.name, folder);
        let classes = (d.classes)();
        for c in &classes {
            // The message is stored and shown to users who may not see the configuration's secrets.
            c.init(&host, config).await.map_err(|e| {
                secrets::scrub(&format!("{}: {e}", c.class_path()), config.as_slice())
            })?;
        }
        Ok(classes)
    }

    /// Loads every app of the build, and notes the other folders (at startup).
    pub async fn load_all(&self) -> Result<(), AppError> {
        std::fs::create_dir_all(&self.dir).map_err(|e| io(&self.dir, e))?;
        let mut folders = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| io(&self.dir, e))? {
            let entry = entry.map_err(|e| io(&self.dir, e))?;
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                folders.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        folders.sort();
        let mut map = BTreeMap::new();
        for d in self.catalog {
            let existing = folders
                .iter()
                .position(|f| f == d.name)
                .or_else(|| folders.iter().position(|f| f.eq_ignore_ascii_case(d.name)));
            let folder = match existing {
                Some(i) => folders.remove(i),
                None => d.name.to_string(),
            };
            let loaded = self.load(&folder, Some(d)).await;
            match (&loaded.error, existing.is_some()) {
                (Some(e), true) => tracing::warn!(app = d.name, error = %e, "app not started"),
                (Some(e), false) => tracing::debug!(app = d.name, error = %e, "app not started"),
                (None, true) => tracing::info!(app = d.name, "app loaded"),
                (None, false) => tracing::debug!(app = d.name, "app loaded with its defaults"),
            }
            map.insert(d.name.to_lowercase(), loaded);
        }
        for folder in folders {
            let error = match self.descriptor(&folder) {
                Some(d) => {
                    tracing::warn!(folder = %folder, "duplicate app folder ignored");
                    format!("duplicate folder of {}; ignored", d.name)
                }
                None => {
                    let e = "this app is not available in this build of Netronym".to_string();
                    tracing::warn!(app = %folder, error = %e, "app not started");
                    e
                }
            };
            map.insert(
                folder_key(&folder),
                Loaded {
                    folder,
                    descriptor: None,
                    classes: Vec::new(),
                    error: Some(error),
                },
            );
        }
        *self.apps.lock().await = map;
        self.rebuild().await;
        Ok(())
    }

    /// Starts the app in `folder` with its `dnsApp.config`, or its default without one.
    async fn load(&self, folder: &str, d: Option<&'static AppDescriptor>) -> Loaded {
        let Some(d) = d else {
            return Loaded {
                folder: folder.to_string(),
                descriptor: None,
                classes: Vec::new(),
                error: Some("this app is not available in this build of Netronym".into()),
            };
        };
        let config = match self.read_config(folder) {
            Ok(c) => c.or_else(|| d.default_config.map(str::to_string)),
            Err(e) => {
                return Loaded {
                    folder: folder.to_string(),
                    descriptor: Some(d),
                    classes: Vec::new(),
                    error: Some(e.to_string()),
                };
            }
        };
        match self.start(folder, d, config.as_deref()).await {
            Ok(classes) => Loaded {
                folder: folder.to_string(),
                descriptor: Some(d),
                classes,
                error: None,
            },
            Err(e) => Loaded {
                folder: folder.to_string(),
                descriptor: Some(d),
                classes: Vec::new(),
                error: Some(e),
            },
        }
    }

    /// Rebuilds the pipeline's hooks from the running apps, in ascending preference.
    async fn rebuild(&self) {
        let map = self.apps.lock().await;
        let mut all: Vec<(&str, &Arc<dyn AppClass>)> = map
            .values()
            .flat_map(|i| {
                let name = i.descriptor.map_or(i.folder.as_str(), |d| d.name);
                i.classes.iter().map(move |c| (name, c))
            })
            .collect();
        all.sort_by_key(|(_, c)| c.preference());
        let mut hooks = AppHooks::default();
        for (app, c) in all {
            hooks.add(app, c.class_path(), c.clone().hooks());
        }
        if let Some(p) = self.pipeline.upgrade() {
            p.set_app_hooks(hooks);
        }
    }

    fn info(&self, i: Option<&Loaded>, d: Option<&'static AppDescriptor>) -> AppInfo {
        let classes = match i {
            Some(i) if !i.classes.is_empty() => i.classes.iter().map(class_info).collect(),
            _ => d
                .map(|d| (d.classes)().iter().map(class_info).collect())
                .unwrap_or_default(),
        };
        let name = d
            .map(|d| d.name.to_string())
            .or_else(|| i.map(|i| i.folder.clone()))
            .unwrap_or_default();
        let folder = i.map_or(name.as_str(), |i| i.folder.as_str());
        AppInfo {
            name: name.clone(),
            version: d.map(|d| d.version.to_string()).unwrap_or_default(),
            description: d.map(|d| d.description.to_string()).unwrap_or_default(),
            installed: true,
            available: d.is_some(),
            configured: self.dir.join(folder).join(CONFIG_FILE).is_file(),
            default_config: d.and_then(|d| d.default_config).map(str::to_string),
            retired: d.is_some_and(|d| d.retired),
            error: i.and_then(|i| i.error.clone()),
            classes,
        }
    }

    /// Every app of the build, and the folders of apps it does not have.
    pub async fn list(&self) -> Vec<AppInfo> {
        let map = self.apps.lock().await;
        let mut out: Vec<AppInfo> = self
            .catalog
            .iter()
            .map(|d| self.info(map.get(&d.name.to_lowercase()), Some(d)))
            .collect();
        for i in map.values().filter(|i| i.descriptor.is_none()) {
            out.push(self.info(Some(i), None));
        }
        out.sort_by_key(|a| a.name.to_lowercase());
        out
    }

    /// The key, folder and descriptor of what `name` stands for (`None` for a folder that is not
    /// an app of this build). A folder of that exact name that is not an app's comes first, so
    /// a duplicate folder (`failover` beside `Failover`) can be told from the app.
    fn resolve(
        &self,
        map: &BTreeMap<String, Loaded>,
        name: &str,
    ) -> Result<(String, String, Option<&'static AppDescriptor>), AppError> {
        let name = name.trim();
        if let Some((key, i)) = map
            .iter()
            .find(|(_, i)| i.descriptor.is_none() && i.folder == name)
        {
            return Ok((key.clone(), i.folder.clone(), None));
        }
        if let Some(i) = map.get(&name.to_lowercase()) {
            return Ok((name.to_lowercase(), i.folder.clone(), i.descriptor));
        }
        if let Some((key, i)) = map
            .iter()
            .find(|(_, i)| i.descriptor.is_none() && i.folder.eq_ignore_ascii_case(name))
        {
            return Ok((key.clone(), i.folder.clone(), None));
        }
        match self.descriptor(name) {
            Some(d) => Ok((d.name.to_lowercase(), d.name.to_string(), Some(d))),
            None => Err(AppError::NotAvailable(name.to_string())),
        }
    }

    pub async fn get(&self, name: &str) -> Result<AppInfo, AppError> {
        let map = self.apps.lock().await;
        let (key, _, d) = self.resolve(&map, name)?;
        Ok(self.info(map.get(&key), d))
    }

    /// The app's `dnsApp.config` text as it is on disk (`None` without one). For the app itself
    /// and cluster sync; see [`AppManager::config_redacted`] for what users get to see.
    pub async fn config(&self, name: &str) -> Result<Option<String>, AppError> {
        let folder = self.resolve(&*self.apps.lock().await, name)?.1;
        self.read_config(&folder)
    }

    /// The `dnsApp.config` text with its secrets (passwords, tokens) replaced by
    /// [`REDACTED`](crate::reload::REDACTED).
    pub async fn config_redacted(&self, name: &str) -> Result<Option<String>, AppError> {
        Ok(self.config(name).await?.map(|c| secrets::redact(&c)))
    }

    /// Replaces the configuration: fresh classes are initialized with it first; only if they
    /// start is the file written (the folder is created if need be) and the app swapped. Secrets
    /// that still say [`REDACTED`](crate::reload::REDACTED) keep their current values.
    pub async fn set_config(&self, name: &str, config: &str) -> Result<AppInfo, AppError> {
        let (folder, d) = {
            let map = self.apps.lock().await;
            let (_, folder, d) = self.resolve(&map, name)?;
            (
                folder,
                d.ok_or_else(|| AppError::NotAvailable(name.to_string()))?,
            )
        };
        let current = self
            .read_config(&folder)?
            .or_else(|| d.default_config.map(str::to_string));
        let config = secrets::restore(config, current.as_deref()).map_err(AppError::Invalid)?;
        let classes = self
            .start(&folder, d, Some(&config))
            .await
            .map_err(AppError::Invalid)?;
        let dir = self.dir.join(&folder);
        std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
        write_atomic(&dir.join(CONFIG_FILE), &config)?;
        self.apps.lock().await.insert(
            d.name.to_lowercase(),
            Loaded {
                folder: folder.clone(),
                descriptor: Some(d),
                classes,
                error: None,
            },
        );
        self.rebuild().await;
        tracing::info!(app = %d.name, "app configuration changed");
        self.get(d.name).await
    }

    /// Deletes the app's `dnsApp.config` (its files stay) and restarts it with its default
    /// configuration.
    pub async fn clear_config(&self, name: &str) -> Result<AppInfo, AppError> {
        let (folder, d) = {
            let map = self.apps.lock().await;
            let (_, folder, d) = self.resolve(&map, name)?;
            (folder, d)
        };
        let d = d.ok_or_else(|| AppError::NotAvailable(name.to_string()))?;
        let path = self.dir.join(&folder).join(CONFIG_FILE);
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io(&path, e)),
        }
        tracing::info!(app = d.name, "app configuration deleted");
        self.restart(d.name).await
    }

    /// Deletes the app's folder (configuration and files). An app of the build keeps running
    /// with its defaults (its info is returned); the folder of an app not in this build is
    /// forgotten (`None`).
    pub async fn reset(&self, name: &str) -> Result<Option<AppInfo>, AppError> {
        let (key, folder, d) = {
            let map = self.apps.lock().await;
            let r = self.resolve(&map, name)?;
            // The next start would adopt an ignored duplicate (`failover` beside `Failover`) as
            // the app's folder, bringing back what the reset was to remove.
            if let Some(app) = r.2 {
                let duplicates: Vec<&str> = map
                    .values()
                    .filter(|i| i.descriptor.is_none() && i.folder.eq_ignore_ascii_case(app.name))
                    .map(|i| i.folder.as_str())
                    .collect();
                if !duplicates.is_empty() {
                    return Err(AppError::Invalid(format!(
                        "cannot reset {}: the duplicate folder{} {} would take its place at the \
                         next start; delete {} first",
                        app.name,
                        if duplicates.len() > 1 { "s" } else { "" },
                        duplicates.join(", "),
                        if duplicates.len() > 1 { "them" } else { "it" },
                    )));
                }
            }
            r
        };
        // A name that only matches the folder's case-insensitively is no request for this folder
        // (it may be the duplicate that was meant, already gone): only the folder's own name, or
        // the app's, resets it.
        let name = name.trim();
        if name != folder && d.is_none_or(|d| name != d.name) {
            return Err(AppError::Invalid(format!(
                "{name:?} is not the name of the folder {folder:?}"
            )));
        }
        let path = self.dir.join(&folder);
        if path.exists() {
            std::fs::remove_dir_all(&path).map_err(|e| io(&path, e))?;
        }
        tracing::info!(app = %folder, "app reset");
        match d {
            Some(d) => {
                let loaded = self.load(d.name, Some(d)).await;
                self.apps.lock().await.insert(key, loaded);
                self.rebuild().await;
                Ok(Some(self.get(d.name).await?))
            }
            None => {
                self.apps.lock().await.remove(&key);
                self.rebuild().await;
                Ok(None)
            }
        }
    }
}

/// A file in an app's folder (MaxMind databases and the like).
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AppFile {
    pub name: String,
    pub size: u64,
}

/// File names apps may be given: letters, digits, `.`, `_`, `-`; not hidden, not the config.
fn valid_file_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.eq_ignore_ascii_case(CONFIG_FILE)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl AppManager {
    async fn folder_of(&self, name: &str) -> Result<String, AppError> {
        Ok(self.resolve(&*self.apps.lock().await, name)?.1)
    }

    /// The files in an app's folder besides its configuration (none while it has no folder).
    pub async fn files(&self, name: &str) -> Result<Vec<AppFile>, AppError> {
        let dir = self.dir.join(self.folder_of(name).await?);
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(&dir, e)),
        };
        let mut out = Vec::new();
        for e in entries.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if valid_file_name(&n) && e.file_type().is_ok_and(|t| t.is_file()) {
                out.push(AppFile {
                    name: n,
                    size: e.metadata().map(|m| m.len()).unwrap_or(0),
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// The content of a file in an app's folder.
    pub async fn read_file(&self, name: &str, file: &str) -> Result<Vec<u8>, AppError> {
        if !valid_file_name(file) {
            return Err(AppError::Invalid(format!(
                "{file:?} is not an allowed file name"
            )));
        }
        let folder = self.folder_of(name).await?;
        let path = self.dir.join(&folder).join(file);
        match std::fs::read(&path) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Err(AppError::NotFound(format!("{folder}/{file}")))
            }
            Err(e) => Err(io(&path, e)),
        }
    }

    /// Stores a file in an app's folder (a MaxMind database for the Geo apps, for instance),
    /// creating the folder if need be, then restarts the app with its configuration.
    pub async fn put_file(&self, name: &str, file: &str, data: &[u8]) -> Result<AppInfo, AppError> {
        if !valid_file_name(file) {
            return Err(AppError::Invalid(format!(
                "{file:?} is not an allowed file name (letters, digits, '.', '_', '-')"
            )));
        }
        let folder = self.folder_of(name).await?;
        let dir = self.dir.join(&folder);
        std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
        let path = dir.join(file);
        let tmp = path.with_extension("upload.tmp");
        std::fs::write(&tmp, data).map_err(|e| io(&tmp, e))?;
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        tracing::info!(app = %folder, file, bytes = data.len(), "app file stored");
        self.restart(name).await
    }

    /// Deletes a file from an app's folder and restarts the app.
    pub async fn delete_file(&self, name: &str, file: &str) -> Result<AppInfo, AppError> {
        if !valid_file_name(file) {
            return Err(AppError::Invalid(format!(
                "{file:?} is not an allowed file name"
            )));
        }
        let folder = self.folder_of(name).await?;
        let path = self.dir.join(&folder).join(file);
        if !path.exists() {
            return Err(AppError::NotFound(format!("{folder}/{file}")));
        }
        std::fs::remove_file(&path).map_err(|e| io(&path, e))?;
        self.restart(name).await
    }

    /// Starts the app again from its files (a failed start is reported in its info).
    async fn restart(&self, name: &str) -> Result<AppInfo, AppError> {
        let (key, folder, d) = {
            let map = self.apps.lock().await;
            self.resolve(&map, name)?
        };
        let loaded = self.load(&folder, d).await;
        if let Some(e) = &loaded.error {
            tracing::warn!(app = %folder, error = %e, "app not started");
        }
        self.apps.lock().await.insert(key.clone(), loaded);
        self.rebuild().await;
        let map = self.apps.lock().await;
        Ok(self.info(map.get(&key), d))
    }
}

fn write_atomic(path: &Path, text: &str) -> Result<(), AppError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))
}
