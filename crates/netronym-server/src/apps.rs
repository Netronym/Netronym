//! Installed DNS apps.
//!
//! Apps are compiled in (the `netronym-apps` crate supplies the catalog); installing one creates
//! `<data_dir>/apps/<app name>/` with its `dnsApp.config`, Technitium's layout, so configurations
//! copied from Technitium work as they are. An app's classes keep Technitium's class paths
//! (`SplitHorizon.SimpleAddress`), which APP records in zones refer to.
//!
//! A configuration change builds fresh class instances with the new text and swaps them in only
//! when they initialize, so a bad configuration leaves the running app as it was.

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
    /// Written as `dnsApp.config` at installation.
    pub default_config: Option<&'static str>,
    /// New instances of the app's classes.
    pub classes: fn() -> Vec<Arc<dyn AppClass>>,
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("no app named {0:?} is installed")]
    NotInstalled(String),
    #[error("no app named {0:?} is available in this build")]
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

/// An app, installed or available.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct AppInfo {
    pub name: String,
    pub version: String,
    pub description: String,
    pub installed: bool,
    /// Compiled into this build (an installed folder without a matching app is not).
    pub available: bool,
    /// Why the app is not running, if it failed to start.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub classes: Vec<ClassInfo>,
}

struct Installed {
    /// Folder name.
    name: String,
    descriptor: Option<&'static AppDescriptor>,
    classes: Vec<Arc<dyn AppClass>>,
    error: Option<String>,
}

pub struct AppManager {
    dir: PathBuf,
    catalog: &'static [AppDescriptor],
    pipeline: Weak<Pipeline>,
    server_domain: Name,
    installed: tokio::sync::Mutex<BTreeMap<String, Installed>>,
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
            installed: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    fn descriptor(&self, name: &str) -> Option<&'static AppDescriptor> {
        self.catalog
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(name.trim()))
    }

    fn host(&self, name: &str) -> AppHost {
        AppHost::new(
            self.pipeline.clone(),
            name,
            self.dir.join(name),
            self.server_domain.clone(),
        )
    }

    fn read_config(&self, name: &str) -> Result<Option<String>, AppError> {
        let path = self.dir.join(name).join(CONFIG_FILE);
        match std::fs::read_to_string(&path) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(&path, e)),
        }
    }

    /// New, initialized instances of the app's classes.
    async fn start(
        &self,
        name: &str,
        d: &'static AppDescriptor,
        config: Option<&str>,
    ) -> Result<Vec<Arc<dyn AppClass>>, String> {
        let host = self.host(name);
        let classes = (d.classes)();
        for c in &classes {
            c.init(&host, config)
                .await
                .map_err(|e| format!("{}: {e}", c.class_path()))?;
        }
        Ok(classes)
    }

    /// Loads every installed app (at startup).
    pub async fn load_all(&self) -> Result<(), AppError> {
        std::fs::create_dir_all(&self.dir).map_err(|e| io(&self.dir, e))?;
        let mut names = Vec::new();
        for entry in std::fs::read_dir(&self.dir).map_err(|e| io(&self.dir, e))? {
            let entry = entry.map_err(|e| io(&self.dir, e))?;
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
        let mut map = BTreeMap::new();
        for name in names {
            let installed = self.load(&name).await;
            match &installed.error {
                Some(e) => tracing::warn!(app = %name, error = %e, "app not started"),
                None => tracing::info!(app = %name, "app loaded"),
            }
            map.insert(name.to_lowercase(), installed);
        }
        *self.installed.lock().await = map;
        self.rebuild().await;
        Ok(())
    }

    async fn load(&self, name: &str) -> Installed {
        let Some(d) = self.descriptor(name) else {
            return Installed {
                name: name.to_string(),
                descriptor: None,
                classes: Vec::new(),
                error: Some("this app is not available in this build of Netronym".into()),
            };
        };
        let config = match self.read_config(name) {
            Ok(c) => c,
            Err(e) => {
                return Installed {
                    name: name.to_string(),
                    descriptor: Some(d),
                    classes: Vec::new(),
                    error: Some(e.to_string()),
                };
            }
        };
        match self.start(name, d, config.as_deref()).await {
            Ok(classes) => Installed {
                name: name.to_string(),
                descriptor: Some(d),
                classes,
                error: None,
            },
            Err(e) => Installed {
                name: name.to_string(),
                descriptor: Some(d),
                classes: Vec::new(),
                error: Some(e),
            },
        }
    }

    /// Rebuilds the pipeline's hooks from the running apps, in ascending preference.
    async fn rebuild(&self) {
        let map = self.installed.lock().await;
        let mut all: Vec<(&str, &Arc<dyn AppClass>)> = map
            .values()
            .flat_map(|i| i.classes.iter().map(move |c| (i.name.as_str(), c)))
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

    fn info(&self, i: Option<&Installed>, d: Option<&'static AppDescriptor>) -> AppInfo {
        let classes = match i {
            Some(i) if !i.classes.is_empty() => i.classes.iter().map(class_info).collect(),
            _ => d
                .map(|d| (d.classes)().iter().map(class_info).collect())
                .unwrap_or_default(),
        };
        AppInfo {
            name: i
                .map(|i| i.name.clone())
                .or_else(|| d.map(|d| d.name.to_string()))
                .unwrap_or_default(),
            version: d.map(|d| d.version.to_string()).unwrap_or_default(),
            description: d.map(|d| d.description.to_string()).unwrap_or_default(),
            installed: i.is_some(),
            available: d.is_some(),
            error: i.and_then(|i| i.error.clone()),
            classes,
        }
    }

    /// Every compiled-in app and every installed one.
    pub async fn list(&self) -> Vec<AppInfo> {
        let map = self.installed.lock().await;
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

    pub async fn get(&self, name: &str) -> Result<AppInfo, AppError> {
        let map = self.installed.lock().await;
        let i = map.get(&name.trim().to_lowercase());
        let d = i
            .and_then(|i| i.descriptor)
            .or_else(|| self.descriptor(name));
        if i.is_none() && d.is_none() {
            return Err(AppError::NotAvailable(name.to_string()));
        }
        Ok(self.info(i, d))
    }

    /// Installs a compiled-in app with its default configuration (an existing
    /// `dnsApp.config`, say from an import, is kept).
    pub async fn install(&self, name: &str) -> Result<AppInfo, AppError> {
        let d = self
            .descriptor(name)
            .ok_or_else(|| AppError::NotAvailable(name.to_string()))?;
        if self
            .installed
            .lock()
            .await
            .contains_key(&d.name.to_lowercase())
        {
            return Err(AppError::Invalid(format!(
                "{} is installed already",
                d.name
            )));
        }
        let folder = self.dir.join(d.name);
        std::fs::create_dir_all(&folder).map_err(|e| io(&folder, e))?;
        let file = folder.join(CONFIG_FILE);
        if !file.exists()
            && let Some(c) = d.default_config
        {
            write_atomic(&file, c)?;
        }
        let installed = self.load(d.name).await;
        if let Some(e) = &installed.error {
            tracing::warn!(app = d.name, error = %e, "installed app not started");
        } else {
            tracing::info!(app = d.name, "app installed");
        }
        self.installed
            .lock()
            .await
            .insert(d.name.to_lowercase(), installed);
        self.rebuild().await;
        self.get(d.name).await
    }

    /// Uninstalls an app and deletes its folder.
    pub async fn uninstall(&self, name: &str) -> Result<(), AppError> {
        let removed = self
            .installed
            .lock()
            .await
            .remove(&name.trim().to_lowercase())
            .ok_or_else(|| AppError::NotInstalled(name.to_string()))?;
        self.rebuild().await;
        let folder = self.dir.join(&removed.name);
        if folder.exists() {
            std::fs::remove_dir_all(&folder).map_err(|e| io(&folder, e))?;
        }
        tracing::info!(app = %removed.name, "app uninstalled");
        Ok(())
    }

    /// The app's `dnsApp.config` text.
    pub async fn config(&self, name: &str) -> Result<Option<String>, AppError> {
        let folder = self
            .installed
            .lock()
            .await
            .get(&name.trim().to_lowercase())
            .map(|i| i.name.clone())
            .ok_or_else(|| AppError::NotInstalled(name.to_string()))?;
        self.read_config(&folder)
    }

    /// Replaces the configuration: fresh classes are initialized with it first; only if they
    /// start is the file written and the app swapped.
    pub async fn set_config(&self, name: &str, config: &str) -> Result<AppInfo, AppError> {
        let key = name.trim().to_lowercase();
        let (folder, d) = {
            let map = self.installed.lock().await;
            let i = map
                .get(&key)
                .ok_or_else(|| AppError::NotInstalled(name.to_string()))?;
            let d = i
                .descriptor
                .ok_or_else(|| AppError::NotAvailable(i.name.clone()))?;
            (i.name.clone(), d)
        };
        let classes = self
            .start(&folder, d, Some(config))
            .await
            .map_err(AppError::Invalid)?;
        write_atomic(&self.dir.join(&folder).join(CONFIG_FILE), config)?;
        if let Some(i) = self.installed.lock().await.get_mut(&key) {
            i.classes = classes;
            i.error = None;
        }
        self.rebuild().await;
        tracing::info!(app = %folder, "app configuration changed");
        self.get(&folder).await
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
    fn folder_of(&self, map: &BTreeMap<String, Installed>, name: &str) -> Result<String, AppError> {
        map.get(&name.trim().to_lowercase())
            .map(|i| i.name.clone())
            .ok_or_else(|| AppError::NotInstalled(name.to_string()))
    }

    /// The files in an app's folder besides its configuration.
    pub async fn files(&self, name: &str) -> Result<Vec<AppFile>, AppError> {
        let folder = self.folder_of(&*self.installed.lock().await, name)?;
        let dir = self.dir.join(folder);
        let mut out = Vec::new();
        for e in std::fs::read_dir(&dir).map_err(|e| io(&dir, e))?.flatten() {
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

    /// Stores a file in an app's folder (a MaxMind database for the Geo apps, for instance), then
    /// restarts the app with its configuration.
    pub async fn put_file(&self, name: &str, file: &str, data: &[u8]) -> Result<AppInfo, AppError> {
        if !valid_file_name(file) {
            return Err(AppError::Invalid(format!(
                "{file:?} is not an allowed file name (letters, digits, '.', '_', '-')"
            )));
        }
        let folder = self.folder_of(&*self.installed.lock().await, name)?;
        let path = self.dir.join(&folder).join(file);
        let tmp = path.with_extension("upload.tmp");
        std::fs::write(&tmp, data).map_err(|e| io(&tmp, e))?;
        std::fs::rename(&tmp, &path).map_err(|e| io(&path, e))?;
        tracing::info!(app = %folder, file, bytes = data.len(), "app file stored");
        self.restart(&folder).await
    }

    /// Deletes a file from an app's folder and restarts the app.
    pub async fn delete_file(&self, name: &str, file: &str) -> Result<AppInfo, AppError> {
        if !valid_file_name(file) {
            return Err(AppError::Invalid(format!(
                "{file:?} is not an allowed file name"
            )));
        }
        let folder = self.folder_of(&*self.installed.lock().await, name)?;
        let path = self.dir.join(&folder).join(file);
        if !path.exists() {
            return Err(AppError::NotFound(format!("{folder}/{file}")));
        }
        std::fs::remove_file(&path).map_err(|e| io(&path, e))?;
        self.restart(&folder).await
    }

    /// Starts the app again from its files (a failed start is reported in its info).
    async fn restart(&self, folder: &str) -> Result<AppInfo, AppError> {
        let installed = self.load(folder).await;
        if let Some(e) = &installed.error {
            tracing::warn!(app = %folder, error = %e, "app not started");
        }
        self.installed
            .lock()
            .await
            .insert(folder.to_lowercase(), installed);
        self.rebuild().await;
        self.get(folder).await
    }
}

fn write_atomic(path: &Path, text: &str) -> Result<(), AppError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, path).map_err(|e| io(path, e))
}
