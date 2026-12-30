//! APP record types and zone aliases built into Netronym; settings come from `netronym.toml`.
//!
//! The features are compiled in (the `netronym-recordtypes` crate supplies [`Feature`]s) and
//! always run. A feature's classes keep Technitium's class paths (`Failover.Address`), which
//! APP records in zones refer to. Their settings are the sections of `netronym.toml` described
//! in [`settings`]; a changed section restarts the features that read it
//! ([`RecordTypes::reconfigure`] notes the change, [`RecordTypes::settle`] applies it). New class
//! instances are built and initialized with the new settings; a failure leaves the feature
//! stopped with its error shown, and its records answer SERVFAIL.
//!
//! Older versions kept these settings in `<data_dir>/apps/<app>/dnsApp.config`; nothing reads
//! that any more, and [`set_old_apps_aside`] renames the folder at startup.

pub mod convert;
pub mod kinds;
pub mod settings;
mod urls;

pub use convert::{OldAppSettings, read_old_app_settings};
pub use kinds::{RECORD_KINDS, RecordKind, kind_of};
pub use settings::{
    DnsblConfig, DnsblList, DnsblType, FeatureSettings, GEOIP_FILES, GeoGroup, GeoIpConfig,
    HealthCheckConfig, HealthCheckType, HealthChecksConfig, MaintenanceConfig, SettingsSection,
    TABLE_ARRAYS, ZoneAlias, ZoneAliasesConfig, default_checks, valid_file_name,
};
pub use urls::{UrlMoved, redact_url, redact_urls, restore_url};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock, Weak};

use netronym_proto::Name;

use crate::Pipeline;
use crate::pipeline::{ClassHooks, FeatureHooks, FeatureHost, HookFuture};

/// Renames `<data_dir>/apps` (the settings of older versions, which are ignored) to
/// `apps.removed-<date>` (`-2`, `-3` ... when that exists), so nothing is destroyed. Returns the
/// new name, or `None` when there was no such folder.
pub fn set_old_apps_aside(
    data_dir: &Path,
    today: jiff::civil::Date,
) -> std::io::Result<Option<PathBuf>> {
    let apps = data_dir.join("apps");
    if !apps.is_dir() {
        return Ok(None);
    }
    let base = data_dir.join(format!("apps.removed-{today}"));
    let to = if base.exists() {
        (2..)
            .map(|n| data_dir.join(format!("apps.removed-{today}-{n}")))
            .find(|p| !p.exists())
            .unwrap_or(base)
    } else {
        base
    };
    std::fs::rename(&apps, &to)?;
    Ok(Some(to))
}

/// The startup warning about the old apps folder `to` (its new name): what is ignored, and what
/// `old` shows has to be entered again for APP records to keep working.
pub fn old_apps_warning(data_dir: &Path, to: &Path, old: &OldAppSettings) -> String {
    let mut text = format!(
        "the old app settings in {}/apps are ignored; the folder was renamed to {}. APP records \
         that use custom health checks, MaxMind databases, DNSBL lists or zone aliases need \
         them entered again (Settings, Zones page)",
        data_dir.display(),
        to.display()
    );
    let mut found = Vec::new();
    if !old.health_checks.is_empty() {
        let names: Vec<String> = old
            .health_checks
            .iter()
            .map(|n| format!("{:?}", redact_urls(n)))
            .collect();
        found.push(format!(
            "health checks named {} (Failover records naming one fail until it exists again)",
            names.join(", ")
        ));
    }
    if !old.geoip_files.is_empty() {
        found.push(format!(
            "MaxMind databases {} (upload them again; Geo records answer SERVFAIL until then)",
            old.geoip_files.join(", ")
        ));
    }
    if old.dnsbl {
        found.push("DNSBL lists or files (DNSBL records fail until they are added)".to_string());
    }
    if old.zone_aliases {
        found.push("zone aliases".to_string());
    }
    if old.split_horizon {
        found.push(
            "Split Horizon (its APP records answer SERVFAIL; use client or group rewrites)"
                .to_string(),
        );
    }
    if old.auto_ptr {
        found.push(
            "Auto PTR (its APP records answer SERVFAIL; use the automatic PTR option on A and \
             AAAA records)"
                .to_string(),
        );
    }
    if !found.is_empty() {
        text += &format!(". The old settings had: {}", found.join("; "));
    }
    text
}

/// One class of a feature.
pub trait FeatureClass: Send + Sync {
    /// The class path, `<namespace>.<class>`.
    fn class_path(&self) -> &'static str;

    /// The preference (lower runs first); 100 by default.
    fn preference(&self) -> u8 {
        100
    }

    /// Initializes the class with the settings.
    fn init<'a>(
        &'a self,
        host: &'a FeatureHost,
        settings: &'a FeatureSettings,
    ) -> HookFuture<'a, Result<(), String>>;

    /// The pipeline hooks this class offers.
    fn hooks(self: Arc<Self>) -> ClassHooks;
}

/// The code behind one or more record kinds (one Technitium app) or behind zone aliases.
pub struct Feature {
    /// The Technitium app name APP records carry (`appName`).
    pub technitium_app: &'static str,
    /// The settings section it reads (none: it has no settings).
    pub section: Option<SettingsSection>,
    /// New instances of its classes.
    pub classes: fn() -> Vec<Arc<dyn FeatureClass>>,
}

/// What a record kind needs to work, for the API.
#[derive(Debug, Clone)]
pub struct KindStatus {
    pub kind: &'static RecordKind,
    /// A template of the record data.
    pub template: Option<String>,
    /// Why the kind does not work, if its feature failed to start.
    pub error: Option<String>,
    /// The settings section the kind depends on.
    pub section: Option<SettingsSection>,
}

struct Loaded {
    classes: Vec<Arc<dyn FeatureClass>>,
    error: Option<String>,
    /// The section's value the classes were started with.
    started_with: serde_json::Value,
}

pub struct RecordTypes {
    data_dir: PathBuf,
    features: &'static [Feature],
    pipeline: Weak<Pipeline>,
    server_domain: Name,
    notifier: Arc<OnceLock<Arc<crate::notifications::Notifier>>>,
    /// The settings the features should run with.
    wanted: std::sync::Mutex<Arc<FeatureSettings>>,
    /// By Technitium app name.
    running: tokio::sync::Mutex<BTreeMap<&'static str, Loaded>>,
}

impl RecordTypes {
    /// The features of `features`, hooked into `pipeline`, running with `settings`.
    pub fn new(
        data_dir: &Path,
        features: &'static [Feature],
        pipeline: &Arc<Pipeline>,
        server_domain: Name,
        settings: FeatureSettings,
    ) -> RecordTypes {
        RecordTypes {
            data_dir: data_dir.to_path_buf(),
            features,
            pipeline: Arc::downgrade(pipeline),
            server_domain,
            notifier: Arc::new(OnceLock::new()),
            wanted: std::sync::Mutex::new(Arc::new(settings)),
            running: tokio::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// Lets features send notifications.
    pub fn set_notifier(&self, n: Arc<crate::notifications::Notifier>) {
        let _ = self.notifier.set(n);
    }

    fn wanted(&self) -> Arc<FeatureSettings> {
        self.wanted
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The folder of a section's files (`<data_dir>/geoip`, `<data_dir>/dnsbl`).
    pub fn files_dir(&self, s: SettingsSection) -> Option<PathBuf> {
        s.files_dir().map(|d| self.data_dir.join(d))
    }

    fn host(&self, f: &Feature) -> FeatureHost {
        let dir = f
            .section
            .and_then(|s| self.files_dir(s))
            .unwrap_or_else(|| self.data_dir.clone());
        FeatureHost::new(
            self.pipeline.clone(),
            f.technitium_app,
            dir,
            self.server_domain.clone(),
            self.notifier.clone(),
        )
    }

    fn section_value(f: &Feature, s: &FeatureSettings) -> serde_json::Value {
        f.section
            .map_or(serde_json::Value::Null, |section| section.value(s))
    }

    /// New, initialized instances of the feature's classes, started with `settings`.
    async fn start(f: &Feature, host: &FeatureHost, settings: &FeatureSettings) -> Loaded {
        let started_with = Self::section_value(f, settings);
        let classes = (f.classes)();
        for c in &classes {
            if let Err(e) = c.init(host, settings).await {
                let error = redact_urls(&format!("{}: {e}", c.class_path()));
                tracing::warn!(feature = f.technitium_app, error = %error, "record type not started");
                return Loaded {
                    classes: Vec::new(),
                    error: Some(error),
                    started_with,
                };
            }
        }
        tracing::info!(feature = f.technitium_app, "record type started");
        Loaded {
            classes,
            error: None,
            started_with,
        }
    }

    /// Starts every feature with the settings.
    pub async fn load_all(&self) {
        let settings = self.wanted();
        let mut map = BTreeMap::new();
        for f in self.features {
            let host = self.host(f);
            map.insert(f.technitium_app, Self::start(f, &host, &settings).await);
        }
        let mut running = self.running.lock().await;
        *running = map;
        self.rebuild(&running);
    }

    /// Notes new settings; returns the keys of the sections that changed.
    /// [`settle`](Self::settle) applies them.
    pub fn reconfigure(&self, s: FeatureSettings) -> Vec<&'static str> {
        let mut wanted = self.wanted.lock().unwrap_or_else(|e| e.into_inner());
        let changed = [
            SettingsSection::HealthChecks,
            SettingsSection::GeoIp,
            SettingsSection::Dnsbl,
            SettingsSection::ZoneAliases,
        ]
        .into_iter()
        .filter(|section| section.value(&wanted) != section.value(&s))
        .map(SettingsSection::key)
        .collect();
        *wanted = Arc::new(s);
        changed
    }

    /// Restarts the features whose section changed since they were started.
    pub async fn settle(&self) {
        let mut running = self.running.lock().await;
        let settings = self.wanted();
        let mut changed = false;
        for f in self.features {
            let Some(section) = f.section else { continue };
            let value = section.value(&settings);
            if running
                .get(f.technitium_app)
                .is_some_and(|l| l.started_with == value)
            {
                continue;
            }
            let loaded = Self::start(f, &self.host(f), &settings).await;
            running.insert(f.technitium_app, loaded);
            changed = true;
        }
        if changed {
            self.rebuild(&running);
        }
    }

    /// Restarts the features reading `section` (after its files changed).
    pub async fn restart_section(&self, section: SettingsSection) {
        let mut running = self.running.lock().await;
        let settings = self.wanted();
        for f in self.features.iter().filter(|f| f.section == Some(section)) {
            let loaded = Self::start(f, &self.host(f), &settings).await;
            running.insert(f.technitium_app, loaded);
        }
        self.rebuild(&running);
    }

    /// Rebuilds the pipeline's hooks from the running features, in ascending preference.
    fn rebuild(&self, running: &BTreeMap<&'static str, Loaded>) {
        let mut all: Vec<(&str, &Arc<dyn FeatureClass>)> = running
            .iter()
            .flat_map(|(app, l)| l.classes.iter().map(move |c| (*app, c)))
            .collect();
        all.sort_by_key(|(_, c)| c.preference());
        let mut hooks = FeatureHooks::default();
        for (app, c) in all {
            hooks.add(app, c.class_path(), c.clone().hooks());
        }
        if let Some(p) = self.pipeline.upgrade() {
            p.set_feature_hooks(hooks);
        }
    }

    fn feature_of(&self, kind: &RecordKind) -> Option<&'static Feature> {
        self.features
            .iter()
            .find(|f| f.technitium_app.eq_ignore_ascii_case(kind.technitium_app))
    }

    /// The record kinds of this build and how they are doing.
    pub async fn kinds(&self) -> Vec<KindStatus> {
        let running = self.running.lock().await;
        let mut out = Vec::new();
        for kind in RECORD_KINDS {
            let Some(f) = self.feature_of(kind) else {
                continue;
            };
            let loaded = running.get(f.technitium_app);
            let fresh;
            let classes = match loaded {
                Some(l) if !l.classes.is_empty() => &l.classes,
                _ => {
                    fresh = (f.classes)();
                    &fresh
                }
            };
            let Some(class) = classes
                .iter()
                .find(|c| c.class_path().eq_ignore_ascii_case(kind.class_path))
            else {
                continue;
            };
            out.push(KindStatus {
                kind,
                template: class
                    .clone()
                    .hooks()
                    .record
                    .and_then(|r| r.record_data_template().map(str::to_string)),
                error: loaded.and_then(|l| l.error.clone()),
                section: f.section,
            });
        }
        out
    }

    /// Why the features reading `section` do not run, if they do not.
    pub async fn section_error(&self, section: SettingsSection) -> Option<String> {
        let running = self.running.lock().await;
        self.features
            .iter()
            .filter(|f| f.section == Some(section))
            .find_map(|f| running.get(f.technitium_app).and_then(|l| l.error.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_warning_names_what_to_enter_again() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        for (folder, file, body) in [
            (
                "Failover",
                "dnsApp.config",
                r#"{"healthChecks": [{"name": "tcp8006", "type": "tcp"}, {"name": "www.example.com"}, {"name": "tcp8006"}]}"#,
            ),
            ("Geo Country", "GeoLite2-Country.mmdb", "x"),
            ("Geo Country", "notes.txt", "x"),
            ("DNS Block List (DNSBL)", "hosts.txt", "x"),
            (
                "Zone Alias",
                "dnsApp.config",
                r#"{"zoneAliases": {"a.test": ["b.test"]}}"#,
            ),
            ("Wild IP", "dnsApp.config", "#nothing"),
            ("Split Horizon", "dnsApp.config", "{}"),
            ("Auto PTR", "dnsApp.config", "{}"),
        ] {
            std::fs::create_dir_all(apps.join(folder)).unwrap();
            std::fs::write(apps.join(folder).join(file), body).unwrap();
        }
        let old = read_old_app_settings(&apps);
        assert_eq!(old.health_checks, ["tcp8006", "www.example.com"]);
        assert_eq!(old.geoip_files, ["GeoLite2-Country.mmdb"]);
        assert!(old.dnsbl && old.zone_aliases && old.split_horizon && old.auto_ptr);
        let to = dir.path().join("apps.removed-2026-12-29");
        let text = old_apps_warning(dir.path(), &to, &old);
        for want in [
            "\"tcp8006\", \"www.example.com\"",
            "GeoLite2-Country.mmdb",
            "DNSBL",
            "zone aliases",
            "Split Horizon",
            "Auto PTR",
            "apps.removed-2026-12-29",
        ] {
            assert!(text.contains(want), "{want}: {text}");
        }
        // No settings of note: the warning says only what is ignored.
        let none = old_apps_warning(dir.path(), &to, &OldAppSettings::default());
        assert!(!none.contains("The old settings had"), "{none}");
    }

    #[test]
    fn the_old_apps_folder_is_renamed_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let today = jiff::civil::date(2026, 12, 29);
        assert_eq!(set_old_apps_aside(dir.path(), today).unwrap(), None);
        for round in 0..2 {
            std::fs::create_dir_all(dir.path().join("apps/Failover")).unwrap();
            std::fs::write(dir.path().join("apps/Failover/dnsApp.config"), "{}").unwrap();
            let to = set_old_apps_aside(dir.path(), today).unwrap().unwrap();
            assert!(!dir.path().join("apps").exists());
            assert!(to.join("Failover/dnsApp.config").is_file());
            let name = to.file_name().unwrap().to_string_lossy().into_owned();
            assert_eq!(
                name,
                if round == 0 {
                    "apps.removed-2026-12-29"
                } else {
                    "apps.removed-2026-12-29-2"
                }
            );
        }
        // A file called apps is no folder of settings.
        std::fs::write(dir.path().join("apps"), "x").unwrap();
        assert_eq!(set_old_apps_aside(dir.path(), today).unwrap(), None);
    }

    static SEEN_ALIASES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    struct Probe;

    impl FeatureClass for Probe {
        fn class_path(&self) -> &'static str {
            "Probe.App"
        }

        fn init<'a>(
            &'a self,
            _: &'a FeatureHost,
            settings: &'a FeatureSettings,
        ) -> HookFuture<'a, Result<(), String>> {
            SEEN_ALIASES.store(
                settings.zone_aliases.alias.len(),
                std::sync::atomic::Ordering::SeqCst,
            );
            Box::pin(async { Ok(()) })
        }

        fn hooks(self: Arc<Self>) -> ClassHooks {
            ClassHooks::default()
        }
    }

    static PROBE: [Feature; 1] = [Feature {
        technitium_app: "Probe",
        section: Some(SettingsSection::ZoneAliases),
        classes: || vec![Arc::new(Probe)],
    }];

    /// Settings changed while another restart holds the lock are the ones the next one starts
    /// with.
    #[tokio::test]
    async fn restarts_read_the_settings_after_taking_the_lock() {
        let dir = tempfile::tempdir().unwrap();
        let pipeline = Arc::new(Pipeline::new(
            netronym_zone::auth::AuthZones::new(),
            crate::pipeline::PipelineSettings::default(),
        ));
        let name = Name::parse("ns1.test.").unwrap();
        let rt = Arc::new(RecordTypes::new(
            dir.path(),
            &PROBE,
            &pipeline,
            name,
            FeatureSettings::default(),
        ));
        for restart in [false, true] {
            let guard = rt.running.lock().await;
            let task = tokio::spawn({
                let rt = rt.clone();
                async move {
                    if restart {
                        rt.restart_section(SettingsSection::ZoneAliases).await;
                    } else {
                        rt.settle().await;
                    }
                }
            });
            tokio::task::yield_now().await;
            let mut s = FeatureSettings::default();
            s.zone_aliases.alias.push(ZoneAlias {
                name: format!("a{restart}.test"),
                zone: "b.test".into(),
                enabled: true,
            });
            rt.reconfigure(s);
            drop(guard);
            task.await.unwrap();
            assert_eq!(SEEN_ALIASES.load(std::sync::atomic::Ordering::SeqCst), 1);
            SEEN_ALIASES.store(0, std::sync::atomic::Ordering::SeqCst);
            rt.reconfigure(FeatureSettings::default());
        }
    }
}
