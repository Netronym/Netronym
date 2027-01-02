//! Configuration reload without a restart (SIGHUP; `systemctl reload netronym`).
//!
//! The file is read and checked in full first; if anything is wrong, nothing changes and the
//! error is logged. Then these apply at once:
//!
//! - `[filtering]`: lists, clients, groups, rules, rewrites, services, hosts files (lists not
//!   downloaded yet are fetched right away);
//! - `[tls]`: other certificate files or server name (renewed files are picked up anyway);
//! - `[catalog]`: the update task picks up the new URLs at once;
//! - `rate_limit`, `trusted_proxies`, `locally_served_zones`, `access`, `default_records`,
//!   `[[tsig_key]]`, `runtime_clients`;
//! - `query_log`, `statistics`, `anomalies`, `log_export`, `[dnstap]` (restarted when it
//!   changes), `[otlp]` (read at each export), `[dhcp]` scopes (turning DHCP on or
//!   off needs a restart), `[notifications]`, `[probes]` (read at each round);
//! - `[health_checks]`, `[geoip]`, `[dnsbl]`, `[zone_aliases]`: the record types reading them
//!   restart (see `recordtypes.rs`).
//!
//! Every other setting needs a restart; a reload that changes one says which.
//!
//! The web API changes settings through [`Reloader::edit_filtering`]: the change is applied,
//! then written back into the file (comments kept), so the file stays the one place settings
//! live and a later SIGHUP sees what the API did.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::Config;
use crate::filterlists::FilterService;
use crate::pipeline::Pipeline;
use crate::tls::Certificates;

/// What a reload did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ReloadReport {
    /// Settings that changed and now apply.
    pub applied: Vec<&'static str>,
    /// Settings that changed but apply only after a restart.
    pub restart_needed: Vec<&'static str>,
}

/// Why an edit through the API failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditError {
    /// The change is not valid; nothing changed.
    Invalid(String),
    /// The file could not be read or written; nothing changed.
    Io(String),
    /// What the change refers to does not exist.
    NotFound(String),
    /// The change clashes with what exists (a name in use).
    Conflict(String),
    /// The object changed since the client read it; nothing changed.
    PreconditionFailed(String),
}

impl std::fmt::Display for EditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EditError::Invalid(m)
            | EditError::Io(m)
            | EditError::NotFound(m)
            | EditError::Conflict(m)
            | EditError::PreconditionFailed(m) => f.write_str(m),
        }
    }
}

/// A `[filtering]` edit being worked out: the file, the section as written and as changed.
struct FilteringEdit<T> {
    doc: toml_edit::DocumentMut,
    written: crate::filterlists::FilteringSection,
    section: crate::filterlists::FilteringSection,
    out: T,
}

/// The running server's reloadable parts.
pub struct Reloader {
    path: PathBuf,
    current: Mutex<Config>,
    /// The configuration the server started with, for settings that need a restart.
    started: Config,
    pipeline: Arc<Pipeline>,
    filters: Arc<FilterService>,
    certificates: Option<Arc<Certificates>>,
    dhcp: std::sync::OnceLock<Arc<crate::dhcp::DhcpService>>,
    catalog: std::sync::OnceLock<Arc<crate::catalog::CatalogService>>,
    records: std::sync::OnceLock<Arc<crate::recordtypes::RecordTypes>>,
    notifier: Arc<crate::notifications::Notifier>,
    audit: std::sync::OnceLock<Arc<crate::audit::AuditLog>>,
}

/// The settings that differ (compared by their debug form, which covers every field).
macro_rules! changed {
    ($old:expr, $new:expr, $out:expr, [$($field:ident),* $(,)?]) => {
        $(
            if format!("{:?}", $old.$field) != format!("{:?}", $new.$field) {
                $out.push(stringify!($field));
            }
        )*
    };
}

/// Adds the settings that differ between `old` and `new` and need a restart to `out`.
fn restart_fields(old: &Config, new: &Config, out: &mut Vec<&'static str>) {
    changed!(
        old,
        new,
        out,
        [
            listen,
            dot_listen,
            doh_listen,
            doh_plain_listen,
            doq_listen,
            doh3_listen,
            proxy_listen,
            http_real_ip_header,
            quic_idle_timeout_ms,
            quic_max_inbound_streams,
            udp_payload_size,
            tcp_receive_timeout_ms,
            tcp_send_timeout_ms,
            max_concurrent_requests,
            max_tcp_connections,
            tcp_pipeline_depth,
            listen_backlog,
            udp_receive_buffer_kb,
            udp_send_buffer_kb,
            dnssec_validation,
            root_trust_anchors,
            root_trust_anchor_updates,
            cookies,
            cookie_secret,
            cookie_previous_secret,
            server_domain,
            data_dir,
            recursion,
            forwarding,
            upstream_check,
            proxy,
            cache,
            ecs,
            authoritative,
            zones,
            http,
            block_page,
            log,
            watchdog,
        ]
    );
}

impl Reloader {
    pub fn new(
        path: &Path,
        config: Config,
        pipeline: Arc<Pipeline>,
        filters: Arc<FilterService>,
        certificates: Option<Arc<Certificates>>,
    ) -> Reloader {
        let notifier = crate::notifications::Notifier::new(
            config.notifications.clone(),
            &config.server_domain().to_string(),
            pipeline.recursor().http_settings(64 << 10),
        );
        Reloader {
            path: path.to_path_buf(),
            started: config.clone(),
            notifier,
            current: Mutex::new(config),
            pipeline,
            filters,
            certificates,
            dhcp: std::sync::OnceLock::new(),
            catalog: std::sync::OnceLock::new(),
            records: std::sync::OnceLock::new(),
            audit: std::sync::OnceLock::new(),
        }
    }

    /// Lets edits and reloads record what they change. The settings file is compared with what
    /// the history last saw: a difference was made outside the server (or by a restore).
    pub fn set_audit(&self, audit: Arc<crate::audit::AuditLog>) {
        if self.audit.set(audit).is_ok() {
            let _current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            self.compare_snapshot(Seen::Startup);
        }
    }

    /// The change history, once set.
    pub fn audit(&self) -> Option<&Arc<crate::audit::AuditLog>> {
        self.audit.get()
    }

    /// Lets reloads reconfigure the DHCP scopes (and DHCP send lease notifications).
    pub fn set_dhcp(&self, dhcp: Arc<crate::dhcp::DhcpService>) {
        dhcp.set_notifier(self.notifier.clone());
        dhcp.set_events(self.pipeline.events().clone());
        let _ = self.dhcp.set(dhcp);
    }

    /// Lets reloads tell the catalog update task about changed `[catalog]` settings.
    pub fn set_catalog(&self, catalog: Arc<crate::catalog::CatalogService>) {
        let _ = self.catalog.set(catalog);
    }

    /// Lets reloads reconfigure the record types (and lets them send notifications).
    pub fn set_record_types(&self, records: Arc<crate::recordtypes::RecordTypes>) {
        records.set_notifier(self.notifier.clone());
        let _ = self.records.set(records);
    }

    /// Sends notifications with the `[notifications]` in use.
    pub fn notifier(&self) -> &Arc<crate::notifications::Notifier> {
        &self.notifier
    }

    /// The configuration in use.
    pub fn config(&self) -> Config {
        self.current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Settings changed since the server started that apply only after a restart.
    pub fn restart_pending(&self) -> Vec<&'static str> {
        let current = self.config();
        let mut out = Vec::new();
        restart_fields(&self.started, &current, &mut out);
        if self.started.dhcp.enabled != current.dhcp.enabled {
            out.push("dhcp");
        }
        if self.started.tls.is_some() != current.tls.is_some() {
            out.push("tls");
        }
        out
    }

    /// Re-reads the configuration file and applies what can be applied.
    pub fn reload(&self) -> Result<ReloadReport, String> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let report = self.reload_locked(&mut current)?;
        self.compare_snapshot(Seen::Reload);
        Ok(report)
    }

    /// Records what differs between the file and the settings the history last saw, then keeps
    /// the file as the new state. Inside a change context the differences join it, except
    /// before an edit: those were made by hand, not by the edit.
    fn compare_snapshot(&self, seen: Seen) {
        let startup = seen == Seen::Startup;
        use crate::audit::{Actor, ActorKind, Via};
        let Some(audit) = self.audit.get() else {
            return;
        };
        let Some(new) = std::fs::read_to_string(&self.path)
            .ok()
            .and_then(|t| snapshot_of(&t, audit.url_key()).ok())
        else {
            return;
        };
        let old = audit.snapshot("config").map(|mut old| {
            refresh_list_urls(&mut old, &new, audit.url_key());
            old
        });
        if let Some(old) = old
            && old != new
        {
            let changes = snapshot_changes(&old, &new);
            if !changes.is_empty() {
                if let Some(ctx) = crate::audit::current()
                    && seen == Seen::Reload
                {
                    changes.into_iter().for_each(|c| ctx.push(c));
                } else if startup && audit.restored_pending() {
                    audit.record(
                        Actor::system(),
                        "backup.restored",
                        "",
                        changes,
                        serde_json::Map::new(),
                    );
                } else {
                    let action = if seen == Seen::Reload {
                        "settings.reload"
                    } else {
                        "settings.changed_outside"
                    };
                    audit.record(
                        Actor::new(ActorKind::File, "netronym.toml", Via::File),
                        action,
                        "",
                        changes,
                        serde_json::Map::new(),
                    );
                }
            }
        }
        audit.set_snapshot("config", &new);
    }

    /// Keeps the history's idea of the file current after an edit: only the `part` the edit
    /// changed (`settings` or `filtering`), so a change made by hand to the other part is still
    /// noticed.
    fn store_snapshot(&self, text: &str, part: &str) {
        let Some(audit) = self.audit.get() else {
            return;
        };
        let Ok(new) = snapshot_of(text, audit.url_key()) else {
            return;
        };
        let value = match audit.snapshot("config") {
            Some(mut old) if old.is_object() && new.get(part).is_some() => {
                refresh_list_urls(&mut old, &new, audit.url_key());
                old[part] = new[part].clone();
                old
            }
            _ => new,
        };
        audit.set_snapshot("config", &value);
    }

    fn reload_locked(&self, current: &mut Config) -> Result<ReloadReport, String> {
        let new = Config::from_file(&self.path).map_err(|e| e.to_string())?;
        let settings = crate::PipelineSettings::from_config(&new).map_err(|e| e.to_string())?;
        let server_name = new.server_domain().to_string();
        let mut report = ReloadReport::default();
        // Check the certificate before changing anything.
        let tls = match (&self.certificates, &new.tls) {
            (Some(certs), Some(tls)) => {
                Certificates::load(tls, &server_name)?;
                Some((certs, tls))
            }
            (None, None) => None,
            _ => {
                report.restart_needed.push("tls");
                None
            }
        };
        let previous = self.filters.section();
        if self.filters.reconfigure(new.filtering.clone())? {
            report.applied.push("filtering");
        }
        self.forget_removed_lists(&previous, &new.filtering);
        if let Some((certs, tls)) = tls
            && tls != current.tls.as_ref().unwrap_or(tls)
            && certs.reconfigure(tls, &server_name)?
        {
            report.applied.push("tls");
        }
        report.applied.extend(self.pipeline.apply_live(&settings)?);
        if current.dhcp.enabled != new.dhcp.enabled {
            report.restart_needed.push("dhcp");
        } else if let Some(d) = self.dhcp.get()
            && d.reconfigure(&new.dhcp)?
        {
            report.applied.push("dhcp");
        }
        let host = new.host_label();
        if self
            .pipeline
            .set_log_export(&new.log_export, &new.otlp, &host)
        {
            report.applied.push("log_export");
        }
        if self.pipeline.set_dnstap(&new.dnstap, &host) {
            report.applied.push("dnstap");
        }
        if current.otlp != new.otlp {
            // The export task reads the configuration at each step.
            report.applied.push("otlp");
        }
        if self.notifier.reconfigure(&new.notifications) {
            report.applied.push("notifications");
        }
        if let Some(a) = self.pipeline.anomalies()
            && a.reconfigure(&new.anomalies, &new.query_log)
        {
            report.applied.push("anomalies");
        }
        if current.probes != new.probes {
            report.applied.push("probes");
        }
        if current.catalog != new.catalog {
            report.applied.push("catalog");
            if let Some(c) = self.catalog.get() {
                c.wake();
            }
        }
        if let Some(records) = self.records.get() {
            let changed =
                records.reconfigure(crate::recordtypes::FeatureSettings::from_config(&new));
            if !changed.is_empty() {
                report.applied.extend(changed);
                // Reloads from the API wait for the restart themselves; others need a runtime.
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    let records = records.clone();
                    rt.spawn(async move { records.settle().await });
                }
            }
        }
        let mut query_log = new.query_log.clone();
        if let Some(stats) = self.pipeline.stats() {
            let old = stats.settings();
            let wanted = new.stats_settings();
            query_log = wanted.query_log.clone();
            if stats.reconfigure(wanted.clone()) {
                if old.query_log != wanted.query_log {
                    report.applied.push("query_log");
                }
                if old.statistics != wanted.statistics {
                    report.applied.push("statistics");
                }
            }
        }
        if let Some(c) = self.pipeline.recursor().upstream_checks() {
            c.set_query_log(query_log);
        }
        if let Some(a) = self.audit.get()
            && a.reconfigure(&new.audit)
        {
            report.applied.push("audit");
        }
        restart_fields(current, &new, &mut report.restart_needed);
        *current = new;
        Ok(report)
    }

    /// Forgets the statistics of the lists `new` no longer has, so an id given to another list
    /// later doesn't inherit their hits.
    fn forget_removed_lists(
        &self,
        previous: &crate::filterlists::FilteringSection,
        new: &crate::filterlists::FilteringSection,
    ) {
        let gone: Vec<u32> = previous
            .lists
            .iter()
            .map(|l| l.id)
            .filter(|id| !new.lists.iter().any(|l| l.id == *id))
            .collect();
        if let Some(stats) = self.pipeline.stats() {
            stats.forget_lists(gone);
        }
    }

    /// The configuration file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Changes the `[filtering]` section: `change` edits the section as written in the file
    /// (relative paths stay relative), the result is checked in full and applied, then written
    /// back into the file. Returns the new section as written.
    pub fn edit_filtering<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
    ) -> Result<(crate::filterlists::FilteringSection, T), EditError> {
        self.edit_filtering_then(change, |_| ())
    }

    /// Reads the file, parses the section as written and applies `change` to it.
    fn read_filtering<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
    ) -> Result<FilteringEdit<T>, EditError> {
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| EditError::Io(format!("{}: {e}", self.path.display())))?;
        let doc: toml_edit::DocumentMut = text
            .parse()
            .map_err(|e| EditError::Io(format!("{}: {e}", self.path.display())))?;
        let written = written_filtering(&doc)?;
        let mut section = written.clone();
        let out = change(&mut section)?;
        Ok(FilteringEdit {
            doc,
            written,
            section,
            out,
        })
    }

    /// The resolved `[filtering]` section `change` would produce (as
    /// [`Reloader::edit_filtering`] would apply it), without writing or applying anything. A
    /// change that leaves the section as written returns the current resolved section.
    pub fn preview_filtering<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
    ) -> Result<(crate::filterlists::FilteringSection, T), EditError> {
        let _current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let FilteringEdit {
            mut doc,
            written,
            section,
            out,
        } = self.read_filtering(change)?;
        if section == written {
            return Ok((self.filters.section(), out));
        }
        let mut table = crate::tomledit::to_table(&section).map_err(EditError::Invalid)?;
        crate::tomledit::as_array_of_tables(
            &mut table,
            &["filter_list", "group", "client", "service"],
        );
        crate::tomledit::merge_section(&mut doc, "filtering", table);
        let new = Config::from_toml(&doc.to_string(), &self.path)
            .map_err(|e| EditError::Invalid(e.to_string()))?;
        Ok((new.filtering, out))
    }

    /// Like [`Reloader::edit_filtering`]; `committed` runs with the result of `change` once the
    /// change is in effect, still holding the lock that serialises configuration edits.
    ///
    /// An edit that introduces a blocked service the catalog doesn't have is refused.
    pub fn edit_filtering_then<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
        committed: impl FnOnce(&T),
    ) -> Result<(crate::filterlists::FilteringSection, T), EditError> {
        self.edit_filtering_checked(change, committed, true)
    }

    /// Like [`Reloader::edit_filtering`] without refusing unknown blocked services: for what
    /// another node decided (cluster sync), where the catalogs may differ for a while.
    pub fn edit_filtering_lenient<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
    ) -> Result<(crate::filterlists::FilteringSection, T), EditError> {
        self.edit_filtering_checked(change, |_| (), false)
    }

    /// Gives the clients and groups that have no (valid, unique) id one, writing the file when it
    /// changes anything; returns how many. Not part of the generic edit path: a secondary takes
    /// the primary's ids as they are.
    pub fn assign_missing_ids(&self) -> Result<usize, EditError> {
        let run = || {
            self.edit_filtering_checked(|f| Ok(crate::filterlists::assign_ids(f)), |_| (), false)
                .map(|(_, n)| n)
        };
        match self.audit.get() {
            Some(log) if crate::audit::current().is_none() => {
                let ctx = crate::audit::Context::new("filtering.ids_assigned", "", Vec::new());
                ctx.set_actor(crate::audit::Actor::system());
                let out = crate::audit::with_context(ctx.clone(), run);
                log.finish(&ctx, false);
                out
            }
            _ => run(),
        }
    }

    fn edit_filtering_checked<T>(
        &self,
        change: impl FnOnce(&mut crate::filterlists::FilteringSection) -> Result<T, EditError>,
        committed: impl FnOnce(&T),
        strict: bool,
    ) -> Result<(crate::filterlists::FilteringSection, T), EditError> {
        let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        self.compare_snapshot(Seen::BeforeEdit);
        let io = |e: std::io::Error| EditError::Io(format!("{}: {e}", self.path.display()));
        let FilteringEdit {
            mut doc,
            written,
            section,
            out,
        } = self.read_filtering(change)?;
        if section == written {
            committed(&out);
            return Ok((section, out));
        }
        if strict {
            let known = netronym_filter::services::with_custom(
                &netronym_filter::services::catalog(),
                &section.config.services,
            )
            .map_err(EditError::Invalid)?;
            let before = written.config.referenced_services();
            if let Some(id) = section
                .config
                .referenced_services()
                .into_iter()
                .find(|id| !known.contains_key(id) && !before.contains(id))
            {
                return Err(EditError::Invalid(format!(
                    "unknown blocked service {id:?}"
                )));
            }
        }
        let mut table = crate::tomledit::to_table(&section).map_err(EditError::Invalid)?;
        crate::tomledit::as_array_of_tables(
            &mut table,
            &["filter_list", "group", "client", "service"],
        );
        crate::tomledit::merge_section(&mut doc, "filtering", table);
        let new_text = doc.to_string();
        let new = Config::from_toml(&new_text, &self.path)
            .map_err(|e| EditError::Invalid(e.to_string()))?;
        let previous = self.filters.section();
        self.filters
            .reconfigure(new.filtering.clone())
            .map_err(EditError::Invalid)?;
        if let Err(e) = write_atomic(&self.path, new_text.as_bytes()) {
            let _ = self.filters.reconfigure(previous);
            return Err(io(e));
        }
        self.forget_removed_lists(&previous, &new.filtering);
        current.filtering = new.filtering;
        if let Some(audit) = self.audit.get() {
            let (mut old, mut now) = (
                serde_json::to_value(&written).unwrap_or_default(),
                serde_json::to_value(&section).unwrap_or_default(),
            );
            fingerprint_list_urls(&mut old, audit.url_key());
            fingerprint_list_urls(&mut now, audit.url_key());
            let mut ops = crate::audit::diff_at("filtering", &old, &now);
            crate::audit::mask(&mut ops);
            let (ops, truncated) = crate::audit::cap(ops);
            if !ops.is_empty() {
                audit.change(
                    crate::audit::Change::Filtering { ops, truncated },
                    "filtering.changed",
                );
            }
            self.store_snapshot(&new_text, "filtering");
        }
        committed(&out);
        Ok((section, out))
    }

    /// The settings as written in the file, as JSON, without `[filtering]` (see
    /// [`Reloader::edit_filtering`]) and with secrets replaced by [`REDACTED`].
    pub fn settings(&self) -> Result<serde_json::Value, EditError> {
        let mut v = self.settings_raw()?;
        redact(&mut v);
        Ok(v)
    }

    /// The same without redaction: for copying the settings to another node.
    pub fn settings_raw(&self) -> Result<serde_json::Value, EditError> {
        let _current = self.current.lock().unwrap_or_else(|e| e.into_inner());
        let text = std::fs::read_to_string(&self.path)
            .map_err(|e| EditError::Io(format!("{}: {e}", self.path.display())))?;
        settings_json(&text)
    }

    /// Applies an RFC 7386 JSON merge patch to the settings (objects merge, `null` removes a
    /// key so its default applies, other values replace). [`REDACTED`] values keep the
    /// current secret. The result is checked and applied like a reload, then written back
    /// into the file (comments kept); if applying fails, the file is restored.
    pub fn edit_settings(
        &self,
        patch: &serde_json::Value,
    ) -> Result<(serde_json::Value, ReloadReport), EditError> {
        self.edit_settings_if(patch, |_| Ok(()))
    }

    /// [`Reloader::edit_settings`], first calling `guard` with the settings as stored right
    /// now (secrets included), inside the edit: an error from it changes nothing. It lets a
    /// caller refuse an edit that was worked out from settings that have changed since.
    pub fn edit_settings_if(
        &self,
        patch: &serde_json::Value,
        guard: impl FnOnce(&serde_json::Value) -> Result<(), EditError>,
    ) -> Result<(serde_json::Value, ReloadReport), EditError> {
        if !patch.is_object() {
            return Err(EditError::Invalid(
                "the settings patch must be an object".into(),
            ));
        }
        if patch.get("filtering").is_some() {
            return Err(EditError::Invalid(
                "filtering is changed through /filtering".into(),
            ));
        }
        let io = |e: std::io::Error| EditError::Io(format!("{}: {e}", self.path.display()));
        let report = {
            let mut current = self.current.lock().unwrap_or_else(|e| e.into_inner());
            self.compare_snapshot(Seen::BeforeEdit);
            let text = std::fs::read_to_string(&self.path).map_err(io)?;
            let old = settings_json(&text)?;
            guard(&old)?;
            let mut new = old.clone();
            merge_patch(&mut new, patch);
            restore_secrets(&mut new, &old);
            restore_health_check_urls(&mut new, &old)?;
            let table: toml::Table = serde_json::from_value(new.clone())
                .map_err(|e| EditError::Invalid(e.to_string()))?;
            let mut table = crate::tomledit::to_table(&table).map_err(EditError::Invalid)?;
            let arrays: Vec<&str> = [
                "zone",
                "tsig_key",
                "default_records",
                "dhcp.scope",
                "notifications.channel",
                "runtime_clients.source",
                "anomalies.mute",
            ]
            .into_iter()
            .chain(crate::recordtypes::TABLE_ARRAYS.iter().copied())
            .collect();
            crate::tomledit::as_array_of_tables(&mut table, &arrays);
            let mut doc: toml_edit::DocumentMut = text
                .parse()
                .map_err(|e| EditError::Io(format!("{}: {e}", self.path.display())))?;
            crate::tomledit::merge_document(&mut doc, table, &["filtering"]);
            let new_text = doc.to_string();
            if new_text == text {
                ReloadReport::default()
            } else {
                // Checked in full before anything is written.
                let cfg = Config::from_toml(&new_text, &self.path)
                    .map_err(|e| EditError::Invalid(e.to_string()))?;
                crate::PipelineSettings::from_config(&cfg)
                    .map_err(|e| EditError::Invalid(e.to_string()))?;
                // A signatures file that was already named is only logged when it breaks (a
                // reload keeps the previous signatures); one this edit names must load, so the
                // person saving gets the error.
                let signatures = &cfg.runtime_clients.identify_signatures;
                if signatures.is_some()
                    && *signatures != current.runtime_clients.identify_signatures
                {
                    crate::identify::catalog::Catalog::load(signatures.as_deref())
                        .map_err(EditError::Invalid)?;
                }
                write_atomic(&self.path, new_text.as_bytes()).map_err(io)?;
                match self.reload_locked(&mut current) {
                    Ok(r) => {
                        self.record_settings(&old, &new, &new_text);
                        r
                    }
                    Err(e) => {
                        let _ = write_atomic(&self.path, text.as_bytes());
                        return Err(EditError::Invalid(e));
                    }
                }
            }
        };
        Ok((self.settings()?, report))
    }

    /// Records the settings an edit changed (secrets only as changed) and keeps the history's
    /// idea of the file current.
    fn record_settings(&self, old: &serde_json::Value, new: &serde_json::Value, new_text: &str) {
        let Some(audit) = self.audit.get() else {
            return;
        };
        let (mut a, mut b) = (old.clone(), new.clone());
        crate::audit::fingerprint_secrets(&mut a);
        crate::audit::fingerprint_secrets(&mut b);
        let mut ops = crate::audit::diff(&a, &b);
        crate::audit::mask(&mut ops);
        let (ops, truncated) = crate::audit::cap(ops);
        if !ops.is_empty() {
            audit.change(
                crate::audit::Change::Settings { ops, truncated },
                "settings.changed",
            );
        }
        self.store_snapshot(new_text, "settings");
    }

    /// Reloads on SIGHUP, logging the outcome.
    #[cfg(unix)]
    pub fn spawn_on_sighup(self: Arc<Self>) -> std::io::Result<tokio::task::JoinHandle<()>> {
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        Ok(tokio::spawn(async move {
            while hup.recv().await.is_some() {
                match self.reload() {
                    Ok(r) => {
                        tracing::info!(applied = ?r.applied, "configuration reloaded");
                        if !r.restart_needed.is_empty() {
                            tracing::warn!(settings = ?r.restart_needed, "changed settings apply after a restart");
                        }
                        match self.assign_missing_ids() {
                            Ok(0) => {}
                            Ok(n) => tracing::info!(n, "gave clients and groups their ids"),
                            Err(e) => tracing::warn!(error = %e, "ids not assigned"),
                        }
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "configuration not reloaded; the running configuration stays")
                    }
                }
            }
        }))
    }
}

/// When the history compares the file with what it last saw.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Startup,
    Reload,
    BeforeEdit,
}

/// Shown instead of secrets; sending it back keeps the secret.
pub use netronym_client::http::REDACTED;

/// The `[filtering]` section as written in the file (unresolved paths).
fn written_filtering(
    doc: &toml_edit::DocumentMut,
) -> Result<crate::filterlists::FilteringSection, EditError> {
    match doc.get("filtering") {
        Some(item) => {
            let mut t = toml_edit::DocumentMut::new();
            t.insert("filtering", item.clone());
            let parsed: std::collections::BTreeMap<String, crate::filterlists::FilteringSection> =
                toml::from_str(&t.to_string()).map_err(|e| EditError::Io(e.to_string()))?;
            Ok(parsed.into_values().next().unwrap_or_default())
        }
        None => Ok(crate::filterlists::FilteringSection::default()),
    }
}

/// What the change history keeps of the file: the settings with secrets hidden, and the
/// filtering section as written.
fn snapshot_of(text: &str, key: &crate::audit::UrlKey) -> Result<serde_json::Value, EditError> {
    let mut settings = settings_json(text)?;
    redact(&mut settings);
    let doc: toml_edit::DocumentMut = text
        .parse()
        .map_err(|e: toml_edit::TomlError| EditError::Io(e.to_string()))?;
    let mut filtering =
        serde_json::to_value(written_filtering(&doc)?).map_err(|e| EditError::Io(e.to_string()))?;
    fingerprint_list_urls(&mut filtering, key);
    Ok(serde_json::json!({"settings": settings, "filtering": filtering}))
}

/// The differences between two [`snapshot_of`] documents, with secrets only as changed.
fn snapshot_changes(old: &serde_json::Value, new: &serde_json::Value) -> Vec<crate::audit::Change> {
    use crate::audit::{Change, cap, diff, diff_at};
    let null = serde_json::Value::Null;
    let part = |v: &'_ serde_json::Value, k: &str| v.get(k).cloned().unwrap_or(null.clone());
    let mut out = Vec::new();
    let (ops, truncated) = cap(diff(&part(old, "settings"), &part(new, "settings")));
    if !ops.is_empty() {
        out.push(Change::Settings { ops, truncated });
    }
    let mut ops = diff_at(
        "filtering",
        &part(old, "filtering"),
        &part(new, "filtering"),
    );
    crate::audit::mask(&mut ops);
    let (ops, truncated) = cap(ops);
    if !ops.is_empty() {
        out.push(Change::Filtering { ops, truncated });
    }
    out
}

/// The file's settings as JSON, without `[filtering]`.
fn settings_json(text: &str) -> Result<serde_json::Value, EditError> {
    let mut table: toml::Table = toml::from_str(text).map_err(|e| EditError::Io(e.to_string()))?;
    table.remove("filtering");
    serde_json::to_value(table).map_err(|e| EditError::Io(e.to_string()))
}

/// The address fields of one filter list of a `[filtering]` document: its `url` and every one
/// of its `mirrors`.
fn list_address_fields(list: &mut serde_json::Value) -> Vec<&mut serde_json::Value> {
    let Some(list) = list.as_object_mut() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (key, v) in list.iter_mut() {
        match (key.as_str(), v) {
            ("url", v) => out.push(v),
            ("mirrors", serde_json::Value::Array(a)) => out.extend(a.iter_mut()),
            _ => {}
        }
    }
    out
}

/// Hides the credentials and query of every filter list URL (the `url` and each of the
/// `mirrors`) in a `[filtering]` document (the counterpart of [`for_each_secret`], which walks
/// the settings), keeping a fingerprint of them so that a change of only a secret can be told.
/// [`crate::audit::mask`] drops it again.
fn fingerprint_list_urls(v: &mut serde_json::Value, key: &crate::audit::UrlKey) {
    let lists = v.get_mut("filter_list").and_then(|l| l.as_array_mut());
    for list in lists.into_iter().flatten() {
        for url in list_address_fields(list) {
            if let Some(text) = url.as_str() {
                *url = crate::audit::fingerprint_url(text, key).into();
            }
        }
    }
}

/// Brings the filter list URLs (and mirrors) of a stored snapshot up to the form [`snapshot_of`]
/// gives them. A snapshot from before URLs were redacted holds them in full: they are redacted
/// here, so that no secret reaches the history. One from before they were fingerprinted holds
/// them redacted: a URL that shows the same as one of `new` is taken to be unchanged.
fn refresh_list_urls(
    old: &mut serde_json::Value,
    new: &serde_json::Value,
    key: &crate::audit::UrlKey,
) {
    let current: Vec<String> = new
        .pointer("/filtering/filter_list")
        .and_then(|l| l.as_array())
        .into_iter()
        .flatten()
        .flat_map(|l| {
            let mirrors = l.get("mirrors").and_then(|m| m.as_array());
            l.get("url")
                .into_iter()
                .chain(mirrors.into_iter().flatten())
        })
        .filter_map(|u| u.as_str().map(str::to_string))
        .collect();
    let Some(lists) = old
        .pointer_mut("/filtering/filter_list")
        .and_then(|l| l.as_array_mut())
    else {
        return;
    };
    for url in lists.iter_mut().flat_map(list_address_fields) {
        let Some(text) = url.as_str() else { continue };
        let fresh = crate::audit::fingerprint_url(text, key);
        let fresh = if fresh == text && text.contains(REDACTED) {
            current
                .iter()
                .find(|c| crate::audit::url_shown(c) == text)
                .cloned()
                .unwrap_or(fresh)
        } else {
            fresh
        };
        *url = fresh.into();
    }
}

fn redact(v: &mut serde_json::Value) {
    for_each_secret(v, &mut |s, shown| {
        *s = shown.map_or_else(|| REDACTED.into(), serde_json::Value::from)
    });
}

/// Calls `f` on every secret of a settings document (see [`redact`]). A health check URL is
/// only passed when it holds credentials or a query; `f` then also gets the URL as it shows
/// with those hidden.
pub(crate) fn for_each_secret(
    v: &mut serde_json::Value,
    f: &mut dyn FnMut(&mut serde_json::Value, Option<String>),
) {
    for key in ["cookie_secret", "cookie_previous_secret"] {
        if let Some(s) = v.get_mut(key).filter(|s| s.is_string()) {
            f(s, None);
        }
    }
    if let Some(keys) = v.get_mut("tsig_key").and_then(|k| k.as_array_mut()) {
        for k in keys {
            if let Some(s) = k.get_mut("secret") {
                f(s, None);
            }
        }
    }
    for path in SECRET_PATHS {
        if let Some(s) = v.pointer_mut(path).filter(|s| s.is_string()) {
            f(s, None);
        }
    }
    if let Some(channels) = v
        .pointer_mut("/notifications/channel")
        .and_then(|c| c.as_array_mut())
    {
        for c in channels {
            for key in crate::notifications::SECRET_FIELDS {
                if let Some(s) = c.get_mut(*key).filter(|s| s.is_string()) {
                    f(s, None);
                }
            }
            if let Some(h) = c.get_mut("headers").and_then(|h| h.as_object_mut()) {
                for value in h.values_mut() {
                    f(value, None);
                }
            }
        }
    }
    if let Some(sources) = v
        .pointer_mut("/runtime_clients/source")
        .and_then(|c| c.as_array_mut())
    {
        for c in sources {
            for key in crate::clients::sources::SECRET_FIELDS {
                if let Some(s) = c.get_mut(*key).filter(|s| s.is_string()) {
                    f(s, None);
                }
            }
        }
    }
    // Health check URLs may carry credentials or a token in the query.
    if let Some(checks) = v
        .pointer_mut("/health_checks/check")
        .and_then(|c| c.as_array_mut())
    {
        for c in checks {
            if let Some(u) = c.get_mut("url")
                && let Some(shown) = u.as_str().and_then(crate::recordtypes::redact_url)
                && u.as_str() != Some(shown.as_str())
            {
                f(u, Some(shown));
            }
        }
    }
    // Export headers usually carry credentials.
    for path in HEADER_PATHS {
        if let Some(h) = v.pointer_mut(path).and_then(|h| h.as_object_mut()) {
            for value in h.values_mut() {
                f(value, None);
            }
        }
    }
}

/// Objects of request headers (JSON pointers): their values are secret.
const HEADER_PATHS: &[&str] = &["/log_export/http/headers", "/otlp/headers"];

/// Secrets shown as `********` (JSON pointers).
const SECRET_PATHS: &[&str] = &[
    "/proxy/password",
    "/http/oidc/client_secret",
    "/http/ldap/bind_password",
];

/// Puts the current secrets back where the patched settings still say [`REDACTED`]: cookie
/// secrets and export headers by key, TSIG secrets by key name, notification channel
/// secrets by channel name, device name source secrets by source name.
fn restore_secrets(new: &mut serde_json::Value, old: &serde_json::Value) {
    for path in SECRET_PATHS {
        if new.pointer(path).and_then(|s| s.as_str()) != Some(REDACTED) {
            continue;
        }
        let (parent, key) = path.rsplit_once('/').unwrap_or(("", path));
        match old.pointer(path).cloned() {
            Some(s) => {
                if let Some(v) = new.pointer_mut(path) {
                    *v = s;
                }
            }
            None => {
                if let Some(p) = new.pointer_mut(parent).and_then(|p| p.as_object_mut()) {
                    p.remove(key);
                }
            }
        }
    }
    for path in HEADER_PATHS {
        let old_headers = old.pointer(path).cloned();
        if let Some(h) = new.pointer_mut(path).and_then(|h| h.as_object_mut()) {
            h.retain(|k, value| {
                if value.as_str() != Some(REDACTED) {
                    return true;
                }
                match old_headers.as_ref().and_then(|o| o.get(k)) {
                    Some(o) => {
                        *value = o.clone();
                        true
                    }
                    None => false,
                }
            });
        }
    }
    for key in ["cookie_secret", "cookie_previous_secret"] {
        if new.get(key).and_then(|s| s.as_str()) == Some(REDACTED) {
            match old.get(key) {
                Some(s) => new[key] = s.clone(),
                None => {
                    if let Some(o) = new.as_object_mut() {
                        o.remove(key);
                    }
                }
            }
        }
    }
    let old_channels = old
        .pointer("/notifications/channel")
        .and_then(|c| c.as_array());
    if let Some(channels) = new
        .pointer_mut("/notifications/channel")
        .and_then(|c| c.as_array_mut())
    {
        for c in channels {
            let name = c.get("name").and_then(|n| n.as_str()).unwrap_or_default();
            let previous = old_channels.into_iter().flatten().find(|o| {
                o.get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            });
            let Some(obj) = c.as_object_mut() else {
                continue;
            };
            for key in crate::notifications::SECRET_FIELDS {
                if obj.get(*key).and_then(|s| s.as_str()) != Some(REDACTED) {
                    continue;
                }
                match previous.and_then(|p| p.get(*key)) {
                    Some(s) => {
                        obj.insert((*key).to_string(), s.clone());
                    }
                    None => {
                        obj.remove(*key);
                    }
                }
            }
            if let Some(h) = obj.get_mut("headers").and_then(|h| h.as_object_mut()) {
                let old_headers = previous.and_then(|p| p.get("headers"));
                h.retain(|k, value| {
                    if value.as_str() != Some(REDACTED) {
                        return true;
                    }
                    match old_headers.and_then(|o| o.get(k)) {
                        Some(o) => {
                            *value = o.clone();
                            true
                        }
                        None => false,
                    }
                });
            }
        }
    }
    restore_by_name(
        new,
        old,
        "/runtime_clients/source",
        crate::clients::sources::SECRET_FIELDS,
        source_keeps_secrets,
    );
    let old_keys = old.get("tsig_key").and_then(|k| k.as_array());
    if let Some(keys) = new.get_mut("tsig_key").and_then(|k| k.as_array_mut()) {
        for k in keys {
            if k.get("secret").and_then(|s| s.as_str()) != Some(REDACTED) {
                continue;
            }
            let name = k.get("name").and_then(|n| n.as_str()).unwrap_or_default();
            let secret = old_keys
                .into_iter()
                .flatten()
                .find(|o| {
                    o.get("name")
                        .and_then(|n| n.as_str())
                        .is_some_and(|n| n.eq_ignore_ascii_case(name))
                })
                .and_then(|o| o.get("secret").cloned());
            if let Some(s) = secret {
                k["secret"] = s;
            }
        }
    }
}

/// Puts back the credentials and query of health check URLs that still show [`REDACTED`], from
/// the check of the same name (or the one `previous_name` says it was), when the URL still
/// points to the same host. `previous_name` is removed (it is not a setting).
fn restore_health_check_urls(
    new: &mut serde_json::Value,
    old: &serde_json::Value,
) -> Result<(), EditError> {
    let old_checks = old
        .pointer("/health_checks/check")
        .and_then(|c| c.as_array());
    let Some(checks) = new
        .pointer_mut("/health_checks/check")
        .and_then(|c| c.as_array_mut())
    else {
        return Ok(());
    };
    for c in checks {
        let Some(obj) = c.as_object_mut() else {
            continue;
        };
        let previous = obj.remove("previous_name");
        let name = obj
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or_default()
            .to_string();
        let Some(url) = obj
            .get("url")
            .and_then(|u| u.as_str())
            .filter(|u| u.contains(REDACTED))
            .map(str::to_string)
        else {
            continue;
        };
        let was = previous
            .as_ref()
            .and_then(|p| p.as_str())
            .unwrap_or(&name)
            .to_string();
        let old_url = old_checks.into_iter().flatten().find_map(|o| {
            o.get("name")
                .and_then(|n| n.as_str())
                .filter(|n| n.eq_ignore_ascii_case(&was))
                .and_then(|_| o.get("url")?.as_str())
        });
        let restored = crate::recordtypes::restore_url(&url, old_url.unwrap_or_default()).ok();
        match restored {
            Some(u) => {
                obj.insert("url".into(), u.into());
            }
            None => {
                return Err(EditError::Invalid(format!(
                    "health check {name:?}: enter the URL's credentials and query again (the URL now points elsewhere)"
                )));
            }
        }
    }
    Ok(())
}

/// Whether a device name source keeps its secrets: same type, scheme, host and port of the
/// `url`, and the same `tls_verify` and `tls_ca`.
fn source_keeps_secrets(new: &serde_json::Value, old: &serde_json::Value) -> bool {
    fn destination(v: &serde_json::Value) -> crate::clients::sources::Destination<'_> {
        (
            v.get("url").and_then(|u| u.as_str()),
            v.get("tls_verify")
                .and_then(|b| b.as_bool())
                .unwrap_or(true),
            v.get("tls_ca").and_then(|c| c.as_str()),
        )
    }
    new.get("type") == old.get("type")
        && crate::clients::sources::same_destination(destination(old), destination(new))
}

/// In the array at `pointer`, puts back each of `fields` that says [`REDACTED`] from the old
/// entry of the same `name` (or drops it when there is none, or `keeps` says not to). An entry
/// that was renamed says its old name in `previous_name`, which is removed here (it is not a
/// setting).
fn restore_by_name(
    new: &mut serde_json::Value,
    old: &serde_json::Value,
    pointer: &str,
    fields: &[&str],
    keeps: impl Fn(&serde_json::Value, &serde_json::Value) -> bool,
) {
    let old_entries = old.pointer(pointer).and_then(|c| c.as_array());
    let Some(entries) = new.pointer_mut(pointer).and_then(|c| c.as_array_mut()) else {
        return;
    };
    for c in entries {
        let name = |c: &serde_json::Value, key: &str| {
            c.get(key).and_then(|n| n.as_str()).map(str::to_string)
        };
        let was = name(c, "previous_name")
            .or_else(|| name(c, "name"))
            .unwrap_or_default();
        let previous = old_entries
            .into_iter()
            .flatten()
            .find(|o| {
                o.get("name")
                    .and_then(|n| n.as_str())
                    .is_some_and(|n| n.eq_ignore_ascii_case(&was))
            })
            .filter(|o| keeps(c, o));
        let Some(obj) = c.as_object_mut() else {
            continue;
        };
        obj.remove("previous_name");
        for key in fields {
            if obj.get(*key).and_then(|s| s.as_str()) != Some(REDACTED) {
                continue;
            }
            match previous.and_then(|p| p.get(*key)) {
                Some(s) => {
                    obj.insert((*key).to_string(), s.clone());
                }
                None => {
                    obj.remove(*key);
                }
            }
        }
    }
}

/// RFC 7386.
fn merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    match patch {
        serde_json::Value::Object(p) => {
            if !target.is_object() {
                *target = serde_json::Value::Object(serde_json::Map::new());
            }
            if let Some(t) = target.as_object_mut() {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        let child = t.entry(k.clone()).or_insert(serde_json::Value::Null);
                        merge_patch(child, v);
                        // A section whose last key the patch removed goes too (its default
                        // applies), so `{"log_export": {"file": {"path": null}}}` turns the
                        // file export off instead of leaving an invalid empty table.
                        if v.is_object() && child.as_object().is_some_and(|o| o.is_empty()) {
                            t.remove(k);
                        }
                    }
                }
            }
        }
        other => *target = other.clone(),
    }
}

/// Replaces `path` with `data`, keeping its permissions.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = std::fs::File::create(&tmp)?;
    if let Ok(meta) = std::fs::metadata(path) {
        f.set_permissions(meta.permissions())?;
    }
    f.write_all(data)?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use netronym_proto::{Message, Name, Question, Rdata, Rtype};
    use netronym_zone::auth::AuthZones;

    use super::*;
    use crate::{PipelineSettings, Protocol, RequestContext};

    const BASE: &str = r#"
listen = ["127.0.0.1:5300"]
data_dir = "data"
[filtering]
hosts_files = []
rewrites = [{ domain = "rw.lan", answer = "10.0.0.1" }]
"#;

    fn setup(dir: &Path) -> (Reloader, Arc<Pipeline>) {
        let path = dir.join("netronym.toml");
        std::fs::write(&path, BASE).unwrap();
        let config = Config::from_file(&path).unwrap();
        let pipeline = Arc::new(Pipeline::new(
            AuthZones::new(),
            PipelineSettings::from_config(&config).unwrap(),
        ));
        let filters = Arc::new(
            FilterService::new(&config.data_dir, config.filtering.clone(), Name::root()).unwrap(),
        );
        pipeline.set_filters(filters.clone());
        (
            Reloader::new(&path, config, pipeline.clone(), filters, None),
            pipeline,
        )
    }

    #[test]
    fn the_history_shows_list_urls_without_their_secrets() {
        let key = crate::audit::UrlKey::new([7; 32]);
        let text =
            |url: &str| format!("{BASE}\n[[filtering.filter_list]]\nid = 1\nurl = \"{url}\"\n");
        let one = snapshot_of(&text("https://u:pw@h.example/l.txt?key=K"), &key).unwrap();
        assert_eq!(
            crate::audit::url_shown(one["filtering"]["filter_list"][0]["url"].as_str().unwrap()),
            "https://********@h.example/l.txt?********"
        );
        assert!(!one.to_string().contains("pw") && !one.to_string().contains("key=K"));
        // Only a secret changed: recorded as changed, without either value.
        let two = snapshot_of(&text("https://u:other@h.example/l.txt?key=K2"), &key).unwrap();
        let changes = snapshot_changes(&one, &two);
        let Some(crate::audit::Change::Filtering { ops, .. }) = changes.first() else {
            panic!("{changes:?}");
        };
        assert_eq!(ops.len(), 1);
        assert!(ops[0].secret, "{ops:?}");
        let shown = serde_json::to_string(&changes).unwrap();
        assert!(shown.contains("https://********@h.example/l.txt?********"));
        assert!(!shown.contains("other") && !shown.contains("K2") && !shown.contains('\u{1f}'));
        assert!(snapshot_changes(&one, &one).is_empty());
        // Only the query changed.
        let query =
            |q: &str| snapshot_of(&text(&format!("https://h.example/l.txt?{q}")), &key).unwrap();
        let changes = snapshot_changes(&query("format=adblock"), &query("format=hosts"));
        let shown = serde_json::to_string(&changes).unwrap();
        assert!(!changes.is_empty(), "a changed query is recorded");
        assert!(
            !shown.contains("adblock") && !shown.contains("hosts"),
            "{shown}"
        );
        let moved = snapshot_of(&text("https://u:pw@g.example/l.txt?key=K"), &key).unwrap();
        let changes = serde_json::to_string(&snapshot_changes(&one, &moved)).unwrap();
        assert!(
            changes.contains("https://********@g.example/l.txt?********"),
            "{changes}"
        );
        assert!(
            !changes.contains("pw") && !changes.contains("key=K"),
            "{changes}"
        );
    }

    #[test]
    fn the_history_shows_list_mirrors_without_their_secrets() {
        let key = crate::audit::UrlKey::new([7; 32]);
        let text = |mirror: &str| {
            format!(
                "{BASE}\n[[filtering.filter_list]]\nid = 1\nurl = \"https://h.example/l.txt\"\nmirrors = [\"https://m.example/ok.txt\", \"{mirror}\"]\n"
            )
        };
        let one = snapshot_of(&text("https://u:pw@m.example/l.txt?key=K"), &key).unwrap();
        let mirrors = &one["filtering"]["filter_list"][0]["mirrors"];
        assert_eq!(mirrors[0], "https://m.example/ok.txt");
        assert_eq!(
            crate::audit::url_shown(mirrors[1].as_str().unwrap()),
            "https://********@m.example/l.txt?********"
        );
        assert!(!one.to_string().contains("pw") && !one.to_string().contains("key=K"));
        // Only a secret of a mirror changed: recorded as changed, without either value.
        let two = snapshot_of(&text("https://u:other@m.example/l.txt?key=K2"), &key).unwrap();
        let changes = snapshot_changes(&one, &two);
        let shown = serde_json::to_string(&changes).unwrap();
        assert!(!changes.is_empty(), "a changed mirror secret is recorded");
        assert!(
            shown.contains("https://********@m.example/l.txt?********"),
            "{shown}"
        );
        assert!(
            !shown.contains("other") && !shown.contains("K2") && !shown.contains('\u{1f}'),
            "{shown}"
        );
        assert!(snapshot_changes(&one, &one).is_empty());
        // An older snapshot with the mirror in full is redacted, and not seen as changed.
        let mut old = one.clone();
        old["filtering"]["filter_list"][0]["mirrors"][1] =
            "https://u:pw@m.example/l.txt?key=K".into();
        refresh_list_urls(&mut old, &one, &key);
        assert_eq!(old, one);
        assert!(!old.to_string().contains("pw"));
        let mut redacted = one.clone();
        redacted["filtering"]["filter_list"][0]["mirrors"][1] =
            "https://********@m.example/l.txt?********".into();
        refresh_list_urls(&mut redacted, &one, &key);
        assert_eq!(redacted, one);
    }

    #[tokio::test]
    async fn a_snapshot_with_full_list_urls_leaves_no_secret_in_the_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let secret = "https://u:pw@127.0.0.1:1/l.txt?key=K";
        std::fs::write(
            &path,
            format!("{BASE}\n[[filtering.filter_list]]\nid = 1\nurl = \"{secret}\"\n"),
        )
        .unwrap();
        let (reloader, _pipeline) = setup_at(dir.path(), &path);
        let audit = crate::audit::AuditLog::open(dir.path(), &crate::audit::AuditConfig::default())
            .unwrap();
        // What an earlier version stored: the URL in full.
        let mut stored =
            snapshot_of(&std::fs::read_to_string(&path).unwrap(), audit.url_key()).unwrap();
        stored["filtering"]["filter_list"][0]["url"] = secret.into();
        audit.set_snapshot("config", &stored);

        reloader.set_audit(audit.clone());
        assert!(entries(&audit).is_empty(), "{:?}", entries(&audit));
        let kept = audit.snapshot("config").unwrap().to_string();
        assert!(!kept.contains("pw") && !kept.contains("key=K"), "{kept}");

        // A secret that changed while the server was stopped is noticed, and not shown.
        std::fs::write(
            &path,
            format!(
                "{BASE}\n[[filtering.filter_list]]\nid = 1\nurl = \"{}\"\n",
                secret.replace("key=K", "key=K2")
            ),
        )
        .unwrap();
        let (again, _) = setup_at(dir.path(), &path);
        stored["filtering"]["filter_list"][0]["url"] = secret.into();
        audit.set_snapshot("config", &stored);
        again.set_audit(audit.clone());
        let e = entries(&audit);
        assert_eq!(e.len(), 1);
        let shown = serde_json::to_string(&e).unwrap();
        assert!(!shown.contains("pw") && !shown.contains("key=K"), "{shown}");
    }

    async fn rw(p: &Pipeline) -> String {
        let ctx = RequestContext {
            remote: "192.168.1.5:5353".parse().unwrap(),
            local: "127.0.0.1:53".parse().unwrap(),
            protocol: Protocol::Udp,
            client_id: None,
        };
        let q = Message::query(1, Question::new(Name::parse("rw.lan").unwrap(), Rtype::A));
        let r = Message::from_wire(&p.handle(&ctx, &q.to_wire().unwrap()).await.unwrap()).unwrap();
        match &r.answers[0].rdata {
            Rdata::A(a) => a.to_string(),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn ids_are_assigned_once_and_after_hand_edits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let text = format!(
            "# keep this comment\n{BASE}\n[[filtering.group]]\nname = \"Kids\"\n\n[[filtering.client]]\nname = \"A\"\nids = [\"10.0.0.1\"]\n\n[[filtering.client]]\nname = \"B\"\nids = [\"10.0.0.2\"]\n"
        );
        std::fs::write(&path, &text).unwrap();
        let (reloader, _pipeline) = setup_at(dir.path(), &path);
        assert_eq!(reloader.assign_missing_ids().unwrap(), 3);
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(after.matches("id = \"").count(), 3, "{after}");
        assert!(after.contains("# keep this comment"));
        assert_eq!(reloader.assign_missing_ids().unwrap(), 0);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), after);

        std::fs::write(
            &path,
            format!("{after}\n[[filtering.client]]\nname = \"C\"\nids = [\"10.0.0.3\"]\n"),
        )
        .unwrap();
        reloader.reload().unwrap();
        assert_eq!(reloader.assign_missing_ids().unwrap(), 1);
        let f = reloader.config().filtering;
        assert!(f.config.clients.iter().all(|c| !c.id.is_empty()));
    }

    #[tokio::test]
    async fn reloads_what_it_can() {
        let dir = tempfile::tempdir().unwrap();
        let (reloader, pipeline) = setup(dir.path());
        assert_eq!(rw(&pipeline).await, "10.0.0.1");
        assert_eq!(
            reloader.reload().unwrap(),
            ReloadReport::default(),
            "nothing changed"
        );

        let path = dir.path().join("netronym.toml");
        let changed = format!(
            "trusted_proxies = [\"10.0.0.5\"]\nlocally_served_zones = false\n{}[rate_limit]\nipv4 = []\nipv6 = []\n",
            BASE.replace("10.0.0.1", "10.0.0.2")
                .replace("127.0.0.1:5300", "127.0.0.1:5301")
        );
        std::fs::write(&path, changed).unwrap();
        let r = reloader.reload().unwrap();
        assert_eq!(
            r.applied,
            [
                "filtering",
                "rate_limit",
                "locally_served_zones",
                "trusted_proxies"
            ]
        );
        assert_eq!(r.restart_needed, ["listen"]);
        assert_eq!(rw(&pipeline).await, "10.0.0.2");
        assert!(!pipeline.rate_limiter().enabled() && !pipeline.live().locally_served_zones);

        // A broken file changes nothing.
        std::fs::write(&path, "listen = 5").unwrap();
        assert!(reloader.reload().is_err());
        std::fs::write(
            &path,
            BASE.replace("[filtering]", "[filtering]\nlists = [9]"),
        )
        .unwrap();
        assert!(
            reloader
                .reload()
                .unwrap_err()
                .contains("no filter list with id 9")
        );
        assert_eq!(rw(&pipeline).await, "10.0.0.2");
        assert!(!pipeline.live().locally_served_zones);
    }

    #[tokio::test]
    async fn api_edits_apply_and_keep_the_file_readable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        let commented = BASE.replace(
            "hosts_files = []",
            "hosts_files = []   # no /etc/hosts here",
        ) + "\n# lists\n[[filtering.filter_list]]\nid = 3   # local file\nurl = \"lists/mine.txt\"\n";
        std::fs::create_dir_all(dir.path().join("lists")).unwrap();
        std::fs::write(dir.path().join("lists/mine.txt"), "||mine.test^\n").unwrap();
        std::fs::write(&path, &commented).unwrap();
        reloader.reload().unwrap();

        let (section, ()) = reloader
            .edit_filtering(|s| {
                assert_eq!(s.lists[0].url, "lists/mine.txt", "as written, not resolved");
                s.config.global.rewrites[0].answer = "10.0.0.9".into();
                s.config.groups.push(netronym_filter::GroupConfig {
                    name: "kids".into(),
                    networks: vec!["192.168.50.0/24".into()],
                    ..Default::default()
                });
                Ok(())
            })
            .unwrap();
        assert_eq!(section.config.groups.len(), 1);
        assert_eq!(rw(&pipeline).await, "10.0.0.9", "applied at once");
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains("hosts_files = []   # no /etc/hosts here"),
            "{text}"
        );
        assert!(
            text.contains("id = 3   # local file\nurl = \"lists/mine.txt\""),
            "{text}"
        );
        assert!(
            text.contains("[[filtering.group]]\nname = \"kids\""),
            "{text}"
        );
        assert!(text.contains("listen = [\"127.0.0.1:5300\"]"), "{text}");
        assert_eq!(
            reloader.reload().unwrap(),
            ReloadReport::default(),
            "file and state agree"
        );

        // An invalid change touches neither the state nor the file.
        let err = reloader
            .edit_filtering(|s| {
                s.config.global.lists = Some(vec![42]);
                Ok(())
            })
            .unwrap_err();
        assert!(
            matches!(&err, EditError::Invalid(m) if m.contains("no filter list with id 42")),
            "{err:?}"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        let err = reloader
            .edit_filtering(|_| Err::<(), _>(EditError::Invalid("refused".into())))
            .unwrap_err();
        assert_eq!(err, EditError::Invalid("refused".into()));
        assert_eq!(rw(&pipeline).await, "10.0.0.9");
    }

    #[tokio::test]
    async fn removed_lists_lose_their_hit_counts() {
        let dir = tempfile::tempdir().unwrap();
        let (reloader, pipeline) = setup(dir.path());
        let stats =
            netronym_stats::Stats::open(&dir.path().join("stats"), Default::default()).unwrap();
        pipeline.set_stats(stats.clone());
        let path = dir.path().join("netronym.toml");
        let with = |ids: &[u32]| {
            let lists: String = ids
                .iter()
                .map(|i| format!("[[filtering.filter_list]]\nid = {i}\nurl = \"lists/{i}.txt\"\n"))
                .collect();
            BASE.to_string() + &lists
        };
        let hit = |list| netronym_stats::Entry {
            time_ms: jiff::Timestamp::now().as_millisecond(),
            client: "192.0.2.1".parse().unwrap(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: None,
            client_id: None,
            group_id: None,
            protocol: "udp".into(),
            qname: "ads.test".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: netronym_stats::Kind::Blocked,
            reason: Some("block_list".into()),
            rule: Some("||a^".into()),
            list: Some(list),
            also_lists: Vec::new(),
            service: None,
            answer: None,
            elapsed_us: 1,
            upstream: None,
            dnssec: None,
            log: true,
            count: true,
        };
        let counted = |id| {
            stats
                .list_hits(0)
                .unwrap()
                .lists
                .get(&id)
                .map(|c| c.hits)
                .unwrap_or(0)
        };
        std::fs::write(&path, with(&[1, 2])).unwrap();
        reloader.reload().unwrap();
        stats.record(hit(1));
        stats.record(hit(2));
        stats.flush();
        assert_eq!((counted(1), counted(2)), (1, 1));

        // Deleted through the API's edit.
        reloader
            .edit_filtering(|s| {
                s.lists.retain(|l| l.id != 1);
                Ok(())
            })
            .unwrap();
        stats.flush();
        assert_eq!((counted(1), counted(2)), (0, 1));

        // Removed by editing the file.
        std::fs::write(&path, with(&[])).unwrap();
        reloader.reload().unwrap();
        stats.flush();
        assert_eq!(counted(2), 0);
    }

    #[tokio::test]
    async fn previewing_a_filtering_edit_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        let before = std::fs::read_to_string(&path).unwrap();
        let current = reloader.filters.section();

        let (section, out) = reloader
            .preview_filtering(|s| {
                s.config.global.rules.push("||preview.test^".into());
                Ok(7)
            })
            .unwrap();
        assert_eq!(out, 7);
        assert_eq!(section.config.global.rules, ["||preview.test^"]);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        assert_eq!(reloader.filters.section(), current);
        assert_eq!(rw(&pipeline).await, "10.0.0.1");

        let (same, ()) = reloader.preview_filtering(|_| Ok(())).unwrap();
        assert_eq!(same, current);
    }

    #[tokio::test]
    async fn settings_patches_apply_redact_and_keep_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        let text = BASE.replace(
            "listen = [\"127.0.0.1:5300\"]",
            "listen = [\"127.0.0.1:5300\"]   # loopback only\nlocally_served_zones = true\n",
        ) + "\n[[tsig_key]]\nname = \"xfr\"\nalgorithm = \"hmac-sha256\"\nsecret = \"c2VjcmV0c2VjcmV0c2VjcmV0\"\n";
        std::fs::write(&path, &text).unwrap();
        reloader.reload().unwrap();

        let v = reloader.settings().unwrap();
        assert_eq!(v["tsig_key"][0]["secret"], REDACTED);
        assert!(v.get("filtering").is_none());

        // A live setting and a restart-only one; the redacted secret is sent back unchanged.
        let mut keys = v["tsig_key"].clone();
        keys[0]["algorithm"] = "hmac-sha512".into();
        let patch = serde_json::json!({
            "locally_served_zones": false,
            "listen": ["127.0.0.1:5301"],
            "tsig_key": keys,
            "cache": {"maximum_entries": 5000}
        });
        let (after, report) = reloader.edit_settings(&patch).unwrap();
        assert_eq!(report.applied, ["locally_served_zones", "tsig_keys"]);
        assert_eq!(report.restart_needed, ["listen", "cache"]);
        assert!(!pipeline.live().locally_served_zones);
        assert!(
            pipeline
                .tsig_keys()
                .iter()
                .all(|k| k.algorithm == netronym_proto::tsig::TsigAlgorithm::HmacSha512)
        );
        assert_eq!(after["cache"]["maximum_entries"], 5000);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("listen = [\"127.0.0.1:5301\"]   # loopback only"),
            "{written}"
        );
        assert!(
            written.contains("secret = \"c2VjcmV0c2VjcmV0c2VjcmV0\""),
            "{written}"
        );
        assert!(written.contains("algorithm = \"hmac-sha512\""), "{written}");
        assert!(
            written.contains("[filtering]\nhosts_files = []"),
            "filtering untouched: {written}"
        );

        // null resets to the default; invalid values change nothing.
        let (after, _) = reloader
            .edit_settings(&serde_json::json!({"locally_served_zones": null}))
            .unwrap();
        assert!(after.get("locally_served_zones").is_none());
        assert!(pipeline.live().locally_served_zones);
        let before = std::fs::read_to_string(&path).unwrap();
        for bad in [
            serde_json::json!({"udp_payload_size": 100}),
            serde_json::json!({"listen": "not a list"}),
            serde_json::json!({"no_such_setting": 1}),
            serde_json::json!({"filtering": {}}),
            serde_json::json!([1]),
            serde_json::json!({"access": {"disallowed_clients": ["-bad-"]}}),
            serde_json::json!({"default_records": [{"zones": ["*"], "records": ["@ BOGUS x"]}]}),
        ] {
            assert!(
                matches!(reloader.edit_settings(&bad), Err(EditError::Invalid(_))),
                "{bad}"
            );
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn otlp_and_dnstap_apply_live() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, _pipeline) = setup(dir.path());
        reloader.reload().unwrap();

        // OTLP headers are hidden and kept when sent back hidden.
        let (after, report) = reloader
            .edit_settings(&serde_json::json!({"otlp": {
                "endpoint": "http://127.0.0.1:1", "headers": {"Authorization": "Bearer x"}}}))
            .unwrap();
        assert_eq!(report.applied, ["otlp"]);
        assert_eq!(after["otlp"]["headers"]["Authorization"], REDACTED);
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({"otlp": after["otlp"].clone()}))
            .unwrap();
        assert!(report.applied.is_empty(), "{:?}", report.applied);
        assert!(std::fs::read_to_string(&path).unwrap().contains("Bearer x"));

        // The OTLP logs go through the log export.
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({"otlp": {"logs": true}}))
            .unwrap();
        assert_eq!(report.applied, ["log_export", "otlp"]);

        // The dnstap connection gauge is process-wide.
        let _turn = crate::dnstap::TEST_TURN
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({"dnstap": {"socket": "t.sock"}}))
            .unwrap();
        assert_eq!(report.applied, ["dnstap"]);
        assert!(report.restart_needed.is_empty());
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({"dnstap": {"socket": null}}))
            .unwrap();
        assert_eq!(report.applied, ["dnstap"]);
    }

    #[tokio::test]
    async fn access_and_default_records_apply_live() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        std::fs::write(&path, BASE).unwrap();
        reloader.reload().unwrap();
        assert!(pipeline.live().access.is_empty());

        // Log export headers are hidden and kept when sent back hidden.
        let (after, report) = reloader
            .edit_settings(&serde_json::json!({"log_export": {"http": {
                "url": "http://127.0.0.1:9/logs", "headers": {"Authorization": "Bearer s3cret"}}}}))
            .unwrap();
        assert_eq!(report.applied, ["log_export"]);
        assert_eq!(
            after["log_export"]["http"]["headers"]["Authorization"],
            REDACTED
        );
        reloader
            .edit_settings(&serde_json::json!({"log_export": after["log_export"].clone()}))
            .unwrap();
        assert!(
            std::fs::read_to_string(&path)
                .unwrap()
                .contains("Bearer s3cret")
        );
        let patch = serde_json::json!({
            "access": {"disallowed_clients": ["192.0.2.0/24"], "blocked_questions": [{"type": "ANY"}]},
            "default_records": [{"zones": ["*"], "records": ["@ MX 10 mail.example."]}]
        });
        let (_, report) = reloader.edit_settings(&patch).unwrap();
        assert_eq!(report.applied, ["access", "default_records"]);
        assert!(report.restart_needed.is_empty());
        assert!(!pipeline.live().access.is_empty());
        assert!(!pipeline.live().default_records.is_empty());
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("[[default_records]]\nrecords = ["),
            "{written}"
        );
        assert!(
            written.contains("access = { blocked_questions"),
            "{written}"
        );
    }

    #[tokio::test]
    async fn device_name_source_secrets_are_hidden_and_kept_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        std::fs::write(&path, BASE).unwrap();
        reloader.reload().unwrap();
        let sources = serde_json::json!([
            {"name": "fw", "type": "opnsense", "url": "https://192.0.2.1", "api_key": "k-123", "api_secret": "s-456", "enabled": false},
            {"name": "dns", "type": "technitium", "url": "http://192.0.2.2:5380", "token": "t-789", "enabled": false},
        ]);
        let (after, report) = reloader
            .edit_settings(
                &serde_json::json!({"runtime_clients": {"mdns": false, "source": sources}}),
            )
            .unwrap();
        assert_eq!(report.applied, ["runtime_clients"]);
        assert_eq!(
            after["runtime_clients"]["source"][0]["api_secret"],
            REDACTED
        );
        assert_eq!(after["runtime_clients"]["source"][1]["token"], REDACTED);
        assert!(!after.to_string().contains("s-456"));
        assert_eq!(pipeline.clients().config().sources.len(), 2);
        // Reordered and hidden: the secrets follow the names; a new source gets none.
        let mut list = after["runtime_clients"]["source"].clone();
        list.as_array_mut().unwrap().reverse();
        list[1]["url"] = "https://192.0.2.1/api".into();
        list.as_array_mut().unwrap().push(serde_json::json!(
            {"name": "new", "type": "technitium", "url": "http://192.0.2.3", "token": REDACTED}
        ));
        let e = reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": list.clone()}}))
            .unwrap_err();
        assert!(e.to_string().contains("token is missing"), "{e}");
        list.as_array_mut().unwrap().pop();
        reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": list}}))
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("[[runtime_clients.source]]")
                && written.contains("api_secret = \"s-456\"")
                && written.contains("token = \"t-789\"")
                && written.contains("https://192.0.2.1/api"),
            "{written}"
        );
        let c = pipeline.clients().config();
        assert_eq!(c.sources[0].name, "dns");
        assert_eq!(c.sources[1].api_key.as_deref(), Some("k-123"));
    }

    #[tokio::test]
    async fn a_bad_signatures_file_never_stops_the_server_but_a_save_naming_it_is_refused() {
        const GOOD: &str = "[[device]]\nid = \"our-thing\"\nname = \"Our thing\"\ndomains = [{ name = \"thing.example\", weight = 1.0 }]\n";
        const BAD: &str = "[[device]]\nid = \"x\"\n";
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let sigs = dir.path().join("sigs.toml");
        std::fs::write(&sigs, BAD).unwrap();
        std::fs::write(
            &path,
            format!("{BASE}\n[runtime_clients]\nidentify_signatures = \"sigs.toml\"\n"),
        )
        .unwrap();
        // Startup with a bad file: the configuration loads and the shipped signatures are used.
        let config = Config::from_file(&path).unwrap();
        let pipeline = Arc::new(Pipeline::new(
            AuthZones::new(),
            PipelineSettings::from_config(&config).unwrap(),
        ));
        let filters = Arc::new(
            FilterService::new(&config.data_dir, config.filtering.clone(), Name::root()).unwrap(),
        );
        pipeline.set_filters(filters.clone());
        let reloader = Reloader::new(&path, config, pipeline.clone(), filters, None);
        let id = pipeline.identifier();
        let has = |d: &str| !id.catalog().domains_of(d).is_empty();
        assert!(!has("thing.example") && has("roku.com"));
        assert!(id.load_error().is_some_and(|e| e.contains("sigs.toml")));

        // Fixing it and reloading uses it; breaking it again keeps the good one.
        std::fs::write(&sigs, GOOD).unwrap();
        reloader.reload().unwrap();
        assert!(has("thing.example") && id.load_error().is_none());
        std::fs::write(&sigs, BAD).unwrap();
        let report = reloader.reload().unwrap();
        assert!(report.restart_needed.is_empty());
        assert!(has("thing.example"), "the previous good catalog stays");
        assert!(id.load_error().is_some());

        // A save that names a file that doesn't load is refused and changes nothing.
        let before = std::fs::read_to_string(&path).unwrap();
        std::fs::write(dir.path().join("bad.toml"), BAD).unwrap();
        for file in ["bad.toml", "missing.toml"] {
            let e = reloader
                .edit_settings(
                    &serde_json::json!({"runtime_clients": {"identify_signatures": file}}),
                )
                .unwrap_err();
            assert!(
                matches!(&e, EditError::Invalid(m) if m.contains(file)),
                "{e:?}"
            );
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        // One that loads is accepted.
        let other = dir.path().join("other.toml");
        std::fs::write(&other, GOOD.replace("thing.example", "other.example")).unwrap();
        reloader
            .edit_settings(
                &serde_json::json!({"runtime_clients": {"identify_signatures": "other.toml"}}),
            )
            .unwrap();
        assert!(has("other.example") && !has("thing.example") && id.load_error().is_none());
    }

    #[tokio::test]
    async fn a_renamed_device_name_source_keeps_its_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        std::fs::write(&path, BASE).unwrap();
        reloader.reload().unwrap();
        let sources = serde_json::json!([
            {"name": "fw", "type": "opnsense", "url": "https://192.0.2.1", "api_key": "k-123", "api_secret": "s-456", "enabled": false},
        ]);
        let (after, _) = reloader
            .edit_settings(
                &serde_json::json!({"runtime_clients": {"mdns": false, "source": sources}}),
            )
            .unwrap();
        let shown = after["runtime_clients"]["source"].clone();
        // The new name alone finds no secrets.
        let mut renamed = shown.clone();
        renamed[0]["name"] = "firewall".into();
        let e = reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": renamed.clone()}}))
            .unwrap_err();
        assert!(e.to_string().contains("is missing"), "{e}");
        // With the old name it does, and `previous_name` is not kept.
        renamed[0]["previous_name"] = "fw".into();
        reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": renamed}}))
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("name = \"firewall\"")
                && written.contains("api_secret = \"s-456\"")
                && !written.contains("previous_name"),
            "{written}"
        );
        let c = pipeline.clients().config();
        assert_eq!(c.sources[0].name, "firewall");
        assert_eq!(c.sources[0].api_key.as_deref(), Some("k-123"));
        assert!(
            !reloader
                .settings()
                .unwrap()
                .to_string()
                .contains("previous_name")
        );
    }

    #[tokio::test]
    async fn device_name_source_secrets_stay_with_their_type_and_destination() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, _) = setup(dir.path());
        std::fs::write(&path, BASE).unwrap();
        reloader.reload().unwrap();
        let sources = serde_json::json!([
            {"name": "dns", "type": "technitium", "url": "http://192.0.2.2:5380", "token": "t-789", "enabled": false},
            {"name": "tls", "type": "technitium", "url": "https://192.0.2.3", "token": "t-abc", "tls_ca": "/ca.pem", "enabled": false},
        ]);
        let (after, _) = reloader
            .edit_settings(
                &serde_json::json!({"runtime_clients": {"mdns": false, "source": sources}}),
            )
            .unwrap();
        let shown = after["runtime_clients"]["source"].clone();
        // Another host, scheme, port, certificate checking or type: the secret has to be
        // typed again.
        let rejected = |source: usize, edit: &dyn Fn(&mut serde_json::Value)| {
            let mut moved = shown.clone();
            edit(&mut moved[source]);
            let e = reloader
                .edit_settings(&serde_json::json!({"runtime_clients": {"source": moved}}))
                .unwrap_err();
            assert!(e.to_string().contains("token is missing"), "{e}");
        };
        rejected(0, &|s| s["url"] = "http://attacker.example:5380".into());
        rejected(0, &|s| s["url"] = "http://192.0.2.2:5381".into());
        rejected(0, &|s| s["url"] = "http://192.0.2.2".into());
        rejected(0, &|s| s["url"] = "https://192.0.2.2:5380".into());
        rejected(1, &|s| s["url"] = "https://192.0.2.3:8443".into());
        rejected(1, &|s| {
            s.as_object_mut().unwrap().remove("tls_ca");
            s["tls_verify"] = false.into();
        });
        rejected(1, &|s| s["tls_ca"] = "/other.pem".into());
        rejected(1, &|s| {
            s.as_object_mut().unwrap().remove("tls_ca");
        });
        let mut retyped = shown.clone();
        retyped[0]["type"] = "mikrotik".into();
        retyped[0]["username"] = "u".into();
        retyped[0]["password"] = REDACTED.into();
        retyped[0].as_object_mut().unwrap().remove("token");
        let e = reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": retyped}}))
            .unwrap_err();
        assert!(
            e.to_string().contains("username and password go together"),
            "{e}"
        );
        // The same place (the default port spelled out, another path) keeps it.
        let mut same = shown.clone();
        same[0]["url"] = "http://192.0.2.2:5380/api".into();
        same[1]["url"] = "HTTPS://192.0.2.3:443".into();
        reloader
            .edit_settings(&serde_json::json!({"runtime_clients": {"source": same}}))
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("token = \"t-789\"") && written.contains("token = \"t-abc\""),
            "{written}"
        );
    }

    #[tokio::test]
    async fn proxy_password_is_hidden_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, _pipeline) = setup(dir.path());
        let text = BASE.replace(
            "data_dir = \"data\"",
            "data_dir = \"data\"\n[proxy]\ntype = \"socks5\"\naddress = \"127.0.0.1:9050\"\nusername = \"u\"\npassword = \"hunter2\"",
        );
        std::fs::write(&path, &text).unwrap();
        reloader.reload().unwrap();
        let mut v = reloader.settings().unwrap();
        assert_eq!(v["proxy"]["password"], REDACTED);
        v["proxy"]["address"] = "127.0.0.1:9051".into();
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({ "proxy": v["proxy"].clone() }))
            .unwrap();
        assert_eq!(report.restart_needed, ["proxy"]);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.contains("password = \"hunter2\""), "{written}");
        assert!(written.contains("127.0.0.1:9051"), "{written}");
        assert_eq!(reloader.restart_pending(), ["proxy"]);
    }

    #[tokio::test]
    async fn upstream_check_changes_need_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (reloader, _pipeline) = setup(dir.path());
        let (_, report) = reloader
            .edit_settings(
                &serde_json::json!({"upstream_check": {"enabled": true, "sample_every": 5}}),
            )
            .unwrap();
        assert_eq!(report.restart_needed, ["upstream_check"]);
        assert_eq!(reloader.restart_pending(), ["upstream_check"]);
    }

    const CHECK_URL: &str = "https://user:pw@probe.example/health?token=abc";

    /// The base file with a health check of `url`, loaded.
    fn with_check(dir: &Path, url: &str) -> (Reloader, PathBuf) {
        let path = dir.join("netronym.toml");
        let (reloader, _pipeline) = setup(dir);
        let text = format!(
            "{BASE}\n[health_checks]\n[[health_checks.check]]\nname = \"web\"\ntype = \"https\"\nurl = \"{url}\"\n"
        );
        std::fs::write(&path, text).unwrap();
        reloader.reload().unwrap();
        (reloader, path)
    }

    #[tokio::test]
    async fn health_check_urls_are_hidden_and_kept_for_the_same_host() {
        let dir = tempfile::tempdir().unwrap();
        let (reloader, path) = with_check(dir.path(), CHECK_URL);
        let shown = reloader.settings().unwrap();
        assert_eq!(
            shown["health_checks"]["check"][0]["url"],
            "https://********@probe.example/health?********"
        );
        assert!(!shown.to_string().contains("pw@") && !shown.to_string().contains("abc"));
        assert!(
            reloader
                .settings_raw()
                .unwrap()
                .to_string()
                .contains("user:pw@probe.example")
        );

        // The shown URL sent back unchanged keeps what it hides, whatever else changes.
        let mut checks = shown["health_checks"]["check"].clone();
        checks[0]["interval"] = 30.into();
        reloader
            .edit_settings(&serde_json::json!({"health_checks": {"check": checks.clone()}}))
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains(CHECK_URL) && written.contains("interval = 30"),
            "{written}"
        );

        // Another host does not get the secrets.
        let mut elsewhere = checks.clone();
        elsewhere[0]["url"] = "https://********@evil.example/health?********".into();
        let e = reloader
            .edit_settings(&serde_json::json!({"health_checks": {"check": elsewhere}}))
            .unwrap_err();
        assert!(
            matches!(&e, EditError::Invalid(m) if m.contains("health check \"web\"") && m.contains("enter the URL's credentials")),
            "{e}"
        );
        assert!(!e.to_string().contains("pw") && !e.to_string().contains("abc"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), written);

        // A renamed check keeps them (previous_name says which one it was).
        let mut renamed = checks.clone();
        renamed[0]["name"] = "site".into();
        renamed[0]["previous_name"] = "web".into();
        reloader
            .edit_settings(&serde_json::json!({"health_checks": {"check": renamed}}))
            .unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("name = \"site\"") && written.contains(CHECK_URL),
            "{written}"
        );
        assert!(!written.contains("previous_name"));
    }

    #[tokio::test]
    async fn zone_alias_changes_are_written_as_tables_and_applied() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, pipeline) = setup(dir.path());
        let types = Arc::new(crate::recordtypes::RecordTypes::new(
            dir.path(),
            &[],
            &pipeline,
            Name::root(),
            crate::recordtypes::FeatureSettings::from_config(&reloader.config()),
        ));
        reloader.set_record_types(types);
        let (_, report) = reloader
            .edit_settings(&serde_json::json!({"zone_aliases": {"alias": [
                {"name": "a.test", "zone": "example.com"}]}}))
            .unwrap();
        assert_eq!(report.applied, ["zone_aliases"]);
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(
            written.contains("[[zone_aliases.alias]]\nname = \"a.test\"\nzone = \"example.com\""),
            "{written}"
        );
        assert_eq!(reloader.config().zone_aliases.alias.len(), 1);
    }

    fn with_audit(dir: &Path) -> (Reloader, Arc<crate::audit::AuditLog>) {
        let (reloader, _pipeline) = setup(dir);
        let audit =
            crate::audit::AuditLog::open(dir, &crate::audit::AuditConfig::default()).unwrap();
        reloader.set_audit(audit.clone());
        (reloader, audit)
    }

    fn entries(audit: &crate::audit::AuditLog) -> Vec<crate::audit::Entry> {
        audit
            .query(&crate::audit::Query {
                include_sync: true,
                ..Default::default()
            })
            .unwrap()
            .entries
    }

    #[tokio::test]
    async fn edits_inside_a_context_record_their_differences() {
        use crate::audit::{ActorKind, Change, Context};
        let dir = tempfile::tempdir().unwrap();
        let (reloader, audit) = with_audit(dir.path());
        assert!(entries(&audit).is_empty(), "first start records nothing");

        let ctx = Context::new("settings.update", "", vec![]);
        crate::audit::scope(ctx.clone(), async {
            reloader
                .edit_settings(&serde_json::json!({"cache": {"maximum_entries": 123}, "proxy": {"type": "http", "address": "p:3128", "password": "hunter2"}}))
                .unwrap();
        })
        .await;
        audit.finish(&ctx, false);
        let e = entries(&audit);
        assert_eq!(e.len(), 1);
        let Change::Settings { ops, .. } = &e[0].changes[0] else {
            panic!("{:?}", e[0].changes)
        };
        let cache = ops.iter().find(|o| o.path == "cache").unwrap();
        assert_eq!(cache.new, Some(serde_json::json!({"maximum_entries": 123})));
        let proxy = ops.iter().find(|o| o.path == "proxy").unwrap();
        assert_eq!(proxy.new.as_ref().unwrap()["password"], "********");
        assert!(!serde_json::to_string(&e).unwrap().contains("hunter2"));

        // A password change shows as a change only.
        let ctx = Context::new("settings.update", "", vec![]);
        crate::audit::scope(ctx.clone(), async {
            reloader
                .edit_settings(&serde_json::json!({"proxy": {"password": "other-secret"}}))
                .unwrap();
        })
        .await;
        audit.finish(&ctx, false);
        let e = entries(&audit);
        let Change::Settings { ops, .. } = &e[0].changes[0] else {
            panic!()
        };
        assert_eq!(ops.len(), 1);
        assert!(ops[0].secret && ops[0].old == ops[0].new);
        assert!(
            !serde_json::to_string(&e)
                .unwrap()
                .contains("secret\":\"other")
        );

        // Filtering edits record under filtering.*; a preview and an unchanged edit don't.
        let ctx = Context::new("filtering.update", "", vec![]);
        crate::audit::scope(ctx.clone(), async {
            reloader
                .preview_filtering(|s| {
                    s.config.global.rewrites[0].answer = "10.9.9.9".into();
                    Ok(())
                })
                .unwrap();
            assert!(!ctx.has_changes());
            reloader.edit_filtering(|_| Ok(())).unwrap();
            assert!(!ctx.has_changes());
            reloader
                .edit_filtering(|s| {
                    s.config.global.rewrites[0].answer = "10.0.0.7".into();
                    Ok(())
                })
                .unwrap();
        })
        .await;
        audit.finish(&ctx, false);
        let e = entries(&audit);
        assert_eq!(e.len(), 3);
        let Change::Filtering { ops, .. } = &e[0].changes[0] else {
            panic!("{:?}", e[0].changes)
        };
        assert!(
            ops[0].path.starts_with("filtering.") && ops[0].path.ends_with(".answer"),
            "{}",
            ops[0].path
        );
        assert_eq!(ops[0].new, Some(serde_json::json!("10.0.0.7")));
        assert_ne!(e[0].actor.kind, ActorKind::File);
    }

    #[tokio::test]
    async fn files_changed_outside_the_server_are_recorded_when_noticed() {
        use crate::audit::{ActorKind, Change};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, audit) = with_audit(dir.path());

        // SIGHUP after a hand edit.
        std::fs::write(
            &path,
            BASE.replace(
                "data_dir = \"data\"",
                "data_dir = \"data\"\n[cache]\nmaximum_entries = 77",
            ),
        )
        .unwrap();
        reloader.reload().unwrap();
        let e = entries(&audit);
        assert_eq!(e.len(), 1);
        assert_eq!(
            (
                e[0].action.as_str(),
                e[0].actor.kind,
                e[0].actor.name.as_str()
            ),
            ("settings.reload", ActorKind::File, "netronym.toml")
        );
        assert!(
            matches!(&e[0].changes[0], Change::Settings { ops, .. } if ops[0].path.starts_with("cache"))
        );
        reloader.reload().unwrap();
        assert_eq!(entries(&audit).len(), 1, "nothing new, nothing recorded");

        // Edited while the server was stopped: noticed at the next start.
        std::fs::write(&path, BASE.replace("10.0.0.1", "10.0.0.2")).unwrap();
        let (again, _) = setup_at(dir.path(), &path);
        again.set_audit(audit.clone());
        let e = entries(&audit);
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].action, "settings.changed_outside");
        assert!(
            matches!(&e[0].changes[..], [Change::Settings { ops: s, .. }, Change::Filtering { ops, .. }] if s[0].path == "cache" && ops[0].path.ends_with(".answer") && ops[0].new == Some(serde_json::json!("10.0.0.2"))),
            "{:?}",
            e[0].changes
        );

        // After a restore was applied the same difference is the restore's.
        std::fs::write(&path, BASE).unwrap();
        audit.mark_restored();
        let (third, _) = setup_at(dir.path(), &path);
        third.set_audit(audit.clone());
        assert_eq!(entries(&audit)[0].action, "backup.restored");
    }

    #[tokio::test]
    async fn an_edit_does_not_absorb_a_pending_hand_edit() {
        use crate::audit::{ActorKind, Change, Context};
        for through_filtering in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("netronym.toml");
            let (reloader, audit) = with_audit(dir.path());
            // A hand edit nobody has been told about yet.
            std::fs::write(
                &path,
                BASE.replace(
                    "data_dir = \"data\"",
                    "data_dir = \"data\"\n[cache]\nmaximum_entries = 77",
                ),
            )
            .unwrap();
            let ctx = Context::new("edit", "", vec![]);
            crate::audit::scope(ctx.clone(), async {
                if through_filtering {
                    reloader
                        .edit_filtering(|s| {
                            s.config.global.rewrites[0].answer = "10.0.0.7".into();
                            Ok(())
                        })
                        .unwrap();
                } else {
                    reloader
                        .edit_settings(&serde_json::json!({"udp_payload_size": 1400}))
                        .unwrap();
                }
            })
            .await;
            let edit = ctx.changes();
            assert!(
                !edit.is_empty()
                    && edit.iter().all(|c| match c {
                        Change::Settings { ops, .. } => ops.iter().all(|o| o.path != "cache"),
                        _ => true,
                    }),
                "the edit's own changes only: {edit:?}"
            );
            let e = entries(&audit);
            assert_eq!(e.len(), 1, "{e:?}");
            assert_eq!(
                (e[0].action.as_str(), e[0].actor.kind),
                ("settings.changed_outside", ActorKind::File)
            );
            assert!(
                matches!(&e[0].changes[0], Change::Settings { ops, .. } if ops[0].path == "cache")
            );
            reloader.reload().unwrap();
            assert_eq!(entries(&audit).len(), 1, "recorded once");
        }
    }

    /// A reloader over the file as it is now.
    fn setup_at(dir: &Path, path: &Path) -> (Reloader, Arc<Pipeline>) {
        let config = Config::from_file(path).unwrap();
        let pipeline = Arc::new(Pipeline::new(
            AuthZones::new(),
            PipelineSettings::from_config(&config).unwrap(),
        ));
        let filters = Arc::new(
            FilterService::new(&config.data_dir, config.filtering.clone(), Name::root()).unwrap(),
        );
        pipeline.set_filters(filters.clone());
        let _ = dir;
        (
            Reloader::new(path, config, pipeline.clone(), filters, None),
            pipeline,
        )
    }

    #[test]
    fn a_guard_sees_the_stored_settings_and_can_refuse_the_edit() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("netronym.toml");
        let (reloader, _pipeline) = setup(dir.path());
        reloader
            .edit_settings(&serde_json::json!({"udp_payload_size": 1400}))
            .unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        // The guard looks at what is stored when the edit takes place, not at an earlier read.
        let refused =
            reloader.edit_settings_if(&serde_json::json!({"udp_payload_size": 1500}), |s| {
                assert_eq!(s["udp_payload_size"], 1400);
                Err(EditError::Conflict("changed".into()))
            });
        assert!(matches!(refused, Err(EditError::Conflict(_))));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        reloader
            .edit_settings_if(&serde_json::json!({"udp_payload_size": 1500}), |_| Ok(()))
            .unwrap();
        assert_eq!(reloader.config().udp_payload_size, 1500);
    }
}
