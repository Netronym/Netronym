//! Server settings, backup and restore, restart.
//!
//! Settings are `netronym.toml` itself (without `[filtering]`, which has its own endpoints),
//! read as JSON and changed with JSON merge patches (RFC 7386); the keys are the configuration
//! file's, documented in `netronym-server/src/config.rs`. Changes are checked like a reload,
//! applied where that works without a restart, and written back into the file with its
//! comments kept.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::backup::{self, Staged};
use crate::error::{ApiError, ApiResult, ErrorBody};
use netronym_server::recordtypes::{GEOIP_FILES, SettingsSection};

/// The largest GeoIP database accepted.
const MAX_GEOIP_FILE: usize = 256 << 20;

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    let restore = OpenApiRouter::new()
        .routes(routes!(restore))
        .routes(routes!(import))
        .routes(routes!(backup_sections))
        .layer(DefaultBodyLimit::max(backup::MAX_RESTORE_BYTES as usize));
    let geoip_files = OpenApiRouter::new()
        .routes(routes!(put_geoip_file, delete_geoip_file))
        .layer(DefaultBodyLimit::max(MAX_GEOIP_FILE));
    OpenApiRouter::new()
        .routes(routes!(get_settings, patch_settings))
        .routes(routes!(get_backup))
        .routes(routes!(block_page_ca))
        .routes(routes!(restart))
        .routes(routes!(test_notification))
        .routes(routes!(client_sources_status))
        .routes(routes!(test_client_source))
        .routes(routes!(get_geoip))
        .merge(geoip_files)
        .merge(restore)
}

/// The settings (the configuration file's keys) with secrets shown as `********`.
#[utoipa::path(get, path = "/settings", tag = "settings",
    responses((status = 200, body = Object, description = "netronym.toml as JSON, without [filtering]"),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_settings(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<serde_json::Value>> {
    auth.require(Section::Settings, Access::View)?;
    let reloader = s.server()?.reloader.clone();
    let v = netronym_server::audit::spawn_blocking(move || reloader.settings())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))??;
    Ok(Json(v))
}

#[derive(Serialize, ToSchema)]
pub struct SettingsResult {
    /// The settings after the change.
    #[schema(value_type = Object)]
    settings: serde_json::Value,
    /// Settings that changed and apply now.
    applied: Vec<&'static str>,
    /// Settings that changed and apply after a restart (`POST /server/restart`).
    restart_needed: Vec<&'static str>,
}

/// Changes settings with a JSON merge patch (RFC 7386): objects merge, `null` removes a key
/// (its default applies), other values replace. `********` keeps a secret as it is.
#[utoipa::path(patch, path = "/settings", tag = "settings",
    request_body(content = Object, content_type = "application/merge-patch+json",
        description = "e.g. {\"cache\": {\"maximum_entries\": 50000}, \"rate_limit\": null}"),
    responses((status = 200, body = SettingsResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn patch_settings(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    body: Bytes,
) -> ApiResult<Json<SettingsResult>> {
    auth.require(Section::Settings, Access::Modify)?;
    let patch: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON: {e}")))?;
    let reloader = s.server()?.reloader.clone();
    let (settings, report) =
        netronym_server::audit::spawn_blocking(move || reloader.edit_settings(&patch))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??;
    s.server()?.record_types.settle().await;
    if !report.applied.is_empty() || !report.restart_needed.is_empty() {
        tracing::info!(
            user = %auth.0.username,
            applied = ?report.applied,
            restart_needed = ?report.restart_needed,
            "settings changed"
        );
    }
    Ok(Json(SettingsResult {
        settings,
        applied: report.applied,
        restart_needed: report.restart_needed,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct NotificationTest {
    /// A saved channel, by name.
    #[serde(default)]
    channel: Option<String>,
    /// A channel as edited, not saved yet; `********` values are taken from the saved channel
    /// of the same name (`channel`, else its `name`).
    #[serde(default)]
    config: Option<netronym_server::notifications::ChannelConfig>,
}

#[derive(Serialize, ToSchema)]
pub struct NotificationTestResult {
    /// The message was accepted.
    ok: bool,
    /// What the server said, or why it failed.
    detail: String,
}

/// Sends a test message through a notification channel (saved, or as edited) and reports how
/// it went.
#[utoipa::path(post, path = "/settings/notifications/test", tag = "settings",
    request_body = NotificationTest,
    responses((status = 200, body = NotificationTestResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn test_notification(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    crate::Body(req): crate::Body<NotificationTest>,
) -> ApiResult<Json<NotificationTestResult>> {
    auth.require(Section::Settings, Access::Modify)?;
    let notifier = s.server()?.reloader.notifier().clone();
    let saved = notifier.config();
    let channel = match (req.config, req.channel) {
        (Some(mut c), name) => {
            let name = name.unwrap_or_else(|| c.name.clone());
            c.restore_secrets(saved.channel(&name));
            c
        }
        (None, Some(name)) => saved
            .channel(&name)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("no notification channel {name:?}")))?,
        (None, None) => return Err(ApiError::bad_request("give channel or config")),
    };
    let result = notifier.test(&channel).await;
    tracing::info!(user = %auth.0.username, channel = %channel.name, ok = result.is_ok(), "test notification");
    Ok(Json(match result {
        Ok(detail) => NotificationTestResult { ok: true, detail },
        Err(detail) => NotificationTestResult { ok: false, detail },
    }))
}

/// How the device name sources (`[[runtime_clients.source]]`) and mDNS listening are doing on
/// this server.
#[utoipa::path(get, path = "/settings/client-sources/status", tag = "settings",
    responses((status = 200, body = netronym_server::clients::sources::SourcesStatus),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn client_sources_status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<netronym_server::clients::sources::SourcesStatus>> {
    auth.require(Section::Settings, Access::View)?;
    Ok(Json(s.server()?.pipeline.clients().sources_status()))
}

#[derive(Deserialize, ToSchema)]
pub struct ClientSourceTest {
    /// A saved source, by name.
    #[serde(default)]
    source: Option<String>,
    /// A source as edited, not saved yet; `********` values are taken from the saved source of
    /// the same name (`source`, else its `name`).
    #[serde(default)]
    config: Option<netronym_server::clients::sources::SourceConfig>,
}

/// One address a source named.
#[derive(Serialize, ToSchema)]
pub struct ClientSourceEntry {
    ip: String,
    mac: Option<String>,
    name: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ClientSourceTestResult {
    /// The source was read.
    ok: bool,
    /// The addresses it named (after its `networks` filter).
    count: usize,
    /// The first few of them.
    sample: Vec<ClientSourceEntry>,
    /// Why it failed.
    error: Option<String>,
}

/// Reads a device name source once (saved, or as edited) and reports what it gave.
#[utoipa::path(post, path = "/settings/client-sources/test", tag = "settings",
    request_body = ClientSourceTest,
    responses((status = 200, body = ClientSourceTestResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn test_client_source(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    crate::Body(req): crate::Body<ClientSourceTest>,
) -> ApiResult<Json<ClientSourceTestResult>> {
    auth.require(Section::Settings, Access::Modify)?;
    let server = s.server()?;
    let saved = server.pipeline.clients().config().sources;
    let find = |name: &str| saved.iter().find(|c| c.name.eq_ignore_ascii_case(name));
    let source = match (req.config, req.source) {
        (Some(mut c), name) => {
            let name = name.unwrap_or_else(|| c.name.clone());
            // Resolved first: the saved source's paths are absolute, so a relative `tls_ca`
            // would look like a changed destination and lose the saved secrets.
            if let Some(dir) = server.reloader.path().parent() {
                c.resolve(dir);
            }
            c.restore_secrets(find(&name));
            c
        }
        (None, Some(name)) => find(&name)
            .cloned()
            .ok_or_else(|| ApiError::not_found(format!("no device name source {name:?}")))?,
        (None, None) => return Err(ApiError::bad_request("give source or config")),
    };
    let result = netronym_server::clients::sources::read(&source).await;
    tracing::info!(user = %auth.0.username, source = %source.name, ok = result.is_ok(), "device name source test");
    Ok(Json(match result {
        Ok(entries) => ClientSourceTestResult {
            ok: true,
            count: entries.len(),
            sample: entries
                .iter()
                .take(10)
                .map(|e| ClientSourceEntry {
                    ip: e.ip.to_string(),
                    mac: e.mac.map(|m| m.to_string()),
                    name: e.name.clone(),
                })
                .collect(),
            error: None,
        },
        Err(e) => ClientSourceTestResult {
            ok: false,
            count: 0,
            sample: Vec::new(),
            error: Some(e),
        },
    }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct BackupQuery {
    /// Back up only these sections, comma separated: `server`, `resolving`, `filtering`, `zones`, `dhcp`, `web`, `logging`, `users`,
    /// `history` (default: all).
    #[serde(default)]
    parts: Option<String>,
    /// Include the downloaded filter lists (they are fetched again otherwise).
    #[serde(default)]
    filter_lists: bool,
    /// Include the query log and the statistics.
    #[serde(default)]
    query_log: bool,
    /// Include the statistics (without the query log).
    #[serde(default)]
    statistics: bool,
    /// Include the DHCP leases.
    #[serde(default)]
    dhcp_leases: bool,
}

/// A backup (`.tar.gz`) of all sections or the ones in `parts`. It holds secrets (TSIG keys,
/// password hashes): keep it safe.
#[utoipa::path(get, path = "/settings/backup", tag = "settings", params(BackupQuery),
    responses((status = 200, content_type = "application/gzip", body = Vec<u8>),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_backup(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<BackupQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Settings, Access::Modify)?;
    let parts = parse_parts(q.parts.as_deref())?;
    let server = s.server()?;
    let (zones, store, config, data) = (
        server.zones.clone(),
        s.auth.clone(),
        server.reloader.path().to_path_buf(),
        server.data_dir.clone(),
    );
    let archive = netronym_server::audit::spawn_blocking(move || {
        zones.flush();
        store.flush().map_err(|e| e.to_string())?;
        backup::create(
            &config,
            &data,
            backup::BackupOptions {
                parts,
                filter_lists: q.filter_lists,
                query_log: q.query_log,
                statistics: q.statistics,
                dhcp_leases: q.dhcp_leases,
            },
        )
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;
    let name = format!(
        "attachment; filename=\"netronym-backup-{}.tar.gz\"",
        jiff::Zoned::now().strftime("%Y%m%d-%H%M%S")
    );
    tracing::info!(user = %auth.0.username, bytes = archive.len(), "backup downloaded");
    Ok((
        [
            (header::CONTENT_TYPE, "application/gzip".to_string()),
            (header::CONTENT_DISPOSITION, name),
        ],
        archive,
    )
        .into_response())
}

/// The block page's local CA certificate (PEM), created when missing. Devices that trust it
/// show the block page over HTTPS without a warning.
#[utoipa::path(get, path = "/settings/block-page-ca", tag = "settings",
    responses((status = 200, content_type = "application/x-pem-file", body = String),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn block_page_ca(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Response> {
    auth.require(Section::Settings, Access::View)?;
    let data = s.server()?.data_dir.clone();
    let pem =
        netronym_server::audit::spawn_blocking(move || crate::blockpage::ca_certificate(&data))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(ApiError::internal)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"netronym-block-page-ca.pem\"",
            ),
        ],
        pem,
    )
        .into_response())
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RestoreQuery {
    /// Restart at once to apply it (default: at the next start).
    #[serde(default)]
    restart: bool,
    /// Restore only these sections, comma separated: `server`, `resolving`, `filtering`, `zones`, `dhcp`, `web`, `logging`, `users`,
    /// `history` (default:
    /// every section the backup holds). The other sections stay as they are.
    #[serde(default)]
    parts: Option<String>,
    /// Keep this server's listen addresses and ports (default: take the backup's).
    #[serde(default)]
    keep_listeners: bool,
}

/// `?parts=` as sections (`None`: all).
fn parse_parts(s: Option<&str>) -> ApiResult<Option<Vec<backup::Part>>> {
    match s.map(str::trim).filter(|p| !p.is_empty()) {
        Some(list) => Ok(Some(
            backup::Part::parse_list(list).map_err(ApiError::bad_request)?,
        )),
        None => Ok(None),
    }
}

#[derive(Serialize, ToSchema)]
pub struct RestoreResult {
    staged: Staged,
    /// The restore is applied when netronymd starts.
    restart_needed: bool,
}

/// Restores a backup. It is checked, then applied at the next start (`restart=true`: now).
/// The replaced files are kept as `*.before-restore`; this server's `data_dir` is kept.
#[utoipa::path(post, path = "/settings/restore", tag = "settings", params(RestoreQuery),
    request_body(content = Vec<u8>, content_type = "application/gzip"),
    responses((status = 200, body = RestoreResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 413, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn restore(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<RestoreQuery>,
    body: Bytes,
) -> ApiResult<Json<RestoreResult>> {
    auth.require(Section::Settings, Access::Modify)?;
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let (config, data) = (
        server.reloader.path().to_path_buf(),
        server.data_dir.clone(),
    );
    let parts = parse_parts(q.parts.as_deref())?;
    let keep = q.keep_listeners;
    let staged = netronym_server::audit::spawn_blocking(move || {
        backup::stage(&body, &config, &data, parts.as_deref(), keep)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;
    tracing::warn!(user = %auth.0.username, created = %staged.created, "backup staged for restore");
    let restarting = q.restart && s.request_restart();
    Ok(Json(RestoreResult {
        staged,
        restart_needed: !restarting,
    }))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ImportQuery {
    /// The server the file comes from: `technitium` (a backup zip), `adguard`
    /// (`AdGuardHome.yaml`, or a zip of its folder) or `pihole` (a Teleporter archive).
    source: String,
    /// Stage the import (default: only report what it would carry over, and which sections
    /// it has).
    #[serde(default)]
    apply: bool,
    /// Import only these sections, comma separated: `server`, `resolving`, `filtering`, `zones`, `dhcp`, `web`, `logging`, `users`,
    /// `history` (default: every
    /// section the import has except `users`). The other sections stay as they are.
    #[serde(default)]
    parts: Option<String>,
    /// Keep this server's listen addresses and ports (DNS, encrypted DNS, the web UI and its
    /// base path) instead of the imported server's (default yes): a container publishes fixed
    /// ports, and the web UI should stay where it is.
    #[serde(default = "yes")]
    keep_listeners: bool,
    /// With `apply`: restart at once (default: at the next start).
    #[serde(default)]
    restart: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, ToSchema)]
pub struct ImportResult {
    report: crate::tools::ImportReport,
    /// The sections the import has content for.
    available: Vec<backup::Part>,
    /// What was staged, with `apply`.
    staged: Option<Staged>,
    /// The staged import is applied when netronymd starts.
    restart_needed: bool,
}

/// Imports another DNS server's configuration (as `netronymd import-technitium`,
/// `import-adguard` and `import-pihole` do). Without `apply` it only reports what would be
/// carried over and which sections the import has; with it, the chosen sections replace this
/// server's, staged like a restore and applied at the next start.
#[utoipa::path(post, path = "/settings/import", tag = "settings", params(ImportQuery),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 200, body = ImportResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 413, body = ErrorBody), (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn import(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<ImportQuery>,
    body: Bytes,
) -> ApiResult<Json<ImportResult>> {
    auth.require(Section::Settings, Access::Modify)?;
    auth.require(Section::Administration, Access::Modify)?;
    let tools = s.tools.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "import is not available here",
        )
    })?;
    let server = s.server()?;
    let (config, data) = (
        server.reloader.path().to_path_buf(),
        server.data_dir.clone(),
    );
    let apply = q.apply;
    let requested = parse_parts(q.parts.as_deref())?;
    let keep_listeners = q.keep_listeners;
    let source = q.source.clone();
    let (report, available, staged) = netronym_server::audit::spawn_blocking(move || {
        let work = data.join("import-work");
        let _ = std::fs::remove_dir_all(&work);
        let result = (|| {
            let (tcfg, tdata) = (work.join("etc/netronym.toml"), work.join("data"));
            let report = tools.import(&source, &body, &tcfg, &tdata)?;
            let available = backup::content_parts(&tcfg, &tdata)?;
            if !apply {
                return Ok((report, available, None));
            }
            let parts: Vec<backup::Part> = match requested {
                Some(list) => list,
                None => available
                    .iter()
                    .copied()
                    .filter(|p| *p != backup::Part::Users)
                    .collect(),
            };
            let archive = backup::create(
                &tcfg,
                &tdata,
                backup::BackupOptions {
                    parts: Some(available.clone()),
                    dhcp_leases: true,
                    ..backup::BackupOptions::default()
                },
            )?;
            let staged = backup::stage(&archive, &config, &data, Some(&parts), keep_listeners)?;
            Ok((report, available, Some(staged)))
        })();
        let _ = std::fs::remove_dir_all(&work);
        result
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(|e: String| ApiError::bad_request(e))?;
    let mut restart_needed = false;
    if staged.is_some() {
        tracing::warn!(user = %auth.0.username, source = %q.source, "import staged");
        restart_needed = !(q.restart && s.request_restart());
    }
    Ok(Json(ImportResult {
        report,
        available,
        staged,
        restart_needed,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct BackupSections {
    /// The sections the backup holds.
    available: Vec<backup::Part>,
}

/// The sections a backup file holds, to choose what to restore.
#[utoipa::path(post, path = "/settings/backup/sections", tag = "settings",
    request_body(content = Vec<u8>, content_type = "application/gzip"),
    responses((status = 200, body = BackupSections), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 413, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn backup_sections(auth: Auth, body: Bytes) -> ApiResult<Json<BackupSections>> {
    auth.require(Section::Settings, Access::Modify)?;
    let available = netronym_server::audit::spawn_blocking(move || backup::sections(&body))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::bad_request)?;
    Ok(Json(BackupSections { available }))
}

/// Restarts netronymd (it shuts down cleanly and starts again with the same arguments).
#[utoipa::path(post, path = "/server/restart", tag = "settings",
    responses((status = 202, description = "Restarting"), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn restart(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Modify)?;
    if s.request_restart() {
        tracing::warn!(user = %auth.0.username, "restart requested");
        Ok(StatusCode::ACCEPTED)
    } else {
        Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "restarting is not available here",
        ))
    }
}

#[derive(Serialize, ToSchema)]
pub struct GeoIpStatus {
    /// The databases in this server's `geoip` folder.
    files: Vec<super::recordkinds::DataFile>,
    /// A Country (or City) database is there, for the Country and Continent kinds.
    country: bool,
    /// A City database is there, for the Distance kinds.
    city: bool,
    /// An ISP or ASN database is there (ASN matching).
    asn: bool,
    /// Why the Geo kinds do not work, if they do not.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

async fn geoip_status(s: &ApiState) -> ApiResult<GeoIpStatus> {
    let server = s.server()?;
    let files = super::recordkinds::list_files(&server.data_dir.join("geoip"), |n| {
        GEOIP_FILES.contains(&n)
    });
    let has = |names: &[&str]| files.iter().any(|f| names.contains(&f.name.as_str()));
    Ok(GeoIpStatus {
        country: has(&["GeoIP2-Country.mmdb", "GeoLite2-Country.mmdb"]),
        city: has(&["GeoIP2-City.mmdb", "GeoLite2-City.mmdb"]),
        asn: has(&["GeoIP2-ISP.mmdb", "GeoLite2-ASN.mmdb"]),
        error: server
            .record_types
            .section_error(SettingsSection::GeoIp)
            .await,
        files,
    })
}

fn geoip_name(file: &str) -> ApiResult<()> {
    if GEOIP_FILES.contains(&file) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "{file:?} is not a database name (one of {})",
            GEOIP_FILES.join(", ")
        )))
    }
}

/// Checks that `bytes` is a MaxMind database of the kind `file` names (Country, City, ISP or
/// ASN), so a bad upload never replaces a working one.
fn check_geoip_database(file: &str, bytes: &[u8]) -> ApiResult<()> {
    let reader = maxminddb::Reader::from_source(bytes)
        .map_err(|e| ApiError::bad_request(format!("{file}: not a MaxMind database: {e}")))?;
    let kind = reader.metadata().database_type.to_ascii_lowercase();
    let want = ["country", "city", "isp", "asn"]
        .into_iter()
        .find(|k| file.to_ascii_lowercase().contains(k))
        .unwrap_or_default();
    if kind.contains(want) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "{file} must be a {want} database, this one is {:?}",
            reader.metadata().database_type
        )))
    }
}

/// The MaxMind databases on this server and whether the Geo record kinds work. The files are
/// each server's own (a cluster does not copy them).
#[utoipa::path(get, path = "/settings/geoip", tag = "settings",
    responses((status = 200, body = GeoIpStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_geoip(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<GeoIpStatus>> {
    auth.require(Section::Settings, Access::View)?;
    Ok(Json(geoip_status(&s).await?))
}

/// Stores a MaxMind database (the body is the file, up to 256 MiB; it must read as a database of the kind its name says, else 400 and the stored file stays) and restarts the Geo record
/// kinds. Only the six MaxMind names are taken.
#[utoipa::path(put, path = "/settings/geoip/files/{file}", tag = "settings",
    params(("file" = String, Path, description = "GeoIP2-Country.mmdb, GeoLite2-Country.mmdb, GeoIP2-City.mmdb, GeoLite2-City.mmdb, GeoIP2-ISP.mmdb or GeoLite2-ASN.mmdb")),
    request_body(content = Vec<u8>, content_type = "application/octet-stream"),
    responses((status = 200, body = GeoIpStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_geoip_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    axum::extract::Path(file): axum::extract::Path<String>,
    body: Bytes,
) -> ApiResult<Json<GeoIpStatus>> {
    auth.require(Section::Settings, Access::Modify)?;
    geoip_name(&file)?;
    let server = s.server()?;
    check_geoip_database(&file, &body)?;
    super::recordkinds::write_file(&server.data_dir.join("geoip"), &file, &body)?;
    server
        .record_types
        .restart_section(SettingsSection::GeoIp)
        .await;
    tracing::info!(user = %auth.0.username, file, bytes = body.len(), "GeoIP database stored");
    Ok(Json(geoip_status(&s).await?))
}

/// Deletes a MaxMind database and restarts the Geo record kinds.
#[utoipa::path(delete, path = "/settings/geoip/files/{file}", tag = "settings",
    params(("file" = String, Path)),
    responses((status = 200, body = GeoIpStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_geoip_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    axum::extract::Path(file): axum::extract::Path<String>,
) -> ApiResult<Json<GeoIpStatus>> {
    auth.require(Section::Settings, Access::Modify)?;
    geoip_name(&file)?;
    let server = s.server()?;
    match std::fs::remove_file(server.data_dir.join("geoip").join(&file)) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::not_found(format!("no database {file:?}")));
        }
        Err(e) => return Err(ApiError::internal(format!("{file}: {e}"))),
    }
    server
        .record_types
        .restart_section(SettingsSection::GeoIp)
        .await;
    tracing::info!(user = %auth.0.username, file, "GeoIP database deleted");
    Ok(Json(geoip_status(&s).await?))
}
