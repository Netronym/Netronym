//! The record kinds (APP records shown as record types of their own), zone aliases and DNSBL
//! lists. The settings live in `netronym.toml` (`[zone_aliases]`, `[dnsbl]`); this edits them
//! through the settings machinery, so comments stay, the change is checked first and applies at
//! once. DNSBL files are plain text in `<data_dir>/dnsbl/`, each node's own.

use std::path::Path as FsPath;
use std::sync::Arc;

use axum::Json;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use netronym_server::recordtypes::{
    DnsblList, HealthCheckType, SettingsSection, ZoneAlias, ZoneAliasesConfig, valid_file_name,
};
use netronym_server::reload::EditError;
use serde::Serialize;
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body};

/// The most a DNSBL file may hold.
const MAX_DNSBL_FILE: usize = 32 << 20;

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    let uploads = OpenApiRouter::new()
        .routes(routes!(get_dnsbl_file, put_dnsbl_file, delete_dnsbl_file))
        .layer(DefaultBodyLimit::max(MAX_DNSBL_FILE));
    OpenApiRouter::new()
        .routes(routes!(get_record_kinds))
        .routes(routes!(get_zone_aliases, put_zone_aliases))
        .routes(routes!(get_dnsbl, put_dnsbl))
        .merge(uploads)
}

/// One APP class Netronym implements, shown as a record type.
#[derive(Serialize, ToSchema)]
pub struct RecordKindInfo {
    /// Stable id (`failover_address`).
    id: &'static str,
    /// The `appName` of records of this kind.
    technitium_app: &'static str,
    /// The `classPath` of records of this kind.
    class_path: &'static str,
    /// A template of the record data.
    #[serde(skip_serializing_if = "Option::is_none")]
    template: Option<String>,
    /// Why records of this kind do not work (the settings or files they need).
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The settings section the kind reads: `health_checks`, `geoip`, `dnsbl` or
    /// `zone_aliases`.
    #[serde(skip_serializing_if = "Option::is_none")]
    settings: Option<&'static str>,
}

#[derive(Serialize, ToSchema)]
pub struct HealthCheckName {
    name: String,
    #[serde(rename = "type")]
    kind: HealthCheckType,
}

/// Names the record forms offer.
#[derive(Serialize, ToSchema)]
pub struct RecordSuggestions {
    /// The health checks Failover records can name (the built-in ones until some are saved).
    health_checks: Vec<HealthCheckName>,
    dnsbl_lists: Vec<String>,
    geo_country_groups: Vec<String>,
    geo_continent_groups: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct RecordKinds {
    kinds: Vec<RecordKindInfo>,
    suggestions: RecordSuggestions,
}

/// The built-in record kinds, whether each works, and the names record forms suggest.
#[utoipa::path(get, path = "/record-kinds", tag = "zones",
    responses((status = 200, body = RecordKinds), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_record_kinds(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<RecordKinds>> {
    auth.require(Section::Zones, Access::View)?;
    let server = s.server()?;
    let config = server.reloader.config();
    let kinds = server
        .record_types
        .kinds()
        .await
        .into_iter()
        .map(|k| RecordKindInfo {
            id: k.kind.id,
            technitium_app: k.kind.technitium_app,
            class_path: k.kind.class_path,
            template: k.template,
            error: k.error,
            settings: k.section.map(SettingsSection::key),
        })
        .collect();
    let names = |g: &[netronym_server::recordtypes::GeoGroup]| {
        g.iter().map(|g| g.name.clone()).collect::<Vec<_>>()
    };
    Ok(Json(RecordKinds {
        kinds,
        suggestions: RecordSuggestions {
            health_checks: config
                .health_checks
                .effective_checks()
                .into_iter()
                .map(|c| HealthCheckName {
                    name: c.name,
                    kind: c.kind,
                })
                .collect(),
            dnsbl_lists: config.dnsbl.list.iter().map(|l| l.name.clone()).collect(),
            geo_country_groups: names(&config.geoip.country_group),
            geo_continent_groups: names(&config.geoip.continent_group),
        },
    }))
}

/// Applies a settings patch to the section `key` (`null` removes it) and waits until the
/// record types run with it.
async fn edit_section(
    s: &ApiState,
    key: &str,
    value: serde_json::Value,
) -> ApiResult<netronym_server::reload::ReloadReport> {
    edit_section_if(s, key, value, |_| Ok(())).await
}

/// [`edit_section`], with `guard` run on the settings as stored when the edit takes place.
async fn edit_section_if(
    s: &ApiState,
    key: &str,
    value: serde_json::Value,
    guard: impl FnOnce(&serde_json::Value) -> Result<(), EditError> + Send + 'static,
) -> ApiResult<netronym_server::reload::ReloadReport> {
    let server = s.server()?;
    let reloader = server.reloader.clone();
    let patch = serde_json::json!({ key: value });
    let (_, report) =
        netronym_server::audit::spawn_blocking(move || reloader.edit_settings_if(&patch, guard))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))??;
    server.record_types.settle().await;
    Ok(report)
}

/// The zone aliases (`[[zone_aliases.alias]]`).
#[utoipa::path(get, path = "/zone-aliases", tag = "zones",
    responses((status = 200, body = Vec<ZoneAlias>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_zone_aliases(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<ZoneAlias>>> {
    auth.require(Section::Zones, Access::View)?;
    Ok(Json(s.server()?.reloader.config().zone_aliases.alias))
}

/// Replaces the zone aliases: names under an alias are answered with the records of its zone
/// (hosted here or not). Answers 409 when the aliases changed while the request was checked.
#[utoipa::path(put, path = "/zone-aliases", tag = "zones", request_body = Vec<ZoneAlias>,
    responses((status = 200, body = Vec<ZoneAlias>), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_zone_aliases(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(aliases): Body<Vec<ZoneAlias>>,
) -> ApiResult<Json<Vec<ZoneAlias>>> {
    auth.require(Section::Zones, Access::Modify)?;
    let reloader = s.server()?.reloader.clone();
    let old = stored_aliases(&reloader.settings_raw()?)?;
    require_alias_access(&s, &auth, &old, &aliases)?;
    let value = if aliases.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::json!({ "alias": aliases })
    };
    // The permission check above looked at `old`; the edit refuses to go on if the stored
    // aliases are not those any more.
    edit_section_if(&s, "zone_aliases", value, move |stored| {
        if stored_aliases(stored)? == old {
            Ok(())
        } else {
            Err(EditError::Conflict(
                "the zone aliases were changed meanwhile; read them again and retry".into(),
            ))
        }
    })
    .await?;
    tracing::info!(user = %auth.0.username, aliases = aliases.len(), "zone aliases changed");
    Ok(Json(s.server()?.reloader.config().zone_aliases.alias))
}

/// The zone aliases in the stored settings.
fn stored_aliases(settings: &serde_json::Value) -> Result<Vec<ZoneAlias>, EditError> {
    let section = settings
        .get("zone_aliases")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    serde_json::from_value::<ZoneAliasesConfig>(section)
        .map(|c| c.alias)
        .map_err(|e| EditError::Invalid(e.to_string()))
}

/// An alias answers for the names under it, so changing one takes Modify on its domain (and
/// on every zone above it that has an access list of its own); an added or changed alias also
/// reads its target zone, which takes View there.
fn require_alias_access(
    s: &ApiState,
    auth: &Auth,
    old: &[ZoneAlias],
    new: &[ZoneAlias],
) -> ApiResult<()> {
    for a in new.iter().filter(|a| !old.contains(a)) {
        auth.require_zone(&s.auth, &a.zone, Access::View)?;
        require_alias_domain(s, auth, &a.name)?;
    }
    for a in old.iter().filter(|a| !new.contains(a)) {
        require_alias_domain(s, auth, &a.name)?;
    }
    Ok(())
}

fn require_alias_domain(s: &ApiState, auth: &Auth, name: &str) -> ApiResult<()> {
    let name = crate::auth::canonical_zone(name)?.to_string();
    auth.require_zone(&s.auth, &name, Access::Modify)?;
    let mut rest = name.trim_end_matches('.');
    while let Some((_, parent)) = rest.split_once('.') {
        if s.auth.zone_access(parent).is_some() {
            auth.require_zone(&s.auth, parent, Access::Modify)?;
        }
        rest = parent;
    }
    Ok(())
}

/// A file in one of the data folders.
#[derive(Serialize, ToSchema)]
pub struct DataFile {
    pub(crate) name: String,
    size: u64,
    /// Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    modified: Option<u64>,
}

/// The files of `dir` whose names `keep` accepts, by name.
pub(crate) fn list_files(dir: &FsPath, keep: impl Fn(&str) -> bool) -> Vec<DataFile> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<DataFile> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let meta = e.metadata().ok().filter(|m| m.is_file())?;
            keep(&name).then(|| DataFile {
                name,
                size: meta.len(),
                modified: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            })
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Writes `data` to `dir/name` atomically (the folder is made if need be).
pub(crate) fn write_file(dir: &FsPath, name: &str, data: &[u8]) -> ApiResult<()> {
    let io = |p: &FsPath, e: std::io::Error| ApiError::internal(format!("{}: {e}", p.display()));
    std::fs::create_dir_all(dir).map_err(|e| io(dir, e))?;
    let path = dir.join(name);
    // One temporary file per request, so uploads of the same name cannot mix their bytes.
    let mut suffix = [0u8; 8];
    getrandom::fill(&mut suffix).map_err(|e| ApiError::internal(e.to_string()))?;
    let tmp = dir.join(format!(
        ".{name}.{}.upload.tmp",
        data_encoding::HEXLOWER.encode(&suffix)
    ));
    std::fs::write(&tmp, data).map_err(|e| io(&tmp, e))?;
    std::fs::rename(&tmp, &path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io(&path, e)
    })
}

/// The DNSBL lists and the files in `<data_dir>/dnsbl`.
#[derive(Serialize, ToSchema)]
pub struct Dnsbl {
    lists: Vec<DnsblList>,
    files: Vec<DataFile>,
}

fn dnsbl_view(s: &ApiState) -> ApiResult<Dnsbl> {
    let server = s.server()?;
    Ok(Dnsbl {
        lists: server.reloader.config().dnsbl.list,
        files: list_files(&server.data_dir.join("dnsbl"), valid_file_name),
    })
}

/// The DNSBL lists (`[[dnsbl.list]]`) and the files they can use.
#[utoipa::path(get, path = "/dnsbl", tag = "zones",
    responses((status = 200, body = Dnsbl), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_dnsbl(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Dnsbl>> {
    auth.require(Section::Zones, Access::View)?;
    Ok(Json(dnsbl_view(&s)?))
}

/// Replaces the DNSBL lists. DNSBL records name lists; a list reads a file of this server's
/// `dnsbl` folder.
#[utoipa::path(put, path = "/dnsbl", tag = "zones", request_body = Vec<DnsblList>,
    responses((status = 200, body = Dnsbl), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_dnsbl(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(lists): Body<Vec<DnsblList>>,
) -> ApiResult<Json<Dnsbl>> {
    auth.require(Section::Zones, Access::Modify)?;
    let value = if lists.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::json!({ "list": lists })
    };
    edit_section(&s, "dnsbl", value).await?;
    tracing::info!(user = %auth.0.username, lists = lists.len(), "DNSBL lists changed");
    Ok(Json(dnsbl_view(&s)?))
}

fn file_name(name: &str) -> ApiResult<()> {
    if valid_file_name(name) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "{name:?} is not an allowed file name (letters, digits, '.', '_', '-')"
        )))
    }
}

/// A DNSBL file's text.
#[utoipa::path(get, path = "/dnsbl/files/{file}", tag = "zones", params(("file" = String, Path)),
    responses((status = 200, content_type = "text/plain", body = String),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_dnsbl_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(file): Path<String>,
) -> ApiResult<impl IntoResponse> {
    auth.require(Section::Zones, Access::View)?;
    file_name(&file)?;
    let path = s.server()?.data_dir.join("dnsbl").join(&file);
    match std::fs::read(&path) {
        Ok(bytes) => Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Err(ApiError::not_found(format!("no DNSBL file {file:?}")))
        }
        Err(e) => Err(ApiError::internal(format!("{file}: {e}"))),
    }
}

/// Stores a DNSBL file (the body is its text; up to 32 MiB) and reloads the lists.
#[utoipa::path(put, path = "/dnsbl/files/{file}", tag = "zones",
    params(("file" = String, Path, description = "Letters, digits, '.', '_', '-'")),
    request_body(content = String, content_type = "text/plain"),
    responses((status = 200, body = DataFile), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_dnsbl_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(file): Path<String>,
    body: axum::body::Bytes,
) -> ApiResult<Json<DataFile>> {
    auth.require(Section::Zones, Access::Modify)?;
    file_name(&file)?;
    let server = s.server()?;
    let dir = server.data_dir.join("dnsbl");
    write_file(&dir, &file, &body)?;
    server
        .record_types
        .restart_section(SettingsSection::Dnsbl)
        .await;
    tracing::info!(user = %auth.0.username, file, bytes = body.len(), "DNSBL file stored");
    let name = file.clone();
    Ok(Json(list_files(&dir, |n| n == name).pop().ok_or_else(
        || ApiError::internal("the file was not stored"),
    )?))
}

/// Deletes a DNSBL file (lists naming it then have no entries).
#[utoipa::path(delete, path = "/dnsbl/files/{file}", tag = "zones", params(("file" = String, Path)),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_dnsbl_file(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(file): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Zones, Access::Delete)?;
    file_name(&file)?;
    let server = s.server()?;
    let path = server.data_dir.join("dnsbl").join(&file);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::not_found(format!("no DNSBL file {file:?}")));
        }
        Err(e) => return Err(ApiError::internal(format!("{file}: {e}"))),
    }
    server
        .record_types
        .restart_section(SettingsSection::Dnsbl)
        .await;
    tracing::info!(user = %auth.0.username, file, "DNSBL file deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::write_file;

    #[test]
    fn concurrent_writes_of_one_name_do_not_mix() {
        let dir = tempfile::tempdir().unwrap();
        let payloads: Vec<Vec<u8>> = (0..8u8).map(|i| vec![i; 1 << 20]).collect();
        std::thread::scope(|scope| {
            for p in &payloads {
                let dir = dir.path();
                scope.spawn(move || {
                    for _ in 0..30 {
                        write_file(dir, "list.txt", p).unwrap();
                    }
                });
            }
        });
        let got = std::fs::read(dir.path().join("list.txt")).unwrap();
        assert!(payloads.contains(&got));
        let names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "no temporary file stays: {names:?}");
    }
}
