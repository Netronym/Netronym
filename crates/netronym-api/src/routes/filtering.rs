//! Filtering: options and protection, global settings, custom rules, rewrites, filter lists,
//! groups, clients, blocked services and the "check host" tester (AdGuard Home's
//! `openapi/openapi.yaml` filtering, clients, rewrite, blocked services and safe search
//! endpoints, shaped as resources).
//!
//! Derived from AdGuard Home `openapi/openapi.yaml` (the filtering, clients, rewrite, blocked
//! services and safe search endpoints) (GPL-3.0), shaped as resources.
//!
//! Every change is applied at once and written back into `netronym.toml`
//! ([`netronym_server::reload::Reloader::edit_filtering`]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, Path, Query, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use netronym_filter::check::{HOSTS_LIST, REWRITES_LIST, SERVICES_LIST};
use netronym_filter::filtering::{CLIENT_RULES, GROUP_RULES, MAX_LIST_ID};
use netronym_filter::rewrites::Rewrite;
use netronym_filter::{
    ClientConfig, ClientInfo, GroupConfig, ListKind, ListMode, PauseTarget, PausedBy, Pauses,
    Policy, Reason, Rule,
};
use netronym_proto::Rtype;
use netronym_server::filterlists::{FilterListConfig, FilteringSection, RefreshOutcome};
use netronym_server::reload::{EditError, REDACTED};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::etag::{self, IfMatch};
use crate::{ApiState, Body, Server, jsonpatch};

use super::visuals::client_name_of;

mod catalog;
mod custom;
mod health;
mod preview;

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(status, update_options))
        .routes(routes!(pause))
        .routes(routes!(get_global, put_global, patch_global))
        .routes(routes!(get_rules, put_rules))
        .routes(routes!(quick_rule))
        .routes(routes!(
            list_rewrites,
            put_rewrites,
            add_rewrite,
            delete_rewrite
        ))
        .routes(routes!(list_lists, add_list))
        .routes(routes!(trial_stats))
        .routes(routes!(health::lists_health))
        .routes(routes!(health::top_rules))
        .routes(routes!(get_list, put_list, delete_list))
        .routes(routes!(refresh_lists))
        .routes(routes!(merge_duplicate_lists))
        .routes(routes!(suspects, clear_suspects))
        .routes(routes!(list_groups, add_group))
        .routes(routes!(get_group, put_group, patch_group, delete_group))
        .routes(routes!(pause_group))
        .routes(routes!(list_clients, add_client))
        .routes(routes!(get_client, put_client, patch_client, delete_client))
        .routes(routes!(pause_client))
        .routes(routes!(runtime_clients))
        .routes(routes!(identify_devices))
        .routes(routes!(assign_runtime_client))
        .routes(routes!(services))
        .routes(routes!(custom::list))
        .routes(routes!(custom::put, custom::delete))
        .routes(routes!(catalog::status))
        .routes(routes!(catalog::refresh))
        .routes(routes!(catalog::lists))
        .routes(routes!(check))
        .routes(routes!(effective_settings))
        .routes(routes!(preview::preview))
}

impl From<EditError> for ApiError {
    fn from(e: EditError) -> Self {
        match e {
            EditError::Invalid(m) => ApiError::bad_request(m),
            EditError::NotFound(m) => ApiError::not_found(m),
            EditError::Conflict(m) => ApiError::conflict(m),
            EditError::Io(m) => ApiError::internal(m),
            EditError::PreconditionFailed(m) => {
                ApiError::new(StatusCode::PRECONDITION_FAILED, "precondition_failed", m)
            }
        }
    }
}

/// Applies a change to `[filtering]` off the async workers (building the rules can take a
/// moment with large lists).
async fn edit<T: Send + 'static>(
    server: &Server,
    change: impl FnOnce(&mut FilteringSection) -> Result<T, EditError> + Send + 'static,
) -> ApiResult<(FilteringSection, T)> {
    let reloader = server.reloader.clone();
    netronym_server::audit::spawn_blocking(move || reloader.edit_filtering(change))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::from)
}

/// Like [`edit`]; `committed` runs once the change is in effect, before other configuration
/// edits can start.
async fn edit_then<T: Send + 'static>(
    server: &Server,
    change: impl FnOnce(&mut FilteringSection) -> Result<T, EditError> + Send + 'static,
    committed: impl FnOnce(&T) + Send + 'static,
) -> ApiResult<(FilteringSection, T)> {
    let reloader = server.reloader.clone();
    netronym_server::audit::spawn_blocking(move || reloader.edit_filtering_then(change, committed))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::from)
}

/// Local files the API may point filter lists and hosts files at: under the configuration
/// file's directory or the data directory, and `/etc/hosts` for hosts files (AdGuard Home's
/// `safe_fs_patterns`). Anything else must be written into the configuration file by hand,
/// so a filtering editor cannot make the server read arbitrary files.
fn check_local_file(server: &Server, url: &str, hosts: bool) -> ApiResult<()> {
    if url.starts_with("http://") || url.starts_with("https://") {
        return Ok(());
    }
    let raw = std::path::Path::new(url.strip_prefix("file://").unwrap_or(url));
    let config_dir = server
        .reloader
        .path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default();
    let path = if raw.is_relative() {
        config_dir.join(raw)
    } else {
        raw.to_path_buf()
    };
    if raw
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ApiError::bad_request(format!(
            "{url:?}: paths with .. are not accepted"
        )));
    }
    // Symbolic links count where they lead.
    let resolved = path.canonicalize().unwrap_or_else(|_| path.clone());
    let roots = [config_dir, server.data_dir.clone()];
    let under = |p: &std::path::Path| {
        roots.iter().any(|r| {
            let r = r.canonicalize().unwrap_or_else(|_| r.clone());
            p.starts_with(&r)
        })
    };
    if under(&resolved) || (hosts && resolved == std::path::Path::new("/etc/hosts")) {
        Ok(())
    } else {
        Err(ApiError::bad_request(format!(
            "{url:?}: local files must be in the configuration or data directory{}; set other paths in the configuration file",
            if hosts { " (or be /etc/hosts)" } else { "" }
        )))
    }
}

/// The section as written in the file.
async fn written(server: &Server) -> ApiResult<FilteringSection> {
    Ok(edit(server, |_| Ok(())).await?.0)
}

// ---------------------------------------------------------------------------------------------
// Options and protection

#[derive(Serialize, ToSchema)]
pub struct FilteringStatus {
    /// The protection switch as configured.
    protection: bool,
    /// Protection is paused until then.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    paused_until: Option<Timestamp>,
    /// Whether blocking applies right now (on and not paused).
    active: bool,
    /// How often lists are refreshed; 0: only on request.
    update_interval_hours: u32,
    max_list_size_mb: u64,
    /// A downloaded list unchanged for this many days raises a message; 0: never.
    stale_after_days: u32,
    /// Hosts files answered by the filter; absent: the system's.
    #[serde(skip_serializing_if = "Option::is_none")]
    hosts_files: Option<Vec<String>>,
    /// Rules loaded from block lists and custom rules.
    block_rules: usize,
    /// Rules loaded from allowlists.
    allow_rules: usize,
    /// Firefox's DoH canary is answered NXDOMAIN.
    block_firefox_doh: bool,
    /// iCloud Private Relay's names are answered NXDOMAIN.
    block_icloud_private_relay: bool,
    /// Lists without `mirrors` fall back to the other address of their catalog entry.
    catalog_mirrors: bool,
    /// Changes whenever the filtering configuration or a pause changes on this node; compare for equality (it starts at a new value after a restart).
    revision: u64,
}

fn status_of(server: &Server, section: &FilteringSection) -> FilteringStatus {
    let f = server.filters.current();
    FilteringStatus {
        protection: section.config.protection,
        paused_until: f.paused_until().filter(|t| *t > Timestamp::now()),
        active: f.protection_at(Timestamp::now()),
        update_interval_hours: section.update_interval_hours,
        max_list_size_mb: section.max_list_size_mb,
        stale_after_days: section.stale_after_days,
        hosts_files: section
            .hosts_files
            .as_ref()
            .map(|v| v.iter().map(|p| p.to_string_lossy().into_owned()).collect()),
        block_rules: f.filter().block.rule_count(),
        allow_rules: f.filter().allow.rule_count(),
        block_firefox_doh: section.block_firefox_doh,
        block_icloud_private_relay: section.block_icloud_private_relay,
        catalog_mirrors: section.catalog_mirrors,
        revision: server.filters.revision(),
    }
}

/// Protection state and list options.
#[utoipa::path(get, path = "/filtering", tag = "filtering", operation_id = "get_filtering",
    params(super::system::NodeQuery),
    responses((status = 200, body = FilteringStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<super::system::NodeQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    use crate::clusterview::{self, Target};
    auth.require(Section::Filtering, Access::View)?;
    if let Target::Node(cs, node) = clusterview::single(&s, q.node.as_deref())? {
        let path = clusterview::forward_path("filtering", raw.as_deref());
        return clusterview::relay(&cs, &node, &path, &auth.0.username).await;
    }
    let server = s.server()?;
    let section = written(server).await?;
    Ok(Json(status_of(server, &section)).into_response())
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FilteringOptions {
    /// The global protection switch.
    #[serde(default)]
    protection: Option<bool>,
    #[serde(default)]
    update_interval_hours: Option<u32>,
    #[serde(default)]
    max_list_size_mb: Option<u64>,
    /// Days of unchanged content after which a downloaded list raises a message (at most 3650);
    /// 0: never.
    #[serde(default)]
    stale_after_days: Option<u32>,
    /// Replaces the hosts files; `[]`: none.
    #[serde(default)]
    hosts_files: Option<Vec<String>>,
    #[serde(default)]
    block_firefox_doh: Option<bool>,
    #[serde(default)]
    block_icloud_private_relay: Option<bool>,
    /// Lists without `mirrors` fall back to the other address of their catalog entry.
    #[serde(default)]
    catalog_mirrors: Option<bool>,
}

/// Changes the given options; others stay.
#[utoipa::path(patch, path = "/filtering", tag = "filtering", operation_id = "update_filtering", request_body = FilteringOptions,
    responses((status = 200, body = FilteringStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_options(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<FilteringOptions>,
) -> ApiResult<Json<FilteringStatus>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    for h in req.hosts_files.iter().flatten() {
        check_local_file(server, h, true)?;
    }
    let (section, ()) = edit(server, move |f| apply_options(f, req)).await?;
    Ok(Json(status_of(server, &section)))
}

fn apply_options(f: &mut FilteringSection, req: FilteringOptions) -> Result<(), EditError> {
    if let Some(p) = req.protection {
        f.config.protection = p;
    }
    if let Some(h) = req.update_interval_hours {
        f.update_interval_hours = h;
    }
    if let Some(m) = req.max_list_size_mb {
        if m == 0 {
            return Err(EditError::Invalid(
                "max_list_size_mb must be at least 1".into(),
            ));
        }
        f.max_list_size_mb = m;
    }
    if let Some(d) = req.stale_after_days {
        f.stale_after_days = check_stale_days(d)?;
    }
    if let Some(h) = req.hosts_files {
        f.hosts_files = Some(h.into_iter().map(Into::into).collect());
    }
    if let Some(b) = req.block_firefox_doh {
        f.block_firefox_doh = b;
    }
    if let Some(b) = req.block_icloud_private_relay {
        f.block_icloud_private_relay = b;
    }
    if let Some(b) = req.catalog_mirrors {
        f.catalog_mirrors = b;
    }
    Ok(())
}

const MAX_STALE_DAYS: u32 = 3650;

fn check_stale_days(d: u32) -> Result<u32, EditError> {
    if d > MAX_STALE_DAYS {
        return Err(EditError::Invalid(format!(
            "stale_after_days must be at most {MAX_STALE_DAYS}"
        )));
    }
    Ok(d)
}

#[derive(Deserialize, ToSchema)]
pub struct PauseRequest {
    /// Minutes to pause blocking for; absent or 0 resumes it.
    #[serde(default)]
    minutes: Option<u32>,
}

/// When a pause of `minutes` ends (at most a year); `None` for absent or 0: resume.
fn pause_end(minutes: Option<u32>) -> ApiResult<Option<Timestamp>> {
    match minutes.filter(|m| *m > 0) {
        Some(m) => Ok(Some(
            Timestamp::now()
                .checked_add(jiff::SignedDuration::from_mins(i64::from(m.min(525_600))))
                .map_err(|e| ApiError::bad_request(e.to_string()))?,
        )),
        None => Ok(None),
    }
}

/// Pauses protection for everyone for a while, or resumes it. Saved: survives a restart; in a
/// cluster it applies on every node.
#[utoipa::path(post, path = "/filtering/pause", tag = "filtering", operation_id = "pause_protection", request_body = PauseRequest,
    responses((status = 200, body = FilteringStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn pause(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<PauseRequest>,
) -> ApiResult<Json<FilteringStatus>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let until = pause_end(req.minutes)?;
    server
        .filters
        .set_pause(PauseTarget::Global, until)
        .map_err(ApiError::internal)?;
    tracing::info!(user = %auth.0.username, ?until, "protection pause changed");
    let section = written(server).await?;
    Ok(Json(status_of(server, &section)))
}

// ---------------------------------------------------------------------------------------------
// Global settings, custom rules, rewrites

/// The global settings (inherited by groups and clients).
#[utoipa::path(get, path = "/filtering/global", tag = "filtering",
    responses((status = 200, body = Policy, headers(("ETag" = String))), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_global(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::View)?;
    let global = written(s.server()?).await?.config.global;
    Ok(etag::tagged(StatusCode::OK, &etag::of(&global), global))
}

/// Refuses the change when `If-Match` doesn't match the object as stored.
fn precondition<T: Serialize>(
    if_match: &Option<IfMatch>,
    what: &str,
    stored: &T,
) -> Result<(), EditError> {
    match if_match {
        Some(m) if !m.matches(&etag::of(stored)) => Err(EditError::PreconditionFailed(format!(
            "{what} changed since it was read; nothing changed"
        ))),
        _ => Ok(()),
    }
}

/// A merge patch body: a JSON object, without the read-only `paused_until`.
fn parse_patch(body: &Bytes) -> ApiResult<serde_json::Value> {
    clean_patch(
        serde_json::from_slice(body)
            .map_err(|e| ApiError::bad_request(format!("invalid JSON: {e}")))?,
    )
}

/// [`parse_patch`] for a patch already parsed.
fn clean_patch(mut patch: serde_json::Value) -> ApiResult<serde_json::Value> {
    let Some(map) = patch.as_object_mut() else {
        return Err(ApiError::bad_request("a merge patch is a JSON object"));
    };
    map.remove("paused_until");
    map.remove("id");
    Ok(patch)
}

/// Applies a merge patch to `current`, returning the changed object.
fn patched<T: Serialize + serde::de::DeserializeOwned>(
    current: &T,
    patch: &serde_json::Value,
) -> Result<T, EditError> {
    let mut v = serde_json::to_value(current).map_err(|e| EditError::Io(e.to_string()))?;
    jsonpatch::merge(&mut v, patch);
    serde_json::from_value(v).map_err(|e| EditError::Invalid(e.to_string()))
}

/// Replaces the global settings.
#[utoipa::path(put, path = "/filtering/global", tag = "filtering", request_body = Policy,
    params(("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the settings changed since. Absent: no check.")),
    responses((status = 200, body = Policy, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_global(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    headers: HeaderMap,
    Body(policy): Body<Policy>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&policy.rules)?;
    let if_match = etag::if_match(&headers);
    let (section, ()) = edit(s.server()?, move |f| {
        precondition(&if_match, "the global settings", &f.config.global)?;
        apply_put_global(f, policy);
        Ok(())
    })
    .await?;
    let global = section.config.global;
    Ok(etag::tagged(StatusCode::OK, &etag::of(&global), global))
}

fn apply_put_global(f: &mut FilteringSection, policy: Policy) {
    f.config.global = policy;
}

/// Changes some of the global settings with a JSON merge patch (RFC 7386): objects merge, `null`
/// removes a setting (inherit the default), other values replace. With `If-Match`, refused with
/// 412 when the settings changed since they were read.
#[utoipa::path(patch, path = "/filtering/global", tag = "filtering", operation_id = "patch_global",
    params(("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the settings changed since. Absent: no check.")),
    request_body(content = Object, content_type = "application/merge-patch+json",
        description = "For example {\"blocked_services\": {\"ids\": [\"tiktok\"]}, \"safe_search\": null}"),
    responses((status = 200, body = Policy, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn patch_global(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let patch = parse_patch(&body)?;
    let if_match = etag::if_match(&headers);
    let (section, ()) = edit(s.server()?, move |f| {
        precondition(&if_match, "the global settings", &f.config.global)?;
        apply_patch_global(f, &patch)
    })
    .await?;
    let global = section.config.global;
    Ok(etag::tagged(StatusCode::OK, &etag::of(&global), global))
}

fn apply_patch_global(
    f: &mut FilteringSection,
    patch: &serde_json::Value,
) -> Result<(), EditError> {
    let new: Policy = patched(&f.config.global, patch)?;
    if let Some(m) = rules_error(&new.rules) {
        return Err(EditError::Invalid(m));
    }
    f.config.global = new;
    Ok(())
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct Rules {
    /// One rule per entry, in AdGuard syntax (`||ads.example^`, `@@||ok.example^`, hosts
    /// lines, `/regex/`, `$dnsrewrite` ...). Comments (`!`, `#`) are kept.
    rules: Vec<String>,
}

/// What is wrong with the rules that do not parse, naming each.
fn rules_error(rules: &[String]) -> Option<String> {
    let bad: Vec<String> = rules
        .iter()
        .enumerate()
        .filter_map(|(i, r)| {
            Rule::parse(r, 0)
                .err()
                .map(|e| format!("rule {} ({r:?}): {e}", i + 1))
        })
        .take(10)
        .collect();
    if bad.is_empty() {
        None
    } else {
        Some(bad.join("; "))
    }
}

/// Rejects rules that do not parse, naming each.
fn check_rules(rules: &[String]) -> ApiResult<()> {
    match rules_error(rules) {
        Some(m) => Err(ApiError::bad_request(m)),
        None => Ok(()),
    }
}

/// The global custom rules.
#[utoipa::path(get, path = "/filtering/rules", tag = "filtering",
    responses((status = 200, body = Rules), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_rules(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Rules>> {
    auth.require(Section::Filtering, Access::View)?;
    Ok(Json(Rules {
        rules: written(s.server()?).await?.config.global.rules,
    }))
}

/// Replaces the global custom rules.
#[utoipa::path(put, path = "/filtering/rules", tag = "filtering", request_body = Rules,
    responses((status = 200, body = Rules), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_rules(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<Rules>,
) -> ApiResult<Json<Rules>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let rules = clean_rules(req.rules);
    check_rules(&rules)?;
    let (section, ()) = edit(s.server()?, move |f| {
        apply_put_rules(f, rules);
        Ok(())
    })
    .await?;
    Ok(Json(Rules {
        rules: section.config.global.rules,
    }))
}

/// The rules trimmed, without the empty ones.
fn clean_rules(rules: Vec<String>) -> Vec<String> {
    rules
        .into_iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect()
}

fn apply_put_rules(f: &mut FilteringSection, rules: Vec<String>) {
    f.config.global.rules = rules;
}

#[derive(Deserialize, ToSchema)]
pub struct QuickRule {
    /// The name to block or unblock (with its subdomains).
    domain: String,
    /// `block` or `unblock`.
    action: String,
    /// A persistent client whose own rules change; else `group`, else the global rules.
    #[serde(default)]
    client: Option<String>,
    #[serde(default)]
    group: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct QuickRuleResult {
    /// The rule added, if any.
    added: Option<String>,
    /// The rule removed, if any.
    removed: Option<String>,
    /// The rules of the changed level, after the change.
    rules: Vec<String>,
}

/// Blocks or unblocks a name in one step (the query log's row actions): blocking removes an
/// exact `@@||name^` from the level's rules if there is one, else adds `||name^`; unblocking
/// removes an exact `||name^` if there is one, else adds `@@||name^`.
#[utoipa::path(post, path = "/filtering/rules/quick", tag = "filtering", request_body = QuickRule,
    responses((status = 200, body = QuickRuleResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn quick_rule(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<QuickRule>,
) -> ApiResult<Json<QuickRuleResult>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let (domain, block) = quick_rule_input(&req)?;
    let client = req.client.filter(|c| !c.is_empty());
    let group = req.group.filter(|g| !g.is_empty());
    let (_, result) = edit(s.server()?, move |f| {
        apply_quick_rule(f, &domain, block, client.as_deref(), group.as_deref())
    })
    .await?;
    Ok(Json(result))
}

/// The checked domain (lowercase, without a final dot) and whether the action blocks.
fn quick_rule_input(req: &QuickRule) -> ApiResult<(String, bool)> {
    let domain = req.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let valid = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err(ApiError::bad_request(format!(
            "not a domain name: {:?}",
            req.domain
        )));
    }
    let block = match req.action.as_str() {
        "block" => true,
        "unblock" => false,
        other => {
            return Err(ApiError::bad_request(format!(
                "action must be block or unblock, not {other:?}"
            )));
        }
    };
    Ok((domain, block))
}

fn apply_quick_rule(
    f: &mut FilteringSection,
    domain: &str,
    block: bool,
    client: Option<&str>,
    group: Option<&str>,
) -> Result<QuickRuleResult, EditError> {
    let block_rule = format!("||{domain}^");
    let allow_rule = format!("@@||{domain}^");
    let (wanted, opposite) = if block {
        (block_rule, allow_rule)
    } else {
        (allow_rule, block_rule)
    };
    let rules = if let Some(name) = client {
        &mut f
            .config
            .clients
            .iter_mut()
            .find(|c| c.name == name)
            .ok_or_else(|| EditError::NotFound(format!("no client {name:?}")))?
            .policy
            .rules
    } else if let Some(name) = group {
        &mut f
            .config
            .groups
            .iter_mut()
            .find(|g| g.name == name)
            .ok_or_else(|| EditError::NotFound(format!("no group {name:?}")))?
            .policy
            .rules
    } else {
        &mut f.config.global.rules
    };
    let mut out = QuickRuleResult {
        added: None,
        removed: None,
        rules: Vec::new(),
    };
    if let Some(i) = rules.iter().position(|r| r.trim() == opposite) {
        rules.remove(i);
        out.removed = Some(opposite);
    } else if !rules.iter().any(|r| r.trim() == wanted) {
        rules.push(wanted.clone());
        out.added = Some(wanted);
    }
    out.rules = rules.clone();
    Ok(out)
}

/// The global DNS rewrites.
#[utoipa::path(get, path = "/filtering/rewrites", tag = "filtering",
    responses((status = 200, body = Vec<Rewrite>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_rewrites(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<Rewrite>>> {
    auth.require(Section::Filtering, Access::View)?;
    Ok(Json(written(s.server()?).await?.config.global.rewrites))
}

/// Replaces the global DNS rewrites.
#[utoipa::path(put, path = "/filtering/rewrites", tag = "filtering", request_body = Vec<Rewrite>,
    responses((status = 200, body = Vec<Rewrite>), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_rewrites(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(list): Body<Vec<Rewrite>>,
) -> ApiResult<Json<Vec<Rewrite>>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let (section, ()) = edit(s.server()?, move |f| {
        apply_put_rewrites(f, list);
        Ok(())
    })
    .await?;
    Ok(Json(section.config.global.rewrites))
}

fn apply_put_rewrites(f: &mut FilteringSection, list: Vec<Rewrite>) {
    f.config.global.rewrites = list;
}

fn same_rewrite(a: &Rewrite, b: &Rewrite) -> bool {
    a.domain.eq_ignore_ascii_case(&b.domain) && a.answer.eq_ignore_ascii_case(&b.answer)
}

/// Adds a global DNS rewrite.
#[utoipa::path(post, path = "/filtering/rewrites", tag = "filtering", request_body = Rewrite,
    responses((status = 201, body = Rewrite), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "The same domain and answer exist")),
    security(("session" = []), ("token" = [])))]
async fn add_rewrite(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(rw): Body<Rewrite>,
) -> ApiResult<(StatusCode, Json<Rewrite>)> {
    auth.require(Section::Filtering, Access::Modify)?;
    let added = rw.clone();
    edit(s.server()?, move |f| apply_add_rewrite(f, rw)).await?;
    Ok((StatusCode::CREATED, Json(added)))
}

fn apply_add_rewrite(f: &mut FilteringSection, rw: Rewrite) -> Result<(), EditError> {
    if f.config
        .global
        .rewrites
        .iter()
        .any(|r| same_rewrite(r, &rw))
    {
        return Err(EditError::Conflict(format!(
            "a rewrite of {} to {} exists",
            rw.domain, rw.answer
        )));
    }
    f.config.global.rewrites.push(rw);
    Ok(())
}

#[derive(Deserialize, ToSchema)]
pub struct RewriteKey {
    domain: String,
    answer: String,
}

/// Removes a global DNS rewrite.
#[utoipa::path(delete, path = "/filtering/rewrites", tag = "filtering", request_body = RewriteKey,
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_rewrite(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(key): Body<RewriteKey>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    edit(s.server()?, move |f| apply_delete_rewrite(f, key)).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn apply_delete_rewrite(f: &mut FilteringSection, key: RewriteKey) -> Result<(), EditError> {
    let target = Rewrite {
        domain: key.domain,
        answer: key.answer,
        enabled: true,
    };
    let before = f.config.global.rewrites.len();
    f.config
        .global
        .rewrites
        .retain(|r| !same_rewrite(r, &target));
    if f.config.global.rewrites.len() == before {
        return Err(EditError::NotFound(format!(
            "no rewrite of {} to {}",
            target.domain, target.answer
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Filter lists

/// A filter list with what its last refresh found.
#[derive(Serialize, ToSchema)]
pub struct ListInfo {
    #[serde(flatten)]
    config: FilterListConfig,
    /// Rules in the cached copy.
    rule_lines: usize,
    /// The list's own title (`! Title:`).
    #[serde(skip_serializing_if = "Option::is_none")]
    title: Option<String>,
    /// Last refresh attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    checked: Option<Timestamp>,
    /// Last change of content.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    updated: Option<Timestamp>,
    /// Why the last refresh failed (the previous copy stays in use).
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The other addresses tried when `url` fails, in order: the list's `mirrors`, or else what
    /// the catalog knows (credentials and query shown as `********`).
    addresses: Vec<ListAddress>,
    /// The host of the mirror the stored copy comes from, while `url` does not give the list.
    #[serde(skip_serializing_if = "Option::is_none")]
    served_from: Option<String>,
    /// Since when the copy has come from a mirror.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    served_since: Option<Timestamp>,
    /// Why `url` did not give the list the last time a mirror answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    url_error: Option<String>,
}

/// An address a list can be fetched from after its `url`.
#[derive(Serialize, ToSchema)]
pub struct ListAddress {
    /// With credentials and query shown as `********`.
    url: String,
    /// `config`: a `mirrors` entry; `catalog`: the other address of the list's catalog entry.
    origin: String,
    /// The stored copy comes from this address.
    in_use: bool,
}

fn shown_url(url: &str) -> String {
    netronym_server::recordtypes::redact_url(url).unwrap_or_else(|| url.to_string())
}

fn ts(secs: u64) -> Option<Timestamp> {
    (secs > 0)
        .then(|| Timestamp::from_second(i64::try_from(secs).ok()?).ok())
        .flatten()
}

fn list_info(server: &Server, mut config: FilterListConfig) -> ListInfo {
    let store = server.filters.store();
    let meta = store.meta(config.id).unwrap_or_default();
    let addresses = store
        .addresses(&config)
        .into_iter()
        .map(|a| ListAddress {
            in_use: meta.served_from.as_deref() == Some(a.url.as_str()),
            url: shown_url(&a.url),
            origin: serde_json::to_value(a.origin)
                .ok()
                .and_then(|v| v.as_str().map(String::from))
                .unwrap_or_default(),
        })
        .collect();
    if let Some(shown) = netronym_server::recordtypes::redact_url(&config.url) {
        config.url = shown;
    }
    for m in config.mirrors.iter_mut().flatten() {
        *m = shown_url(m);
    }
    ListInfo {
        config,
        rule_lines: meta.rule_lines,
        title: meta.title,
        checked: ts(meta.checked),
        updated: ts(meta.updated),
        error: meta.error,
        addresses,
        served_from: meta
            .served_from
            .as_deref()
            .map(|a| netronym_server::filterlists::mirrors::host_of(a).to_owned()),
        served_since: meta
            .served_from
            .as_ref()
            .and_then(|_| ts(meta.fallback_since)),
        url_error: meta.url_error,
    }
}

/// The filter lists.
#[utoipa::path(get, path = "/filtering/lists", tag = "filtering",
    responses((status = 200, body = Vec<ListInfo>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_lists(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<ListInfo>>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let section = written(server).await?;
    Ok(Json(
        section
            .lists
            .into_iter()
            .map(|l| list_info(server, l))
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewList {
    /// Chosen by the server when absent.
    #[serde(default)]
    id: Option<u32>,
    #[serde(default)]
    name: Option<String>,
    /// `https://...` or a local file.
    url: String,
    #[serde(default = "block")]
    kind: ListKind,
    /// A trial list never blocks: it counts what it would have blocked (block lists only).
    #[serde(default)]
    mode: ListMode,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    comment: Option<String>,
    /// Overrides the default days of unchanged content before a downloaded list raises a
    /// message (at most 3650); 0: never.
    #[serde(default)]
    stale_after_days: Option<u32>,
    /// Other addresses, tried in order when `url` fails (at most 4, `http(s)`). Absent: the
    /// other address of the list's catalog entry, when it has one (`[filtering]
    /// catalog_mirrors`); `[]`: none.
    #[serde(default)]
    mirrors: Option<Vec<String>>,
}

fn trimmed(v: Vec<String>) -> Vec<String> {
    v.into_iter()
        .map(|m| m.trim().to_owned())
        .filter(|m| !m.is_empty())
        .collect()
}

fn block() -> ListKind {
    ListKind::Block
}

fn yes() -> bool {
    true
}

fn check_mode(kind: ListKind, mode: ListMode) -> Result<(), EditError> {
    if kind == ListKind::Allow && mode == ListMode::Trial {
        return Err(EditError::Invalid(
            "an allowlist cannot be a trial list".into(),
        ));
    }
    Ok(())
}

async fn refresh_one(server: &Server, id: u32) {
    let http = server
        .pipeline
        .recursor()
        .http_settings(server.filters.store().max_size());
    let report = server
        .filters
        .store()
        .refresh(&http, true, Some(&[id]))
        .await;
    if report
        .iter()
        .any(|(_, o)| matches!(o, RefreshOutcome::Updated { .. }))
    {
        server.filters.rebuild_async().await;
    }
}

/// Adds a filter list and downloads it.
#[utoipa::path(post, path = "/filtering/lists", tag = "filtering", request_body = NewList,
    responses((status = 201, body = ListInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<NewList>,
) -> ApiResult<(StatusCode, Json<ListInfo>)> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    check_local_file(server, &req.url, false)?;
    check_mode(req.kind, req.mode)?;
    let (_, config) = edit(server, move |f| apply_add_list(f, req)).await?;
    if config.enabled {
        refresh_one(server, config.id).await;
    }
    Ok((StatusCode::CREATED, Json(list_info(server, config))))
}

fn apply_add_list(f: &mut FilteringSection, req: NewList) -> Result<FilterListConfig, EditError> {
    if req.url.contains(REDACTED) {
        return Err(EditError::Invalid(format!(
            "the URL contains {REDACTED}: enter the real credentials and query"
        )));
    }
    if let Some(l) = f.lists.iter().find(|l| {
        l.mode == req.mode && netronym_server::filterlists::same_list_url(&l.url, &req.url)
    }) {
        return Err(EditError::Conflict(format!(
            "{} is already list {} ({}) in this mode",
            shown_url(&req.url),
            l.id,
            netronym_server::filterlists::list_label(l)
        )));
    }
    let id = match req.id {
        Some(id) if f.lists.iter().any(|l| l.id == id) => {
            return Err(EditError::Conflict(format!("list id {id} is in use")));
        }
        Some(id) => id,
        None => f.lists.iter().map(|l| l.id).max().unwrap_or(0) + 1,
    };
    if id == 0 || id >= MAX_LIST_ID {
        return Err(EditError::Invalid(format!("list id {id} is out of range")));
    }
    if req.mirrors.iter().flatten().any(|m| m.contains(REDACTED)) {
        return Err(EditError::Invalid(format!(
            "a mirror contains {REDACTED}: enter the real credentials and query"
        )));
    }
    let config = FilterListConfig {
        id,
        name: req.name.filter(|n| !n.trim().is_empty()),
        url: req.url,
        kind: req.kind,
        mode: req.mode,
        enabled: req.enabled,
        comment: req.comment.filter(|c| !c.trim().is_empty()),
        stale_after_days: req.stale_after_days.map(check_stale_days).transpose()?,
        mirrors: req.mirrors.map(trimmed),
    };
    netronym_server::filterlists::mirrors::check_mirrors(&config).map_err(EditError::Invalid)?;
    f.lists.push(config.clone());
    Ok(config)
}

async fn find_list(server: &Server, id: u32) -> ApiResult<FilterListConfig> {
    written(server)
        .await?
        .lists
        .into_iter()
        .find(|l| l.id == id)
        .ok_or_else(|| ApiError::not_found(format!("no filter list with id {id}")))
}

/// One filter list.
#[utoipa::path(get, path = "/filtering/lists/{id}", tag = "filtering",
    params(("id" = u32, Path)),
    responses((status = 200, body = ListInfo), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<u32>,
) -> ApiResult<Json<ListInfo>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    Ok(Json(list_info(server, find_list(server, id).await?)))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ListUpdate {
    #[serde(default)]
    name: Option<String>,
    url: String,
    #[serde(default = "block")]
    kind: ListKind,
    /// A trial list never blocks: it counts what it would have blocked (block lists only).
    #[serde(default)]
    mode: ListMode,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    comment: Option<String>,
    /// Overrides the default days of unchanged content before a downloaded list raises a
    /// message (at most 3650); 0: never.
    #[serde(default)]
    stale_after_days: Option<u32>,
    /// Other addresses, tried in order when `url` fails (at most 4, `http(s)`). Absent: the
    /// other address of the list's catalog entry, when it has one (`[filtering]
    /// catalog_mirrors`); `[]`: none.
    #[serde(default)]
    mirrors: Option<Vec<String>>,
}

/// Changes a filter list (a new URL downloads it again).
#[utoipa::path(put, path = "/filtering/lists/{id}", tag = "filtering",
    params(("id" = u32, Path)), request_body = ListUpdate,
    responses((status = 200, body = ListInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<u32>,
    Body(req): Body<ListUpdate>,
) -> ApiResult<Json<ListInfo>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    check_local_file(server, &req.url, false)?;
    check_mode(req.kind, req.mode)?;
    let (_, (config, refetch)) = edit(server, move |f| apply_put_list(f, id, req)).await?;
    if refetch {
        refresh_one(server, id).await;
    }
    Ok(Json(list_info(server, config)))
}

/// Changes list `id`; returns it as stored and whether it is to be downloaded again.
fn apply_put_list(
    f: &mut FilteringSection,
    id: u32,
    mut req: ListUpdate,
) -> Result<(FilterListConfig, bool), EditError> {
    let old = f
        .lists
        .iter()
        .find(|l| l.id == id)
        .ok_or_else(|| EditError::NotFound(format!("no filter list with id {id}")))?;
    let moved = || {
        EditError::Invalid(
            "enter the URL's credentials and query again (the URL now points elsewhere)".into(),
        )
    };
    // The API shows the URLs without their credentials and query; sending one back keeps them
    // (a mirror is matched by its position).
    if req.url.contains(REDACTED) {
        req.url =
            netronym_server::recordtypes::restore_url(&req.url, &old.url).map_err(|_| moved())?;
    }
    let mut mirrors = req.mirrors.take().map(trimmed);
    for (i, m) in mirrors.iter_mut().flatten().enumerate() {
        if m.contains(REDACTED) {
            let before = old.mirrors.as_ref().and_then(|o| o.get(i));
            *m = before
                .and_then(|b| netronym_server::recordtypes::restore_url(m, b).ok())
                .ok_or_else(moved)?;
        }
    }
    if f.lists.iter().any(|l| {
        l.id != id
            && l.mode == req.mode
            && netronym_server::filterlists::same_list_url(&l.url, &req.url)
    }) {
        return Err(EditError::Conflict(format!(
            "{} is already a list in this mode",
            shown_url(&req.url)
        )));
    }
    let stale_after_days = req.stale_after_days.map(check_stale_days).transpose()?;
    let l = f
        .lists
        .iter_mut()
        .find(|l| l.id == id)
        .ok_or_else(|| EditError::NotFound(format!("no filter list with id {id}")))?;
    let refetch = req.enabled && (l.url != req.url || !l.enabled);
    let mut changed = l.clone();
    changed.name = req.name.filter(|n| !n.trim().is_empty());
    changed.url = req.url;
    changed.kind = req.kind;
    changed.mode = req.mode;
    changed.enabled = req.enabled;
    changed.comment = req.comment.filter(|c| !c.trim().is_empty());
    changed.stale_after_days = stale_after_days;
    changed.mirrors = mirrors;
    netronym_server::filterlists::mirrors::check_mirrors(&changed).map_err(EditError::Invalid)?;
    *l = changed;
    Ok((l.clone(), refetch))
}

/// Removes a filter list, and its id from every group's and client's `lists`.
#[utoipa::path(delete, path = "/filtering/lists/{id}", tag = "filtering",
    params(("id" = u32, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<u32>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    edit(s.server()?, move |f| apply_delete_list(f, id)).await?;
    Ok(StatusCode::NO_CONTENT)
}

fn apply_delete_list(f: &mut FilteringSection, id: u32) -> Result<(), EditError> {
    let before = f.lists.len();
    f.lists.retain(|l| l.id != id);
    if f.lists.len() == before {
        return Err(EditError::NotFound(format!("no filter list with id {id}")));
    }
    let policies = std::iter::once(&mut f.config.global)
        .chain(f.config.groups.iter_mut().map(|g| &mut g.policy))
        .chain(f.config.clients.iter_mut().map(|c| &mut c.policy));
    for p in policies {
        if let Some(lists) = &mut p.lists {
            lists.retain(|l| *l != id);
        }
    }
    Ok(())
}

#[derive(Serialize, ToSchema)]
pub struct MergedLists {
    /// The list kept.
    kept: u32,
    /// The lists merged into it and deleted; groups and clients that used them use `kept`.
    removed: Vec<u32>,
}

/// Merges filter lists with the same URL, kind and mode into the one with the lowest id: groups
/// and clients that used the others use it, it stays on if any was on, and keeps the first name
/// and comment found. A trial list and an enforced list with the same URL are not duplicates. Returns what was merged (empty when there were no duplicates).
#[utoipa::path(post, path = "/filtering/lists/merge-duplicates", tag = "filtering",
    responses((status = 200, body = Vec<MergedLists>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn merge_duplicate_lists(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<MergedLists>>> {
    auth.require(Section::Filtering, Access::Delete)?;
    let (_, merged) = edit(s.server()?, move |f| {
        let mut merged = Vec::new();
        for ids in netronym_server::filterlists::duplicate_lists(&f.lists) {
            let (kept, removed) = (ids[0], ids[1..].to_vec());
            let gone: Vec<FilterListConfig> = f
                .lists
                .iter()
                .filter(|l| removed.contains(&l.id))
                .cloned()
                .collect();
            if let Some(k) = f.lists.iter_mut().find(|l| l.id == kept) {
                for g in &gone {
                    k.enabled |= g.enabled;
                    if k.name.is_none() {
                        k.name.clone_from(&g.name);
                    }
                    if k.comment.is_none() {
                        k.comment.clone_from(&g.comment);
                    }
                }
            }
            f.lists.retain(|l| !removed.contains(&l.id));
            let policies = std::iter::once(&mut f.config.global)
                .chain(f.config.groups.iter_mut().map(|g| &mut g.policy))
                .chain(f.config.clients.iter_mut().map(|c| &mut c.policy));
            for p in policies {
                if let Some(lists) = &mut p.lists {
                    let mut out: Vec<u32> = Vec::with_capacity(lists.len());
                    for id in lists
                        .iter()
                        .map(|&l| if removed.contains(&l) { kept } else { l })
                    {
                        if !out.contains(&id) {
                            out.push(id);
                        }
                    }
                    *lists = out;
                }
            }
            merged.push(MergedLists { kept, removed });
        }
        Ok(merged)
    })
    .await?;
    Ok(Json(merged))
}

#[derive(Serialize, ToSchema)]
pub struct NameCount {
    name: String,
    count: u64,
}

/// What a trial list would have blocked on this node since it was counting.
#[derive(Serialize, ToSchema)]
pub struct TrialListStats {
    list_id: u32,
    /// Counting since (the server's start, or when the list became a trial list or last
    /// changed).
    #[schema(value_type = String, format = DateTime)]
    since: Timestamp,
    /// Queries it would have blocked.
    queries: u64,
    /// Distinct devices (networks when client addresses are anonymized) behind them.
    devices: u64,
    /// More devices than are counted (4096).
    devices_capped: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    last_at: Option<Timestamp>,
    /// The most frequent names, most first (at most 20).
    top_names: Vec<NameCount>,
}

fn millis(ms: i64) -> Timestamp {
    Timestamp::from_millisecond(ms).unwrap_or(Timestamp::UNIX_EPOCH)
}

/// What the enabled trial lists would have blocked on this node (in memory, since the start;
/// the counters of a list start again when its URL, kind, mode or enabled flag changes).
#[utoipa::path(get, path = "/filtering/lists/trial", tag = "filtering",
    responses((status = 200, body = Vec<TrialListStats>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn trial_stats(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<TrialListStats>>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let ids: Vec<u32> = written(server)
        .await?
        .lists
        .iter()
        .filter(|l| l.enabled && l.kind == ListKind::Block && l.mode == ListMode::Trial)
        .map(|l| l.id)
        .collect();
    Ok(Json(
        server
            .filters
            .trial()
            .lists_view(&ids)
            .into_iter()
            .map(|v| TrialListStats {
                list_id: v.list_id,
                since: millis(v.since_ms),
                queries: v.queries,
                devices: v.devices,
                devices_capped: v.devices_capped,
                last_at: v.last_ms.map(millis),
                top_names: v
                    .top
                    .into_iter()
                    .map(|(name, count)| NameCount { name, count })
                    .collect(),
            })
            .collect(),
    ))
}

/// A name that looks over-blocked on this node.
#[derive(Serialize, ToSchema)]
pub struct OverblockSuspect {
    name: String,
    /// The filter lists that blocked it.
    lists: Vec<u32>,
    /// Distinct devices (at most 64 are counted).
    devices: u64,
    /// More than 64 devices were seen; `device_list` and `devices` stop at 64.
    devices_capped: bool,
    /// The devices counted, in address order.
    device_list: Vec<SuspectDevice>,
    /// Groups and configured clients it was blocked for (at most 8 each).
    groups: Vec<String>,
    clients: Vec<String>,
    /// Times a device asked 10 or more times within a minute.
    retry_bursts: u64,
    /// Times a device got it answered within 10 minutes of a block.
    allowed_after_block: u64,
    #[schema(value_type = String, format = DateTime)]
    last_seen: Timestamp,
}

/// A device a suspect was seen for.
#[derive(Serialize, ToSchema)]
pub struct SuspectDevice {
    /// The client address as the query log stores it: its network (/24, /48) when `[query_log]
    /// anonymize_client_ip` was on when the block was seen.
    address: String,
    /// The persistent client's name, else the name learned at run time (hosts file, DHCP, mDNS,
    /// reverse lookup). Never given for an anonymized address.
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SuspectsQuery {
    /// At most this many (default 50, up to 512).
    #[serde(default)]
    limit: Option<usize>,
}

/// Names of filter-list blocks that look like over-blocking: a device retried one 10 or more
/// times within a minute, or got it answered within 10 minutes of a block (someone paused or
/// allowed it). This node only, in memory since the start.
#[utoipa::path(get, path = "/filtering/suspects", tag = "filtering", params(SuspectsQuery),
    responses((status = 200, body = Vec<OverblockSuspect>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn suspects(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<SuspectsQuery>,
) -> ApiResult<Json<Vec<OverblockSuspect>>> {
    auth.require(Section::Filtering, Access::View)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 512);
    let mut names: HashMap<IpAddr, Option<String>> = HashMap::new();
    let server = s.server()?;
    // Turned on since a device was seen: its address is not shown.
    let anonymize = server
        .pipeline
        .stats()
        .is_some_and(|st| st.settings().query_log.anonymize_client_ip);
    Ok(Json(
        server
            .filters
            .trial()
            .suspects_view(limit)
            .into_iter()
            .map(|v| {
                let listed = v.device_list.len();
                let shown: Vec<_> = v
                    .device_list
                    .into_iter()
                    .filter(|d| d.anonymized || !anonymize)
                    .collect();
                // Addresses seen before anonymizing was turned on are neither listed nor counted.
                let (devices, devices_capped) = if shown.len() < listed {
                    (shown.len() as u64, false)
                } else {
                    (v.devices, v.devices_capped)
                };
                OverblockSuspect {
                    name: v.name,
                    lists: v.lists,
                    devices,
                    devices_capped,
                    device_list: shown
                        .into_iter()
                        .map(|d| SuspectDevice {
                            address: d.address.to_string(),
                            // A network stands for every device in it: naming one would be a guess.
                            name: if d.anonymized {
                                None
                            } else {
                                names
                                    .entry(d.address)
                                    .or_insert_with(|| client_name_of(&s, d.address))
                                    .clone()
                            },
                        })
                        .collect(),
                    groups: v.groups,
                    clients: v.clients,
                    retry_bursts: v.retry_bursts,
                    allowed_after_block: v.allowed_after_block,
                    last_seen: millis(v.last_ms),
                }
            })
            .collect(),
    ))
}

/// Forgets this node's over-blocking suspects. Not forwarded to the cluster primary.
#[utoipa::path(delete, path = "/filtering/suspects", tag = "filtering",
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn clear_suspects(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Modify)?;
    s.server()?.filters.trial().clear_suspects();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, ToSchema)]
pub struct RefreshRequest {
    /// Only this list; absent: every enabled list.
    #[serde(default)]
    id: Option<u32>,
    /// Download even if not due (default true).
    #[serde(default = "yes")]
    force: bool,
}

#[derive(Serialize, ToSchema)]
pub struct RefreshResult {
    id: u32,
    /// `skipped` (not due), `unchanged`, `updated` or `failed`.
    outcome: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_lines: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Downloads lists now.
#[utoipa::path(post, path = "/filtering/lists/refresh", tag = "filtering",
    request_body = RefreshRequest,
    responses((status = 200, body = Vec<RefreshResult>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn refresh_lists(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<RefreshRequest>,
) -> ApiResult<Json<Vec<RefreshResult>>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let store = server.filters.store();
    if let Some(id) = req.id
        && !store.lists().iter().any(|l| l.id == id)
    {
        return Err(ApiError::not_found(format!("no filter list with id {id}")));
    }
    let http = server.pipeline.recursor().http_settings(store.max_size());
    let only = req.id.map(|id| vec![id]);
    let report = store.refresh(&http, req.force, only.as_deref()).await;
    if report
        .iter()
        .any(|(_, o)| matches!(o, RefreshOutcome::Updated { .. }))
    {
        server.filters.rebuild_async().await;
    }
    Ok(Json(
        report
            .into_iter()
            .map(|(id, o)| match o {
                RefreshOutcome::Skipped => RefreshResult {
                    id,
                    outcome: "skipped",
                    rule_lines: None,
                    error: None,
                },
                RefreshOutcome::Unchanged => RefreshResult {
                    id,
                    outcome: "unchanged",
                    rule_lines: None,
                    error: None,
                },
                RefreshOutcome::Updated { rule_lines } => RefreshResult {
                    id,
                    outcome: "updated",
                    rule_lines: Some(rule_lines),
                    error: None,
                },
                RefreshOutcome::Failed(e) => RefreshResult {
                    id,
                    outcome: "failed",
                    rule_lines: None,
                    error: Some(e),
                },
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------------------------
// Groups and clients

fn check_name(kind: &str, name: &str) -> Result<String, EditError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 128 {
        return Err(EditError::Invalid(format!(
            "a {kind} name has 1 to 128 characters"
        )));
    }
    if netronym_filter::is_object_id(&name.to_ascii_lowercase()) {
        return Err(EditError::Invalid(format!(
            "a {kind} name cannot look like an id"
        )));
    }
    Ok(name.to_string())
}

/// The position of the group or client that `key` names: its id first, then its name.
fn position_of<T>(
    items: &[T],
    key: &str,
    id: impl Fn(&T) -> &str,
    name: impl Fn(&T) -> &str,
) -> Option<usize> {
    let by_id = netronym_filter::is_object_id(&key.to_ascii_lowercase())
        .then(|| items.iter().position(|i| id(i).eq_ignore_ascii_case(key)))
        .flatten();
    by_id.or_else(|| items.iter().position(|i| name(i).eq_ignore_ascii_case(key)))
}

fn group_pos(groups: &[GroupConfig], key: &str) -> Option<usize> {
    position_of(groups, key, |g| &g.id, |g| &g.name)
}

fn client_pos(clients: &[ClientConfig], key: &str) -> Option<usize> {
    position_of(clients, key, |c| &c.id, |c| &c.name)
}

/// Fills in the read-only `paused_until`.
fn show_group(pauses: &Pauses, mut g: GroupConfig, now: Timestamp) -> GroupConfig {
    g.paused_until = pauses.active(PauseTarget::Group(&g.name), now);
    g
}

/// Fills in the read-only `paused_until`.
fn show_client(pauses: &Pauses, mut c: ClientConfig, now: Timestamp) -> ClientConfig {
    c.paused_until = pauses.active(PauseTarget::Client(&c.name), now);
    c
}

/// The groups.
#[utoipa::path(get, path = "/filtering/groups", tag = "filtering",
    responses((status = 200, body = Vec<GroupConfig>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_groups(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<GroupConfig>>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let now = Timestamp::now();
    let groups = written(server).await?.config.groups;
    let pauses = server.filters.pauses();
    Ok(Json(
        groups
            .into_iter()
            .map(|g| show_group(&pauses, g, now))
            .collect(),
    ))
}

/// Adds a group.
#[utoipa::path(post, path = "/filtering/groups", tag = "filtering", request_body = GroupConfig,
    responses((status = 201, body = GroupConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(group): Body<GroupConfig>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&group.policy.rules)?;
    let server = s.server()?;
    let (_, g) = edit(server, move |f| apply_add_group(f, group)).await?;
    // A new group starts unpaused.
    server
        .filters
        .set_pause(PauseTarget::Group(&g.name), None)
        .map_err(ApiError::internal)?;
    Ok(etag::tagged(
        StatusCode::CREATED,
        &etag::of(&g),
        show_group(&server.filters.pauses(), g, Timestamp::now()),
    ))
}

fn apply_add_group(
    f: &mut FilteringSection,
    mut group: GroupConfig,
) -> Result<GroupConfig, EditError> {
    group.name = check_name("group", &group.name)?;
    if f.config
        .groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case(&group.name))
    {
        return Err(EditError::Conflict(format!(
            "group {:?} exists",
            group.name
        )));
    }
    group.id = netronym_server::filterlists::new_object_id();
    f.config.groups.push(group.clone());
    Ok(group)
}

/// One group.
#[utoipa::path(get, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id")),
    responses((status = 200, body = GroupConfig, headers(("ETag" = String))), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let g = find_group(server, &name).await?;
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&g),
        show_group(&server.filters.pauses(), g, Timestamp::now()),
    ))
}

async fn find_group(server: &Server, name: &str) -> ApiResult<GroupConfig> {
    let mut groups = written(server).await?.config.groups;
    group_pos(&groups, name)
        .map(|i| groups.swap_remove(i))
        .ok_or_else(|| ApiError::not_found(format!("no group {name:?}")))
}

fn group_index(f: &FilteringSection, name: &str) -> Result<usize, EditError> {
    group_pos(&f.config.groups, name)
        .ok_or_else(|| EditError::NotFound(format!("no group {name:?}")))
}

/// Replaces group `i`; clients assigned to it follow a new name. Returns the old name and the
/// group as stored.
fn replace_group(
    f: &mut FilteringSection,
    i: usize,
    mut group: GroupConfig,
) -> Result<(String, GroupConfig), EditError> {
    group.name = check_name("group", &group.name)?;
    if f.config
        .groups
        .iter()
        .enumerate()
        .any(|(j, g)| j != i && g.name.eq_ignore_ascii_case(&group.name))
    {
        return Err(EditError::Conflict(format!(
            "group {:?} exists",
            group.name
        )));
    }
    group.id = f.config.groups[i].id.clone();
    let old = std::mem::replace(&mut f.config.groups[i], group.clone()).name;
    for c in &mut f.config.clients {
        if c.group
            .as_deref()
            .is_some_and(|g| g.eq_ignore_ascii_case(&old))
        {
            c.group = Some(group.name.clone());
        }
    }
    Ok((old, group))
}

fn apply_put_group(
    f: &mut FilteringSection,
    name: &str,
    group: GroupConfig,
) -> Result<(String, GroupConfig), EditError> {
    let i = group_index(f, name)?;
    replace_group(f, i, group)
}

fn apply_patch_group(
    f: &mut FilteringSection,
    name: &str,
    patch: &serde_json::Value,
) -> Result<(String, GroupConfig), EditError> {
    let i = group_index(f, name)?;
    let new: GroupConfig = patched(&f.config.groups[i], patch)?;
    if let Some(m) = rules_error(&new.policy.rules) {
        return Err(EditError::Invalid(m));
    }
    replace_group(f, i, new)
}

/// Removes a group, refused while clients are assigned to it; returns its name.
fn apply_delete_group(f: &mut FilteringSection, name: &str) -> Result<String, EditError> {
    let members: Vec<&str> = f
        .config
        .clients
        .iter()
        .filter(|c| {
            c.group
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(name))
        })
        .map(|c| c.name.as_str())
        .collect();
    if !members.is_empty() {
        return Err(EditError::Conflict(format!(
            "clients are assigned to group {name:?}: {}",
            members.join(", ")
        )));
    }
    let i = group_index(f, name)?;
    Ok(f.config.groups.remove(i).name)
}

#[derive(Clone, Copy)]
enum PauseKind {
    Group,
    Client,
}

impl PauseKind {
    fn target(self, name: &str) -> PauseTarget<'_> {
        match self {
            PauseKind::Group => PauseTarget::Group(name),
            PauseKind::Client => PauseTarget::Client(name),
        }
    }
}

/// For [`edit_then`]: moves the pause of a renamed group or client along. A failure to save the
/// pauses is logged: the change itself is done.
fn pause_follows<T: Named + 'static>(
    server: &Server,
    kind: PauseKind,
) -> impl FnOnce(&(String, T)) + Send + 'static {
    let filters = server.filters.clone();
    move |(old, stored)| {
        if old != stored.name()
            && let Err(e) = filters.rename_pause(kind.target(old), stored.name())
        {
            tracing::error!(from = %old, to = %stored.name(), error = %e, "cannot save the moved pause");
        }
    }
}

/// For [`edit_then`]: ends the pause of a removed group or client; a failure to save is logged.
fn pause_ends_with(server: &Server, kind: PauseKind) -> impl FnOnce(&String) + Send + 'static {
    let filters = server.filters.clone();
    move |name| {
        if let Err(e) = filters.set_pause(kind.target(name), None) {
            tracing::error!(%name, error = %e, "cannot save the ended pause");
        }
    }
}

trait Named {
    fn name(&self) -> &str;
}

impl Named for GroupConfig {
    fn name(&self) -> &str {
        &self.name
    }
}

impl Named for ClientConfig {
    fn name(&self) -> &str {
        &self.name
    }
}

/// The answer to a change of a group: its tag and `paused_until`.
fn group_answer(server: &Server, (_, stored): (String, GroupConfig)) -> ApiResult<Response> {
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&stored),
        show_group(&server.filters.pauses(), stored, Timestamp::now()),
    ))
}

/// Replaces a group. A new name is followed by the clients assigned to it and by its pause.
#[utoipa::path(put, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id"), ("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the group changed since. Absent: no check.")),
    request_body = GroupConfig,
    responses((status = 200, body = GroupConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    Body(group): Body<GroupConfig>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&group.policy.rules)?;
    let if_match = etag::if_match(&headers);
    let server = s.server()?;
    let (_, done) = edit_then(
        server,
        move |f| {
            let i = group_index(f, &name)?;
            precondition(&if_match, &format!("group {name:?}"), &f.config.groups[i])?;
            apply_put_group(f, &name, group)
        },
        pause_follows(server, PauseKind::Group),
    )
    .await?;
    group_answer(server, done)
}

/// Changes some fields of a group with a JSON merge patch (RFC 7386): objects merge, `null`
/// removes a field (inherit), other values replace. `paused_until` is ignored. With `If-Match`,
/// refused with 412 when the group changed since it was read.
#[utoipa::path(patch, path = "/filtering/groups/{name}", tag = "filtering", operation_id = "patch_group",
    params(("name" = String, Path, description = "The name or the id"), ("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the group changed since. Absent: no check.")),
    request_body(content = Object, content_type = "application/merge-patch+json",
        description = "For example {\"filtering\": false, \"safe_search\": null}"),
    responses((status = 200, body = GroupConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn patch_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let patch = parse_patch(&body)?;
    let if_match = etag::if_match(&headers);
    let server = s.server()?;
    let (_, done) = edit_then(
        server,
        move |f| {
            let i = group_index(f, &name)?;
            precondition(&if_match, &format!("group {name:?}"), &f.config.groups[i])?;
            apply_patch_group(f, &name, &patch)
        },
        pause_follows(server, PauseKind::Group),
    )
    .await?;
    group_answer(server, done)
}

/// Pauses protection for a group (its members, and the unconfigured devices and clients without
/// a group on its networks): rules, blocked services and safe search stop; rewrites and hosts
/// files keep answering. `minutes` 0 resumes. Saved and cluster-wide, like the global pause.
#[utoipa::path(post, path = "/filtering/groups/{name}/pause", tag = "filtering", operation_id = "pause_group",
    params(("name" = String, Path, description = "The name or the id")), request_body = PauseRequest,
    responses((status = 200, body = GroupConfig, headers(("ETag" = String))), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn pause_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(req): Body<PauseRequest>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let until = pause_end(req.minutes)?;
    let filters = server.filters.clone();
    // Inside the edit, so a rename or removal cannot slip in between lookup and change.
    let (_, g) = edit(server, move |f| {
        let g = f.config.groups[group_index(f, &name)?].clone();
        filters
            .set_pause(PauseTarget::Group(&g.name), until)
            .map_err(EditError::Io)?;
        Ok(g)
    })
    .await?;
    tracing::info!(user = %auth.0.username, group = %g.name, ?until, "group pause changed");
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&g),
        show_group(&server.filters.pauses(), g, Timestamp::now()),
    ))
}

/// Removes a group; refused while clients are assigned to it. Its pause ends.
#[utoipa::path(delete, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Clients are assigned to the group")),
    security(("session" = []), ("token" = [])))]
async fn delete_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    let server = s.server()?;
    edit_then(
        server,
        move |f| apply_delete_group(f, &name),
        pause_ends_with(server, PauseKind::Group),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The persistent clients.
#[utoipa::path(get, path = "/filtering/clients", tag = "filtering",
    responses((status = 200, body = Vec<ClientConfig>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_clients(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<ClientConfig>>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let now = Timestamp::now();
    let clients = written(server).await?.config.clients;
    let pauses = server.filters.pauses();
    Ok(Json(
        clients
            .into_iter()
            .map(|c| show_client(&pauses, c, now))
            .collect(),
    ))
}

/// An address the server has learned about at run time (AdGuard Home's runtime clients).
#[derive(Serialize, ToSchema)]
pub struct RuntimeClientInfo {
    ip: String,
    /// `aa:bb:cc:dd:ee:ff`, from the neighbour table or a DHCP lease.
    mac: Option<String>,
    /// The organisation the MAC address was assigned to (IEEE registry), or `private address`
    /// for a randomised one.
    vendor: Option<String>,
    /// The name from the most trusted source.
    name: Option<String>,
    source: Option<netronym_filter::RuntimeSource>,
    /// With source `router`: the `[[runtime_clients.source]]` that named it, and its type.
    source_name: Option<String>,
    source_type: Option<netronym_server::clients::sources::SourceType>,
    /// The persistent client its requests match, if any.
    client: Option<String>,
    /// The group its requests use, if any.
    group: Option<String>,
    /// The id of `client`.
    client_id: Option<String>,
    /// The id of `group`.
    group_id: Option<String>,
    /// When it last queried (Unix milliseconds): since the start, else from the query log of
    /// the last 7 days.
    last_seen_ms: Option<u64>,
    /// When it first queried, in the same period.
    first_seen_ms: Option<u64>,
    /// Its queries in the same period.
    queries: u64,
    /// What it seems to be (device type recognition, `[runtime_clients] identify`), or the
    /// `kind` of the client it matches; none when there is no guess. Only a guess from local
    /// data: it never changes anything.
    device: Option<netronym_server::identify::DeviceGuess>,
}

/// The addresses the server has learned about: every address that queried it (since the
/// start, and from the query log of the last 7 days), and those its neighbour table, DHCP
/// leases, hosts files, device name sources, mDNS and reverse lookups know, with the client and
/// group their requests get.
#[utoipa::path(get, path = "/filtering/runtime-clients", tag = "filtering",
    responses((status = 200, body = Vec<RuntimeClientInfo>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn runtime_clients(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<RuntimeClientInfo>>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let f = server.filters.current();
    let list = runtime_list(server, &f).await;
    let config = written(server).await?.config;
    let guesses = server.pipeline.identifier().snapshot();
    let out = list
        .into_iter()
        .map(|c| runtime_info(c, &f, &config, &guesses))
        .collect();
    Ok(Json(out))
}

/// The addresses this node knows: those in its runtime table and, after a restart, those the
/// query log of the last 7 days still has.
async fn runtime_list(
    server: &Server,
    f: &netronym_filter::Filtering,
) -> Vec<netronym_server::clients::RuntimeClient> {
    let mut list = server.pipeline.clients().list(Some(f));
    if let Some(st) = server.pipeline.stats().cloned().filter(|st| st.wanted()) {
        let since = netronym_stats::now_ms() - 7 * 86_400_000;
        let limit = u32::try_from(netronym_server::clients::MAX_SEEN).unwrap_or(u32::MAX);
        if let Ok(Ok(rows)) =
            netronym_server::audit::spawn_blocking(move || st.client_activity(since, limit)).await
        {
            let known: std::collections::HashSet<std::net::IpAddr> =
                list.iter().map(|c| c.ip).collect();
            for row in rows {
                let Ok(ip) = row.client.parse::<std::net::IpAddr>() else {
                    continue;
                };
                if let Some(c) = list.iter_mut().find(|c| c.ip == ip) {
                    if c.last_seen_ms.is_none() {
                        c.last_seen_ms = u64::try_from(row.last_ms).ok();
                        c.first_seen_ms = u64::try_from(row.first_ms).ok();
                        c.queries = row.queries;
                    }
                } else if !known.contains(&ip) {
                    list.push(netronym_server::clients::RuntimeClient {
                        ip,
                        mac: None,
                        name: row.client_name,
                        source: None,
                        source_name: None,
                        source_type: None,
                        last_seen_ms: u64::try_from(row.last_ms).ok(),
                        first_seen_ms: u64::try_from(row.first_ms).ok(),
                        queries: row.queries,
                    });
                }
            }
            list.sort_by_key(|c| c.ip);
        }
    }
    list
}

/// What the API shows of a runtime client: the client and group its requests get, its device.
fn runtime_info(
    c: netronym_server::clients::RuntimeClient,
    f: &netronym_filter::Filtering,
    config: &netronym_filter::FilteringConfig,
    guesses: &netronym_server::identify::Snapshot,
) -> RuntimeClientInfo {
    let mac = c.mac.as_deref().and_then(netronym_filter::parse_mac);
    let eff = f.identify(&ClientInfo {
        ip: Some(c.ip),
        client_id: None,
        mac: mac.as_deref(),
        name: c.name.as_deref(),
    });
    let device = netronym_server::identify::device_for(
        guesses
            .guesses
            .get(&netronym_proto::net::canonical_ip(c.ip))
            .map(|g| (g, guesses.at_ms)),
        &config.clients,
        &config.groups,
        eff.client.as_deref(),
        eff.group.as_deref(),
        c.name.as_deref(),
    );
    RuntimeClientInfo {
        ip: c.ip.to_string(),
        vendor: mac
            .as_deref()
            .and_then(crate::oui::vendor)
            .map(str::to_string),
        mac: c.mac,
        name: c.name,
        source: c.source,
        source_name: c.source_name,
        source_type: c.source_type,
        client: eff.client.clone(),
        group: eff.group.clone(),
        client_id: eff.client_id.as_deref().map(str::to_string),
        group_id: eff.group_id.as_deref().map(str::to_string),
        last_seen_ms: c.last_seen_ms,
        first_seen_ms: c.first_seen_ms,
        queries: c.queries,
        device,
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AssignRequest {
    /// The group's name or id.
    group: String,
    /// The name for a client that is created (default: the device's suggested name, else the
    /// first label of its name, else the address); ignored when a client is updated.
    #[serde(default)]
    name: Option<String>,
}

/// Puts a device the server has seen into a group: the persistent client that has this address
/// or MAC gets the group; otherwise a client is created for it (its address, and its MAC when
/// known, named as "Add as client" names it). Runs on this node, whose runtime table knows the
/// device; the change itself is made on the cluster's primary.
#[utoipa::path(post, path = "/filtering/runtime-clients/{ip}/assign", tag = "filtering",
    operation_id = "assign_runtime_client",
    params(("ip" = String, Path, description = "The device's address")), request_body = AssignRequest,
    responses((status = 200, body = ClientConfig, headers(("ETag" = String)), description = "An existing client now has the group"),
        (status = 201, body = ClientConfig, headers(("ETag" = String)), description = "A client was created"),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody, description = "Unknown group or address"),
        (status = 409, body = ErrorBody), (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn assign_runtime_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
    Path(ip): Path<String>,
    Body(req): Body<AssignRequest>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let ip = netronym_proto::net::canonical_ip(
        ip.trim()
            .parse::<IpAddr>()
            .map_err(|_| ApiError::bad_request(format!("{ip:?} is not an IP address")))?,
    );
    let config = written(server).await?.config;
    let group = group_pos(&config.groups, req.group.trim())
        .map(|i| config.groups[i].name.clone())
        .ok_or_else(|| ApiError::not_found(format!("no group {:?}", req.group)))?;
    let f = server.filters.current();
    let seen = runtime_list(server, &f)
        .await
        .into_iter()
        .find(|c| netronym_proto::net::canonical_ip(c.ip) == ip)
        .ok_or_else(|| ApiError::not_found(format!("this server has not seen {ip}")))?;
    let mac = seen.mac.as_deref().and_then(netronym_filter::parse_mac);
    let eff = f.identify(&ClientInfo {
        ip: Some(ip),
        client_id: None,
        mac: mac.as_deref(),
        name: seen.name.as_deref(),
    });
    // A client that holds this very address or MAC is updated; one that matches through a
    // network or a name is not the device's own, and the device gets a client of its own.
    let own = eff
        .client
        .as_deref()
        .and_then(|n| config.clients.iter().find(|c| c.name == n))
        .filter(|c| {
            c.ids.iter().any(|id| {
                id.parse::<IpAddr>()
                    .is_ok_and(|a| netronym_proto::net::canonical_ip(a) == ip)
                    || (mac.is_some() && netronym_filter::parse_mac(id) == mac)
            })
        });
    let caller = crate::loopback::Caller::new(peer, &headers, s.real_ip_header.as_ref());
    let (method, path, body) = match own {
        Some(c) => (
            Method::PATCH,
            format!(
                "/filtering/clients/{}",
                urlencoding_segment(if c.id.is_empty() { &c.name } else { &c.id })
            ),
            json!({"group": group}),
        ),
        None => {
            let guesses = server.pipeline.identifier().snapshot();
            let device = runtime_info(seen.clone(), &f, &config, &guesses).device;
            let name = new_client_name(
                req.name.as_deref(),
                device.as_ref().and_then(|d| d.suggested_name.as_deref()),
                seen.name.as_deref(),
                ip,
                &config.clients,
            );
            let mut ids = vec![ip.to_string()];
            ids.extend(seen.mac.clone());
            (
                Method::POST,
                "/filtering/clients".to_string(),
                json!({"name": name, "ids": ids, "group": group}),
            )
        }
    };
    let (status, inner, body) =
        crate::loopback::call(&s, &caller, method, &path, Some(body), None).await;
    let mut out = (status, Json(body)).into_response();
    if let Some(tag) = inner.get(header::ETAG) {
        out.headers_mut().insert(header::ETAG, tag.clone());
    }
    Ok(out)
}

/// The name of a client created for a seen device: the requested one, else the device guess's,
/// else the first label of its name, else its address; at most 128 characters, made unique
/// (` (2)`, ` (3)`, ...) and never shaped like an id.
fn new_client_name(
    requested: Option<&str>,
    suggested: Option<&str>,
    runtime_name: Option<&str>,
    ip: IpAddr,
    clients: &[ClientConfig],
) -> String {
    fn pick(s: Option<&str>) -> Option<&str> {
        s.map(str::trim).filter(|s| !s.is_empty())
    }
    let first_label = runtime_name.and_then(|n| n.split('.').next());
    let mut base: String = pick(requested)
        .or(pick(suggested))
        .or(pick(first_label))
        .map_or_else(|| ip.to_string(), str::to_string)
        .chars()
        .take(128)
        .collect();
    if netronym_filter::is_object_id(&base.to_ascii_lowercase()) {
        base.push_str(" (device)");
    }
    let taken = |n: &str| clients.iter().any(|c| c.name.eq_ignore_ascii_case(n));
    let mut name = base.clone();
    let mut n = 2;
    while taken(&name) {
        let suffix = format!(" ({n})");
        let keep = 128usize.saturating_sub(suffix.chars().count());
        name = format!("{}{suffix}", base.chars().take(keep).collect::<String>());
        n += 1;
    }
    name
}

fn urlencoding_segment(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

/// The longest a pass is waited for.
const IDENTIFY_WAIT: std::time::Duration = std::time::Duration::from_secs(60);

/// Runs device type recognition over the addresses now (it also runs every 10 minutes), on this
/// node.
#[utoipa::path(post, path = "/filtering/runtime-clients/identify", tag = "filtering",
    responses((status = 200, body = netronym_server::identify::IdentifyReport),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn identify_devices(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<netronym_server::identify::IdentifyReport>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let identifier = server.pipeline.identifier();
    if !identifier.enabled() {
        return Err(ApiError::conflict(
            "device recognition is off ([runtime_clients] identify)",
        ));
    }
    // The pass runs on its own and concurrent or repeated requests share it, so a client that
    // gives up and asks again doesn't start another scan.
    tokio::time::timeout(IDENTIFY_WAIT, identifier.pass_now(&server.pipeline))
        .await
        .map_err(|_| ApiError::internal("device recognition took too long"))?
        .map(Json)
        .map_err(ApiError::internal)
}

/// Adds a persistent client.
#[utoipa::path(post, path = "/filtering/clients", tag = "filtering", request_body = ClientConfig,
    responses((status = 201, body = ClientConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(client): Body<ClientConfig>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&client.policy.rules)?;
    let server = s.server()?;
    let (_, c) = edit(server, move |f| apply_add_client(f, client)).await?;
    // A new client starts unpaused.
    server
        .filters
        .set_pause(PauseTarget::Client(&c.name), None)
        .map_err(ApiError::internal)?;
    Ok(etag::tagged(
        StatusCode::CREATED,
        &etag::of(&c),
        show_client(&server.filters.pauses(), c, Timestamp::now()),
    ))
}

fn apply_add_client(
    f: &mut FilteringSection,
    mut client: ClientConfig,
) -> Result<ClientConfig, EditError> {
    client.name = check_name("client", &client.name)?;
    if f.config
        .clients
        .iter()
        .any(|c| c.name.eq_ignore_ascii_case(&client.name))
    {
        return Err(EditError::Conflict(format!(
            "client {:?} exists",
            client.name
        )));
    }
    client.id = netronym_server::filterlists::new_object_id();
    f.config.clients.push(client.clone());
    Ok(client)
}

async fn find_client(server: &Server, name: &str) -> ApiResult<ClientConfig> {
    let mut clients = written(server).await?.config.clients;
    client_pos(&clients, name)
        .map(|i| clients.swap_remove(i))
        .ok_or_else(|| ApiError::not_found(format!("no client {name:?}")))
}

fn client_index(f: &FilteringSection, name: &str) -> Result<usize, EditError> {
    client_pos(&f.config.clients, name)
        .ok_or_else(|| EditError::NotFound(format!("no client {name:?}")))
}

/// Replaces client `i`. Returns the old name and the client as stored.
fn replace_client(
    f: &mut FilteringSection,
    i: usize,
    mut client: ClientConfig,
) -> Result<(String, ClientConfig), EditError> {
    client.name = check_name("client", &client.name)?;
    if f.config
        .clients
        .iter()
        .enumerate()
        .any(|(j, c)| j != i && c.name.eq_ignore_ascii_case(&client.name))
    {
        return Err(EditError::Conflict(format!(
            "client {:?} exists",
            client.name
        )));
    }
    client.id = f.config.clients[i].id.clone();
    let old = std::mem::replace(&mut f.config.clients[i], client.clone()).name;
    Ok((old, client))
}

fn apply_put_client(
    f: &mut FilteringSection,
    name: &str,
    client: ClientConfig,
) -> Result<(String, ClientConfig), EditError> {
    let i = client_index(f, name)?;
    replace_client(f, i, client)
}

fn apply_patch_client(
    f: &mut FilteringSection,
    name: &str,
    patch: &serde_json::Value,
) -> Result<(String, ClientConfig), EditError> {
    let i = client_index(f, name)?;
    let new: ClientConfig = patched(&f.config.clients[i], patch)?;
    if let Some(m) = rules_error(&new.policy.rules) {
        return Err(EditError::Invalid(m));
    }
    replace_client(f, i, new)
}

/// Removes a client; returns its name.
fn apply_delete_client(f: &mut FilteringSection, name: &str) -> Result<String, EditError> {
    let i = client_index(f, name)?;
    Ok(f.config.clients.remove(i).name)
}

/// The answer to a change of a client: its tag and `paused_until`.
fn client_answer(server: &Server, (_, stored): (String, ClientConfig)) -> ApiResult<Response> {
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&stored),
        show_client(&server.filters.pauses(), stored, Timestamp::now()),
    ))
}

/// One persistent client.
#[utoipa::path(get, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id")),
    responses((status = 200, body = ClientConfig, headers(("ETag" = String))), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let c = find_client(server, &name).await?;
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&c),
        show_client(&server.filters.pauses(), c, Timestamp::now()),
    ))
}

/// Replaces a persistent client. A new name keeps its pause.
#[utoipa::path(put, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id"), ("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the client changed since. Absent: no check.")),
    request_body = ClientConfig,
    responses((status = 200, body = ClientConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    Body(client): Body<ClientConfig>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&client.policy.rules)?;
    let if_match = etag::if_match(&headers);
    let server = s.server()?;
    let (_, done) = edit_then(
        server,
        move |f| {
            let i = client_index(f, &name)?;
            precondition(&if_match, &format!("client {name:?}"), &f.config.clients[i])?;
            apply_put_client(f, &name, client)
        },
        pause_follows(server, PauseKind::Client),
    )
    .await?;
    client_answer(server, done)
}

/// Changes some fields of a persistent client with a JSON merge patch (RFC 7386): objects
/// merge, `null` removes a field (inherit), other values replace. `paused_until` is ignored.
/// With `If-Match`, refused with 412 when the client changed since it was read.
#[utoipa::path(patch, path = "/filtering/clients/{name}", tag = "filtering", operation_id = "patch_client",
    params(("name" = String, Path, description = "The name or the id"), ("If-Match" = Option<String>, Header, description = "An ETag from a GET: refused with 412 when the client changed since. Absent: no check.")),
    request_body(content = Object, content_type = "application/merge-patch+json",
        description = "For example {\"filtering\": false, \"safe_search\": null}"),
    responses((status = 200, body = ClientConfig, headers(("ETag" = String))), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 412, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn patch_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let patch = parse_patch(&body)?;
    let if_match = etag::if_match(&headers);
    let server = s.server()?;
    let (_, done) = edit_then(
        server,
        move |f| {
            let i = client_index(f, &name)?;
            precondition(&if_match, &format!("client {name:?}"), &f.config.clients[i])?;
            apply_patch_client(f, &name, &patch)
        },
        pause_follows(server, PauseKind::Client),
    )
    .await?;
    client_answer(server, done)
}

/// Pauses protection for a persistent client (rules, blocked services and safe search; rewrites
/// and hosts files keep answering), or resumes it with 0 minutes. Saved and cluster-wide, like
/// the global pause.
#[utoipa::path(post, path = "/filtering/clients/{name}/pause", tag = "filtering", operation_id = "pause_client",
    params(("name" = String, Path, description = "The name or the id")), request_body = PauseRequest,
    responses((status = 200, body = ClientConfig, headers(("ETag" = String))), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn pause_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(req): Body<PauseRequest>,
) -> ApiResult<Response> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let until = pause_end(req.minutes)?;
    let filters = server.filters.clone();
    // Inside the edit, so a rename or removal cannot slip in between lookup and change.
    let (_, c) = edit(server, move |f| {
        let c = f.config.clients[client_index(f, &name)?].clone();
        filters
            .set_pause(PauseTarget::Client(&c.name), until)
            .map_err(EditError::Io)?;
        Ok(c)
    })
    .await?;
    tracing::info!(user = %auth.0.username, client = %c.name, ?until, "client pause changed");
    Ok(etag::tagged(
        StatusCode::OK,
        &etag::of(&c),
        show_client(&server.filters.pauses(), c, Timestamp::now()),
    ))
}

/// Removes a persistent client. Its pause ends.
#[utoipa::path(delete, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path, description = "The name or the id")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    let server = s.server()?;
    edit_then(
        server,
        move |f| apply_delete_client(f, &name),
        pause_ends_with(server, PauseKind::Client),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------------------------
// Blocked services and the tester

#[derive(Serialize, ToSchema)]
pub struct ServiceInfo {
    /// Used in `blocked_services.ids`.
    id: String,
    name: String,
    /// `video`, `social_network`, ...
    group: String,
    /// SVG document.
    icon_svg: String,
    /// How many rules block it.
    rules: usize,
    /// No longer in the catalog's upstream; its rules may be out of date.
    deprecated: bool,
    /// The catalog source it comes from (`adguard`, `netronym`; `custom` for your own).
    source: String,
    /// `own`: a service of yours; `extends`: domains of yours added to the catalog's service;
    /// `replaces`: yours instead of the catalog's. Absent for a catalog service.
    #[serde(skip_serializing_if = "Option::is_none")]
    custom: Option<String>,
}

/// The services that can be blocked: Netronym's service catalog (built in, refreshed from
/// `[catalog] services_url`) with the services of your own (`[[filtering.service]]`).
#[utoipa::path(get, path = "/filtering/services", tag = "filtering", operation_id = "list_services",
    responses((status = 200, body = Vec<ServiceInfo>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn services(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<ServiceInfo>>> {
    auth.require(Section::Filtering, Access::View)?;
    // Without a server (still starting) the catalog alone.
    let filtering = s.server().ok().map(|server| server.filters.current());
    let catalog = netronym_filter::services::catalog();
    let services: &netronym_filter::services::ServiceCatalog = filtering
        .as_deref()
        .map_or(&catalog, netronym_filter::Filtering::services);
    Ok(Json(
        services
            .values()
            .map(|s| ServiceInfo {
                id: s.id.clone(),
                name: s.name.clone(),
                group: s.group.clone(),
                icon_svg: s.icon_svg.clone(),
                rules: s.rules.len(),
                deprecated: s.deprecated,
                source: s.source.clone(),
                custom: s.custom.map(|k| k.as_str().to_owned()),
            })
            .collect(),
    ))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct CheckQuery {
    /// The name to check.
    name: String,
    /// Query type (default A).
    #[serde(default, rename = "type")]
    #[param(rename = "type")]
    qtype: Option<String>,
    /// The client's address (decides its group or persistent client).
    #[serde(default)]
    client: Option<String>,
    /// A ClientID (as sent in the TLS server name or DoH path).
    #[serde(default)]
    client_id: Option<String>,
    /// The client's MAC address; by default what the server knows for `client`.
    #[serde(default)]
    mac: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct MatchedRuleInfo {
    /// The rule as written.
    text: String,
    list_id: u32,
    /// Where the rule comes from: `custom rules`, a list's name, `hosts files` ...
    source: String,
    /// The same rule in other lists that apply to this client.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    also: Vec<RuleSource>,
}

#[derive(Serialize, ToSchema)]
pub struct RuleSource {
    list_id: u32,
    /// `custom rules`, a list's name or URL, `hosts files` ...
    source: String,
}

/// A rule for the name in some list, whether or not it applies to this client.
#[derive(Serialize, ToSchema)]
pub struct TracedRuleInfo {
    /// The rule as written.
    text: String,
    /// An exception (`@@`) or an allowlist rule: it lets the name through.
    allow: bool,
    /// Every list holding the rule.
    lists: Vec<TracedList>,
}

#[derive(Serialize, ToSchema)]
pub struct TracedList {
    list_id: u32,
    /// `custom rules`, a list's name or URL ...
    source: String,
    /// Whether the client's settings use this list.
    applies: bool,
    /// A trial list: counts what it would block, never blocks.
    trial: bool,
}

#[derive(Serialize, ToSchema)]
pub struct CheckResult {
    /// `not_filtered`, `allow_list`, `block_list`, `rewritten_rule`, `rewritten`,
    /// `rewritten_hosts`, `blocked_service`, `safe_search`, `paused` (a pause lets through what
    /// would be blocked).
    reason: &'static str,
    /// Whose pause, for `paused`: `client`, `group` or `global`.
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_by: Option<PausedBy>,
    /// When the pause ends, for `paused`.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    paused_until: Option<Timestamp>,
    /// Whether the query would be blocked.
    blocked: bool,
    /// The persistent client the request was identified as.
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<String>,
    /// The group whose settings apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    rules: Vec<MatchedRuleInfo>,
    /// Trial lists that would block this name for this client; they never block.
    trial_lists: Vec<RuleSource>,
    /// The blocked service, for `blocked_service`.
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
    /// A rewrite's or safe search's target name.
    #[serde(skip_serializing_if = "Option::is_none")]
    cname: Option<String>,
    /// Addresses from a rewrite, hosts file or safe search.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    /// A `$dnsrewrite` answer: response code and records.
    #[serde(skip_serializing_if = "Option::is_none")]
    rewrite_rcode: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rewrite_records: Vec<String>,
    /// Every rule for the name in every enabled list and custom rules, with all the lists
    /// holding each one: to find where a block comes from, or which lists would block the name
    /// for other clients.
    traced: Vec<TracedRuleInfo>,
}

fn reason_name(r: Reason) -> &'static str {
    match r {
        Reason::NotFiltered => "not_filtered",
        Reason::AllowList => "allow_list",
        Reason::BlockList => "block_list",
        Reason::RewrittenRule => "rewritten_rule",
        Reason::Rewritten => "rewritten",
        Reason::RewrittenHosts => "rewritten_hosts",
        Reason::BlockedService => "blocked_service",
        Reason::SafeSearch => "safe_search",
    }
}

fn source_name(server: &Server, id: u32) -> String {
    match id {
        0 => "custom rules".into(),
        SERVICES_LIST => "blocked services".into(),
        HOSTS_LIST => "hosts files".into(),
        REWRITES_LIST => "DNS rewrites".into(),
        id if id >= CLIENT_RULES => "client rules".into(),
        id if id >= GROUP_RULES => "group rules".into(),
        id => server
            .filters
            .store()
            .lists()
            .iter()
            .find(|l| l.id == id)
            .map(netronym_server::filterlists::list_label)
            .unwrap_or_else(|| format!("list {id}")),
    }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EffectiveQuery {
    /// A persistent client's name.
    #[serde(default)]
    client: Option<String>,
    /// A group's name; with `client`, the group whose networks the client's requests come from
    /// (for a client without a group of its own).
    #[serde(default)]
    group: Option<String>,
}

/// The settings a level ends up with after inheritance.
#[derive(Serialize, ToSchema)]
pub struct EffectiveSettings {
    client: Option<String>,
    group: Option<String>,
    filtering: bool,
    /// The filter lists that apply.
    lists: Vec<u32>,
    /// The trial lists that count for this level (they never block).
    trial_lists: Vec<u32>,
    blocking_mode: netronym_filter::policy::BlockingMode,
    blocked_response_ttl: u32,
    extended_error: bool,
    blocking_report: bool,
    /// `null`: the server's forwarders.
    upstreams: Option<Vec<String>>,
    query_log: bool,
    statistics: bool,
    safe_search: netronym_filter::safesearch::SafeSearch,
    blocked_services: Vec<String>,
    dns64: bool,
    rebinding_protection: bool,
    filter_aaaa: bool,
    nxdomain_override: bool,
    /// A pause stops blocking for this level now (its own, its group's or everyone's).
    paused: bool,
    /// When that pause ends (the one that ends last).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    paused_until: Option<Timestamp>,
    /// Whose pause: `client`, `group` or `global`.
    #[serde(skip_serializing_if = "Option::is_none")]
    paused_by: Option<PausedBy>,
}

/// What a client or group gets after inheritance (client, then group, then global), or the
/// global settings with neither given.
#[utoipa::path(get, path = "/filtering/effective", tag = "filtering", params(EffectiveQuery),
    responses((status = 200, body = EffectiveSettings), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn effective_settings(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<EffectiveQuery>,
) -> ApiResult<Json<EffectiveSettings>> {
    auth.require(Section::Filtering, Access::View)?;
    let f = s.server()?.filters.current();
    let name = |v: &Option<String>| {
        v.as_deref()
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_string)
    };
    let (client, group) = (name(&q.client), name(&q.group));
    let e = f
        .level(client.as_deref(), group.as_deref())
        .ok_or_else(|| {
            ApiError::not_found("no such client or group (or it is disabled)".to_string())
        })?;
    let pause = f.pause_of(e, Timestamp::now());
    Ok(Json(EffectiveSettings {
        client: e.client.clone(),
        group: e.group.clone(),
        filtering: e.filtering,
        lists: e.filter_lists(),
        trial_lists: e.trial_lists(),
        blocking_mode: e.blocking_mode,
        blocked_response_ttl: e.blocked_response_ttl,
        extended_error: e.extended_error,
        blocking_report: e.blocking_report,
        upstreams: e.upstreams.clone(),
        query_log: e.query_log,
        statistics: e.statistics,
        safe_search: e.safe_search,
        blocked_services: e.blocked_services(),
        dns64: e.dns64.is_some(),
        rebinding_protection: e.rebinding.is_some(),
        filter_aaaa: e.filter_aaaa.is_some(),
        nxdomain_override: e.nxdomain_override.is_some(),
        paused: pause.is_some(),
        paused_until: pause.map(|p| p.until),
        paused_by: pause.map(|p| p.by),
    }))
}

/// Which rule decides a query for a name, for a given client (AdGuard Home's "check host").
#[utoipa::path(get, path = "/filtering/check", tag = "filtering", operation_id = "check_host", params(CheckQuery),
    responses((status = 200, body = CheckResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn check(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<CheckQuery>,
) -> ApiResult<Json<CheckResult>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let name = q.name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(ApiError::bad_request(
            "name must be a domain name or address",
        ));
    }
    let qtype = match q.qtype.as_deref() {
        None | Some("") => Rtype::A,
        Some(t) => t
            .to_ascii_uppercase()
            .parse::<Rtype>()
            .map_err(|_| ApiError::bad_request(format!("unknown query type {t:?}")))?,
    };
    let ip = match q.client.as_deref().filter(|c| !c.is_empty()) {
        Some(c) => Some(
            c.parse::<IpAddr>()
                .map_err(|_| ApiError::bad_request(format!("client must be an address: {c:?}")))?,
        ),
        None => None,
    };
    let f = server.filters.current();
    let runtime = server.pipeline.clients();
    let mac =
        match q.mac.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
            Some(m) => Some(netronym_filter::parse_mac(m).ok_or_else(|| {
                ApiError::bad_request(format!("mac must be a MAC address: {m:?}"))
            })?),
            None => ip
                .and_then(|ip| runtime.mac(ip))
                .map(|m| m.as_slice().to_vec()),
        };
    let host = ip.and_then(|ip| runtime.host_name(ip, Some(&f)));
    let info = ClientInfo {
        ip,
        client_id: q.client_id.as_deref().filter(|c| !c.is_empty()),
        mac: mac.as_deref(),
        name: host.as_deref(),
    };
    let eff = f.identify(&info);
    let now = Timestamp::now();
    let v = f.decide(eff, &info, name, qtype, now);
    // A pause that lets through what would be blocked (or safe-searched) otherwise.
    let pause = f.pause_of(eff, now).filter(|_| {
        v.reason == Reason::NotFiltered
            && matches!(
                f.decide_unpaused(eff, &info, name, qtype, now).reason,
                Reason::BlockList | Reason::BlockedService | Reason::SafeSearch
            )
    });
    let trial_lists = f
        .trial_hits(eff, &info, name, qtype, now, &v)
        .into_iter()
        .map(|l| RuleSource {
            list_id: l,
            source: source_name(server, l),
        })
        .collect();
    let traced = f
        .trace(name, qtype)
        .into_iter()
        .map(|r| TracedRuleInfo {
            text: r.text,
            allow: r.allow,
            lists: r
                .lists
                .into_iter()
                .map(|l| TracedList {
                    list_id: l,
                    source: source_name(server, l),
                    applies: eff.uses_list(l) || eff.uses_trial(l),
                    trial: f.is_trial(l),
                })
                .collect(),
        })
        .collect();
    Ok(Json(CheckResult {
        reason: if pause.is_some() {
            "paused"
        } else {
            reason_name(v.reason)
        },
        paused_by: pause.map(|p| p.by),
        paused_until: pause.map(|p| p.until),
        blocked: v.is_blocked(),
        client: eff.client.clone(),
        group: eff.group.clone(),
        rules: v
            .rules
            .iter()
            .map(|r| MatchedRuleInfo {
                text: r.text.clone(),
                list_id: r.list,
                source: source_name(server, r.list),
                also: r
                    .also
                    .iter()
                    .map(|&l| RuleSource {
                        list_id: l,
                        source: source_name(server, l),
                    })
                    .collect(),
            })
            .collect(),
        trial_lists,
        service: v.service.clone(),
        cname: v.cname.clone(),
        addresses: v.addresses.iter().map(ToString::to_string).collect(),
        rewrite_rcode: v.rewrite.as_ref().map(|r| r.rcode.to_string()),
        rewrite_records: v
            .rewrite
            .as_ref()
            .map(|r| r.records.iter().map(|(t, d)| format!("{t} {d}")).collect())
            .unwrap_or_default(),
        traced,
    }))
}
