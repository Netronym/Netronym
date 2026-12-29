//! Filtering: options and protection, global settings, custom rules, rewrites, filter lists,
//! groups, clients, blocked services and the "check host" tester (AdGuard Home's
//! `openapi/openapi.yaml` filtering, clients, rewrite, blocked services and safe search
//! endpoints, shaped as resources).
//!
//! Every change is applied at once and written back into `netronym.toml`
//! ([`netronym_server::reload::Reloader::edit_filtering`]).

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use jiff::Timestamp;
use netronym_filter::check::{HOSTS_LIST, REWRITES_LIST, SERVICES_LIST};
use netronym_filter::filtering::{CLIENT_RULES, GROUP_RULES, MAX_LIST_ID};
use netronym_filter::rewrites::Rewrite;
use netronym_filter::{ClientConfig, ClientInfo, GroupConfig, ListKind, Policy, Reason, Rule};
use netronym_proto::Rtype;
use netronym_server::filterlists::{FilterListConfig, FilteringSection, RefreshOutcome};
use netronym_server::reload::EditError;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body, Server};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(status, update_options))
        .routes(routes!(pause))
        .routes(routes!(get_global, put_global))
        .routes(routes!(get_rules, put_rules))
        .routes(routes!(quick_rule))
        .routes(routes!(
            list_rewrites,
            put_rewrites,
            add_rewrite,
            delete_rewrite
        ))
        .routes(routes!(list_lists, add_list))
        .routes(routes!(get_list, put_list, delete_list))
        .routes(routes!(refresh_lists))
        .routes(routes!(merge_duplicate_lists))
        .routes(routes!(list_groups, add_group))
        .routes(routes!(get_group, put_group, delete_group))
        .routes(routes!(list_clients, add_client))
        .routes(routes!(get_client, put_client, delete_client))
        .routes(routes!(runtime_clients))
        .routes(routes!(services))
        .routes(routes!(check))
        .routes(routes!(effective_settings))
}

impl From<EditError> for ApiError {
    fn from(e: EditError) -> Self {
        match e {
            EditError::Invalid(m) => ApiError::bad_request(m),
            EditError::NotFound(m) => ApiError::not_found(m),
            EditError::Conflict(m) => ApiError::conflict(m),
            EditError::Io(m) => ApiError::internal(m),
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
    tokio::task::spawn_blocking(move || reloader.edit_filtering(change))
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
}

fn status_of(server: &Server, section: &FilteringSection) -> FilteringStatus {
    let f = server.filters.current();
    FilteringStatus {
        protection: section.config.protection,
        paused_until: f.paused_until().filter(|t| *t > Timestamp::now()),
        active: f.protection_at(Timestamp::now()),
        update_interval_hours: section.update_interval_hours,
        max_list_size_mb: section.max_list_size_mb,
        hosts_files: section
            .hosts_files
            .as_ref()
            .map(|v| v.iter().map(|p| p.to_string_lossy().into_owned()).collect()),
        block_rules: f.filter().block.rule_count(),
        allow_rules: f.filter().allow.rule_count(),
        block_firefox_doh: section.block_firefox_doh,
        block_icloud_private_relay: section.block_icloud_private_relay,
    }
}

/// Protection state and list options.
#[utoipa::path(get, path = "/filtering", tag = "filtering", operation_id = "get_filtering",
    responses((status = 200, body = FilteringStatus), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn status(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<FilteringStatus>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let section = written(server).await?;
    Ok(Json(status_of(server, &section)))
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
    /// Replaces the hosts files; `[]`: none.
    #[serde(default)]
    hosts_files: Option<Vec<String>>,
    #[serde(default)]
    block_firefox_doh: Option<bool>,
    #[serde(default)]
    block_icloud_private_relay: Option<bool>,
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
    let (section, ()) = edit(server, move |f| {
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
        if let Some(h) = req.hosts_files {
            f.hosts_files = Some(h.into_iter().map(Into::into).collect());
        }
        if let Some(b) = req.block_firefox_doh {
            f.block_firefox_doh = b;
        }
        if let Some(b) = req.block_icloud_private_relay {
            f.block_icloud_private_relay = b;
        }
        Ok(())
    })
    .await?;
    Ok(Json(status_of(server, &section)))
}

#[derive(Deserialize, ToSchema)]
pub struct PauseRequest {
    /// Minutes to pause blocking for; absent or 0 resumes it.
    #[serde(default)]
    minutes: Option<u32>,
}

/// Pauses protection for a while, or resumes it. Not saved: a restart resumes protection.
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
    let until = match req.minutes.filter(|m| *m > 0) {
        Some(m) => Some(
            Timestamp::now()
                .checked_add(jiff::SignedDuration::from_mins(i64::from(m.min(525_600))))
                .map_err(|e| ApiError::bad_request(e.to_string()))?,
        ),
        None => None,
    };
    server.filters.current().pause_protection(until);
    tracing::info!(user = %auth.0.username, ?until, "protection pause changed");
    let section = written(server).await?;
    Ok(Json(status_of(server, &section)))
}

// ---------------------------------------------------------------------------------------------
// Global settings, custom rules, rewrites

/// The global settings (inherited by groups and clients).
#[utoipa::path(get, path = "/filtering/global", tag = "filtering",
    responses((status = 200, body = Policy), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_global(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Policy>> {
    auth.require(Section::Filtering, Access::View)?;
    Ok(Json(written(s.server()?).await?.config.global))
}

/// Replaces the global settings.
#[utoipa::path(put, path = "/filtering/global", tag = "filtering", request_body = Policy,
    responses((status = 200, body = Policy), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_global(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(policy): Body<Policy>,
) -> ApiResult<Json<Policy>> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&policy.rules)?;
    let (section, ()) = edit(s.server()?, move |f| {
        f.config.global = policy;
        Ok(())
    })
    .await?;
    Ok(Json(section.config.global))
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct Rules {
    /// One rule per entry, in AdGuard syntax (`||ads.example^`, `@@||ok.example^`, hosts
    /// lines, `/regex/`, `$dnsrewrite` ...). Comments (`!`, `#`) are kept.
    rules: Vec<String>,
}

/// Rejects rules that do not parse, naming each.
fn check_rules(rules: &[String]) -> ApiResult<()> {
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
        Ok(())
    } else {
        Err(ApiError::bad_request(bad.join("; ")))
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
    let rules: Vec<String> = req
        .rules
        .into_iter()
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .collect();
    check_rules(&rules)?;
    let (section, ()) = edit(s.server()?, move |f| {
        f.config.global.rules = rules;
        Ok(())
    })
    .await?;
    Ok(Json(Rules {
        rules: section.config.global.rules,
    }))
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
    let block_rule = format!("||{domain}^");
    let allow_rule = format!("@@||{domain}^");
    let (wanted, opposite) = if block {
        (block_rule, allow_rule)
    } else {
        (allow_rule, block_rule)
    };
    let client = req.client.filter(|c| !c.is_empty());
    let group = req.group.filter(|g| !g.is_empty());
    let (_, result) = edit(s.server()?, move |f| {
        let rules = if let Some(name) = &client {
            &mut f
                .config
                .clients
                .iter_mut()
                .find(|c| c.name == *name)
                .ok_or_else(|| EditError::NotFound(format!("no client {name:?}")))?
                .policy
                .rules
        } else if let Some(name) = &group {
            &mut f
                .config
                .groups
                .iter_mut()
                .find(|g| g.name == *name)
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
    })
    .await?;
    Ok(Json(result))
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
        f.config.global.rewrites = list;
        Ok(())
    })
    .await?;
    Ok(Json(section.config.global.rewrites))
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
    edit(s.server()?, move |f| {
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
    })
    .await?;
    Ok((StatusCode::CREATED, Json(added)))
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
    let target = Rewrite {
        domain: key.domain,
        answer: key.answer,
        enabled: true,
    };
    edit(s.server()?, move |f| {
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
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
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
}

fn ts(secs: u64) -> Option<Timestamp> {
    (secs > 0)
        .then(|| Timestamp::from_second(i64::try_from(secs).ok()?).ok())
        .flatten()
}

fn list_info(server: &Server, config: FilterListConfig) -> ListInfo {
    let meta = server.filters.store().meta(config.id).unwrap_or_default();
    ListInfo {
        config,
        rule_lines: meta.rule_lines,
        title: meta.title,
        checked: ts(meta.checked),
        updated: ts(meta.updated),
        error: meta.error,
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
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    comment: Option<String>,
}

fn block() -> ListKind {
    ListKind::Block
}

fn yes() -> bool {
    true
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
        server.filters.rebuild();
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
    let (_, config) = edit(server, move |f| {
        if let Some(l) = f
            .lists
            .iter()
            .find(|l| netronym_server::filterlists::same_list_url(&l.url, &req.url))
        {
            return Err(EditError::Conflict(format!(
                "{} is already list {} ({})",
                req.url,
                l.id,
                l.name.as_deref().unwrap_or(&l.url)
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
        let config = FilterListConfig {
            id,
            name: req.name.filter(|n| !n.trim().is_empty()),
            url: req.url,
            kind: req.kind,
            enabled: req.enabled,
            comment: req.comment.filter(|c| !c.trim().is_empty()),
        };
        f.lists.push(config.clone());
        Ok(config)
    })
    .await?;
    if config.enabled {
        refresh_one(server, config.id).await;
    }
    Ok((StatusCode::CREATED, Json(list_info(server, config))))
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
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    comment: Option<String>,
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
    let (_, (config, refetch)) = edit(server, move |f| {
        if f.lists
            .iter()
            .any(|l| l.id != id && netronym_server::filterlists::same_list_url(&l.url, &req.url))
        {
            return Err(EditError::Conflict(format!(
                "{} is already a list",
                req.url
            )));
        }
        let l = f
            .lists
            .iter_mut()
            .find(|l| l.id == id)
            .ok_or_else(|| EditError::NotFound(format!("no filter list with id {id}")))?;
        let refetch = req.enabled && (l.url != req.url || !l.enabled);
        l.name = req.name.filter(|n| !n.trim().is_empty());
        l.url = req.url;
        l.kind = req.kind;
        l.enabled = req.enabled;
        l.comment = req.comment.filter(|c| !c.trim().is_empty());
        Ok((l.clone(), refetch))
    })
    .await?;
    if refetch {
        refresh_one(server, id).await;
    }
    Ok(Json(list_info(server, config)))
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
    edit(s.server()?, move |f| {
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
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, ToSchema)]
pub struct MergedLists {
    /// The list kept.
    kept: u32,
    /// The lists merged into it and deleted; groups and clients that used them use `kept`.
    removed: Vec<u32>,
}

/// Merges filter lists with the same URL and kind into the one with the lowest id: groups and
/// clients that used the others use it, it stays on if any was on, and keeps the first name and
/// comment found. Returns what was merged (empty when there were no duplicates).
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
        server.filters.rebuild();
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
    Ok(name.to_string())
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
    Ok(Json(written(s.server()?).await?.config.groups))
}

/// Adds a group.
#[utoipa::path(post, path = "/filtering/groups", tag = "filtering", request_body = GroupConfig,
    responses((status = 201, body = GroupConfig), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(mut group): Body<GroupConfig>,
) -> ApiResult<(StatusCode, Json<GroupConfig>)> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&group.policy.rules)?;
    let (_, g) = edit(s.server()?, move |f| {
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
        f.config.groups.push(group.clone());
        Ok(group)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(g)))
}

/// One group.
#[utoipa::path(get, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path)),
    responses((status = 200, body = GroupConfig), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<GroupConfig>> {
    auth.require(Section::Filtering, Access::View)?;
    written(s.server()?)
        .await?
        .config
        .groups
        .into_iter()
        .find(|g| g.name.eq_ignore_ascii_case(&name))
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no group {name:?}")))
}

/// Replaces a group. A new name is followed by the clients assigned to it.
#[utoipa::path(put, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path)), request_body = GroupConfig,
    responses((status = 200, body = GroupConfig), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_group(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(mut group): Body<GroupConfig>,
) -> ApiResult<Json<GroupConfig>> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&group.policy.rules)?;
    let (_, g) = edit(s.server()?, move |f| {
        group.name = check_name("group", &group.name)?;
        let i = f
            .config
            .groups
            .iter()
            .position(|g| g.name.eq_ignore_ascii_case(&name))
            .ok_or_else(|| EditError::NotFound(format!("no group {name:?}")))?;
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
        let old = std::mem::replace(&mut f.config.groups[i], group.clone()).name;
        for c in &mut f.config.clients {
            if c.group
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(&old))
            {
                c.group = Some(group.name.clone());
            }
        }
        Ok(group)
    })
    .await?;
    Ok(Json(g))
}

/// Removes a group; refused while clients are assigned to it.
#[utoipa::path(delete, path = "/filtering/groups/{name}", tag = "filtering",
    params(("name" = String, Path)),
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
    edit(s.server()?, move |f| {
        let members: Vec<&str> = f
            .config
            .clients
            .iter()
            .filter(|c| {
                c.group
                    .as_deref()
                    .is_some_and(|g| g.eq_ignore_ascii_case(&name))
            })
            .map(|c| c.name.as_str())
            .collect();
        if !members.is_empty() {
            return Err(EditError::Conflict(format!(
                "clients are assigned to group {name:?}: {}",
                members.join(", ")
            )));
        }
        let before = f.config.groups.len();
        f.config
            .groups
            .retain(|g| !g.name.eq_ignore_ascii_case(&name));
        if f.config.groups.len() == before {
            return Err(EditError::NotFound(format!("no group {name:?}")));
        }
        Ok(())
    })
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
    Ok(Json(written(s.server()?).await?.config.clients))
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
    /// When it last queried (Unix milliseconds): since the start, else from the query log of
    /// the last 7 days.
    last_seen_ms: Option<u64>,
    /// When it first queried, in the same period.
    first_seen_ms: Option<u64>,
    /// Its queries in the same period.
    queries: u64,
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
    let mut list = server.pipeline.clients().list(Some(&f));
    // After a restart the query log still knows recent clients.
    if let Some(st) = server.pipeline.stats().cloned().filter(|st| st.wanted()) {
        let since = netronym_stats::now_ms() - 7 * 86_400_000;
        let limit = u32::try_from(netronym_server::clients::MAX_SEEN).unwrap_or(u32::MAX);
        if let Ok(Ok(rows)) =
            tokio::task::spawn_blocking(move || st.client_activity(since, limit)).await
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
    let out = list
        .into_iter()
        .map(|c| {
            let mac = c.mac.as_deref().and_then(netronym_filter::parse_mac);
            let eff = f.identify(&ClientInfo {
                ip: Some(c.ip),
                client_id: None,
                mac: mac.as_deref(),
                name: c.name.as_deref(),
            });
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
                last_seen_ms: c.last_seen_ms,
                first_seen_ms: c.first_seen_ms,
                queries: c.queries,
            }
        })
        .collect();
    Ok(Json(out))
}

/// Adds a persistent client.
#[utoipa::path(post, path = "/filtering/clients", tag = "filtering", request_body = ClientConfig,
    responses((status = 201, body = ClientConfig), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(mut client): Body<ClientConfig>,
) -> ApiResult<(StatusCode, Json<ClientConfig>)> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&client.policy.rules)?;
    let (_, c) = edit(s.server()?, move |f| {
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
        f.config.clients.push(client.clone());
        Ok(client)
    })
    .await?;
    Ok((StatusCode::CREATED, Json(c)))
}

/// One persistent client.
#[utoipa::path(get, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path)),
    responses((status = 200, body = ClientConfig), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<ClientConfig>> {
    auth.require(Section::Filtering, Access::View)?;
    written(s.server()?)
        .await?
        .config
        .clients
        .into_iter()
        .find(|c| c.name.eq_ignore_ascii_case(&name))
        .map(Json)
        .ok_or_else(|| ApiError::not_found(format!("no client {name:?}")))
}

/// Replaces a persistent client.
#[utoipa::path(put, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path)), request_body = ClientConfig,
    responses((status = 200, body = ClientConfig), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(mut client): Body<ClientConfig>,
) -> ApiResult<Json<ClientConfig>> {
    auth.require(Section::Filtering, Access::Modify)?;
    check_rules(&client.policy.rules)?;
    let (_, c) = edit(s.server()?, move |f| {
        client.name = check_name("client", &client.name)?;
        let i = f
            .config
            .clients
            .iter()
            .position(|c| c.name.eq_ignore_ascii_case(&name))
            .ok_or_else(|| EditError::NotFound(format!("no client {name:?}")))?;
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
        f.config.clients[i] = client.clone();
        Ok(client)
    })
    .await?;
    Ok(Json(c))
}

/// Removes a persistent client.
#[utoipa::path(delete, path = "/filtering/clients/{name}", tag = "filtering",
    params(("name" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_client(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    edit(s.server()?, move |f| {
        let before = f.config.clients.len();
        f.config
            .clients
            .retain(|c| !c.name.eq_ignore_ascii_case(&name));
        if f.config.clients.len() == before {
            return Err(EditError::NotFound(format!("no client {name:?}")));
        }
        Ok(())
    })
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
}

/// The services that can be blocked (AdGuard's HostlistsRegistry, shipped with Netronym).
#[utoipa::path(get, path = "/filtering/services", tag = "filtering", operation_id = "list_services",
    responses((status = 200, body = Vec<ServiceInfo>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn services(auth: Auth) -> ApiResult<Json<Vec<ServiceInfo>>> {
    auth.require(Section::Filtering, Access::View)?;
    Ok(Json(
        netronym_filter::services::catalog()
            .values()
            .map(|s| ServiceInfo {
                id: s.id.clone(),
                name: s.name.clone(),
                group: s.group.clone(),
                icon_svg: s.icon_svg.clone(),
                rules: s.rules.len(),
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
}

#[derive(Serialize, ToSchema)]
pub struct CheckResult {
    /// `not_filtered`, `allow_list`, `block_list`, `rewritten_rule`, `rewritten`,
    /// `rewritten_hosts`, `blocked_service`, `safe_search`.
    reason: &'static str,
    /// Whether the query would be blocked.
    blocked: bool,
    /// The persistent client the request was identified as.
    #[serde(skip_serializing_if = "Option::is_none")]
    client: Option<String>,
    /// The group whose settings apply.
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<String>,
    rules: Vec<MatchedRuleInfo>,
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
            .map(|l| l.name.clone().unwrap_or_else(|| l.url.clone()))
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
    Ok(Json(EffectiveSettings {
        client: e.client.clone(),
        group: e.group.clone(),
        filtering: e.filtering,
        lists: e.filter_lists(),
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
    let v = f.decide(eff, &info, name, qtype, Timestamp::now());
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
                    applies: eff.uses_list(l),
                })
                .collect(),
        })
        .collect();
    Ok(Json(CheckResult {
        reason: reason_name(v.reason),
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
