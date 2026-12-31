//! `POST /filtering/preview`: what a filtering change would have done to recent queries.
//!
//! The request carries one edit, in the body its own endpoint takes; the edit runs through the
//! same `apply_*` function as the endpoint, on the section as written, and is never saved. The
//! work is [`netronym_server::preview`]. It uses this node's query log and serving state, so in
//! a cluster it is not forwarded to the primary.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use jiff::{SignedDuration, Timestamp};
use netronym_filter::Policy;
use netronym_filter::rewrites::Rewrite;
use netronym_filter::{ClientConfig, GroupConfig};
use netronym_server::filterlists::{ListNeed, PREVIEW_HANDOVER, check_list_url, preview_needs};
use netronym_server::preview::{Job, Limits, PreviewError, PreviewReport};
use netronym_server::reload::EditError;
use serde::Deserialize;
use utoipa::ToSchema;

use super::*;

const DEFAULT_HOURS: u32 = 24;
const DEFAULT_MAX_ROWS: u64 = 500_000;
const DEFAULT_BUDGET_SECS: u32 = 20;

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreviewRequest {
    /// The change, in the body its edit endpoint takes.
    change: PreviewChange,
    /// Hours of the query log to replay (default 24, 1 to 168).
    #[serde(default)]
    hours: Option<u32>,
    /// At most this many logged queries, newest first (default 500000, 1000 to 2000000).
    #[serde(default)]
    max_rows: Option<u64>,
    /// Seconds the replay may take (default 20, 1 to 60); what was read by then is reported.
    #[serde(default)]
    time_budget_secs: Option<u32>,
}

/// One filtering edit, as its endpoint takes it.
#[derive(Deserialize, ToSchema)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PreviewChange {
    /// `PATCH /filtering`.
    Options { body: FilteringOptions },
    /// `PUT /filtering/global`.
    PutGlobal { body: Policy },
    /// `PATCH /filtering/global`.
    PatchGlobal {
        #[schema(value_type = Object)]
        patch: serde_json::Value,
    },
    /// `PUT /filtering/rules`.
    PutRules { body: Rules },
    /// `POST /filtering/rules/quick`.
    QuickRule { body: QuickRule },
    /// `PUT /filtering/rewrites`.
    PutRewrites { body: Vec<Rewrite> },
    /// `POST /filtering/rewrites`.
    AddRewrite { body: Rewrite },
    /// `DELETE /filtering/rewrites`.
    DeleteRewrite { body: RewriteKey },
    /// `POST /filtering/lists`.
    AddList { body: NewList },
    /// `PUT /filtering/lists/{id}`.
    PutList { id: u32, body: ListUpdate },
    /// `DELETE /filtering/lists/{id}`.
    DeleteList { id: u32 },
    /// `POST /filtering/groups`.
    AddGroup { body: GroupConfig },
    /// `PUT /filtering/groups/{name}`.
    PutGroup { name: String, body: GroupConfig },
    /// `PATCH /filtering/groups/{name}`.
    PatchGroup {
        name: String,
        #[schema(value_type = Object)]
        patch: serde_json::Value,
    },
    /// `DELETE /filtering/groups/{name}`.
    DeleteGroup { name: String },
    /// `POST /filtering/clients`.
    AddClient { body: ClientConfig },
    /// `PUT /filtering/clients/{name}`.
    PutClient { name: String, body: ClientConfig },
    /// `PATCH /filtering/clients/{name}`.
    PatchClient {
        name: String,
        #[schema(value_type = Object)]
        patch: serde_json::Value,
    },
    /// `DELETE /filtering/clients/{name}`.
    DeleteClient { name: String },
}

/// A renamed client: `(old, new)`.
type Rename = Option<(String, String)>;

impl PreviewChange {
    /// What the edit's own endpoint requires.
    fn access(&self) -> Access {
        match self {
            PreviewChange::DeleteRewrite { .. }
            | PreviewChange::DeleteList { .. }
            | PreviewChange::DeleteGroup { .. }
            | PreviewChange::DeleteClient { .. } => Access::Delete,
            _ => Access::Modify,
        }
    }

    /// The checks the endpoint makes before its edit (and the cleaning of a merge patch).
    fn precheck(&mut self, server: &Server) -> ApiResult<()> {
        match self {
            PreviewChange::Options { body } => {
                for h in body.hosts_files.iter().flatten() {
                    check_local_file(server, h, true)?;
                }
            }
            PreviewChange::PutGlobal { body } => check_rules(&body.rules)?,
            PreviewChange::PatchGlobal { patch }
            | PreviewChange::PatchGroup { patch, .. }
            | PreviewChange::PatchClient { patch, .. } => {
                *patch = clean_patch(std::mem::take(patch))?;
            }
            PreviewChange::PutRules { body } => check_rules(&clean_rules(body.rules.clone()))?,
            PreviewChange::QuickRule { body } => {
                quick_rule_input(body)?;
            }
            PreviewChange::AddList { body } => {
                check_local_file(server, &body.url, false)?;
                check_mode(body.kind, body.mode)?;
            }
            PreviewChange::PutList { body, .. } => {
                check_local_file(server, &body.url, false)?;
                check_mode(body.kind, body.mode)?;
            }
            PreviewChange::AddGroup { body } | PreviewChange::PutGroup { body, .. } => {
                check_rules(&body.policy.rules)?;
            }
            PreviewChange::AddClient { body } | PreviewChange::PutClient { body, .. } => {
                check_rules(&body.policy.rules)?;
            }
            PreviewChange::PutRewrites { .. }
            | PreviewChange::AddRewrite { .. }
            | PreviewChange::DeleteRewrite { .. }
            | PreviewChange::DeleteList { .. }
            | PreviewChange::DeleteGroup { .. }
            | PreviewChange::DeleteClient { .. } => {}
        }
        Ok(())
    }

    /// Applies the edit to `f`; a changed client name is returned as `(old, new)`.
    fn apply(self, f: &mut FilteringSection) -> Result<Rename, EditError> {
        let renamed = |(old, c): (String, ClientConfig)| (old != c.name).then_some((old, c.name));
        match self {
            PreviewChange::Options { body } => apply_options(f, body)?,
            PreviewChange::PutGlobal { body } => apply_put_global(f, body),
            PreviewChange::PatchGlobal { patch } => apply_patch_global(f, &patch)?,
            PreviewChange::PutRules { body } => apply_put_rules(f, clean_rules(body.rules)),
            PreviewChange::QuickRule { body } => {
                let (domain, block) =
                    quick_rule_input(&body).map_err(|e| EditError::Invalid(e.message))?;
                let client = body.client.filter(|c| !c.is_empty());
                let group = body.group.filter(|g| !g.is_empty());
                apply_quick_rule(f, &domain, block, client.as_deref(), group.as_deref())?;
            }
            PreviewChange::PutRewrites { body } => apply_put_rewrites(f, body),
            PreviewChange::AddRewrite { body } => apply_add_rewrite(f, body)?,
            PreviewChange::DeleteRewrite { body } => apply_delete_rewrite(f, body)?,
            PreviewChange::AddList { body } => {
                apply_add_list(f, body)?;
            }
            PreviewChange::PutList { id, body } => {
                apply_put_list(f, id, body)?;
            }
            PreviewChange::DeleteList { id } => apply_delete_list(f, id)?,
            PreviewChange::AddGroup { body } => {
                apply_add_group(f, body)?;
            }
            PreviewChange::PutGroup { name, body } => {
                apply_put_group(f, &name, body)?;
            }
            PreviewChange::PatchGroup { name, patch } => {
                apply_patch_group(f, &name, &patch)?;
            }
            PreviewChange::DeleteGroup { name } => {
                apply_delete_group(f, &name)?;
            }
            PreviewChange::AddClient { body } => {
                apply_add_client(f, body)?;
            }
            PreviewChange::PutClient { name, body } => {
                return Ok(renamed(apply_put_client(f, &name, body)?));
            }
            PreviewChange::PatchClient { name, patch } => {
                return Ok(renamed(apply_patch_client(f, &name, &patch)?));
            }
            PreviewChange::DeleteClient { name } => {
                apply_delete_client(f, &name)?;
            }
        }
        Ok(None)
    }
}

/// Sets the flag when dropped: the request went away (or the preview is over).
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Previews a filtering change against this node's query log: the last `hours` of logged
/// queries are decided under the current configuration and under the changed one, and only the
/// differences are reported. Nothing is saved or applied. One preview at a time.
#[utoipa::path(post, path = "/filtering/preview", tag = "filtering", request_body = PreviewRequest,
    responses((status = 200, body = PreviewReport), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Another preview is running, or the query log is off"),
        (status = 502, body = ErrorBody, description = "A list couldn't be downloaded")),
    security(("session" = []), ("token" = [])))]
pub(super) async fn preview(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<PreviewRequest>,
) -> ApiResult<Json<PreviewReport>> {
    let mut change = req.change;
    auth.require(Section::Logs, Access::View)?;
    auth.require(Section::Filtering, change.access())?;
    let server = s.server()?;
    let stats = server
        .pipeline
        .stats()
        .filter(|st| st.settings().query_log.enabled)
        .cloned()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "query_log_off",
                "the query log is off: there is nothing to preview against",
            )
        })?;
    // A preview whose request was cancelled (a changed window, a closed dialog) is stopping:
    // give it a moment to let go.
    let slot = server
        .filters
        .preview_slot(PREVIEW_HANDOVER)
        .await
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::CONFLICT,
                "preview_busy",
                "another preview is running; try again when it ends",
            )
        })?;
    let cancel = slot.cancel_flag();
    let _on_drop = CancelOnDrop(cancel.clone());
    change.precheck(server)?;

    let reloader = server.reloader.clone();
    let (candidate, rename) = netronym_server::audit::spawn_blocking(move || {
        reloader.preview_filtering(|f| change.apply(f))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::from)?;

    let hours = req.hours.unwrap_or(DEFAULT_HOURS).clamp(1, 168);
    let until = Timestamp::now();
    let since = until
        .checked_sub(SignedDuration::from_hours(i64::from(hours)))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let (current, base) = server.filters.serving();
    if candidate == current {
        return Ok(Json(PreviewReport::no_change(since, until)));
    }

    for l in &candidate.lists {
        check_list_url(l).map_err(ApiError::bad_request)?;
    }
    let texts = list_texts(server, &current, &candidate).await?;
    let job = Job {
        base,
        current,
        candidate,
        texts,
        anonymized: stats.settings().query_log.anonymize_client_ip,
        stats,
        clients: server.pipeline.clients().clone(),
        limits: Limits {
            since,
            until,
            max_rows: req
                .max_rows
                .unwrap_or(DEFAULT_MAX_ROWS)
                .clamp(1_000, 2_000_000),
            time_budget: Duration::from_secs(u64::from(
                req.time_budget_secs
                    .unwrap_or(DEFAULT_BUDGET_SECS)
                    .clamp(1, 60),
            )),
        },
        rename,
    };

    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("filter-preview".into())
        .spawn(move || {
            let _slot = slot;
            let _ = tx.send(netronym_server::preview::run(job, &cancel));
        })
        .map_err(|e| ApiError::internal(format!("cannot start the preview: {e}")))?;
    let report = rx
        .await
        .map_err(|_| ApiError::internal("the preview stopped unexpectedly"))?
        .map_err(|e| match e {
            PreviewError::Build(m) => ApiError::bad_request(m),
            PreviewError::Replay(m) => ApiError::internal(m),
        })?;
    Ok(Json(report))
}

/// The text of the lists the candidate needs compiled: the stored copy when there is one for
/// the list's URL, else a fresh fetch into memory.
async fn list_texts(
    server: &Server,
    current: &FilteringSection,
    candidate: &FilteringSection,
) -> ApiResult<BTreeMap<u32, String>> {
    let needs = preview_needs(current, candidate);
    let mut texts = BTreeMap::new();
    if needs.is_empty() {
        return Ok(texts);
    }
    let http = server
        .pipeline
        .recursor()
        .http_settings(server.filters.store().max_size());
    for (id, need) in needs {
        let Some(l) = candidate.lists.iter().find(|l| l.id == id) else {
            continue;
        };
        let stored = match need {
            ListNeed::Stored => {
                let store = server.filters.store();
                let url = l.url.clone();
                netronym_server::audit::spawn_blocking(move || store.stored_text(id, &url))
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?
            }
            ListNeed::Fetch => None,
        };
        let text = match stored {
            Some(t) => t,
            None => server
                .filters
                .store()
                .fetch_text(l, &http)
                .await
                .map_err(|e| {
                    ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "list_download_failed",
                        format!("list {id} couldn't be downloaded: {e}"),
                    )
                })?,
        };
        texts.insert(id, text);
    }
    Ok(texts)
}
