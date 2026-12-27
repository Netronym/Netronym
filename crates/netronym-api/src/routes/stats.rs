//! The dashboard's statistics and the query log (`netronym-stats`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use netronym_stats::{ClientActivity, LogRow, Page, Search, Span, Stats, Summary};
use serde::Deserialize;
use utoipa::IntoParams;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(summary, clear_stats))
        .routes(routes!(query_log, clear_query_log))
        .routes(routes!(export_query_log))
        .routes(routes!(client_activity))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ActivityQuery {
    /// Only queries since this time (RFC 3339 or Unix milliseconds); default the last 24 hours.
    #[serde(default)]
    since: Option<String>,
    /// At most this many clients (default 1000).
    #[serde(default)]
    limit: Option<u32>,
}

/// Every client address in the query log: queries, blocked queries, first and last seen.
#[utoipa::path(get, path = "/querylog/clients", tag = "stats", params(ActivityQuery),
    responses((status = 200, body = Vec<ClientActivity>), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn client_activity(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<ActivityQuery>,
) -> ApiResult<Json<Vec<ClientActivity>>> {
    auth.require(Section::Logs, Access::View)?;
    let st = stats(&s)?;
    let since = match q.since.as_deref().filter(|s| !s.is_empty()) {
        Some(t) => parse_time(t)?,
        None => netronym_stats::now_ms() - 86_400_000,
    };
    let limit = q.limit.unwrap_or(1000);
    let rows = tokio::task::spawn_blocking(move || st.client_activity(since, limit))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?;
    Ok(Json(rows))
}

/// The most entries one export returns.
const EXPORT_MAX: usize = 100_000;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// `csv` (default) or `jsonl` (one JSON object per line).
    #[serde(default)]
    format: Option<String>,
}

fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn to_csv(rows: &[LogRow]) -> String {
    let mut out = String::from(
        "time,client,client_name,group,protocol,qname,qtype,rcode,kind,reason,rule,list,service,answer,elapsed_ms,upstream,dnssec\n",
    );
    for r in rows {
        let time = jiff::Timestamp::from_millisecond(r.time_ms)
            .map(|t| t.to_string())
            .unwrap_or_default();
        let o = |v: &Option<String>| v.as_deref().map(csv_field).unwrap_or_default();
        let fields = [
            time,
            csv_field(&r.client),
            o(&r.client_name),
            o(&r.group),
            csv_field(&r.protocol),
            csv_field(&r.qname),
            csv_field(&r.qtype),
            csv_field(&r.rcode),
            r.kind.as_str().to_string(),
            o(&r.reason),
            o(&r.rule),
            r.list.map(|l| l.to_string()).unwrap_or_default(),
            o(&r.service),
            o(&r.answer),
            format!("{:.3}", f64::from(r.elapsed_us) / 1000.0),
            o(&r.upstream),
            r.dnssec.map(|d| d.to_string()).unwrap_or_default(),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Downloads the query log entries matching the filters (newest first, at most 100,000) as CSV
/// or JSON Lines.
#[utoipa::path(get, path = "/querylog/export", tag = "stats", params(Search, ExportQuery),
    responses((status = 200, content_type = "text/csv", body = String),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn export_query_log(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<Search>,
    Query(f): Query<ExportQuery>,
) -> ApiResult<Response> {
    auth.require(Section::Logs, Access::View)?;
    let jsonl = match f.format.as_deref() {
        None | Some("") | Some("csv") => false,
        Some("jsonl") => true,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "format must be csv or jsonl, not {other:?}"
            )));
        }
    };
    let st = stats(&s)?;
    let rows = tokio::task::spawn_blocking(move || st.export(&q, EXPORT_MAX))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::bad_request)?;
    let (body, kind, ext) = if jsonl {
        let mut out = String::new();
        for r in &rows {
            out.push_str(&serde_json::to_string(r).unwrap_or_default());
            out.push('\n');
        }
        (out, "application/jsonl; charset=utf-8", "jsonl")
    } else {
        (to_csv(&rows), "text/csv; charset=utf-8", "csv")
    };
    Ok((
        [
            (header::CONTENT_TYPE, kind.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"netronym-querylog.{ext}\""),
            ),
        ],
        body,
    )
        .into_response())
}

fn stats(s: &ApiState) -> ApiResult<Arc<Stats>> {
    s.server()?.pipeline.stats().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "statistics are not running",
        )
    })
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct SummaryQuery {
    /// `hour` (per minute), `day`, `week` (per hour), `month`, `year` (per day). Default `day`.
    #[serde(default)]
    #[param(inline)]
    span: Option<Span>,
    /// Entries per top list (default 10, at most 100).
    #[serde(default)]
    limit: Option<usize>,
    /// A custom range instead of `span`: from this time (RFC 3339 or Unix milliseconds),
    /// per hour up to 7 days, else per day.
    #[serde(default)]
    since: Option<String>,
    /// The end of the custom range (default now).
    #[serde(default)]
    until: Option<String>,
    /// In a cluster: another node's name, or `cluster` for every node added up.
    #[serde(default)]
    node: Option<String>,
}

fn parse_time(s: &str) -> ApiResult<i64> {
    if let Ok(ms) = s.parse::<i64>() {
        return Ok(ms);
    }
    s.parse::<jiff::Timestamp>()
        .map(|t| t.as_millisecond())
        .map_err(|e| ApiError::bad_request(format!("invalid time {s:?}: {e}")))
}

/// Counters, a series and the top lists over a span, up to now.
#[utoipa::path(get, path = "/stats", tag = "stats", params(SummaryQuery),
    responses((status = 200, body = Summary), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn summary(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<SummaryQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Summary>> {
    use crate::clusterview::{self, Target};
    auth.require(Section::Dashboard, Access::View)?;
    let top = q.limit.unwrap_or(netronym_stats::TOP_SHOWN);
    let path = format!("stats?{}", clusterview::local_query(raw.as_deref()));
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let mut parts = vec![local_summary(&s, &q, top).await?];
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), path.clone()));
            let answers = clusterview::get_all::<Summary>(&cs, asks, user).await;
            let mut unreachable = Vec::new();
            for (n, a) in answers {
                match a {
                    Ok(sum) => parts.push(sum),
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster dashboard");
                        unreachable.push(n.name.clone());
                    }
                }
            }
            let mut m = netronym_stats::merge::summaries(&parts, top.min(netronym_stats::TOP_MAX));
            m.unreachable_nodes = unreachable;
            return Ok(Json(m));
        }
    }
    Ok(Json(local_summary(&s, &q, top).await?))
}

async fn local_summary(s: &ApiState, q: &SummaryQuery, top: usize) -> ApiResult<Summary> {
    let st = stats(s)?;
    let span = q.span.unwrap_or(Span::Day);
    let range = match q.since.as_deref().filter(|s| !s.is_empty()) {
        Some(since) => Some((
            parse_time(since)?,
            match q.until.as_deref().filter(|s| !s.is_empty()) {
                Some(u) => parse_time(u)?,
                None => netronym_stats::now_ms(),
            },
        )),
        None => None,
    };
    let sum = tokio::task::spawn_blocking(move || match range {
        Some((since, until)) => st.summary_between(since, until, top),
        None => st.summary_with(span, top),
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;
    Ok(sum)
}

/// Deletes the statistics.
#[utoipa::path(delete, path = "/stats", tag = "stats",
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn clear_stats(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<StatusCode> {
    auth.require(Section::Dashboard, Access::Delete)?;
    let st = stats(&s)?;
    tokio::task::spawn_blocking(move || st.clear_stats())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tracing::info!(user = %auth.0.username, "statistics cleared");
    Ok(StatusCode::NO_CONTENT)
}

/// Searches the query log, newest first.
#[utoipa::path(get, path = "/querylog", tag = "stats", params(Search, NodeView),
    responses((status = 200, body = Page), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn query_log(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<Search>,
    Query(view): Query<NodeView>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Page>> {
    use crate::clusterview::{self, Target};
    use netronym_stats::merge;
    auth.require(Section::Logs, Access::View)?;
    let user = &auth.0.username;
    let base = clusterview::local_query(raw.as_deref());
    match clusterview::target(&s, view.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            let before = q.before.map(|b| format!("&before={b}")).unwrap_or_default();
            let path = format!("querylog?{base}{before}");
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let cursor = match view.cursor.as_deref().filter(|c| !c.is_empty()) {
                Some(c) => merge::parse_cursor(c).map_err(ApiError::bad_request)?,
                None => merge::Cursor::new(),
            };
            let limit = q.limit.unwrap_or(100).clamp(1, 1000) as usize;
            let mut asks = Vec::new();
            let mut befores = std::collections::HashMap::new();
            let mut answers = Vec::new();
            for n in &cs.nodes {
                let before = match cursor.get(&n.id) {
                    Some(None) => continue,
                    Some(Some(b)) => Some(*b),
                    None => None,
                };
                befores.insert(n.id, before);
                if n.id == cs.self_id {
                    let mut q = q.clone();
                    q.before = before;
                    answers.push((n.clone(), local_search(&s, q).await.map_err(|e| e.message)));
                } else {
                    let b = before.map(|b| format!("&before={b}")).unwrap_or_default();
                    asks.push((n.clone(), format!("querylog?{base}{b}")));
                }
            }
            answers.extend(clusterview::get_all::<Page>(&cs, asks, user).await);
            let mut parts = Vec::new();
            let mut unreachable = Vec::new();
            for (n, page) in answers {
                match page {
                    Ok(page) => parts.push(merge::NodePage {
                        id: n.id,
                        name: n.name.clone(),
                        before: befores.get(&n.id).copied().flatten(),
                        page,
                    }),
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster query log");
                        unreachable.push(n.name.clone());
                    }
                }
            }
            let (entries, cursor) = merge::pages(cursor, parts, limit);
            return Ok(Json(Page {
                entries,
                next: None,
                cursor,
                unreachable_nodes: unreachable,
            }));
        }
    }
    Ok(Json(local_search(&s, q).await?))
}

async fn local_search(s: &ApiState, q: Search) -> ApiResult<Page> {
    let st = stats(s)?;
    tokio::task::spawn_blocking(move || st.search(&q))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::bad_request)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct NodeView {
    /// In a cluster: another node's name, or `cluster` for every node's log merged (newest
    /// first, each entry naming its node; page with `cursor`).
    #[serde(default)]
    node: Option<String>,
    /// With `node=cluster`: the previous page's `cursor`.
    #[serde(default)]
    cursor: Option<String>,
}

/// Deletes the query log.
#[utoipa::path(delete, path = "/querylog", tag = "stats",
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn clear_query_log(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<StatusCode> {
    auth.require(Section::Logs, Access::Delete)?;
    let st = stats(&s)?;
    tokio::task::spawn_blocking(move || st.clear_log())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    tracing::info!(user = %auth.0.username, "query log cleared");
    Ok(StatusCode::NO_CONTENT)
}
