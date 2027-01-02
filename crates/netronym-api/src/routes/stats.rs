//! The dashboard's statistics and the query log (`netronym-stats`).

use std::sync::Arc;

use axum::Json;
use axum::extract::{Query, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use netronym_client::CheckResult;
use netronym_stats::{ClientActivity, LogRow, Page, Search, Span, Stats, Summary};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(summary, clear_stats))
        .routes(routes!(level_counts))
        .routes(routes!(query_log, clear_query_log))
        .routes(routes!(export_query_log))
        .routes(routes!(client_activity))
        .routes(routes!(upstream_health))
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
    let rows = netronym_server::audit::spawn_blocking(move || st.client_activity(since, limit))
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

pub(crate) fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn to_csv(rows: &[LogRow]) -> String {
    let mut out = String::from(
        "time,client,client_name,group,protocol,qname,qtype,rcode,kind,reason,rule,list,service,answer,elapsed_ms,upstream,dnssec,persistent,dns_client_id\n",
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
            r.persistent.to_string(),
            o(&r.dns_client_id),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Downloads the query log entries matching the filters (newest first, at most 100,000) as CSV
/// or JSON Lines.
#[utoipa::path(get, path = "/querylog/export", tag = "stats", params(Search, ExportQuery),
    responses((status = 200, content((String = "text/csv"), (String = "application/jsonl"))),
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
    let rows = netronym_server::audit::spawn_blocking(move || st.export(&q, EXPORT_MAX))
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

pub(crate) fn stats(s: &ApiState) -> ApiResult<Arc<Stats>> {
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

pub(crate) fn parse_time(s: &str) -> ApiResult<i64> {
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
    let sum = netronym_server::audit::spawn_blocking(move || match range {
        Some((since, until)) => st.summary_between(since, until, top),
        None => st.summary_with(span, top),
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::bad_request)?;
    Ok(sum)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LevelCountsQuery {
    /// `hour`, `day`, `week`, `month`, `year`. Default `day`.
    #[serde(default)]
    #[param(inline)]
    span: Option<Span>,
    /// A custom range instead of `span`: from this time (RFC 3339 or Unix milliseconds), per
    /// hour up to 7 days, else per day.
    #[serde(default)]
    since: Option<String>,
    /// The end of the custom range (default now).
    #[serde(default)]
    until: Option<String>,
    /// In a cluster: another node's name, or `cluster` for every node added up (by id).
    #[serde(default)]
    node: Option<String>,
}

/// The queries of one client or group.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct LevelCount {
    /// The client's or group's id.
    id: String,
    name: String,
    /// Queries counted in the range.
    queries: u64,
    /// Of which blocked.
    blocked: u64,
}

/// Queries and blocked queries of every persistent client and group over a range.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct LevelCounts {
    /// The range covered, whole intervals as in `/stats` (Unix milliseconds).
    since_ms: i64,
    until_ms: i64,
    /// Every persistent client, by name; zeros included.
    clients: Vec<LevelCount>,
    /// Every group, by name; zeros included.
    groups: Vec<LevelCount>,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    unreachable_nodes: Vec<String>,
}

impl LevelCounts {
    /// Adds another node's counts, by id (the configuration is shared, so ids agree).
    fn add(&mut self, o: &LevelCounts) {
        for (mine, theirs) in [
            (&mut self.clients, &o.clients),
            (&mut self.groups, &o.groups),
        ] {
            for t in theirs {
                if let Some(m) = mine.iter_mut().find(|m| m.id == t.id) {
                    m.queries += t.queries;
                    m.blocked += t.blocked;
                }
            }
        }
    }
}

/// Queries and blocked queries per persistent client and per group over a span, counted by id so
/// that a rename keeps the history. Clients whose policy turns statistics off are not counted.
#[utoipa::path(get, path = "/stats/clients", tag = "stats", params(LevelCountsQuery),
    responses((status = 200, body = LevelCounts), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 502, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn level_counts(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<LevelCountsQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<LevelCounts>> {
    use crate::clusterview::{self, Target};
    auth.require(Section::Dashboard, Access::View)?;
    let path = format!("stats/clients?{}", clusterview::local_query(raw.as_deref()));
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let mut sum = local_level_counts(&s, &q).await?;
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), path.clone()));
            for (n, a) in clusterview::get_all::<LevelCounts>(&cs, asks, user).await {
                match a {
                    Ok(other) => sum.add(&other),
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster counts");
                        sum.unreachable_nodes.push(n.name.clone());
                    }
                }
            }
            return Ok(Json(sum));
        }
    }
    Ok(Json(local_level_counts(&s, &q).await?))
}

async fn local_level_counts(s: &ApiState, q: &LevelCountsQuery) -> ApiResult<LevelCounts> {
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
    let (counts, since_ms, until_ms) =
        netronym_server::audit::spawn_blocking(move || match range {
            Some((since, until)) => st.counts_between(since, until),
            None => st.span_counts_in(span),
        })
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::bad_request)?;
    // The applied configuration names them; ids no longer configured are left out.
    let config = s.server()?.filters.section().config;
    let tally = |t: &netronym_stats::Tally, id: &str| t.get(id).copied().unwrap_or(0);
    let mut clients: Vec<LevelCount> = config
        .clients
        .iter()
        .filter(|c| !c.id.is_empty())
        .map(|c| LevelCount {
            id: c.id.clone(),
            name: c.name.clone(),
            queries: tally(&counts.client_ids, &c.id),
            blocked: tally(&counts.blocked_client_ids, &c.id),
        })
        .collect();
    let mut groups: Vec<LevelCount> = config
        .groups
        .iter()
        .filter(|g| !g.id.is_empty())
        .map(|g| LevelCount {
            id: g.id.clone(),
            name: g.name.clone(),
            queries: tally(&counts.group_ids, &g.id),
            blocked: tally(&counts.blocked_group_ids, &g.id),
        })
        .collect();
    for list in [&mut clients, &mut groups] {
        list.sort_by_key(|c| c.name.to_lowercase());
    }
    Ok(LevelCounts {
        since_ms,
        until_ms,
        clients,
        groups,
        unreachable_nodes: Vec::new(),
    })
}

/// Deletes the statistics.
#[utoipa::path(delete, path = "/stats", tag = "stats",
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn clear_stats(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<StatusCode> {
    auth.require(Section::Dashboard, Access::Delete)?;
    let st = stats(&s)?;
    netronym_server::audit::spawn_blocking(move || st.clear_stats())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.visuals.clear();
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
    netronym_server::audit::spawn_blocking(move || st.search(&q))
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
    netronym_server::audit::spawn_blocking(move || st.clear_log())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.visuals.clear();
    tracing::info!(user = %auth.0.username, "query log cleared");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UpstreamHealthQuery {
    /// In a cluster: another node's name, or `cluster` for every node's upstreams.
    #[serde(default)]
    node: Option<String>,
}

/// One upstream's health over the last five to ten minutes (the breaker and the average
/// latency excepted).
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamHealth {
    /// The address as configured.
    address: String,
    /// The node, in a cluster view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    /// `forwarder`, `backup`, `fallback`, `private_ptr`, `group` or `conditional`.
    roles: Vec<String>,
    weight: u32,
    backup: bool,
    /// `closed` (in use), `open` (skipped until a probe answers) or `half_open` (being probed).
    breaker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    open_for_seconds: Option<f64>,
    consecutive_failures: u32,
    /// Moving average of the response time (milliseconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ewma_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p50_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p95_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    p99_ms: Option<f64>,
    requests: u64,
    /// Failures and error RCODEs over requests, 0 to 1.
    error_rate: f64,
    /// Timeouts over requests, 0 to 1.
    timeout_rate: f64,
    /// This upstream's share of the responses returned from upstreams, 0 to 1.
    share: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_used_seconds_ago: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_failure_seconds_ago: Option<f64>,
    /// DNSSEC verdicts of this upstream's validated answers since start (with validation on).
    dnssec: UpstreamDnssec,
    /// Extended DNS Error codes in this upstream's answers since start, most first.
    ede: Vec<UpstreamEde>,
    /// Second-opinion results for answers this upstream gave, since start.
    checks: UpstreamCheckCounts,
}

/// DNSSEC verdicts, counted per validated answer.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamDnssec {
    secure: u64,
    insecure: u64,
    bogus: u64,
    indeterminate: u64,
}

/// One Extended DNS Error code (RFC 8914) an upstream has put in its answers.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamEde {
    code: u16,
    /// The registry's name for the code.
    name: String,
    /// Answers carrying it.
    count: u64,
}

/// What asking another upstream the same question found, for answers this upstream gave.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamCheckCounts {
    /// Both answers agree (an address or CNAME target in common, or the same response code).
    same: u64,
    /// Both had addresses and none in common (CDNs answer per resolver): informational.
    different_addresses: u64,
    /// Different response codes, neither side filtering.
    different_rcode: u64,
    /// This upstream gave no real address where the other did.
    filtered: u64,
    /// The other upstream gave no real address where this one did.
    reference_filtered: u64,
    /// The other side timed out, failed or gave an unusable response code.
    unanswered: u64,
    /// Answered checks among the last 64.
    recent: u32,
    /// Of those, `filtered` or `different_rcode`.
    recent_significant: u32,
}

/// The second-opinion checks (`[upstream_check]`).
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamCheckReport {
    enabled: bool,
    /// One forwarded question in this many is checked.
    sample_every: u32,
    /// The upstream checked against; absent: another forwarder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reference: Option<String>,
    /// Whether names are kept in `recent` (they are while `[query_log] enabled` is on).
    examples: bool,
    /// Checks skipped for lack of another upstream or of a free slot (8 run at once), or because
    /// the answer was not one upstream's alone (a CNAME chain across servers or the cache).
    skipped: u64,
    /// The latest disagreements, newest first (at most 50).
    recent: Vec<UpstreamDisagreement>,
}

/// One answer that differed from another upstream's.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamDisagreement {
    /// When, as RFC 3339.
    at: String,
    /// The node, in a cluster view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    node: Option<String>,
    name: String,
    #[serde(rename = "type")]
    qtype: String,
    /// `different_addresses`, `different_rcode`, `filtered` or `reference_filtered`.
    result: String,
    /// The upstream whose answer was checked.
    upstream: String,
    /// Its answer, for example `NOERROR 192.0.2.1`.
    answer: String,
    /// The upstream asked again.
    reference: String,
    reference_answer: String,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct UpstreamHealthReport {
    /// The longest time the figures cover.
    window_seconds: u64,
    /// The forwarding strategy.
    strategy: String,
    upstreams: Vec<UpstreamHealth>,
    checks: UpstreamCheckReport,
}

fn ms(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

pub(crate) fn health_report(
    snapshots: Vec<netronym_client::HealthSnapshot>,
    strategy: &str,
    checks: Option<netronym_server::upstreamcheck::CheckView>,
) -> UpstreamHealthReport {
    let wins: u64 = snapshots.iter().map(|u| u.window_wins).sum();
    let rate = |n: u64, of: u64| {
        if of == 0 {
            0.0
        } else {
            (n as f64 / of as f64).min(1.0)
        }
    };
    let upstreams = snapshots
        .into_iter()
        .map(|u| {
            let failures = u.window_timeouts + u.window_network + u.window_bad;
            let q = &u.quality;
            UpstreamHealth {
                address: u.key,
                node: None,
                roles: u.roles,
                weight: u.weight,
                backup: u.backup,
                breaker: u.breaker.as_str().to_string(),
                open_for_seconds: u.open_for.map(|d| d.as_secs_f64()),
                consecutive_failures: u.consecutive_failures,
                ewma_ms: u.ewma.map(ms),
                p50_ms: u.p50.map(ms),
                p95_ms: u.p95.map(ms),
                p99_ms: u.p99.map(ms),
                requests: u.window_requests,
                error_rate: rate(failures + u.window_error_rcodes, u.window_requests),
                timeout_rate: rate(u.window_timeouts, u.window_requests),
                share: rate(u.window_wins, wins),
                last_used_seconds_ago: u.last_used.map(|d| d.as_secs_f64()),
                last_failure_seconds_ago: u.last_failure.map(|d| d.as_secs_f64()),
                dnssec: UpstreamDnssec {
                    secure: q.dnssec[0],
                    insecure: q.dnssec[1],
                    bogus: q.dnssec[2],
                    indeterminate: q.dnssec[3],
                },
                ede: q
                    .ede
                    .iter()
                    .map(|(code, count)| UpstreamEde {
                        code: *code,
                        name: netronym_client::quality::ede_name(*code).to_string(),
                        count: *count,
                    })
                    .collect(),
                checks: UpstreamCheckCounts {
                    same: q.checks[CheckResult::Same as usize],
                    different_addresses: q.checks[CheckResult::DifferentAddresses as usize],
                    different_rcode: q.checks[CheckResult::DifferentRcode as usize],
                    filtered: q.checks[CheckResult::Filtered as usize],
                    reference_filtered: q.checks[CheckResult::ReferenceFiltered as usize],
                    unanswered: q.checks[CheckResult::Unanswered as usize],
                    recent: q.recent_checks,
                    recent_significant: q.recent_significant,
                },
            }
        })
        .collect();
    let checks = match checks {
        Some(c) => UpstreamCheckReport {
            enabled: true,
            sample_every: c.sample_every,
            reference: c.reference,
            examples: c.examples,
            skipped: c.skipped,
            recent: c
                .recent
                .into_iter()
                .map(|d| UpstreamDisagreement {
                    at: d.at.to_string(),
                    node: None,
                    name: d.name,
                    qtype: d.qtype,
                    result: d.result.label().to_string(),
                    upstream: d.upstream,
                    answer: d.answer,
                    reference: d.reference,
                    reference_answer: d.reference_answer,
                })
                .collect(),
        },
        None => UpstreamCheckReport {
            enabled: false,
            sample_every: 0,
            reference: None,
            examples: false,
            skipped: 0,
            recent: Vec::new(),
        },
    };
    UpstreamHealthReport {
        window_seconds: netronym_client::health::STATS_WINDOW_SECONDS,
        strategy: strategy.to_string(),
        upstreams,
        checks,
    }
}

/// Latency percentiles, error and timeout rates, circuit breaker state and share of traffic of
/// every upstream (forwarders, backups, fallback, group upstreams, conditional forwarders).
#[utoipa::path(get, path = "/stats/upstreams", tag = "stats", params(UpstreamHealthQuery),
    responses((status = 200, body = UpstreamHealthReport), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn upstream_health(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<UpstreamHealthQuery>,
) -> ApiResult<Json<UpstreamHealthReport>> {
    use crate::clusterview::{self, Target};
    auth.require(Section::Dashboard, Access::View)?;
    let user = &auth.0.username;
    let local = || -> ApiResult<UpstreamHealthReport> {
        let pipeline = s.server()?.pipeline.clone();
        Ok(health_report(
            pipeline.upstream_health(),
            pipeline.recursor().settings().forwarder_strategy.as_str(),
            pipeline.upstream_checks(),
        ))
    };
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => Ok(Json(local()?)),
        Target::Node(cs, node) => {
            let mut r: UpstreamHealthReport =
                clusterview::get_one(&cs, &node, "stats/upstreams", user).await?;
            for u in &mut r.upstreams {
                u.node = Some(node.name.clone());
            }
            for d in &mut r.checks.recent {
                d.node = Some(node.name.clone());
            }
            Ok(Json(r))
        }
        Target::Cluster(cs) => {
            let mut report = local()?;
            if let Some(me) = cs.nodes.iter().find(|n| n.id == cs.self_id) {
                for u in &mut report.upstreams {
                    u.node = Some(me.name.clone());
                }
                for d in &mut report.checks.recent {
                    d.node = Some(me.name.clone());
                }
            }
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), "stats/upstreams".to_string()));
            for (n, a) in clusterview::get_all::<UpstreamHealthReport>(&cs, asks, user).await {
                match a {
                    Ok(r) => {
                        report
                            .upstreams
                            .extend(r.upstreams.into_iter().map(|mut u| {
                                u.node = Some(n.name.clone());
                                u
                            }));
                        let c = &mut report.checks;
                        if !c.enabled && r.checks.enabled {
                            c.sample_every = r.checks.sample_every;
                            c.reference = r.checks.reference;
                        }
                        c.enabled |= r.checks.enabled;
                        c.examples |= r.checks.examples;
                        c.skipped += r.checks.skipped;
                        c.recent.extend(r.checks.recent.into_iter().map(|mut d| {
                            d.node = Some(n.name.clone());
                            d
                        }));
                    }
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster upstream health");
                    }
                }
            }
            let when = |d: &UpstreamDisagreement| d.at.parse::<jiff::Timestamp>().ok();
            report
                .checks
                .recent
                .sort_by_key(|d| std::cmp::Reverse(when(d)));
            report.checks.recent.truncate(50);
            Ok(Json(report))
        }
    }
}
