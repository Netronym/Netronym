//! The resolver cache: browse it by
//! name, remove a name and everything below it, or empty it. The caches of groups' and
//! clients' own upstreams are included.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use netronym_proto::{Name, Rtype};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

/// The most child names one listing returns.
const MAX_CHILDREN: usize = 1000;

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list, flush))
        .routes(routes!(delete_name))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// The name to show (default the root).
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct CachedRecord {
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    /// Seconds left.
    ttl: u32,
    /// The data in zone file form.
    rdata: String,
}

#[derive(Serialize, ToSchema)]
pub struct CacheListing {
    /// The name shown, with the final dot.
    name: String,
    /// Entries in every cache.
    total_entries: u64,
    /// Names one label below with entries at or below them.
    children: Vec<String>,
    /// Whether there were more than 1000 children.
    truncated: bool,
    /// The resolver cache's records at the name.
    records: Vec<CachedRecord>,
    /// Whether the main cache is the right size, from its own counters since start (this node
    /// only). Absent when `[cache] sizing_advice` is off.
    #[serde(skip_serializing_if = "Option::is_none")]
    sizing: Option<CacheSizing>,
}

/// An estimate of whether the main cache is the right size.
#[derive(Serialize, ToSchema)]
pub struct CacheSizing {
    /// `learning`, `grow`, `ok`, `shrink` or `unlimited`.
    verdict: String,
    /// The advice, one or two sentences.
    advice: String,
    /// Client lookups counted since start.
    lookups: u64,
    /// Lookups answered from the cache.
    hits: u64,
    /// `hits` as a share of `lookups`.
    hit_percent: f64,
    entries: u64,
    /// The most entries held at once since start.
    peak_entries: u64,
    maximum_entries: u64,
    /// Entries evicted to stay under `maximum_entries` since start.
    evictions: u64,
    steps: Vec<CacheSizingStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    suggested_maximum_entries: Option<u64>,
}

/// What a larger cache would have gained.
#[derive(Serialize, ToSchema)]
pub struct CacheSizingStep {
    /// 125, 150 or 200.
    size_percent: u32,
    /// `maximum_entries` at that size.
    entries: u64,
    /// Estimated extra lookups answered from memory since start.
    extra_hits: u64,
    /// The same as a share of lookups, in percentage points.
    extra_hit_percent: f64,
}

fn parse_name(s: &str) -> ApiResult<Name> {
    let s = s.trim();
    let s = if s.is_empty() { "." } else { s };
    let text = if s.ends_with('.') {
        s.to_string()
    } else {
        format!("{s}.")
    };
    text.parse::<Name>()
        .map_err(|e| ApiError::bad_request(format!("invalid name {s:?}: {e}")))
}

/// Shows the cache at a name: its records and the names below it.
#[utoipa::path(get, path = "/cache", tag = "cache", params(ListQuery),
    responses((status = 200, body = CacheListing), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<CacheListing>> {
    auth.require(Section::Cache, Access::View)?;
    let server = s.server()?;
    let name = parse_name(q.name.as_deref().unwrap_or(""))?;
    let cache = server.pipeline.recursor().cache().clone();
    let (children, truncated) = cache.children(&name, MAX_CHILDREN);
    let mut records: Vec<CachedRecord> = cache
        .list_records(&name)
        .into_iter()
        .filter(|r| r.rtype != Rtype::OPT)
        .map(|r| {
            let text = r.to_string();
            CachedRecord {
                name: r.name.to_string(),
                rtype: r.rtype.to_string(),
                ttl: r.ttl,
                rdata: text
                    .splitn(5, char::is_whitespace)
                    .nth(4)
                    .unwrap_or_default()
                    .to_string(),
            }
        })
        .collect();
    records.sort_by(|a, b| (&a.rtype, &a.rdata).cmp(&(&b.rtype, &b.rdata)));
    let sizing = server
        .pipeline
        .cache_sizing_report()
        .map(|(s, a)| CacheSizing {
            verdict: a.verdict.to_string(),
            advice: a.advice,
            lookups: a.lookups,
            hits: s.hits,
            hit_percent: a.hit_percent,
            entries: s.entries,
            peak_entries: s.peak_entries,
            maximum_entries: s.maximum_entries,
            evictions: s.evictions,
            steps: a
                .steps
                .into_iter()
                .map(|x| CacheSizingStep {
                    size_percent: x.size_percent,
                    entries: x.entries,
                    extra_hits: x.extra_hits,
                    extra_hit_percent: x.extra_hit_percent,
                })
                .collect(),
            suggested_maximum_entries: a.suggested_maximum_entries,
        });
    Ok(Json(CacheListing {
        name: name.to_string(),
        total_entries: server.pipeline.cache_entries(),
        children: children.iter().map(Name::to_string).collect(),
        truncated,
        records,
        sizing,
    }))
}

#[derive(Serialize, ToSchema)]
pub struct Flushed {
    /// The entries removed.
    removed: u64,
}

/// Empties every cache.
#[utoipa::path(delete, path = "/cache", tag = "cache",
    responses((status = 200, body = Flushed), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn flush(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Flushed>> {
    auth.require(Section::Cache, Access::Delete)?;
    let removed = s.server()?.pipeline.flush_cache();
    tracing::info!(user = %auth.0.username, removed, "cache flushed");
    Ok(Json(Flushed { removed }))
}

/// Removes a name and everything below it from every cache.
#[utoipa::path(delete, path = "/cache/{name}", tag = "cache", params(("name" = String, Path)),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_name(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Cache, Access::Delete)?;
    let name = parse_name(&name)?;
    if s.server()?.pipeline.delete_cached(&name) {
        tracing::info!(user = %auth.0.username, %name, "removed from the cache");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found(format!("{name} is not cached")))
    }
}
