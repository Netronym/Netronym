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
    Ok(Json(CacheListing {
        name: name.to_string(),
        total_entries: server.pipeline.cache_entries(),
        children: children.iter().map(Name::to_string).collect(),
        truncated,
        records,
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
