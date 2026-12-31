//! `GET /filtering/catalog`, `POST /filtering/catalog/refresh` and `GET /filtering/catalog/lists`:
//! the list and service catalogs (see [`netronym_server::catalog`]).

use std::collections::BTreeSet;

use netronym_filter::catalog::CatalogList;
use netronym_server::catalog::CatalogStatus;

use super::*;

/// The state of the catalogs and what the configuration names that they lack.
#[derive(Serialize, ToSchema)]
pub struct CatalogInfo {
    #[serde(flatten)]
    status: CatalogStatus,
    /// Blocked services the configuration names that the service catalog doesn't have (they
    /// block nothing).
    missing_services: Vec<String>,
}

/// The block lists of the catalog, with the values to filter them by.
#[derive(Serialize, ToSchema)]
pub struct ListCatalogInfo {
    /// The group names, in the catalog's order.
    groups: Vec<String>,
    /// Every tag (`purpose:general`, `problematic`), sorted.
    tags: Vec<String>,
    /// Every language code, sorted.
    languages: Vec<String>,
    lists: Vec<CatalogList>,
}

fn info(server: &Server, status: CatalogStatus) -> CatalogInfo {
    CatalogInfo {
        status,
        missing_services: server.filters.current().missing_services().to_vec(),
    }
}

/// The state of the list and service catalogs.
///
/// `origin` says whether only the copy built into the binary is in use or a downloaded copy
/// is layered over it; `updated_at` is when the copy on top was made; `error` is why the last
/// download failed.
#[utoipa::path(get, path = "/filtering/catalog", tag = "filtering", operation_id = "catalog_status",
    responses((status = 200, body = CatalogInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<CatalogInfo>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let cfg = server.reloader.config().catalog;
    Ok(Json(info(server, server.catalog.status(&cfg))))
}

/// Downloads the catalogs now.
///
/// A catalog that cannot be downloaded or fails the checks keeps its previous copy; the
/// reason is in its `error`.
#[utoipa::path(post, path = "/filtering/catalog/refresh", tag = "filtering", operation_id = "refresh_catalog",
    responses((status = 200, body = CatalogInfo), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn refresh(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<CatalogInfo>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let cfg = server.reloader.config().catalog;
    if !cfg.enabled {
        return Err(ApiError::bad_request(
            "The catalogs are turned off ([catalog] enabled = false)",
        ));
    }
    let http = server
        .pipeline
        .recursor()
        .http_settings(netronym_server::catalog::MAX_SOURCE_BYTES);
    let status = server.catalog.refresh(&cfg, &http, &server.filters).await;
    Ok(Json(info(server, status)))
}

/// The block lists to browse.
///
/// Built-in lists plus the downloaded ones; `key` is `<source>:<filterKey>`. `url` is where
/// Netronym downloads the list from.
#[utoipa::path(get, path = "/filtering/catalog/lists", tag = "filtering", operation_id = "catalog_lists",
    responses((status = 200, body = ListCatalogInfo), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn lists(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<ListCatalogInfo>> {
    auth.require(Section::Filtering, Access::View)?;
    let server = s.server()?;
    let catalog = server.catalog.lists();
    let mut groups: Vec<String> = Vec::new();
    for l in &catalog.lists {
        if !l.group.is_empty() && !groups.contains(&l.group) {
            groups.push(l.group.clone());
        }
    }
    let tags: BTreeSet<String> = catalog
        .lists
        .iter()
        .flat_map(|l| l.tags.iter().cloned())
        .collect();
    let languages: BTreeSet<String> = catalog
        .lists
        .iter()
        .flat_map(|l| l.languages.iter().cloned())
        .collect();
    Ok(Json(ListCatalogInfo {
        groups,
        tags: tags.into_iter().collect(),
        languages: languages.into_iter().collect(),
        lists: catalog.lists.clone(),
    }))
}
