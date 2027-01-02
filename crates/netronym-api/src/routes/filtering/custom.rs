//! `GET /filtering/services/custom`, `PUT` and `DELETE /filtering/services/custom/{id}`: the
//! blocked services of your own (`[[filtering.service]]`, see
//! [`netronym_filter::services::CustomService`]).

use netronym_filter::services::{CustomService, validate_custom};

use super::*;

/// A blocked service of your own, as `PUT` takes it (the id is in the path).
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CustomServiceBody {
    /// The display name (up to 64 characters); by default the catalog's, else the id.
    #[serde(default)]
    name: Option<String>,
    /// The group; by default the catalog's, else `other`.
    #[serde(default)]
    group: Option<String>,
    /// `example.com` or `||example.com^`, one domain each (up to 1,000).
    rules: Vec<String>,
    /// For a catalog id: block only these domains instead of adding to the catalog's.
    #[serde(default)]
    replace: bool,
}

/// The services of your own.
#[utoipa::path(get, path = "/filtering/services/custom", tag = "filtering", operation_id = "list_custom_services",
    responses((status = 200, body = Vec<CustomService>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn list(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<Vec<CustomService>>> {
    auth.require(Section::Filtering, Access::View)?;
    Ok(Json(s.server()?.filters.section().config.services))
}

/// Defines a service of your own, or replaces its definition.
///
/// A new id is a service of your own. The id of a catalog service adds the domains to it, or
/// with `replace` makes them the only ones. A policy names the service by its id in
/// `blocked_services.ids`.
#[utoipa::path(put, path = "/filtering/services/custom/{id}", tag = "filtering", operation_id = "put_custom_service",
    params(("id" = String, Path, description = "Lowercase letters, digits and `_`")),
    request_body = CustomServiceBody,
    responses((status = 200, body = CustomService), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn put(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<String>,
    Body(body): Body<CustomServiceBody>,
) -> ApiResult<Json<CustomService>> {
    auth.require(Section::Filtering, Access::Modify)?;
    let server = s.server()?;
    let def = CustomService {
        id,
        name: body
            .name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty()),
        group: body.group.filter(|g| !g.is_empty()),
        rules: body
            .rules
            .into_iter()
            .map(|r| r.trim().to_owned())
            .filter(|r| !r.is_empty())
            .collect(),
        replace: body.replace,
    };
    def.validate().map_err(ApiError::bad_request)?;
    let stored = def.clone();
    edit(server, move |f| {
        let services = &mut f.config.services;
        match services.iter_mut().find(|c| c.id == def.id) {
            Some(old) => *old = def,
            None => services.push(def),
        }
        validate_custom(services).map_err(EditError::Invalid)
    })
    .await?;
    tracing::info!(user = %auth.0.username, service = %stored.id, "custom service changed");
    Ok(Json(stored))
}

/// Removes the definition of a service of your own, or of what you added to or replaced in a
/// catalog service (the catalog's own domains stay).
///
/// A service of your own that a group, a client or the global settings still block is `409`.
#[utoipa::path(delete, path = "/filtering/services/custom/{id}", tag = "filtering", operation_id = "delete_custom_service",
    params(("id" = String, Path, description = "The service's id")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn delete(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Filtering, Access::Delete)?;
    let server = s.server()?;
    let listed = id.clone();
    edit(server, move |f| {
        let i = f
            .config
            .services
            .iter()
            .position(|c| c.id == id)
            .ok_or_else(|| EditError::NotFound(format!("no service of your own {id:?}")))?;
        if !netronym_filter::services::catalog().contains_key(&id)
            && let Some(user) = named_by(f, &id)
        {
            return Err(EditError::Conflict(format!(
                "service {id:?} is used by {user}"
            )));
        }
        f.config.services.remove(i);
        Ok(())
    })
    .await?;
    tracing::info!(user = %auth.0.username, service = %listed, "custom service removed");
    Ok(StatusCode::NO_CONTENT)
}

/// The first level (global settings, a group or a client) that blocks service `id`.
fn named_by(f: &FilteringSection, id: &str) -> Option<String> {
    let names = |p: &Policy| {
        p.blocked_services
            .as_ref()
            .is_some_and(|b| b.ids.iter().any(|i| i == id))
    };
    if names(&f.config.global) {
        return Some("the global settings".into());
    }
    if let Some(g) = f.config.groups.iter().find(|g| names(&g.policy)) {
        return Some(format!("group {:?}", g.name));
    }
    f.config
        .clients
        .iter()
        .find(|c| names(&c.policy))
        .map(|c| format!("client {:?}", c.name))
}
