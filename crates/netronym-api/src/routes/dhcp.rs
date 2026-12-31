//! DHCP: scopes (written into `[[dhcp.scope]]` in `netronym.toml` and applied at once),
//! leases, and turning a lease into a reservation.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use netronym_dhcp::config::{Reservation, ScopeConfig};
use netronym_server::dhcp::ScopeLease;
use netronym_server::reload::EditError;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body, Server};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(dhcp_status, set_enabled))
        .routes(routes!(put_scope, delete_scope))
        .routes(routes!(leases))
        .routes(routes!(delete_lease))
        .routes(routes!(reserve_lease))
        .routes(routes!(probe_scope))
}

fn edit_err(e: EditError) -> ApiError {
    match e {
        EditError::Invalid(m) => ApiError::bad_request(m),
        EditError::NotFound(m) => ApiError::not_found(m),
        EditError::Conflict(m) => ApiError::conflict(m),
        EditError::Io(m) => ApiError::internal(m),
        EditError::PreconditionFailed(m) => ApiError::new(
            axum::http::StatusCode::PRECONDITION_FAILED,
            "precondition_failed",
            m,
        ),
    }
}

/// DHCP settings and state.
#[derive(Serialize, ToSchema)]
pub struct DhcpStatus {
    /// `[dhcp] enabled` in the configuration.
    enabled: bool,
    /// Whether the server is serving DHCP now (turning it on or off needs a restart).
    running: bool,
    scopes: Vec<ScopeConfig>,
    /// Current leases per scope name.
    lease_counts: std::collections::BTreeMap<String, usize>,
    /// For each scope, this host's interface in the scope's network.
    interfaces: Vec<netronym_server::dhcp::ScopeInterface>,
}

fn configured(server: &Server) -> ApiResult<(bool, Vec<ScopeConfig>)> {
    let v = server.reloader.settings().map_err(edit_err)?;
    let enabled = v
        .pointer("/dhcp/enabled")
        .and_then(|e| e.as_bool())
        .unwrap_or(false);
    let scopes = match v.pointer("/dhcp/scope") {
        Some(s) => {
            serde_json::from_value(s.clone()).map_err(|e| ApiError::internal(e.to_string()))?
        }
        None => Vec::new(),
    };
    Ok((enabled, scopes))
}

fn status_of(server: &Server) -> ApiResult<DhcpStatus> {
    let (enabled, scopes) = configured(server)?;
    let mut lease_counts = std::collections::BTreeMap::new();
    for l in server.dhcp.as_ref().map(|d| d.leases()).unwrap_or_default() {
        *lease_counts.entry(l.scope).or_insert(0) += 1;
    }
    let interfaces = netronym_server::dhcp::scope_interfaces(&scopes);
    Ok(DhcpStatus {
        enabled,
        running: server.dhcp.is_some(),
        scopes,
        lease_counts,
        interfaces,
    })
}

fn write_scopes(server: &Server, scopes: Vec<ScopeConfig>) -> ApiResult<()> {
    let value = serde_json::to_value(&scopes).map_err(|e| ApiError::internal(e.to_string()))?;
    let patch = if scopes.is_empty() {
        serde_json::json!({"dhcp": {"scope": null}})
    } else {
        serde_json::json!({"dhcp": {"scope": value}})
    };
    server.reloader.edit_settings(&patch).map_err(edit_err)?;
    Ok(())
}

/// DHCP settings, scopes and lease counts.
#[utoipa::path(get, path = "/dhcp", tag = "dhcp",
    responses((status = 200, body = DhcpStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn dhcp_status(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<DhcpStatus>> {
    auth.require(Section::Dhcp, Access::View)?;
    Ok(Json(status_of(s.server()?)?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Enabled {
    enabled: bool,
}

/// Turns DHCP on or off (applies after a restart).
#[utoipa::path(put, path = "/dhcp", tag = "dhcp", request_body = Enabled,
    responses((status = 200, body = DhcpStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_enabled(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<Enabled>,
) -> ApiResult<Json<DhcpStatus>> {
    auth.require(Section::Dhcp, Access::Modify)?;
    let server = s.server()?;
    let patch = serde_json::json!({"dhcp": {"enabled": if req.enabled { serde_json::Value::Bool(true) } else { serde_json::Value::Null }}});
    server.reloader.edit_settings(&patch).map_err(edit_err)?;
    tracing::info!(user = %auth.0.username, enabled = req.enabled, "DHCP setting changed");
    Ok(Json(status_of(server)?))
}

/// Adds or replaces the scope `name` (the body's name may rename it).
#[utoipa::path(put, path = "/dhcp/scopes/{name}", tag = "dhcp", params(("name" = String, Path)),
    request_body = ScopeConfig,
    responses((status = 200, body = DhcpStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn put_scope(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
    Body(scope): Body<ScopeConfig>,
) -> ApiResult<Json<DhcpStatus>> {
    auth.require(Section::Dhcp, Access::Modify)?;
    let server = s.server()?;
    let (_, mut scopes) = configured(server)?;
    netronym_dhcp::ScopeSettings::new(&scope).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if !scope.name.eq_ignore_ascii_case(&name)
        && scopes
            .iter()
            .any(|c| c.name.eq_ignore_ascii_case(&scope.name))
    {
        return Err(ApiError::conflict(format!(
            "a scope named {:?} exists",
            scope.name
        )));
    }
    match scopes
        .iter_mut()
        .find(|c| c.name.eq_ignore_ascii_case(&name))
    {
        Some(c) => *c = scope,
        None => scopes.push(scope),
    }
    write_scopes(server, scopes)?;
    tracing::info!(user = %auth.0.username, scope = %name, "DHCP scope saved");
    Ok(Json(status_of(server)?))
}

/// Deletes a scope (its leases end).
#[utoipa::path(delete, path = "/dhcp/scopes/{name}", tag = "dhcp", params(("name" = String, Path)),
    responses((status = 200, body = DhcpStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_scope(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<DhcpStatus>> {
    auth.require(Section::Dhcp, Access::Delete)?;
    let server = s.server()?;
    let (_, mut scopes) = configured(server)?;
    let before = scopes.len();
    scopes.retain(|c| !c.name.eq_ignore_ascii_case(&name));
    if scopes.len() == before {
        return Err(ApiError::not_found(format!("no scope {name:?}")));
    }
    write_scopes(server, scopes)?;
    tracing::info!(user = %auth.0.username, scope = %name, "DHCP scope deleted");
    Ok(Json(status_of(server)?))
}

/// Current leases.
#[utoipa::path(get, path = "/dhcp/leases", tag = "dhcp",
    responses((status = 200, body = Vec<ScopeLease>), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn leases(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<Vec<ScopeLease>>> {
    auth.require(Section::Dhcp, Access::View)?;
    Ok(Json(
        s.server()?
            .dhcp
            .as_ref()
            .map(|d| d.leases())
            .unwrap_or_default(),
    ))
}

fn find_lease(server: &Server, scope: &str, client_id: &str) -> ApiResult<ScopeLease> {
    server
        .dhcp
        .as_ref()
        .and_then(|d| {
            d.leases()
                .into_iter()
                .find(|l| l.scope == scope && l.client_id.eq_ignore_ascii_case(client_id))
        })
        .ok_or_else(|| ApiError::not_found("no such lease"))
}

/// Ends a lease (its DNS records go).
#[utoipa::path(delete, path = "/dhcp/leases/{scope}/{client_id}", tag = "dhcp",
    params(("scope" = String, Path), ("client_id" = String, Path, description = "Hex, as listed")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_lease(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((scope, client_id)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Dhcp, Access::Delete)?;
    let server = s.server()?;
    let l = find_lease(server, &scope, &client_id)?;
    let dhcp = server
        .dhcp
        .clone()
        .ok_or_else(|| ApiError::not_found("DHCP is not running"))?;
    let gone =
        netronym_server::audit::spawn_blocking(move || dhcp.remove_lease(&l.scope, &l.client_id))
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    if !gone {
        return Err(ApiError::not_found("no such lease"));
    }
    tracing::info!(user = %auth.0.username, scope = %scope, client = %client_id, "DHCP lease removed");
    Ok(StatusCode::NO_CONTENT)
}

/// Turns a lease into a reservation (the client keeps the address; its name becomes the
/// reservation's host name).
#[utoipa::path(post, path = "/dhcp/leases/{scope}/{client_id}/reserve", tag = "dhcp",
    params(("scope" = String, Path), ("client_id" = String, Path)),
    responses((status = 200, body = DhcpStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn reserve_lease(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((scope, client_id)): Path<(String, String)>,
) -> ApiResult<Json<DhcpStatus>> {
    auth.require(Section::Dhcp, Access::Modify)?;
    let server = s.server()?;
    let l = find_lease(server, &scope, &client_id)?;
    if l.reserved {
        return Err(ApiError::conflict("the lease is already reserved"));
    }
    let (_, mut scopes) = configured(server)?;
    let c = scopes
        .iter_mut()
        .find(|c| c.name == scope)
        .ok_or_else(|| ApiError::not_found(format!("no scope {scope:?}")))?;
    let mac = l.hardware_address.replace('-', ":").to_ascii_lowercase();
    if c.reservations
        .iter()
        .any(|r| netronym_dhcp::config::parse_mac(&r.mac) == netronym_dhcp::config::parse_mac(&mac))
    {
        return Err(ApiError::conflict("the client already has a reservation"));
    }
    let address = l
        .address
        .parse()
        .map_err(|_| ApiError::internal("bad lease address"))?;
    let host_name = l
        .host_name
        .as_deref()
        .map(|h| h.split('.').next().unwrap_or(h).to_string())
        .filter(|h| !h.is_empty());
    c.reservations.push(Reservation {
        mac,
        address,
        host_name,
        comments: None,
        lease_hours: None,
    });
    write_scopes(server, scopes)?;
    tracing::info!(user = %auth.0.username, scope = %scope, address = %l.address, "DHCP lease reserved");
    Ok(Json(status_of(server)?))
}

#[derive(Serialize, ToSchema)]
pub struct ProbeResult {
    /// Other DHCP servers that answered, with the address each offered.
    #[schema(value_type = Vec<Object>)]
    servers: Vec<serde_json::Value>,
}

/// Looks for other DHCP servers on a scope's network (a DISCOVER broadcast from this host;
/// takes about 6 seconds). Linux only.
#[utoipa::path(post, path = "/dhcp/scopes/{name}/probe", tag = "dhcp", params(("name" = String, Path)),
    responses((status = 200, body = ProbeResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn probe_scope(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(name): Path<String>,
) -> ApiResult<Json<ProbeResult>> {
    auth.require(Section::Dhcp, Access::Modify)?;
    let server = s.server()?;
    let dhcp = server.dhcp.clone().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "the DHCP server is off",
        )
    })?;
    #[cfg(target_os = "linux")]
    {
        let found = dhcp.probe(&name).await.map_err(ApiError::bad_request)?;
        Ok(Json(ProbeResult {
            servers: found
                .into_iter()
                .map(|a| serde_json::json!({"server": a.server, "offered": a.offered}))
                .collect(),
        }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (dhcp, name);
        Err(ApiError::bad_request("probing needs Linux"))
    }
}
