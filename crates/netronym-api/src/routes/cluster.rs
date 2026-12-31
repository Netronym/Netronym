//! Clustering: the cluster's state, creating
//! it on the node that becomes the primary, deleting it, joining it from another node, leaving
//! it and removing nodes.
//!
//! `/cluster/node/*` are called by other nodes, not people: joining authenticates with an
//! administrator's login on the primary, everything after with the cluster token
//! (`X-Netronym-Cluster-Token`).

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use netronym_cluster::client::{self, ClientError};
use netronym_cluster::state::{
    CONFIG_INTERVAL_SECS, HEARTBEAT_INTERVAL_SECS, check_url, new_node_id, new_token, now_secs,
};
use netronym_cluster::{ClusterState, Node, NodeKind};
use netronym_proto::Name;
use netronym_proto::tsig::TsigAlgorithm;
use netronym_server::reload::EditError;
use netronym_zone::options::{ZoneKind, ZoneOptions};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, ClientAddr, Section};
use crate::cluster::{TOKEN_HEADER, peers_of};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body, Server};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(cluster_status, init_cluster, delete_cluster))
        .routes(routes!(view_nodes))
        .routes(routes!(update_cluster))
        .routes(routes!(node_update))
        .routes(routes!(node_dnssec_keys))
        .routes(routes!(join_cluster))
        .routes(routes!(leave_cluster))
        .routes(routes!(remove_node))
        .routes(routes!(node_join))
        .routes(routes!(node_leave))
        .routes(routes!(node_heartbeat))
        .routes(routes!(node_config))
        .routes(routes!(node_notify))
        .routes(routes!(sync_now))
        .routes(routes!(promote))
        .routes(routes!(node_retire))
        .routes(routes!(node_removed))
        .routes(routes!(node_primary))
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

#[derive(Serialize, ToSchema, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NodeRole {
    Primary,
    Secondary,
}

/// A cluster node.
#[derive(Serialize, ToSchema)]
pub struct NodeView {
    id: u32,
    /// Its name in the cluster zone.
    name: String,
    /// Its web service.
    url: String,
    /// Addresses the other nodes reach it on.
    addresses: Vec<String>,
    role: NodeRole,
    /// This node.
    is_self: bool,
    /// SHA-256 of its web service certificate (hex), pinned by the other nodes.
    certificate_sha256: Option<String>,
    /// When it was last heard from (Unix seconds).
    last_seen: Option<u64>,
}

/// The cluster as this node knows it.
#[derive(Serialize, ToSchema)]
pub struct ClusterStatus {
    /// Whether this node is in a cluster.
    initialized: bool,
    domain: Option<String>,
    /// The catalog zone listing the zones the cluster shares (a zone name, with the final dot).
    catalog_zone: Option<String>,
    /// This node's role.
    role: Option<NodeRole>,
    nodes: Vec<NodeView>,
    heartbeat_interval_secs: Option<u32>,
    config_interval_secs: Option<u32>,
}

pub(crate) fn role(k: NodeKind) -> NodeRole {
    match k {
        NodeKind::Primary => NodeRole::Primary,
        NodeKind::Secondary => NodeRole::Secondary,
    }
}

pub(crate) fn status_of(state: Option<&ClusterState>) -> ClusterStatus {
    let Some(s) = state else {
        return ClusterStatus {
            initialized: false,
            domain: None,
            catalog_zone: None,
            role: None,
            nodes: Vec::new(),
            heartbeat_interval_secs: None,
            config_interval_secs: None,
        };
    };
    ClusterStatus {
        initialized: true,
        domain: Some(s.domain.clone()),
        catalog_zone: Some(format!("{}.", s.catalog_name())),
        role: s.self_node().map(|n| role(n.kind)),
        nodes: s
            .nodes
            .iter()
            .map(|n| NodeView {
                id: n.id,
                name: n.name.clone(),
                url: n.url.clone(),
                addresses: n.addresses.iter().map(ToString::to_string).collect(),
                role: role(n.kind),
                is_self: n.id == s.self_id,
                certificate_sha256: n.certificate_sha256.clone(),
                last_seen: n.last_seen,
            })
            .collect(),
        heartbeat_interval_secs: Some(s.heartbeat_interval_secs),
        config_interval_secs: Some(s.config_interval_secs),
    }
}

/// The cluster this node is in, if any.
#[utoipa::path(get, path = "/cluster", tag = "cluster",
    responses((status = 200, body = ClusterStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn cluster_status(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
) -> ApiResult<Json<ClusterStatus>> {
    auth.require(Section::Administration, Access::View)?;
    Ok(Json(status_of(s.cluster.state().as_ref())))
}

/// A node whose dashboard and query log can be shown.
#[derive(Serialize, ToSchema)]
pub struct ViewNode {
    name: String,
    /// `primary` or `secondary`.
    role: &'static str,
    is_self: bool,
}

/// The cluster's nodes, for choosing whose dashboard and query log to show (`?node=` on
/// `/stats` and `/querylog`); empty outside a cluster.
#[utoipa::path(get, path = "/cluster/nodes", tag = "cluster",
    responses((status = 200, body = Vec<ViewNode>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn view_nodes(State(s): State<Arc<ApiState>>, _auth: Auth) -> Json<Vec<ViewNode>> {
    let Some(cs) = s.cluster.state() else {
        return Json(Vec::new());
    };
    Json(
        cs.nodes
            .iter()
            .map(|n| ViewNode {
                name: n.name.clone(),
                role: match n.kind {
                    netronym_cluster::NodeKind::Primary => "primary",
                    netronym_cluster::NodeKind::Secondary => "secondary",
                },
                is_self: n.id == cs.self_id,
            })
            .collect(),
    )
}

/// What to do with the cluster TSIG key in `[[tsig_key]]`.
enum KeyChange<'a> {
    /// Add a new random key unless one exists.
    Generate,
    /// Add or replace it with this secret (base64).
    Set(&'a str),
    Remove,
}

/// Changes the cluster TSIG key `name` in `[[tsig_key]]`. Returns whether the file changed.
fn set_cluster_key(server: &Server, name: &str, change: KeyChange<'_>) -> ApiResult<bool> {
    let v = server.reloader.settings().map_err(edit_err)?;
    let mut keys: Vec<serde_json::Value> = v
        .get("tsig_key")
        .and_then(|k| k.as_array())
        .cloned()
        .unwrap_or_default();
    let is_it = |k: &serde_json::Value| {
        k.get("name")
            .and_then(|n| n.as_str())
            .is_some_and(|n| n.trim_end_matches('.').eq_ignore_ascii_case(name))
    };
    let exists = keys.iter().any(is_it);
    let entry = |secret: String| serde_json::json!({ "name": name, "algorithm": "hmac-sha256", "secret": secret });
    match change {
        KeyChange::Generate if exists => return Ok(false),
        KeyChange::Generate => {
            let key_name = Name::parse(&format!("{name}."))
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
            let key = netronym_server::tsigcmd::generate(&key_name, TsigAlgorithm::HmacSha256)
                .map_err(ApiError::internal)?;
            keys.push(entry(key.secret_base64()));
        }
        KeyChange::Set(secret) => {
            keys.retain(|k| !is_it(k));
            keys.push(entry(secret.to_string()));
        }
        KeyChange::Remove if !exists => return Ok(false),
        KeyChange::Remove => keys.retain(|k| !is_it(k)),
    }
    let value = if keys.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::Array(keys)
    };
    server
        .reloader
        .edit_settings(&serde_json::json!({ "tsig_key": value }))
        .map_err(edit_err)?;
    Ok(true)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewCluster {
    /// The cluster domain (`cluster.example`): the zone naming the nodes, and
    /// `cluster-catalog.<domain>` listing the shared zones.
    domain: String,
    /// This node's web service as the other nodes reach it (HTTPS,
    /// `https://ns1.cluster.example:8453/`).
    url: String,
    /// Addresses the other nodes reach this node on (zone transfers, NOTIFY).
    #[schema(value_type = Vec<String>)]
    addresses: Vec<IpAddr>,
    /// This node's name: a label (`ns1`) or a name under the domain. Default: the first label
    /// of the server domain.
    #[serde(default)]
    node_name: Option<String>,
}

fn node_name(given: Option<&str>, server_domain: &Name, domain: &str) -> ApiResult<String> {
    let label = match given.map(str::trim).filter(|g| !g.is_empty()) {
        Some(g) => {
            let g = g.trim_end_matches('.').to_lowercase();
            if let Some(prefix) = g.strip_suffix(&format!(".{domain}")) {
                prefix.to_string()
            } else {
                g
            }
        }
        None => server_domain
            .first_label()
            .map(|l| String::from_utf8_lossy(l).to_lowercase())
            .unwrap_or_else(|| "ns1".into()),
    };
    if label.is_empty() || label.contains('.') {
        return Err(ApiError::bad_request(format!(
            "node name {label:?} must be a single label or a name directly under {domain}"
        )));
    }
    Ok(format!("{label}.{domain}"))
}

/// Creates a cluster with this node as its primary: the cluster zone naming the nodes, the
/// cluster catalog zone with every primary and forwarder zone as a member (zones created later
/// join it), the cluster TSIG key and the token the nodes share.
#[utoipa::path(post, path = "/cluster", tag = "cluster", request_body = NewCluster,
    responses((status = 201, body = ClusterStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Already in a cluster")),
    security(("session" = []), ("token" = [])))]
async fn init_cluster(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<NewCluster>,
) -> ApiResult<(StatusCode, Json<ClusterStatus>)> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    if s.cluster.state().is_some() {
        return Err(ApiError::conflict("this node is already in a cluster"));
    }
    let domain_name =
        netronym_cluster::zones::domain_name(&req.domain).map_err(ApiError::bad_request)?;
    let domain = domain_name.to_string().trim_end_matches('.').to_string();
    check_url(&req.url).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if req.addresses.is_empty() {
        return Err(ApiError::bad_request(
            "at least one address is needed for zone transfers",
        ));
    }
    let id = new_node_id();
    let me = Node {
        id,
        name: node_name(
            req.node_name.as_deref(),
            &server.zone_defaults.server_domain,
            &domain,
        )?,
        url: req.url.trim().to_string(),
        addresses: req.addresses.iter().map(|a| a.to_canonical()).collect(),
        kind: NodeKind::Primary,
        certificate_sha256: None,
        last_seen: None,
    };
    let state = ClusterState {
        domain: domain.clone(),
        self_id: id,
        nodes: vec![me],
        token: new_token(),
        heartbeat_interval_secs: HEARTBEAT_INTERVAL_SECS,
        config_interval_secs: CONFIG_INTERVAL_SECS,
        created: now_secs(),
    };
    let catalog = state.catalog_name();
    let added_key = set_cluster_key(server, &catalog, KeyChange::Generate)?;
    let defaults = server.zone_defaults.clone();
    let zones = server.zones.clone();
    let nodes = state.nodes.clone();
    let result = zones.edit(|z| {
        let changed =
            netronym_cluster::zones::init_zones(z, &domain_name, &nodes, &defaults, &|n| {
                zones.is_file_zone(n)
            })?;
        Ok(((), changed))
    });
    if let Err(e) = result {
        if added_key {
            let _ = set_cluster_key(server, &catalog, KeyChange::Remove);
        }
        return Err(ApiError::bad_request(e));
    }
    s.cluster
        .set(state.clone())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    server.pipeline.set_cluster_peers(peers_of(Some(&state)));
    tracing::info!(user = %auth.0.username, %domain, "cluster created");
    Ok((StatusCode::CREATED, Json(status_of(Some(&state)))))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DeleteParams {
    /// Delete even though secondaries are still in the cluster.
    #[serde(default)]
    force: bool,
}

/// Deletes the cluster (on the primary, once no secondary is left unless `force`): the
/// cluster catalog zone (its members stay as ordinary zones), the cluster TSIG key and the
/// cluster state. The cluster zone stays.
#[utoipa::path(delete, path = "/cluster", tag = "cluster", params(DeleteParams),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody, description = "Not in a cluster"),
        (status = 409, body = ErrorBody, description = "Not the primary, or secondaries remain")),
    security(("session" = []), ("token" = [])))]
async fn delete_cluster(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(p): Query<DeleteParams>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let Some(state) = s.cluster.state() else {
        return Err(ApiError::not_found("this node is not in a cluster"));
    };
    if !state.is_primary() {
        return Err(ApiError::conflict(
            "only the primary can delete the cluster; a secondary leaves it",
        ));
    }
    if state.nodes.len() > 1 && !p.force {
        return Err(ApiError::conflict(
            "remove the secondaries first, or delete with force",
        ));
    }
    delete_locally(&s, server, &state)?;
    tracing::info!(user = %auth.0.username, domain = %state.domain, "cluster deleted");
    Ok(StatusCode::NO_CONTENT)
}

/// The primary's side of deleting the cluster: the catalog (members stay as ordinary zones),
/// the key and the state.
fn delete_locally(s: &ApiState, server: &Server, state: &ClusterState) -> ApiResult<()> {
    let domain = netronym_cluster::zones::domain_name(&state.domain).map_err(ApiError::internal)?;
    let catalog = netronym_cluster::zones::catalog_zone(&domain).map_err(ApiError::internal)?;
    server
        .zones
        .edit(|z| Ok(((), netronym_cluster::zones::remove_catalog(z, &domain)?)))
        .map_err(ApiError::bad_request)?;
    server.pipeline.refresher().forget(&catalog);
    s.auth.forget_zones(&[catalog.to_string()]);
    set_cluster_key(server, &state.catalog_name(), KeyChange::Remove)?;
    s.cluster
        .clear()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    server.pipeline.set_cluster_peers(peers_of(None));
    Ok(())
}

/// How long a call to another node may take.
const NODE_TIMEOUT: Duration = Duration::from_secs(30);

fn client_err(e: ClientError) -> ApiError {
    ApiError::new(StatusCode::BAD_GATEWAY, "bad_gateway", e.to_string())
}

/// The cluster as a joining node receives it.
#[derive(Serialize, Deserialize, ToSchema)]
pub struct JoinReply {
    /// The cluster state, with the token (`netronym_cluster::ClusterState`; `self_id` is the
    /// primary's).
    #[schema(value_type = Object)]
    cluster: ClusterState,
    /// The joining node's id.
    node_id: u32,
    /// The cluster TSIG key.
    tsig: ClusterKey,
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct ClusterKey {
    name: String,
    algorithm: String,
    /// Base64.
    secret: String,
}

/// A node asking to join.
#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JoiningNode {
    /// A label (`ns2`) or a name under the cluster domain.
    name: String,
    /// Its web service (HTTPS).
    url: String,
    #[schema(value_type = Vec<String>)]
    addresses: Vec<IpAddr>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeJoin {
    /// An administrator of the primary.
    username: String,
    password: String,
    #[serde(default)]
    totp: Option<String>,
    node: JoiningNode,
}

/// Saves `state`, rewrites the node records and tells the DNS server about the secondaries.
fn commit_nodes(s: &ApiState, server: &Server, state: &ClusterState) -> ApiResult<()> {
    let domain = netronym_cluster::zones::domain_name(&state.domain).map_err(ApiError::internal)?;
    let nodes = state.nodes.clone();
    server
        .zones
        .edit(|z| {
            let changed = netronym_cluster::zones::sync_node_records(z, &domain, &nodes)?;
            Ok((
                (),
                if changed {
                    vec![domain.clone()]
                } else {
                    Vec::new()
                },
            ))
        })
        .map_err(ApiError::bad_request)?;
    s.cluster
        .set(state.clone())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    server.pipeline.set_cluster_peers(peers_of(Some(state)));
    Ok(())
}

fn primary_state(s: &ApiState) -> ApiResult<ClusterState> {
    let state = s
        .cluster
        .state()
        .ok_or_else(|| ApiError::not_found("this node is not in a cluster"))?;
    if !state.is_primary() {
        return Err(ApiError::conflict("this node is not the cluster's primary"));
    }
    Ok(state)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ClusterUpdate {
    /// How often secondaries contact the primary, seconds (5 to 3600); on the primary.
    #[serde(default)]
    heartbeat_interval_secs: Option<u32>,
    /// This node's new web service URL.
    #[serde(default)]
    url: Option<String>,
    /// This node's new addresses (for zone transfers and NOTIFY).
    #[serde(default)]
    #[schema(value_type = Option<Vec<String>>)]
    addresses: Option<Vec<IpAddr>>,
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeUpdate {
    node_id: u32,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    #[schema(value_type = Option<Vec<String>>)]
    addresses: Option<Vec<IpAddr>>,
}

/// Checks a node's new URL and addresses against the other nodes; returns them cleaned.
fn checked_node_change(
    state: &ClusterState,
    id: u32,
    url: Option<&str>,
    addresses: Option<&[IpAddr]>,
) -> ApiResult<(Option<String>, Option<Vec<IpAddr>>)> {
    let url = match url {
        Some(u) => {
            check_url(u).map_err(|e| ApiError::bad_request(e.to_string()))?;
            Some(u.trim().to_string())
        }
        None => None,
    };
    let addresses = match addresses {
        Some([]) => {
            return Err(ApiError::bad_request(
                "at least one address is needed for zone transfers",
            ));
        }
        Some(a) => {
            let a: Vec<IpAddr> = a.iter().map(|a| a.to_canonical()).collect();
            if let Some(used) = a.iter().find(|ip| {
                state
                    .nodes
                    .iter()
                    .any(|n| n.id != id && n.addresses.contains(ip))
            }) {
                return Err(ApiError::conflict(format!(
                    "another node of the cluster uses {used}"
                )));
            }
            Some(a)
        }
        None => None,
    };
    Ok((url, addresses))
}

/// Applies a node's new URL or addresses on the primary.
fn change_node(
    s: &ApiState,
    server: &Server,
    id: u32,
    url: Option<String>,
    addresses: Option<Vec<IpAddr>>,
) -> ApiResult<ClusterState> {
    let mut state = primary_state(s)?;
    let node = state
        .nodes
        .iter_mut()
        .find(|n| n.id == id)
        .ok_or_else(|| ApiError::not_found(format!("node {id} is not in the cluster")))?;
    if let Some(u) = url {
        node.url = u;
    }
    if let Some(a) = addresses {
        node.addresses = a;
    }
    commit_nodes(s, server, &state)?;
    Ok(state)
}

/// Changes the heartbeat interval (on the primary) or this node's URL and addresses (a
/// secondary sends those to the primary); the other nodes learn of it with their next
/// heartbeat.
#[utoipa::path(patch, path = "/cluster", tag = "cluster", request_body = ClusterUpdate,
    responses((status = 200, body = ClusterStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody),
        (status = 502, body = ErrorBody, description = "The primary could not be reached")),
    security(("session" = []), ("token" = [])))]
async fn update_cluster(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<ClusterUpdate>,
) -> ApiResult<Json<ClusterStatus>> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let state = s
        .cluster
        .state()
        .ok_or_else(|| ApiError::not_found("this node is not in a cluster"))?;
    let (url, addresses) = checked_node_change(
        &state,
        state.self_id,
        req.url.as_deref(),
        req.addresses.as_deref(),
    )?;
    if let Some(secs) = req.heartbeat_interval_secs {
        if !state.is_primary() {
            return Err(ApiError::conflict(
                "the heartbeat interval is set on the cluster's primary",
            ));
        }
        if !(5..=3600).contains(&secs) {
            return Err(ApiError::bad_request(
                "heartbeat_interval_secs is 5 to 3600 seconds",
            ));
        }
        s.cluster
            .update(|c| c.heartbeat_interval_secs = secs)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    if url.is_some() || addresses.is_some() {
        if state.is_primary() {
            change_node(&s, server, state.self_id, url, addresses)?;
        } else {
            let primary = state
                .primary()
                .cloned()
                .ok_or_else(|| ApiError::internal("the cluster has no primary"))?;
            let body = serde_json::to_vec(&NodeUpdate {
                node_id: state.self_id,
                url: url.clone(),
                addresses: addresses.clone(),
            })
            .map_err(|e| ApiError::internal(e.to_string()))?;
            let r = crate::clustersync::call_node(
                &state,
                &primary,
                "POST",
                "api/v1/cluster/node/update",
                Some(body),
            )
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "bad_gateway", e.to_string()))?;
            if !r.is_success() {
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "bad_gateway",
                    format!("the primary refused the change: {}", r.error_message()),
                ));
            }
            s.cluster
                .update(|c| {
                    if let Some(n) = c.nodes.iter_mut().find(|n| n.id == c.self_id) {
                        if let Some(u) = url {
                            n.url = u;
                        }
                        if let Some(a) = addresses {
                            n.addresses = a;
                        }
                    }
                })
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }
    }
    tracing::info!(user = %auth.0.username, "cluster settings changed");
    Ok(Json(status_of(s.cluster.state().as_ref())))
}

/// Called by a secondary whose URL or addresses changed, on the primary (cluster token).
#[utoipa::path(post, path = "/cluster/node/update", tag = "cluster", request_body = NodeUpdate,
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn node_update(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
    Body(req): Body<NodeUpdate>,
) -> ApiResult<StatusCode> {
    let state = check_token(&s, &headers)?;
    let server = s.server()?;
    let (url, addresses) = checked_node_change(
        &state,
        req.node_id,
        req.url.as_deref(),
        req.addresses.as_deref(),
    )?;
    change_node(&s, server, req.node_id, url, addresses)?;
    tracing::info!(node = req.node_id, "a node's URL or addresses changed");
    Ok(StatusCode::NO_CONTENT)
}

/// Called by a node joining the cluster, on the primary: checks the administrator's login,
/// adds the node and answers with the cluster state, token and TSIG key.
#[utoipa::path(post, path = "/cluster/node/join", tag = "cluster", request_body = NodeJoin,
    responses((status = 200, body = JoinReply), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn node_join(
    State(s): State<Arc<ApiState>>,
    ClientAddr(ip): ClientAddr,
    Body(req): Body<NodeJoin>,
) -> ApiResult<Json<JoinReply>> {
    let server = s.server()?;
    let mut state = primary_state(&s)?;
    let user =
        super::session::verify_login(&s, ip, &req.username, &req.password, req.totp.as_deref())
            .await?;
    if !s
        .auth
        .user_allows(&user.username, Section::Administration, Access::Modify)
    {
        return Err(ApiError::forbidden(
            "joining a cluster needs Modify access to Administration on the primary",
        ));
    }
    // The administrator who logged in for the node is who acts (the request carries no
    // session of its own).
    if let Some(ctx) = netronym_server::audit::current() {
        use netronym_server::audit::{Actor, ActorKind, Via};
        let mut actor = Actor::new(ActorKind::User, user.username.clone(), Via::Api);
        actor.address = Some(ip);
        ctx.set_actor(actor);
    }
    let name = node_name(
        Some(&req.node.name),
        &server.zone_defaults.server_domain,
        &state.domain,
    )?;
    check_url(&req.node.url).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if req.node.addresses.is_empty() {
        return Err(ApiError::bad_request(
            "at least one address is needed for zone transfers",
        ));
    }
    let addresses: Vec<IpAddr> = req
        .node
        .addresses
        .iter()
        .map(|a| a.to_canonical())
        .collect();
    if let Some(n) = state.nodes.iter().find(|n| n.name == name) {
        return Err(ApiError::conflict(format!(
            "the cluster has a node named {} already",
            n.name
        )));
    }
    if let Some(a) = addresses
        .iter()
        .find(|a| state.nodes.iter().any(|n| n.addresses.contains(a)))
    {
        return Err(ApiError::conflict(format!(
            "another node of the cluster uses {a}"
        )));
    }
    let catalog = state.catalog_name();
    let key_name =
        Name::parse(&format!("{catalog}.")).map_err(|e| ApiError::internal(e.to_string()))?;
    let key = server
        .pipeline
        .tsig_keys()
        .get(&key_name)
        .cloned()
        .ok_or_else(|| ApiError::internal(format!("the cluster TSIG key {catalog} is missing")))?;
    let node_id = state.new_node_id();
    state.nodes.push(Node {
        id: node_id,
        name: name.clone(),
        url: req.node.url.trim().to_string(),
        addresses,
        kind: NodeKind::Secondary,
        certificate_sha256: None,
        last_seen: Some(now_secs()),
    });
    commit_nodes(&s, server, &state)?;
    tracing::info!(user = %user.username, node = %name, from = %ip, "node joined the cluster");
    Ok(Json(JoinReply {
        cluster: state,
        node_id,
        tsig: ClusterKey {
            name: catalog,
            algorithm: "hmac-sha256".into(),
            secret: key.secret_base64(),
        },
    }))
}

/// Removes secondary `id` from the primary's state.
fn remove_secondary(s: &ApiState, server: &Server, id: u32) -> ApiResult<Node> {
    let mut state = primary_state(s)?;
    let Some(pos) = state.nodes.iter().position(|n| n.id == id) else {
        return Err(ApiError::not_found(format!("no node {id} in the cluster")));
    };
    if state.nodes[pos].kind == NodeKind::Primary {
        return Err(ApiError::conflict(
            "the primary cannot be removed: delete the cluster instead",
        ));
    }
    let node = state.nodes.remove(pos);
    commit_nodes(s, server, &state)?;
    Ok(node)
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeLeave {
    node_id: u32,
}

fn check_token(s: &ApiState, headers: &HeaderMap) -> ApiResult<ClusterState> {
    let state = s
        .cluster
        .state()
        .ok_or_else(|| ApiError::not_found("this node is not in a cluster"))?;
    let given = headers
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !state.token_matches(given) {
        return Err(ApiError::unauthorized("wrong or missing cluster token"));
    }
    Ok(state)
}

/// Called by a secondary leaving the cluster, on the primary (cluster token).
#[utoipa::path(post, path = "/cluster/node/leave", tag = "cluster", request_body = NodeLeave,
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_leave(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
    Body(req): Body<NodeLeave>,
) -> ApiResult<StatusCode> {
    let server = s.server()?;
    check_token(&s, &headers)?;
    let node = remove_secondary(&s, server, req.node_id)?;
    tracing::info!(node = %node.name, "node left the cluster");
    Ok(StatusCode::NO_CONTENT)
}

/// Removes a secondary from the cluster (on the primary). The node stops getting the
/// cluster's zones; it should leave the cluster too, or be reset.
#[utoipa::path(delete, path = "/cluster/nodes/{id}", tag = "cluster", params(("id" = u32, Path)),
    responses((status = 200, body = ClusterStatus), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn remove_node(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<u32>,
) -> ApiResult<Json<ClusterStatus>> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let before = s.cluster.state();
    let node = remove_secondary(&s, server, id)?;
    // The node leaves too, if it can still be reached.
    if let Some(cs) = before {
        let n = node.clone();
        tokio::spawn(async move {
            match crate::clustersync::call_node(
                &cs,
                &n,
                "POST",
                "api/v1/cluster/node/removed",
                None,
            )
            .await
            {
                Ok(r) if r.is_success() => {}
                Ok(r) => {
                    tracing::warn!(node = %n.name, status = r.status, "the removed node did not leave")
                }
                Err(e) => {
                    tracing::warn!(node = %n.name, error = %e, "cannot tell the removed node; it keeps its copies until it leaves")
                }
            }
        });
    }
    tracing::info!(user = %auth.0.username, node = %node.name, "node removed from the cluster");
    Ok(Json(status_of(s.cluster.state().as_ref())))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct JoinCluster {
    /// The primary's web service (`https://ns1.cluster.example:8453/`).
    primary_url: String,
    /// The SHA-256 fingerprint of the primary's web service certificate. Without it, the
    /// certificate the primary presents now is trusted and pinned.
    #[serde(default)]
    primary_certificate_sha256: Option<String>,
    /// An administrator of the primary.
    username: String,
    password: String,
    #[serde(default)]
    totp: Option<String>,
    /// This node's web service as the other nodes reach it (HTTPS).
    url: String,
    /// Addresses the other nodes reach this node on.
    #[schema(value_type = Vec<String>)]
    addresses: Vec<IpAddr>,
    /// This node's name: a label. Default: the first label of the server domain.
    #[serde(default)]
    node_name: Option<String>,
}

/// The primary's error, as ours: its 4xx answers keep their status, the rest are 502.
fn primary_refused(r: &client::Reply) -> ApiError {
    let msg = format!("the primary refused: {}", r.error_message());
    match r.status {
        400 => ApiError::bad_request(msg),
        401 => ApiError::unauthorized(msg),
        403 => ApiError::forbidden(msg),
        404 => ApiError::not_found(msg),
        409 => ApiError::conflict(msg),
        429 => ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_requests", msg),
        _ => ApiError::new(StatusCode::BAD_GATEWAY, "bad_gateway", msg),
    }
}

/// Joins a cluster as a secondary: the primary checks the administrator's login and adds this
/// node; this node then gets the cluster TSIG key and a secondary catalog zone of the cluster
/// catalog, through which it gets every zone of the cluster.
#[utoipa::path(post, path = "/cluster/join", tag = "cluster", request_body = JoinCluster,
    responses((status = 201, body = ClusterStatus), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 502, body = ErrorBody, description = "The primary could not be reached")),
    security(("session" = []), ("token" = [])))]
async fn join_cluster(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<JoinCluster>,
) -> ApiResult<(StatusCode, Json<ClusterStatus>)> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    if s.cluster.state().is_some() {
        return Err(ApiError::conflict("this node is already in a cluster"));
    }
    check_url(&req.primary_url).map_err(|e| ApiError::bad_request(e.to_string()))?;
    check_url(&req.url).map_err(|e| ApiError::bad_request(e.to_string()))?;
    if req.addresses.is_empty() {
        return Err(ApiError::bad_request(
            "at least one address is needed for zone transfers",
        ));
    }
    let pin = match req.primary_certificate_sha256.as_deref().map(str::trim) {
        Some(p) if !p.is_empty() => Some(client::normalize_fingerprint(p).ok_or_else(|| {
            ApiError::bad_request("the certificate fingerprint must be 64 hex digits")
        })?),
        _ => None,
    };
    let label = match req.node_name.as_deref().map(str::trim) {
        Some(n) if !n.is_empty() => n.trim_end_matches('.').to_lowercase(),
        _ => server
            .zone_defaults
            .server_domain
            .first_label()
            .map(|l| String::from_utf8_lossy(l).to_lowercase())
            .unwrap_or_else(|| "ns2".into()),
    };
    let body = NodeJoin {
        username: req.username.clone(),
        password: req.password.clone(),
        totp: req.totp.clone(),
        node: JoiningNode {
            name: label,
            url: req.url.trim().to_string(),
            addresses: req.addresses.iter().map(|a| a.to_canonical()).collect(),
        },
    };
    let reply = client::send(client::Request {
        method: "POST",
        base: &req.primary_url,
        path: "api/v1/cluster/node/join",
        headers: Vec::new(),
        body: Some(serde_json::to_vec(&body).map_err(|e| ApiError::internal(e.to_string()))?),
        content_type: None,
        pin: pin.as_deref(),
        timeout: NODE_TIMEOUT,
    })
    .await
    .map_err(client_err)?;
    if !reply.is_success() {
        return Err(primary_refused(&reply));
    }
    let joined: JoinReply = serde_json::from_slice(&reply.body).map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("the primary's answer is not understood: {e}"),
        )
    })?;
    let mut state = joined.cluster;
    state.self_id = joined.node_id;
    let primary_id = state.primary().map(|p| p.id);
    for n in &mut state.nodes {
        if Some(n.id) == primary_id {
            n.certificate_sha256 = Some(reply.certificate_sha256.clone());
            n.last_seen = Some(now_secs());
        }
    }
    let result = provision_secondary(&s, server, &state, &joined.tsig).await;
    if let Err(e) = result {
        // Undo on the primary too, so the node can try again.
        let _ = tell_primary_leaving(&state).await;
        return Err(e);
    }
    s.cluster.wake();
    tracing::info!(user = %auth.0.username, domain = %state.domain, "joined the cluster");
    Ok((StatusCode::CREATED, Json(status_of(Some(&state)))))
}

/// This node's side of joining: the TSIG key, the secondary catalog zone and the saved state.
async fn provision_secondary(
    s: &ApiState,
    server: &Server,
    state: &ClusterState,
    key: &ClusterKey,
) -> ApiResult<()> {
    let primary = state
        .primary()
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                "the primary sent no primary node",
            )
        })?
        .clone();
    let catalog = state.catalog_name();
    if key.name != catalog {
        return Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("the primary sent the key {} for {catalog}", key.name),
        ));
    }
    let catalog_name =
        Name::parse(&format!("{catalog}.")).map_err(|e| ApiError::internal(e.to_string()))?;
    if server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .apex(&catalog_name)
        .is_some()
    {
        return Err(ApiError::conflict(format!(
            "this node has a zone {catalog} already: delete it first"
        )));
    }
    let added = set_cluster_key(server, &catalog, KeyChange::Set(&key.secret))?;
    let mut options = ZoneOptions::defaults_for(ZoneKind::SecondaryCatalog);
    options.primary_name_servers = primary.addresses.iter().map(ToString::to_string).collect();
    options.primary_zone_transfer_tsig_key_name = Some(catalog.clone());
    let created = server
        .pipeline
        .refresher()
        .create_zone(
            &catalog_name,
            ZoneKind::SecondaryCatalog,
            options,
            true,
            &server.zone_defaults.server_domain,
        )
        .await;
    if let Err(e) = created {
        if added {
            let _ = set_cluster_key(server, &catalog, KeyChange::Remove);
        }
        return Err(ApiError::bad_request(e));
    }
    server
        .zones
        .edit(|z| Ok(((), z.sync_all_catalogs())))
        .map_err(ApiError::bad_request)?;
    s.cluster
        .set(state.clone())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    server.pipeline.set_cluster_peers(peers_of(Some(state)));
    Ok(())
}

/// Tells the primary this node leaves.
async fn tell_primary_leaving(state: &ClusterState) -> ApiResult<()> {
    let primary = state
        .primary()
        .ok_or_else(|| ApiError::internal("the cluster has no primary"))?;
    let body = serde_json::to_vec(&NodeLeave {
        node_id: state.self_id,
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let reply = client::send(client::Request {
        method: "POST",
        base: &primary.url,
        path: "api/v1/cluster/node/leave",
        headers: vec![(TOKEN_HEADER, state.token.clone())],
        body: Some(body),
        content_type: None,
        pin: primary.certificate_sha256.as_deref(),
        timeout: NODE_TIMEOUT,
    })
    .await
    .map_err(client_err)?;
    // Already removed on the primary: leaving goes on.
    if reply.is_success() || reply.status == 404 {
        Ok(())
    } else {
        Err(primary_refused(&reply))
    }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct LeaveParams {
    /// Leave even when the primary cannot be told (it keeps listing this node until removed).
    #[serde(default)]
    force: bool,
}

/// A secondary's side of leaving: its copies of the cluster's zones, the key and the state.
fn leave_locally(s: &ApiState, server: &Server, state: &ClusterState) -> ApiResult<()> {
    let catalog = state.catalog_name();
    let catalog_name =
        Name::parse(&format!("{catalog}.")).map_err(|e| ApiError::internal(e.to_string()))?;
    let gone = server
        .zones
        .edit(|z| {
            if z.apex(&catalog_name).is_none() {
                return Ok((Vec::new(), Vec::new()));
            }
            let d = netronym_server::zoneops::delete_zone(z, &catalog_name)?;
            let mut changed = d.released;
            changed.extend(d.catalogs);
            changed.extend(d.deleted.iter().cloned());
            changed.push(catalog_name.clone());
            let mut gone = d.deleted;
            gone.push(catalog_name.clone());
            Ok((gone, changed))
        })
        .map_err(ApiError::bad_request)?;
    for z in &gone {
        server.pipeline.refresher().forget(z);
    }
    s.auth
        .forget_zones(&gone.iter().map(ToString::to_string).collect::<Vec<_>>());
    set_cluster_key(server, &catalog, KeyChange::Remove)?;
    s.cluster
        .clear()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    server.pipeline.set_cluster_peers(peers_of(None));
    Ok(())
}

/// Leaves the cluster (on a secondary): the primary is told, then the cluster's zones, the
/// cluster TSIG key and the cluster state are deleted here. With `force`, leaves even when the
/// primary cannot be reached.
#[utoipa::path(post, path = "/cluster/leave", tag = "cluster", params(LeaveParams),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody, description = "This node is the primary"),
        (status = 502, body = ErrorBody, description = "The primary could not be reached")),
    security(("session" = []), ("token" = [])))]
async fn leave_cluster(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(p): Query<LeaveParams>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let Some(state) = s.cluster.state() else {
        return Err(ApiError::not_found("this node is not in a cluster"));
    };
    if state.is_primary() {
        return Err(ApiError::conflict(
            "the primary does not leave: delete the cluster instead",
        ));
    }
    if let Err(e) = tell_primary_leaving(&state).await {
        if !p.force {
            return Err(e);
        }
        tracing::warn!(error = %e.message, "leaving without telling the primary");
    }
    leave_locally(&s, server, &state)?;
    tracing::info!(user = %auth.0.username, domain = %state.domain, "left the cluster");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeHeartbeat {
    node_id: u32,
}

/// Called by secondaries every heartbeat interval, on the primary (cluster token): answers
/// with the nodes and the hash of the shared settings.
#[utoipa::path(post, path = "/cluster/node/heartbeat", tag = "cluster", request_body = NodeHeartbeat,
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 200, body = Object, description = "`{nodes, config_hash}`"),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_heartbeat(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
    Body(req): Body<NodeHeartbeat>,
) -> ApiResult<Json<crate::clustersync::Heartbeat>> {
    let state = check_token(&s, &headers)?;
    if !state.is_primary() {
        return Err(ApiError::conflict("this node is not the cluster's primary"));
    }
    if !s.cluster.touch(req.node_id) {
        return Err(ApiError::not_found(format!(
            "node {} is not in the cluster",
            req.node_id
        )));
    }
    let config = crate::clustersync::gather(&s).await?;
    let cs = s.cluster.state();
    let keys = match (&cs, s.server()) {
        (Some(c), Ok(server)) => crate::clustersync::gather_keys(server, c),
        _ => Default::default(),
    };
    Ok(Json(crate::clustersync::Heartbeat {
        nodes: cs.as_ref().map(|c| c.nodes.clone()).unwrap_or_default(),
        config_hash: crate::clustersync::hash(&config),
        heartbeat_interval_secs: cs.map(|c| c.heartbeat_interval_secs),
        dnssec_keys_hash: Some(netronym_cluster::keys::hash(&keys)),
    }))
}

/// The DNSSEC private keys of the cluster's signed zones, on the primary (cluster token), so a
/// promoted secondary keeps signing with them.
#[utoipa::path(get, path = "/cluster/node/dnssec-keys", tag = "cluster",
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 200, body = Object, description = "`{hash, zones}`"),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_dnssec_keys(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::clustersync::KeysReply>> {
    let state = check_token(&s, &headers)?;
    if !state.is_primary() {
        return Err(ApiError::conflict("this node is not the cluster's primary"));
    }
    let zones = crate::clustersync::gather_keys(s.server()?, &state);
    Ok(Json(crate::clustersync::KeysReply {
        hash: netronym_cluster::keys::hash(&zones),
        zones,
    }))
}

/// The shared settings, on the primary (cluster token).
#[utoipa::path(get, path = "/cluster/node/config", tag = "cluster",
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 200, body = Object, description = "`{hash, config}`"),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_config(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
) -> ApiResult<Json<crate::clustersync::ConfigReply>> {
    let state = check_token(&s, &headers)?;
    if !state.is_primary() {
        return Err(ApiError::conflict("this node is not the cluster's primary"));
    }
    let config = crate::clustersync::gather(&s).await?;
    Ok(Json(crate::clustersync::ConfigReply {
        hash: crate::clustersync::hash(&config),
        config,
    }))
}

/// Called by the primary when shared settings changed, on a secondary (cluster token): the
/// secondary syncs at once.
#[utoipa::path(post, path = "/cluster/node/notify", tag = "cluster",
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)))]
async fn node_notify(State(s): State<Arc<ApiState>>, headers: HeaderMap) -> ApiResult<StatusCode> {
    check_token(&s, &headers)?;
    s.cluster.wake();
    Ok(StatusCode::NO_CONTENT)
}

/// What a sync changed.
#[derive(Serialize, ToSchema)]
pub struct SyncResult {
    /// `settings`, `filtering`, `users`.
    changed: Vec<&'static str>,
}

/// Syncs with the primary now (on a secondary).
#[utoipa::path(post, path = "/cluster/sync", tag = "cluster",
    responses((status = 200, body = SyncResult), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "This node is the primary"),
        (status = 502, body = ErrorBody, description = "The primary could not be reached")),
    security(("session" = []), ("token" = [])))]
async fn sync_now(State(s): State<Arc<ApiState>>, auth: Auth) -> ApiResult<Json<SyncResult>> {
    auth.require(Section::Administration, Access::Modify)?;
    let Some(state) = s.cluster.state() else {
        return Err(ApiError::not_found("this node is not in a cluster"));
    };
    if state.is_primary() {
        return Err(ApiError::conflict("the primary has nothing to sync from"));
    }
    s.cluster.set_applied_hash(None);
    let changed = crate::clustersync::sync_once(&s).await?;
    Ok(Json(SyncResult { changed }))
}

/// Called by the primary on a node it removed (cluster token): the node leaves.
#[utoipa::path(post, path = "/cluster/node/removed", tag = "cluster",
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_removed(State(s): State<Arc<ApiState>>, headers: HeaderMap) -> ApiResult<StatusCode> {
    let server = s.server()?;
    let state = check_token(&s, &headers)?;
    if state.is_primary() {
        return Err(ApiError::conflict("the primary is not removed"));
    }
    leave_locally(&s, server, &state)?;
    tracing::warn!(domain = %state.domain, "the primary removed this node from the cluster");
    Ok(StatusCode::NO_CONTENT)
}

/// Called on the old primary by a secondary taking over (cluster token): the old primary
/// deletes its cluster.
#[utoipa::path(post, path = "/cluster/node/retire", tag = "cluster",
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)))]
async fn node_retire(State(s): State<Arc<ApiState>>, headers: HeaderMap) -> ApiResult<StatusCode> {
    let server = s.server()?;
    let state = check_token(&s, &headers)?;
    if !state.is_primary() {
        return Err(ApiError::conflict("this node is not the cluster's primary"));
    }
    delete_locally(&s, server, &state)?;
    tracing::warn!(domain = %state.domain, "another node took over as the cluster's primary");
    Ok(StatusCode::NO_CONTENT)
}

/// A new primary announcing itself.
#[derive(Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewPrimary {
    /// The nodes (`netronym_cluster::Node`), the new primary among them.
    #[schema(value_type = Vec<Object>)]
    nodes: Vec<Node>,
}

/// Called on the other secondaries by a promoted node (cluster token): they follow the new
/// primary.
#[utoipa::path(post, path = "/cluster/node/primary", tag = "cluster", request_body = NewPrimary,
    params(("x-netronym-cluster-token" = String, Header, description = "The cluster token")),
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)))]
async fn node_primary(
    State(s): State<Arc<ApiState>>,
    headers: HeaderMap,
    Body(req): Body<NewPrimary>,
) -> ApiResult<StatusCode> {
    let server = s.server()?;
    let state = check_token(&s, &headers)?;
    if state.is_primary() {
        return Err(ApiError::conflict("this node is the cluster's primary"));
    }
    let primary = req
        .nodes
        .iter()
        .find(|n| n.kind == NodeKind::Primary)
        .cloned()
        .ok_or_else(|| ApiError::bad_request("no primary in the node list"))?;
    if !req.nodes.iter().any(|n| n.id == state.self_id) {
        return Err(ApiError::bad_request("this node is not in the node list"));
    }
    let new = s
        .cluster
        .update(|c| {
            let old = std::mem::take(&mut c.nodes);
            c.nodes = req
                .nodes
                .into_iter()
                .map(|mut n| {
                    // Pins are learned again from the new primary.
                    n.certificate_sha256 = old
                        .iter()
                        .find(|o| o.id == n.id && n.kind != NodeKind::Primary)
                        .and_then(|o| o.certificate_sha256.clone());
                    n
                })
                .collect();
        })
        .map_err(|e| ApiError::internal(e.to_string()))?;
    crate::clustersync::point_catalog_at(server, &state, &primary)?;
    server.pipeline.set_cluster_peers(peers_of(new.as_ref()));
    s.cluster.set_applied_hash(None);
    s.cluster.wake();
    tracing::warn!(primary = %primary.name, "the cluster has a new primary");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct PromoteParams {
    /// Take over without the old primary (it is down), and even when zones signed on the old
    /// primary become unsigned.
    #[serde(default)]
    force: bool,
}

/// What promotion did.
#[derive(Serialize, ToSchema)]
pub struct Promotion {
    cluster: ClusterStatus,
    /// Zones signed on the old primary that are now unsigned here (sign them again).
    unsigned_zones: Vec<String>,
    /// Signed zones that go on being signed here with the keys shared by the old primary.
    signed_zones: Vec<String>,
    /// Secondaries that could not be told about the new primary.
    unreachable_nodes: Vec<String>,
}

/// Makes this secondary the cluster's primary. Without
/// `force`, the old primary is synced from and then deletes its cluster; with it, the old
/// primary is just dropped (it is down). This node's copies of the cluster's zones become
/// primary zones, and the other secondaries are told to follow it.
#[utoipa::path(post, path = "/cluster/promote", tag = "cluster", params(PromoteParams),
    responses((status = 200, body = Promotion), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody, description = "Not a secondary, or signed zones would become unsigned"),
        (status = 502, body = ErrorBody, description = "The old primary could not be reached")),
    security(("session" = []), ("token" = [])))]
async fn promote(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(p): Query<PromoteParams>,
) -> ApiResult<Json<Promotion>> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let Some(state) = s.cluster.state() else {
        return Err(ApiError::not_found("this node is not in a cluster"));
    };
    if state.is_primary() {
        return Err(ApiError::conflict(
            "this node is the cluster's primary already",
        ));
    }
    let domain = netronym_cluster::zones::domain_name(&state.domain).map_err(ApiError::internal)?;
    let catalog = netronym_cluster::zones::catalog_zone(&domain).map_err(ApiError::internal)?;
    if !p.force {
        // The latest keys first, so zones signed since the last sync stay signed.
        s.cluster.set_applied_hash(None);
        s.cluster.set_keys_hash(None);
        crate::clustersync::sync_once(&s).await.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "bad_gateway",
                format!("{}; if the primary is down, promote with force", e.message),
            )
        })?;
    }
    let shared_keys = netronym_cluster::keys::load(&server.data_dir).map_err(ApiError::internal)?;
    let signed = {
        let zones = server
            .zones
            .zones()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        netronym_cluster::zones::signed_members(&zones, &catalog, &shared_keys)
    };
    if !signed.is_empty() && !p.force {
        return Err(ApiError::conflict(format!(
            "this node does not hold the private keys of these signed zones, which would become unsigned here: {}; promote with force and sign them again",
            signed
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    let old_primary = state
        .primary()
        .cloned()
        .ok_or_else(|| ApiError::internal("the cluster has no primary"))?;
    if !p.force {
        let r = crate::clustersync::call_node(
            &state,
            &old_primary,
            "POST",
            "api/v1/cluster/node/retire",
            None,
        )
        .await
        .map_err(client_err)?;
        if !r.is_success() {
            return Err(primary_refused(&r));
        }
    }
    let mut new_state = s.cluster.state().unwrap_or(state);
    new_state.nodes.retain(|n| n.id != old_primary.id);
    for n in &mut new_state.nodes {
        if n.id == new_state.self_id {
            n.kind = NodeKind::Primary;
        }
    }
    let nodes = new_state.nodes.clone();
    let promoted = server
        .zones
        .edit(|z| {
            let p = netronym_cluster::zones::promote_zones(z, &domain, &nodes, &shared_keys)?;
            let changed = p.changed.clone();
            Ok((p, changed))
        })
        .map_err(ApiError::bad_request)?;
    for z in &promoted.changed {
        server.pipeline.refresher().forget(z);
    }
    // The keys are in the zones now; the copy is only for secondaries.
    if let Err(e) = netronym_cluster::keys::delete(&server.data_dir) {
        tracing::warn!(error = %e, "cannot delete the copy of the cluster's DNSSEC keys");
    }
    s.cluster.set_keys_hash(None);
    s.cluster
        .set(new_state.clone())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    s.cluster.set_applied_hash(None);
    server
        .pipeline
        .set_cluster_peers(peers_of(Some(&new_state)));
    let body = serde_json::to_vec(&NewPrimary {
        nodes: new_state.nodes.clone(),
    })
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let mut unreachable = Vec::new();
    for n in new_state.nodes.iter().filter(|n| n.id != new_state.self_id) {
        match crate::clustersync::call_node(
            &new_state,
            n,
            "POST",
            "api/v1/cluster/node/primary",
            Some(body.clone()),
        )
        .await
        {
            Ok(r) if r.is_success() => {}
            Ok(r) => {
                tracing::warn!(node = %n.name, status = r.status, "the secondary refused the new primary");
                unreachable.push(n.name.clone());
            }
            Err(e) => {
                tracing::warn!(node = %n.name, error = %e, "cannot tell the secondary about the new primary");
                unreachable.push(n.name.clone());
            }
        }
    }
    tracing::warn!(user = %auth.0.username, old = %old_primary.name, "this node is now the cluster's primary");
    Ok(Json(Promotion {
        cluster: status_of(Some(&new_state)),
        unsigned_zones: promoted.unsigned.iter().map(ToString::to_string).collect(),
        signed_zones: promoted
            .kept_signed
            .iter()
            .map(ToString::to_string)
            .collect(),
        unreachable_nodes: unreachable,
    }))
}
