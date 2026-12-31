//! Unusual activity per device (`netronym_server::anomalies`): the findings with their evidence,
//! acknowledging them, relearning a device's usual traffic, and the mutes (which are
//! configuration, `[[anomalies.mute]]`). Findings, acknowledgements and what a device learned
//! belong to one node; `?node=NAME` or `?node=cluster` reads and changes the other nodes' too.

use std::net::IpAddr;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path as UrlPath, Query, RawQuery, State};
use axum::http::StatusCode;
use jiff::Timestamp;
use netronym_filter::DeviceClass;
use netronym_server::anomalies::{
    Ack, AnomalyKind, AnomalyService, DeviceInfo, Finding, MuteConfig, Sensitivity,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::clusterview::{self, Target};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list_anomalies))
        .routes(routes!(acknowledge))
        .routes(routes!(relearn))
        .routes(routes!(add_mute))
        .routes(routes!(delete_mute))
}

/// Who acknowledged a finding, and when.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnomalyAck {
    pub by: String,
    /// RFC 3339.
    pub at: String,
}

/// One finding: something unusual about a device, with the evidence.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnomalyFinding {
    /// Stable: the same for every occurrence while the finding is open.
    pub id: String,
    /// The node that saw it (in cluster views).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub kind: AnomalyKind,
    /// What the kind means, for people.
    pub title: String,
    /// The device's address; a network (`192.168.1.0/24`) when `[query_log]
    /// anonymize_client_ip` is on.
    pub device: String,
    /// The client's name, else the name the server learned.
    pub device_name: Option<String>,
    /// The configured client.
    pub client: Option<String>,
    pub group: Option<String>,
    pub device_class: Option<DeviceClass>,
    /// The registrable domain, for the domain kinds.
    pub domain: Option<String>,
    /// RFC 3339: the start of the first window.
    pub first_seen: String,
    /// RFC 3339: the start of the latest window.
    pub last_seen: String,
    pub window_secs: u32,
    /// How many times it happened while it was open.
    pub count: u32,
    /// What was seen (queries, new domains, seconds between beacons).
    pub observed: f64,
    /// What is usual for this device.
    pub usual: f64,
    pub spread: f64,
    /// The value it had to exceed.
    pub threshold: f64,
    pub detail: String,
    /// The names the detail mentions.
    pub samples: Vec<String>,
    pub acknowledged: Option<AnomalyAck>,
    /// The mute that matched.
    pub muted_by: Option<String>,
}

/// A mute to add: findings of these devices (and kinds) are kept and listed, but not counted as
/// open and never notified.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct AnomalyMute {
    /// Unique (any case), 1 to 64 characters.
    pub name: String,
    /// Configured client names.
    #[serde(default)]
    pub clients: Vec<String>,
    /// Addresses or networks (`192.168.1.0/24`).
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    /// Empty: every kind.
    #[serde(default)]
    pub kinds: Vec<AnomalyKind>,
    /// RFC 3339; after it the mute no longer matches.
    #[serde(default)]
    pub until: Option<String>,
    #[serde(default)]
    pub comment: Option<String>,
}

/// A mute as configured.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnomalyMuteInfo {
    pub name: String,
    pub clients: Vec<String>,
    pub networks: Vec<String>,
    pub groups: Vec<String>,
    /// Empty: every kind.
    pub kinds: Vec<AnomalyKind>,
    /// RFC 3339; after it the mute no longer matches.
    pub until: Option<String>,
    pub comment: Option<String>,
    /// `until` has passed.
    pub expired: bool,
}

impl From<&MuteConfig> for AnomalyMuteInfo {
    fn from(m: &MuteConfig) -> Self {
        AnomalyMuteInfo {
            name: m.name.clone(),
            clients: m.clients.clone(),
            networks: m.networks.clone(),
            groups: m.groups.clone(),
            kinds: m.kinds.clone(),
            until: m.until.clone(),
            comment: m.comment.clone(),
            expired: m.expired(netronym_stats::now_ms()),
        }
    }
}

impl From<AnomalyMute> for MuteConfig {
    fn from(m: AnomalyMute) -> Self {
        MuteConfig {
            name: m.name.trim().to_owned(),
            clients: m.clients,
            networks: m.networks,
            groups: m.groups,
            kinds: m.kinds,
            until: m.until.filter(|u| !u.trim().is_empty()),
            comment: m.comment.filter(|c| !c.trim().is_empty()),
        }
    }
}

/// The findings of this node (or of a node, or of the cluster) and what the watch is doing.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AnomalyList {
    pub enabled: bool,
    pub sensitivity: Sensitivity,
    pub learning_days: u32,
    /// Findings neither acknowledged nor muted, before the filters.
    pub open: usize,
    /// Newest first.
    pub findings: Vec<AnomalyFinding>,
    pub mutes: Vec<AnomalyMuteInfo>,
    /// Devices with state.
    pub devices: usize,
    /// Devices still in their learning period.
    pub learning: usize,
    /// Devices forgotten to stay within `max_devices`.
    pub evicted: u64,
    /// Queries not observed because the queue was full.
    pub dropped: u64,
    /// Notifications not sent because of the hourly limit.
    pub notifications_suppressed: u64,
    #[serde(default)]
    pub unreachable_nodes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListQuery {
    /// `open` (neither acknowledged nor muted), `acknowledged`, `muted` or `all` (default).
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    kind: Option<AnomalyKind>,
    /// An address, or part of the device's name.
    #[serde(default)]
    device: Option<String>,
    /// Default 200, at most 1000.
    #[serde(default)]
    limit: Option<usize>,
    /// In a cluster: a node's name, or `cluster` for every node.
    #[serde(default)]
    node: Option<String>,
}

#[derive(Debug, Clone, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct NodeQuery {
    /// In a cluster: a node's name, or `cluster` for every node.
    #[serde(default)]
    node: Option<String>,
}

fn service(s: &ApiState) -> ApiResult<Arc<AnomalyService>> {
    s.server()?.pipeline.anomalies().cloned().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "unusual activity is not running",
        )
    })
}

fn time(ms: i64) -> String {
    Timestamp::from_millisecond(ms)
        .map(|t| t.to_string())
        .unwrap_or_default()
}

fn device_text(f: &Finding, info: &DeviceInfo) -> String {
    info.address_text(f.device)
}

fn finding(f: &Finding, info: &DeviceInfo) -> AnomalyFinding {
    AnomalyFinding {
        id: f.id.clone(),
        node: None,
        kind: f.kind,
        title: f.kind.title().to_owned(),
        device: device_text(f, info),
        device_name: info.name.clone(),
        client: info.client.clone(),
        group: info.group.clone(),
        device_class: info.class,
        domain: f.domain.clone(),
        first_seen: time(f.first_ms),
        last_seen: time(f.last_ms),
        window_secs: f.window_s,
        count: f.count,
        observed: f.observed,
        usual: f.baseline,
        spread: f.spread,
        threshold: f.threshold,
        detail: f.detail.clone(),
        samples: f.samples.clone(),
        acknowledged: f.acknowledged.as_ref().map(|a| AnomalyAck {
            by: a.by.clone(),
            at: time(a.at_ms),
        }),
        muted_by: f.muted_by.clone(),
    }
}

fn state_matches(state: &str, f: &Finding) -> bool {
    match state {
        "open" => f.is_open(),
        "acknowledged" => f.acknowledged.is_some(),
        "muted" => f.acknowledged.is_none() && f.muted_by.is_some(),
        _ => true,
    }
}

fn parse_state(q: &ListQuery) -> ApiResult<&str> {
    match q.state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => Ok("all"),
        Some(s @ ("open" | "acknowledged" | "muted" | "all")) => Ok(s),
        Some(other) => Err(ApiError::bad_request(format!(
            "state must be open, acknowledged, muted or all, not {other:?}"
        ))),
    }
}

fn local_list(s: &ApiState, q: &ListQuery) -> ApiResult<AnomalyList> {
    let state = parse_state(q)?;
    let svc = service(s)?;
    let cfg = svc.config();
    let snap = svc.list();
    let open = snap.findings.iter().filter(|f| f.is_open()).count();
    let wanted = q.device.as_deref().map(str::trim).filter(|d| !d.is_empty());
    let mut chosen: Vec<&Finding> = snap
        .findings
        .iter()
        .filter(|f| state_matches(state, f) && q.kind.is_none_or(|k| k == f.kind))
        .collect();
    chosen.sort_by(|a, b| b.last_ms.cmp(&a.last_ms).then_with(|| a.id.cmp(&b.id)));
    let mut devices: Vec<IpAddr> = chosen.iter().map(|f| f.device).collect();
    devices.sort();
    devices.dedup();
    let infos = svc.describe_all(&devices);
    let info = |ip: IpAddr| {
        devices
            .iter()
            .position(|d| *d == ip)
            .and_then(|i| infos.get(i))
            .cloned()
            .unwrap_or_default()
    };
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let findings = chosen
        .into_iter()
        .map(|f| finding(f, &info(f.device)))
        .filter(|f| {
            wanted.is_none_or(|w| {
                let w = w.to_lowercase();
                f.device.to_lowercase().contains(&w)
                    || [&f.device_name, &f.client]
                        .into_iter()
                        .flatten()
                        .any(|n| n.to_lowercase().contains(&w))
            })
        })
        .take(limit)
        .collect();
    Ok(AnomalyList {
        enabled: cfg.enabled,
        sensitivity: cfg.sensitivity,
        learning_days: cfg.learning_days,
        open,
        findings,
        mutes: cfg.mutes.iter().map(AnomalyMuteInfo::from).collect(),
        devices: snap.devices,
        learning: snap.learning,
        evicted: snap.evicted,
        dropped: snap.dropped,
        notifications_suppressed: snap.suppressed,
        unreachable_nodes: Vec::new(),
    })
}

fn sort_key(f: &AnomalyFinding) -> i64 {
    f.last_seen
        .parse::<Timestamp>()
        .map_or(0, |t| t.as_millisecond())
}

/// The findings of unusual activity, newest first, with the watch's state and the mutes.
#[utoipa::path(get, path = "/anomalies", tag = "anomalies", params(ListQuery),
    responses((status = 200, body = AnomalyList), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_anomalies(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<ListQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<AnomalyList>> {
    auth.require(Section::Logs, Access::View)?;
    let user = &auth.0.username;
    let path = format!("anomalies?{}", clusterview::local_query(raw.as_deref()));
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => Ok(Json(local_list(&s, &q)?)),
        Target::Node(cs, node) => {
            let mut list: AnomalyList = clusterview::get_one(&cs, &node, &path, user).await?;
            for f in &mut list.findings {
                f.node = Some(node.name.clone());
            }
            Ok(Json(list))
        }
        Target::Cluster(cs) => {
            let mut list = local_list(&s, &q)?;
            let mine = cs
                .nodes
                .iter()
                .find(|n| n.id == cs.self_id)
                .map(|n| n.name.clone());
            for f in &mut list.findings {
                f.node.clone_from(&mine);
            }
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), path.clone()));
            for (n, a) in clusterview::get_all::<AnomalyList>(&cs, asks, user).await {
                match a {
                    Ok(other) => {
                        list.open += other.open;
                        list.devices += other.devices;
                        list.learning += other.learning;
                        list.evicted += other.evicted;
                        list.dropped += other.dropped;
                        list.notifications_suppressed += other.notifications_suppressed;
                        list.findings
                            .extend(other.findings.into_iter().map(|mut f| {
                                f.node = Some(n.name.clone());
                                f
                            }));
                    }
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster unusual activity");
                        list.unreachable_nodes.push(n.name.clone());
                    }
                }
            }
            list.findings
                .sort_by_key(|f| std::cmp::Reverse(sort_key(f)));
            list.findings
                .truncate(q.limit.unwrap_or(200).clamp(1, 1000));
            Ok(Json(list))
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AcknowledgeRequest {
    /// Finding ids (`id` in `GET /anomalies`), 1 to 1000.
    pub ids: Vec<String>,
    /// `false` takes an acknowledgement back. Default true.
    #[serde(default = "yes")]
    pub acknowledged: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AcknowledgeResult {
    /// Findings whose state changed.
    pub changed: usize,
}

/// Acknowledges findings (someone looked at them), or takes the acknowledgement back. The next
/// occurrence of an acknowledged finding is a new finding.
#[utoipa::path(post, path = "/anomalies/acknowledge", tag = "anomalies",
    params(NodeQuery), request_body = AcknowledgeRequest,
    responses((status = 200, body = AcknowledgeResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn acknowledge(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<NodeQuery>,
    crate::Body(req): crate::Body<AcknowledgeRequest>,
) -> ApiResult<Json<AcknowledgeResult>> {
    auth.require(Section::Logs, Access::Modify)?;
    if req.ids.is_empty() || req.ids.len() > 1000 {
        return Err(ApiError::bad_request("ids must hold 1 to 1000 finding ids"));
    }
    let user = &auth.0.username;
    let local = || -> ApiResult<usize> {
        let ack = req.acknowledged.then(|| Ack {
            by: user.clone(),
            at_ms: netronym_stats::now_ms(),
        });
        Ok(service(&s)?.acknowledge(&req.ids, ack.as_ref()))
    };
    let body = json!({"ids": req.ids, "acknowledged": req.acknowledged});
    let path = "anomalies/acknowledge";
    let changed = match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => local()?,
        Target::Node(cs, node) => {
            clusterview::send_one::<AcknowledgeResult>(&cs, &node, path, &body, user)
                .await?
                .changed
        }
        Target::Cluster(cs) => {
            let others = cs.nodes.iter().filter(|n| n.id != cs.self_id).cloned();
            let mut changed = local()?;
            for (n, r) in
                clusterview::send_all::<AcknowledgeResult>(&cs, others, path, &body, user).await
            {
                match r {
                    Ok(r) => changed += r.changed,
                    Err(e) => tracing::debug!(node = %n.name, error = %e, "cluster acknowledge"),
                }
            }
            changed
        }
    };
    tracing::info!(user = %user, changed, acknowledged = req.acknowledged, "unusual activity acknowledged");
    Ok(Json(AcknowledgeResult { changed }))
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RelearnRequest {
    /// The device's address (a network such as `192.168.1.0/24` when addresses are
    /// anonymized).
    pub device: String,
}

/// What a relearn reset.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
pub struct RelearnResult {
    /// Hour-of-day rate baselines (at most 24).
    pub hours: u32,
    /// Domain volume baselines (at most 16).
    pub domains: u32,
    /// The daily new-domain baseline (0 or 1).
    pub daily: u32,
}

fn device_address(text: &str) -> ApiResult<IpAddr> {
    let addr = text.trim().split('/').next().unwrap_or_default();
    addr.parse()
        .map_err(|_| ApiError::bad_request(format!("{text:?} is not an address")))
}

/// Makes a device learn its usual query rate, domain volumes and daily new domains again (the
/// next hours and days are learned anew). Findings stay. Use it when a new normal was flagged.
#[utoipa::path(post, path = "/anomalies/relearn", tag = "anomalies",
    params(NodeQuery), request_body = RelearnRequest,
    responses((status = 200, body = RelearnResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn relearn(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<NodeQuery>,
    crate::Body(req): crate::Body<RelearnRequest>,
) -> ApiResult<Json<RelearnResult>> {
    auth.require(Section::Logs, Access::Modify)?;
    let device = device_address(&req.device)?;
    let user = &auth.0.username;
    let local = || -> ApiResult<Option<RelearnResult>> {
        Ok(service(&s)?.relearn(device).map(|r| RelearnResult {
            hours: r.hours,
            domains: r.domains,
            daily: r.daily,
        }))
    };
    let none = || ApiError::not_found(format!("nothing is known about {}", req.device.trim()));
    let body = json!({"device": req.device});
    let path = "anomalies/relearn";
    let done = match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => local()?.ok_or_else(none)?,
        Target::Node(cs, node) => {
            clusterview::send_one::<RelearnResult>(&cs, &node, path, &body, user).await?
        }
        Target::Cluster(cs) => {
            let others = cs.nodes.iter().filter(|n| n.id != cs.self_id).cloned();
            let mut all = vec![local()?];
            all.extend(
                clusterview::send_all::<RelearnResult>(&cs, others, path, &body, user)
                    .await
                    .into_iter()
                    .map(|(_, r)| r.ok()),
            );
            let known: Vec<RelearnResult> = all.into_iter().flatten().collect();
            if known.is_empty() {
                return Err(none());
            }
            RelearnResult {
                hours: known.iter().map(|r| r.hours).sum(),
                domains: known.iter().map(|r| r.domains).sum(),
                daily: known.iter().map(|r| r.daily).sum(),
            }
        }
    };
    tracing::info!(user = %user, device = %device, "unusual activity relearned");
    Ok(Json(done))
}

/// Edits the stored mutes with `change`, which gets the list as stored now and returns the new
/// one; an edit worked out from a list that has changed since is tried again.
fn edit_mutes(
    s: &ApiState,
    change: impl Fn(&mut Vec<MuteConfig>) -> ApiResult<()>,
) -> ApiResult<Vec<MuteConfig>> {
    let reloader = s.server()?.reloader.clone();
    let stored = |all: &serde_json::Value| -> Vec<MuteConfig> {
        all.pointer("/anomalies/mute")
            .and_then(|m| serde_json::from_value(m.clone()).ok())
            .unwrap_or_default()
    };
    for _ in 0..3 {
        let base = stored(&reloader.settings_raw()?);
        let mut list = base.clone();
        change(&mut list)?;
        let patch = json!({"anomalies": {"mute": if list.is_empty() {
            serde_json::Value::Null
        } else {
            serde_json::to_value(&list).map_err(|e| ApiError::internal(e.to_string()))?
        }}});
        let edit = reloader.edit_settings_if(&patch, |now| {
            if stored(now) == base {
                Ok(())
            } else {
                Err(netronym_server::reload::EditError::PreconditionFailed(
                    "the mutes changed meanwhile".into(),
                ))
            }
        });
        match edit {
            Ok(_) => return Ok(list),
            Err(netronym_server::reload::EditError::PreconditionFailed(_)) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(
        StatusCode::CONFLICT,
        "conflict",
        "the mutes keep changing; try again",
    ))
}

/// Adds a mute. Findings of the devices it covers are kept and listed, but not counted as open
/// and never notified. It applies to occurrences from now on, not to findings already listed.
#[utoipa::path(post, path = "/anomalies/mutes", tag = "anomalies", request_body = AnomalyMute,
    responses((status = 200, body = Vec<AnomalyMuteInfo>), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_mute(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    crate::Body(req): crate::Body<AnomalyMute>,
) -> ApiResult<Json<Vec<AnomalyMuteInfo>>> {
    auth.require(Section::Settings, Access::Modify)?;
    let mute = MuteConfig::from(req);
    mute.validate().map_err(ApiError::bad_request)?;
    let name = mute.name.clone();
    let s2 = s.clone();
    let list = netronym_server::audit::spawn_blocking(move || {
        edit_mutes(&s2, |list| {
            if list.iter().any(|m| m.name.eq_ignore_ascii_case(&mute.name)) {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "conflict",
                    format!("there is a mute named {:?} already", mute.name),
                ));
            }
            list.push(mute.clone());
            Ok(())
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(user = %auth.0.username, mute = %name, "unusual activity mute added");
    Ok(Json(list.iter().map(AnomalyMuteInfo::from).collect()))
}

/// Deletes a mute by name.
#[utoipa::path(delete, path = "/anomalies/mutes/{name}", tag = "anomalies",
    params(("name" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_mute(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    UrlPath(name): UrlPath<String>,
) -> ApiResult<StatusCode> {
    auth.require(Section::Settings, Access::Modify)?;
    let wanted = name.clone();
    let s2 = s.clone();
    netronym_server::audit::spawn_blocking(move || {
        edit_mutes(&s2, |list| {
            let before = list.len();
            list.retain(|m| !m.name.eq_ignore_ascii_case(wanted.trim()));
            if list.len() == before {
                return Err(ApiError::not_found(format!("no mute named {wanted:?}")));
            }
            Ok(())
        })
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))??;
    tracing::info!(user = %auth.0.username, mute = %name, "unusual activity mute deleted");
    Ok(StatusCode::NO_CONTENT)
}
