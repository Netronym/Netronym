//! The data behind the dashboard visuals: the rhythm heatmap, the query flow, the traffic map
//! and a device's timeline.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Query, RawQuery, State};
use netronym_cluster::ClusterState;
use netronym_filter::engine::Request;
use netronym_filter::services::ServiceCatalog;
use netronym_proto::Rtype;
use netronym_server::anomalies::registrable;
use netronym_stats::{ClientBin, FlowCount, FlowReport, HeatScope, Heatmap, Span, Stats, Tally};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::stats::stats;
use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::clusterview::{self, Target};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(heatmap))
        .routes(routes!(flow))
        .routes(routes!(traffic))
        .routes(routes!(timeline))
}

/// Results are kept at most this many per endpoint.
const CACHE_KEYS: usize = 64;
/// The most rows one device timeline reads.
const TIMELINE_MAX_ROWS: u32 = 200_000;
/// Answers at least this slow (milliseconds) count as slow in the timeline.
const SLOW_MS: u32 = 500;
/// Domains with their own lane in a timeline.
const LANES: usize = 20;
/// Names matched against the service catalog in the traffic map.
const SERVICE_NAMES: usize = 500;
/// Flow tuples kept per node and in a cluster merge.
const FLOWS_SHOWN: usize = 2_000;
/// Tiles asked of each node for a cluster traffic map.
const CLUSTER_TILES: usize = 200;

/// Results of one endpoint for a few seconds, by normalized parameters.
pub(crate) struct Ttl<T> {
    ttl: Duration,
    map: Mutex<HashMap<String, (Instant, Arc<T>)>>,
    /// Counts the clears, so a result computed before one is not kept after it.
    generation: AtomicU64,
}

impl<T> Ttl<T> {
    fn new(secs: u64) -> Ttl<T> {
        Ttl {
            ttl: Duration::from_secs(secs),
            map: Mutex::new(HashMap::new()),
            generation: AtomicU64::new(0),
        }
    }

    /// The generation to read before computing a result and hand to [`Ttl::put`].
    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn get(&self, key: &str) -> Option<Arc<T>> {
        let mut m = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        match m.get(key) {
            Some((at, v)) if at.elapsed() < self.ttl => Some(Arc::clone(v)),
            Some(_) => {
                m.remove(key);
                None
            }
            None => None,
        }
    }

    /// Keeps `value` unless the cache was cleared since `generation` was read.
    fn put(&self, key: String, value: T, generation: u64) -> Arc<T> {
        let value = Arc::new(value);
        let mut m = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if self.generation() != generation {
            return value;
        }
        let ttl = self.ttl;
        m.retain(|_, (at, _)| at.elapsed() < ttl);
        while m.len() >= CACHE_KEYS {
            let Some(oldest) = m
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            m.remove(&oldest);
        }
        m.insert(key, (Instant::now(), Arc::clone(&value)));
        value
    }

    fn clear(&self) {
        let mut m = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        self.generation.fetch_add(1, Ordering::SeqCst);
        m.clear();
    }
}

/// The local results of the four endpoints.
pub(crate) struct VisualCache {
    heatmap: Ttl<Heatmap>,
    flow: Ttl<FlowReport>,
    traffic: Ttl<TrafficReport>,
    timeline: Ttl<Timeline>,
}

impl VisualCache {
    pub(crate) fn new() -> VisualCache {
        VisualCache {
            heatmap: Ttl::new(60),
            flow: Ttl::new(10),
            traffic: Ttl::new(15),
            timeline: Ttl::new(30),
        }
    }

    /// Forgets everything (statistics or the query log were deleted).
    pub(crate) fn clear(&self) {
        self.heatmap.clear();
        self.flow.clear();
        self.traffic.clear();
        self.timeline.clear();
    }
}

impl Default for VisualCache {
    fn default() -> VisualCache {
        VisualCache::new()
    }
}

/// The other nodes' answers to `path`, and the names of the nodes that did not answer.
async fn ask_others<T: DeserializeOwned + Send + 'static>(
    cs: &ClusterState,
    path: &str,
    user: &str,
) -> (Vec<T>, Vec<String>) {
    let asks = cs
        .nodes
        .iter()
        .filter(|n| n.id != cs.self_id)
        .map(|n| (n.clone(), path.to_string()));
    let mut parts = Vec::new();
    let mut unreachable = Vec::new();
    for (n, a) in clusterview::get_all::<T>(cs, asks, user).await {
        match a {
            Ok(v) => parts.push(v),
            Err(e) => {
                tracing::debug!(node = %n.name, error = %e, "cluster visuals");
                unreachable.push(n.name.clone());
            }
        }
    }
    unreachable.sort();
    (parts, unreachable)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> ApiResult<T> {
    netronym_server::audit::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)
}

fn floor(t: i64, unit: i64) -> i64 {
    t - t.rem_euclid(unit)
}

// --- Heatmap -------------------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HeatmapQuery {
    /// What to count: `network` (default), one `client` or one `name`.
    #[serde(default)]
    #[param(inline)]
    scope: Option<HeatScope>,
    /// The client (a persistent client's name or an address) or the name; required unless the
    /// scope is `network`.
    #[serde(default)]
    key: Option<String>,
    /// How many days, 1 to 31 (default 7).
    #[serde(default)]
    days: Option<u32>,
    /// In a cluster: another node's name, or `cluster` for every node added up.
    #[serde(default)]
    node: Option<String>,
}

/// Queries per UTC hour over the last days, for the network, one client or one name, from the
/// statistics hours (the lists kept per hour are cut, so a key can be unknown for an hour).
#[utoipa::path(get, path = "/stats/heatmap", tag = "stats", params(HeatmapQuery),
    responses((status = 200, body = Heatmap), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn heatmap(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<HeatmapQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Heatmap>> {
    auth.require(Section::Dashboard, Access::View)?;
    let scope = q.scope.unwrap_or_default();
    let days = q.days.unwrap_or(7);
    if !(1..=31).contains(&days) {
        return Err(ApiError::bad_request("days must be 1 to 31"));
    }
    let key = q.key.as_deref().map(str::trim).filter(|k| !k.is_empty());
    if scope != HeatScope::Network && key.is_none() {
        return Err(ApiError::bad_request(
            "key is required unless scope=network",
        ));
    }
    let path = format!("stats/heatmap?{}", clusterview::local_query(raw.as_deref()));
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let mut parts = vec![(*local_heatmap(&s, scope, key, days).await?).clone()];
            let (others, unreachable) = ask_others::<Heatmap>(&cs, &path, user).await;
            parts.extend(others);
            let mut m = merge_heatmaps(parts);
            m.unreachable_nodes = unreachable;
            return Ok(Json(m));
        }
    }
    Ok(Json((*local_heatmap(&s, scope, key, days).await?).clone()))
}

async fn local_heatmap(
    s: &ApiState,
    scope: HeatScope,
    key: Option<&str>,
    days: u32,
) -> ApiResult<Arc<Heatmap>> {
    let st = stats(s)?;
    let anonymize = st.settings().query_log.anonymize_client_ip;
    let named = match (scope, key.and_then(|k| k.parse::<IpAddr>().ok())) {
        (HeatScope::Client, Some(ip)) => client_name_of(s, ip),
        _ => None,
    };
    let (key, anonymized) = match (scope, key) {
        (HeatScope::Network, _) | (_, None) => (None, false),
        (HeatScope::Name, Some(k)) => (Some(k.trim_end_matches('.').to_ascii_lowercase()), false),
        (HeatScope::Client, Some(k)) => match k.parse::<IpAddr>() {
            // The statistics count a named client under its name, not its address.
            Ok(_) if named.is_some() => (named, false),
            Ok(ip) if anonymize => (Some(netronym_stats::anonymize(ip).to_string()), true),
            Ok(ip) => (Some(ip.to_string()), false),
            Err(_) => (Some(k.to_string()), false),
        },
    };
    let ck = format!("{scope:?}|{}|{days}", key.as_deref().unwrap_or_default());
    let generation = s.visuals.heatmap.generation();
    if let Some(h) = s.visuals.heatmap.get(&ck) {
        return Ok(h);
    }
    let k = key.clone();
    let mut h = blocking(move || st.heatmap(scope, k.as_deref(), days)).await?;
    h.key = key;
    h.anonymized = anonymized;
    if !h.enabled {
        h.queries.fill(None);
        h.blocked.fill(None);
    }
    Ok(s.visuals.heatmap.put(ck, h, generation))
}

/// The name the statistics count `ip` under: its persistent client, else the name learned at
/// run time.
pub(crate) fn client_name_of(s: &ApiState, ip: IpAddr) -> Option<String> {
    let server = s.server().ok()?;
    let ip = netronym_proto::net::canonical_ip(ip);
    let filtering = server.filters.current();
    let name = server
        .pipeline
        .clients()
        .known_host_name(ip, Some(&filtering));
    let mac = if filtering.uses_mac() {
        server.pipeline.clients().mac(ip)
    } else {
        None
    };
    let eff = filtering.identify(&netronym_filter::ClientInfo {
        ip: Some(ip),
        client_id: None,
        mac: mac.as_ref().map(|m| m.as_slice()),
        name: name.as_deref(),
    });
    eff.client.clone().or_else(|| {
        let known = server.pipeline.clients().name(ip, Some(&filtering));
        known.map(|n| n.0)
    })
}

fn add_cell(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a + b),
        (a, None) => a,
        (None, b) => b,
    }
}

/// The first heatmap with the others' hours added (an unknown hour takes the others' value).
pub(crate) fn merge_heatmaps(parts: Vec<Heatmap>) -> Heatmap {
    let mut parts = parts.into_iter();
    let Some(mut m) = parts.next() else {
        return Heatmap::default();
    };
    for p in parts {
        if p.start_ms != m.start_ms || p.hours != m.hours || p.queries.len() != m.queries.len() {
            tracing::debug!("a node's heatmap covers other hours and is left out");
            continue;
        }
        m.enabled |= p.enabled;
        m.anonymized |= p.anonymized;
        for (a, b) in m.queries.iter_mut().zip(&p.queries) {
            *a = add_cell(*a, *b);
        }
        for (a, b) in m.blocked.iter_mut().zip(&p.blocked) {
            *a = add_cell(*a, *b);
        }
    }
    m
}

// --- Flow ----------------------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct FlowQuery {
    /// `hour` (the last 60 minutes), `day` (default) or `week`.
    #[serde(default)]
    #[param(inline)]
    span: Option<Span>,
    /// In a cluster: another node's name, or `cluster` for every node added up.
    #[serde(default)]
    node: Option<String>,
}

/// Where queries went: client group, how they were answered, the upstream and the response
/// code, counted over a span.
#[utoipa::path(get, path = "/stats/flow", tag = "stats", params(FlowQuery),
    responses((status = 200, body = FlowReport), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn flow(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<FlowQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<FlowReport>> {
    auth.require(Section::Dashboard, Access::View)?;
    let span = q.span.unwrap_or(Span::Day);
    if !matches!(span, Span::Hour | Span::Day | Span::Week) {
        return Err(ApiError::bad_request("span must be hour, day or week"));
    }
    let path = format!("stats/flow?{}", clusterview::local_query(raw.as_deref()));
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let mut parts = vec![(*local_flow(&s, span).await?).clone()];
            let (others, unreachable) = ask_others::<FlowReport>(&cs, &path, user).await;
            parts.extend(others);
            let mut m = merge_flows(parts);
            m.unreachable_nodes = unreachable;
            return Ok(Json(m));
        }
    }
    Ok(Json((*local_flow(&s, span).await?).clone()))
}

async fn local_flow(s: &ApiState, span: Span) -> ApiResult<Arc<FlowReport>> {
    let st = stats(s)?;
    let ck = format!("{span:?}");
    let generation = s.visuals.flow.generation();
    if let Some(f) = s.visuals.flow.get(&ck) {
        return Ok(f);
    }
    let r = if st.settings().statistics.enabled {
        blocking(move || st.flows(span)).await?
    } else {
        FlowReport {
            span,
            enabled: false,
            total: 0,
            flows: Vec::new(),
            other: 0,
            unreachable_nodes: Vec::new(),
        }
    };
    Ok(s.visuals.flow.put(ck, r, generation))
}

type FlowKey = (Option<String>, &'static str, Option<String>, Option<String>);

/// The reports added up by tuple, the most queries first, cut at 2000.
pub(crate) fn merge_flows(parts: Vec<FlowReport>) -> FlowReport {
    let Some(first) = parts.first() else {
        return FlowReport {
            span: Span::Day,
            enabled: false,
            total: 0,
            flows: Vec::new(),
            other: 0,
            unreachable_nodes: Vec::new(),
        };
    };
    let span = first.span;
    let mut sums: HashMap<FlowKey, u64> = HashMap::new();
    let (mut total, mut other, mut enabled) = (0, 0, false);
    let mut kinds = HashMap::new();
    for p in &parts {
        total += p.total;
        other += p.other;
        enabled |= p.enabled;
        for f in &p.flows {
            kinds.insert(f.kind.as_str(), f.kind);
            *sums
                .entry((
                    f.group.clone(),
                    f.kind.as_str(),
                    f.upstream.clone(),
                    f.rcode.clone(),
                ))
                .or_default() += f.count;
        }
    }
    let mut all: Vec<_> = sums.into_iter().collect();
    all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let mut flows = Vec::new();
    for ((group, kind, upstream, rcode), count) in all {
        if flows.len() < FLOWS_SHOWN {
            flows.push(FlowCount {
                group,
                kind: kinds[kind],
                upstream,
                rcode,
                count,
            });
        } else {
            other += count;
        }
    }
    FlowReport {
        span,
        enabled,
        total,
        flows,
        other,
        unreachable_nodes: Vec::new(),
    }
}

// --- Traffic map ---------------------------------------------------------------------------

/// What the traffic map's tiles are.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum TrafficBy {
    /// Each name.
    #[default]
    Name,
    /// Each registrable domain (an approximation of the public suffix list).
    Site,
    /// Each service of the blocked-services catalog (the 500 busiest names are matched).
    Service,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TrafficQuery {
    /// `hour` (the last 60 minutes, default) or `day`.
    #[serde(default)]
    #[param(inline)]
    span: Option<Span>,
    /// `name` (default), `site` or `service`.
    #[serde(default)]
    #[param(inline)]
    by: Option<TrafficBy>,
    /// At most this many tiles, 1 to 200 (default 40).
    #[serde(default)]
    limit: Option<usize>,
    /// In a cluster: another node's name, or `cluster` for every node added up.
    #[serde(default)]
    node: Option<String>,
}

/// One tile of the traffic map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TrafficTile {
    /// The name, registrable domain or service id.
    pub key: String,
    /// What to show (the service's name for a service).
    pub label: String,
    /// Queries.
    pub queries: u64,
    /// Queries that were blocked.
    pub blocked: u64,
    /// A service's group (`video`, `social_network`, ...).
    pub group: Option<String>,
}

/// Queries not shown as a tile.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TrafficOther {
    /// Queries.
    pub queries: u64,
    /// Queries that were blocked.
    pub blocked: u64,
}

/// What the network reached over a span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TrafficReport {
    /// The span.
    pub span: Span,
    /// What the tiles are.
    pub by: TrafficBy,
    /// Whether statistics are on (off: nothing is counted).
    pub enabled: bool,
    /// All counted queries.
    pub total: u64,
    /// All blocked queries.
    pub blocked: u64,
    /// The tiles, the most queries first.
    pub tiles: Vec<TrafficTile>,
    /// What the tiles do not show.
    pub other: TrafficOther,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

/// What the network reached: the busiest names, sites or services, with how much of each was
/// blocked, counted over the last hour or day.
#[utoipa::path(get, path = "/stats/traffic", tag = "stats", params(TrafficQuery),
    responses((status = 200, body = TrafficReport), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn traffic(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<TrafficReport>> {
    auth.require(Section::Dashboard, Access::View)?;
    let span = q.span.unwrap_or(Span::Hour);
    if !matches!(span, Span::Hour | Span::Day) {
        return Err(ApiError::bad_request("span must be hour or day"));
    }
    let by = q.by.unwrap_or_default();
    let limit = q.limit.unwrap_or(40);
    if !(1..=200).contains(&limit) {
        return Err(ApiError::bad_request("limit must be 1 to 200"));
    }
    let user = &auth.0.username;
    let path = |limit: usize| {
        format!(
            "stats/traffic?span={}&by={}&limit={limit}",
            json_word(&span),
            json_word(&by)
        )
    };
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(
                clusterview::get_one(&cs, &node, &path(limit), user).await?,
            ));
        }
        Target::Cluster(cs) => {
            let mut parts = vec![(*local_traffic(&s, span, by, CLUSTER_TILES).await?).clone()];
            let (others, unreachable) =
                ask_others::<TrafficReport>(&cs, &path(CLUSTER_TILES), user).await;
            parts.extend(others);
            let mut m = merge_traffic(parts, limit);
            m.unreachable_nodes = unreachable;
            return Ok(Json(m));
        }
    }
    Ok(Json((*local_traffic(&s, span, by, limit).await?).clone()))
}

/// A unit enum as its serialized word (`day`).
fn json_word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

async fn local_traffic(
    s: &ApiState,
    span: Span,
    by: TrafficBy,
    limit: usize,
) -> ApiResult<Arc<TrafficReport>> {
    let st = stats(s)?;
    let ck = format!("{span:?}|{by:?}|{limit}");
    let generation = s.visuals.traffic.generation();
    if let Some(t) = s.visuals.traffic.get(&ck) {
        return Ok(t);
    }
    let enabled = st.settings().statistics.enabled;
    let filtering = if by == TrafficBy::Service {
        s.server().ok().map(|server| server.filters.current())
    } else {
        None
    };
    let r = if enabled {
        blocking(move || {
            let c = st.span_counts(span)?;
            let catalog = filtering
                .as_deref()
                .map(netronym_filter::Filtering::services);
            let (tiles, other) = traffic_tiles(&c.domains, &c.blocked_domains, by, limit, catalog);
            Ok(TrafficReport {
                span,
                by,
                enabled,
                total: c.total,
                blocked: c.blocked,
                tiles,
                other,
                unreachable_nodes: Vec::new(),
            })
        })
        .await?
    } else {
        TrafficReport {
            span,
            by,
            enabled,
            total: 0,
            blocked: 0,
            tiles: Vec::new(),
            other: TrafficOther::default(),
            unreachable_nodes: Vec::new(),
        }
    };
    Ok(s.visuals.traffic.put(ck, r, generation))
}

/// The tiles of the traffic map from the names' query and blocked counts, the busiest `limit`
/// first, and what they leave out. A blocked name the query list lost still counts.
pub(crate) fn traffic_tiles(
    domains: &Tally,
    blocked: &Tally,
    by: TrafficBy,
    limit: usize,
    catalog: Option<&ServiceCatalog>,
) -> (Vec<TrafficTile>, TrafficOther) {
    let mut names: Vec<(&str, u64, u64)> = domains
        .iter()
        .map(|(n, q)| {
            let b = blocked.get(n).copied().unwrap_or(0);
            (n.as_str(), (*q).max(b), b)
        })
        .collect();
    names.extend(
        blocked
            .iter()
            .filter(|(n, _)| !domains.contains_key(*n))
            .map(|(n, b)| (n.as_str(), *b, *b)),
    );
    let mut other = TrafficOther::default();
    let mut tiles: BTreeMap<String, TrafficTile> = BTreeMap::new();
    let mut add = |key: &str, label: &str, group: Option<&str>, q: u64, b: u64| {
        let t = tiles.entry(key.to_string()).or_insert_with(|| TrafficTile {
            key: key.to_string(),
            label: label.to_string(),
            queries: 0,
            blocked: 0,
            group: group.map(str::to_string),
        });
        t.queries += q;
        t.blocked += b;
    };
    match by {
        TrafficBy::Name => {
            for (n, q, b) in &names {
                add(n, n, None, *q, *b);
            }
        }
        TrafficBy::Site => {
            for (n, q, b) in &names {
                let site = registrable(n).unwrap_or(n);
                add(site, site, None, *q, *b);
            }
        }
        TrafficBy::Service => {
            names.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
            for (i, (n, q, b)) in names.iter().enumerate() {
                let service = catalog.filter(|_| i < SERVICE_NAMES).and_then(|c| {
                    c.values()
                        .find(|s| s.matching_rule(&Request::new(n, Rtype::A)).is_some())
                });
                match service {
                    Some(sv) => add(&sv.id, &sv.name, Some(&sv.group), *q, *b),
                    None => {
                        other.queries += q;
                        other.blocked += b;
                    }
                }
            }
        }
    }
    let mut tiles: Vec<TrafficTile> = tiles.into_values().collect();
    tiles.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.key.cmp(&b.key)));
    for t in tiles.drain(limit.min(tiles.len())..) {
        other.queries += t.queries;
        other.blocked += t.blocked;
    }
    (tiles, other)
}

/// The nodes' tiles added up by key, the busiest `limit` kept.
pub(crate) fn merge_traffic(parts: Vec<TrafficReport>, limit: usize) -> TrafficReport {
    let Some(first) = parts.first() else {
        return TrafficReport {
            span: Span::Hour,
            by: TrafficBy::Name,
            enabled: false,
            total: 0,
            blocked: 0,
            tiles: Vec::new(),
            other: TrafficOther::default(),
            unreachable_nodes: Vec::new(),
        };
    };
    let (span, by) = (first.span, first.by);
    let mut sums: BTreeMap<String, TrafficTile> = BTreeMap::new();
    let (mut total, mut blocked, mut enabled) = (0, 0, false);
    let mut other = TrafficOther::default();
    for p in &parts {
        total += p.total;
        blocked += p.blocked;
        enabled |= p.enabled;
        other.queries += p.other.queries;
        other.blocked += p.other.blocked;
        for t in &p.tiles {
            let m = sums.entry(t.key.clone()).or_insert_with(|| TrafficTile {
                queries: 0,
                blocked: 0,
                ..t.clone()
            });
            m.queries += t.queries;
            m.blocked += t.blocked;
        }
    }
    let mut tiles: Vec<TrafficTile> = sums.into_values().collect();
    tiles.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.key.cmp(&b.key)));
    for t in tiles.drain(limit.min(tiles.len())..) {
        other.queries += t.queries;
        other.blocked += t.blocked;
    }
    TrafficReport {
        span,
        by,
        enabled,
        total,
        blocked,
        tiles,
        other,
        unreachable_nodes: Vec::new(),
    }
}

// --- Device timeline -----------------------------------------------------------------------

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TimelineQuery {
    /// The device's address.
    #[serde(default)]
    client: Option<String>,
    /// How many days, 1 to 7 (default 1): 15-minute bins for one day, else hourly.
    #[serde(default)]
    days: Option<u32>,
    /// In a cluster: another node's name (the timeline is read from one node's query log).
    #[serde(default)]
    node: Option<String>,
}

/// One domain's queries per bin.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct TimelineLane {
    /// The registrable domain (the name itself for reverse lookups and single labels); empty for
    /// the totals and the rest.
    pub domain: String,
    /// Queries over all bins.
    pub total: u64,
    /// Queries per bin, oldest first.
    pub queries: Vec<u64>,
    /// The blocked queries per bin.
    pub blocked: Vec<u64>,
    /// The queries that took 500 ms or more, per bin.
    pub slow: Vec<u64>,
}

/// What one device asked for, per domain and time bin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Timeline {
    /// The address read (anonymized when `[query_log] anonymize_client_ip` is on).
    pub client: String,
    /// Whether `client` is the anonymized form of the address asked for.
    pub anonymized: bool,
    /// Whether the query log is on (off: nothing to show).
    pub log_enabled: bool,
    /// The start of the first bin, Unix milliseconds.
    pub start_ms: i64,
    /// The length of a bin, milliseconds.
    pub bin_ms: i64,
    /// The number of bins.
    pub bins: u32,
    /// The twenty domains with the most queries.
    pub lanes: Vec<TimelineLane>,
    /// The other domains together, when there are more than twenty.
    pub other: Option<TimelineLane>,
    /// All domains together.
    pub totals: TimelineLane,
    /// The answer time (milliseconds) from which a query counts as slow.
    pub slow_ms: u32,
    /// Whether only the latest 200,000 queries were read.
    pub truncated: bool,
    /// When `truncated`: the time (Unix ms) of the oldest query read.
    pub covered_from_ms: Option<i64>,
    /// The time (Unix ms) of the oldest query in the log.
    pub oldest_ms: Option<i64>,
}

/// What one device asked for over the last one to seven days, per domain (twenty lanes and the
/// rest) and time bin: queries, blocked and slow ones. Read from the query log, of one node.
#[utoipa::path(get, path = "/querylog/timeline", tag = "stats", params(TimelineQuery),
    responses((status = 200, body = Timeline), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn timeline(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<TimelineQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<Timeline>> {
    auth.require(Section::Logs, Access::View)?;
    let days = q.days.unwrap_or(1);
    if !(1..=7).contains(&days) {
        return Err(ApiError::bad_request("days must be 1 to 7"));
    }
    let client = q.client.as_deref().map(str::trim).unwrap_or_default();
    let ip: IpAddr = client
        .parse()
        .map_err(|_| ApiError::bad_request("client must be an address"))?;
    if q.node
        .as_deref()
        .is_some_and(|n| n.trim().eq_ignore_ascii_case("cluster"))
    {
        return Err(ApiError::bad_request(
            "choose a node: a timeline is read from one node's query log",
        ));
    }
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local | Target::Cluster(_) => {}
        Target::Node(cs, node) => {
            let path = format!(
                "querylog/timeline?{}",
                clusterview::local_query(raw.as_deref())
            );
            return Ok(Json(
                clusterview::get_one(&cs, &node, &path, &auth.0.username).await?,
            ));
        }
    }
    Ok(Json((*local_timeline(&s, ip, days).await?).clone()))
}

async fn local_timeline(s: &ApiState, ip: IpAddr, days: u32) -> ApiResult<Arc<Timeline>> {
    let st = stats(s)?;
    let settings = st.settings();
    let anonymized = settings.query_log.anonymize_client_ip;
    let client = if anonymized {
        netronym_stats::anonymize(ip)
    } else {
        ip
    }
    .to_string();
    let log_enabled = settings.query_log.enabled;
    let ck = format!("{client}|{days}|{log_enabled}");
    let generation = s.visuals.timeline.generation();
    if let Some(t) = s.visuals.timeline.get(&ck) {
        return Ok(t);
    }
    let bin_ms = if days == 1 { 900_000 } else { 3_600_000 };
    let bins = if days == 1 { 96 } else { days * 24 };
    let start_ms = floor(netronym_stats::now_ms(), bin_ms) - (i64::from(bins) - 1) * bin_ms;
    let mut t = Timeline {
        client: client.clone(),
        anonymized,
        log_enabled,
        start_ms,
        bin_ms,
        bins,
        lanes: Vec::new(),
        other: None,
        totals: empty_lane("", bins as usize),
        slow_ms: SLOW_MS,
        truncated: false,
        covered_from_ms: None,
        oldest_ms: None,
    };
    if log_enabled {
        let rows = blocking(move || timeline_read(&st, &client, start_ms, bin_ms)).await?;
        let (lanes, other, totals) = fold_timeline(&rows.rows, bins as usize);
        t.lanes = lanes;
        t.other = other;
        t.totals = totals;
        t.truncated = rows.covered_from_ms.is_some();
        t.covered_from_ms = rows.covered_from_ms;
        t.oldest_ms = rows.oldest_ms;
    }
    Ok(s.visuals.timeline.put(ck, t, generation))
}

fn timeline_read(
    st: &Stats,
    client: &str,
    start_ms: i64,
    bin_ms: i64,
) -> Result<netronym_stats::TimelineRows, String> {
    st.timeline_rows(client, start_ms, bin_ms, TIMELINE_MAX_ROWS)
}

fn empty_lane(domain: &str, bins: usize) -> TimelineLane {
    TimelineLane {
        domain: domain.to_string(),
        total: 0,
        queries: vec![0; bins],
        blocked: vec![0; bins],
        slow: vec![0; bins],
    }
}

/// Rows of (name, bin, queries, blocked, slow) as lanes by registrable domain: the twenty with
/// the most queries, the rest together (when there are more), and the totals.
pub(crate) fn fold_timeline(
    rows: &[ClientBin],
    bins: usize,
) -> (Vec<TimelineLane>, Option<TimelineLane>, TimelineLane) {
    let mut lanes: HashMap<&str, TimelineLane> = HashMap::new();
    let mut totals = empty_lane("", bins);
    for (name, bin, q, b, slow) in rows {
        let Some(i) = usize::try_from(*bin).ok().filter(|i| *i < bins) else {
            continue;
        };
        let domain = registrable(name).unwrap_or(name);
        let lane = lanes
            .entry(domain)
            .or_insert_with(|| empty_lane(domain, bins));
        for l in [lane, &mut totals] {
            l.total += q;
            l.queries[i] += q;
            l.blocked[i] += b;
            l.slow[i] += slow;
        }
    }
    let mut all: Vec<TimelineLane> = lanes.into_values().collect();
    all.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.domain.cmp(&b.domain)));
    let rest = all.split_off(LANES.min(all.len()));
    let other = (!rest.is_empty()).then(|| {
        let mut o = empty_lane("", bins);
        for l in &rest {
            o.total += l.total;
            for i in 0..bins {
                o.queries[i] += l.queries[i];
                o.blocked[i] += l.blocked[i];
                o.slow[i] += l.slow[i];
            }
        }
        o
    });
    (all, other, totals)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tally(v: &[(&str, u64)]) -> Tally {
        v.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    #[test]
    fn tiles_by_name_site_and_limit() {
        let domains = tally(&[("a.ads.test", 5), ("b.ads.test", 3), ("www.example.org", 4)]);
        let blocked = tally(&[("a.ads.test", 5), ("b.ads.test", 1), ("gone.test", 2)]);
        let (tiles, other) = traffic_tiles(&domains, &blocked, TrafficBy::Name, 2, None);
        let got: Vec<_> = tiles
            .iter()
            .map(|t| (t.key.as_str(), t.queries, t.blocked))
            .collect();
        assert_eq!(got, [("a.ads.test", 5, 5), ("www.example.org", 4, 0)]);
        assert_eq!(
            other,
            TrafficOther {
                queries: 3 + 2,
                blocked: 1 + 2
            },
            "a blocked name the list lost still counts"
        );

        let (tiles, other) = traffic_tiles(&domains, &blocked, TrafficBy::Site, 10, None);
        let got: Vec<_> = tiles
            .iter()
            .map(|t| (t.key.as_str(), t.queries, t.blocked))
            .collect();
        assert_eq!(
            got,
            [
                ("ads.test", 8, 6),
                ("example.org", 4, 0),
                ("gone.test", 2, 2)
            ]
        );
        assert_eq!(other, TrafficOther::default());
    }

    #[test]
    fn tiles_by_service() {
        let catalog = netronym_filter::services::catalog();
        assert!(catalog.contains_key("youtube"));
        let domains = tally(&[
            ("www.youtube.com", 7),
            ("r1.googlevideo.com", 0),
            ("plain.test", 9),
        ]);
        let blocked = tally(&[("www.youtube.com", 2)]);
        let (tiles, other) =
            traffic_tiles(&domains, &blocked, TrafficBy::Service, 10, Some(&catalog));
        assert_eq!(tiles.len(), 1, "{tiles:?}");
        let t = &tiles[0];
        assert_eq!((t.key.as_str(), t.queries, t.blocked), ("youtube", 7, 2));
        assert_eq!(t.label, catalog["youtube"].name);
        assert_eq!(t.group.as_deref(), Some(catalog["youtube"].group.as_str()));
        assert_eq!(
            other,
            TrafficOther {
                queries: 9,
                blocked: 0
            }
        );
    }

    fn tile(key: &str, q: u64, b: u64) -> TrafficTile {
        TrafficTile {
            key: key.into(),
            label: key.into(),
            queries: q,
            blocked: b,
            group: None,
        }
    }

    fn report(tiles: Vec<TrafficTile>, total: u64, other: (u64, u64)) -> TrafficReport {
        TrafficReport {
            span: Span::Hour,
            by: TrafficBy::Name,
            enabled: true,
            total,
            blocked: 1,
            tiles,
            other: TrafficOther {
                queries: other.0,
                blocked: other.1,
            },
            unreachable_nodes: Vec::new(),
        }
    }

    #[test]
    fn traffic_merges_by_key_and_recuts() {
        let a = report(vec![tile("x", 5, 1), tile("y", 3, 0)], 20, (12, 0));
        let b = report(vec![tile("y", 4, 2), tile("z", 1, 0)], 10, (5, 1));
        let m = merge_traffic(vec![a, b], 2);
        let got: Vec<_> = m
            .tiles
            .iter()
            .map(|t| (t.key.as_str(), t.queries, t.blocked))
            .collect();
        assert_eq!(got, [("y", 7, 2), ("x", 5, 1)]);
        assert_eq!(m.total, 30);
        assert_eq!(
            m.other,
            TrafficOther {
                queries: 12 + 5 + 1,
                blocked: 1
            }
        );
    }

    #[test]
    fn flows_merge_by_tuple() {
        let f = |g: Option<&str>, kind, count| FlowCount {
            group: g.map(str::to_string),
            kind,
            upstream: None,
            rcode: Some("NOERROR".into()),
            count,
        };
        let r = |flows: Vec<FlowCount>, total, other| FlowReport {
            span: Span::Day,
            enabled: true,
            total,
            flows,
            other,
            unreachable_nodes: Vec::new(),
        };
        use netronym_stats::Kind;
        let a = r(
            vec![f(None, Kind::Cached, 5), f(Some("kids"), Kind::Blocked, 1)],
            6,
            0,
        );
        let b = r(
            vec![f(Some("kids"), Kind::Blocked, 2), f(None, Kind::Cached, 1)],
            5,
            2,
        );
        let m = merge_flows(vec![a, b]);
        assert_eq!((m.total, m.other), (11, 2));
        assert_eq!(
            m.flows
                .iter()
                .map(|f| (f.kind, f.count))
                .collect::<Vec<_>>(),
            [(Kind::Cached, 6), (Kind::Blocked, 3)]
        );
    }

    #[test]
    fn heatmaps_merge_hours() {
        let h = |q: Vec<Option<u64>>| Heatmap {
            enabled: true,
            start_ms: 0,
            hours: 3,
            blocked: q.clone(),
            queries: q,
            ..Heatmap::default()
        };
        let m = merge_heatmaps(vec![
            h(vec![Some(1), None, None]),
            h(vec![Some(2), Some(5), None]),
            Heatmap {
                start_ms: 1,
                ..h(vec![Some(100); 3])
            },
        ]);
        assert_eq!(m.queries, [Some(3), Some(5), None]);
        assert_eq!(m.blocked, m.queries);
    }

    #[test]
    fn timeline_folds_into_lanes() {
        let mut rows: Vec<ClientBin> = Vec::new();
        for i in 0..22u64 {
            rows.push((format!("www.d{i:02}.test"), 0, 30 - i, 0, 0));
        }
        rows.push(("img.d00.test".into(), 1, 2, 1, 1));
        rows.push(("1.0.0.127.in-addr.arpa".into(), 2, 1, 0, 0));
        rows.push(("late.test".into(), 9, 5, 0, 0));
        let (lanes, other, totals) = fold_timeline(&rows, 3);
        assert_eq!(lanes.len(), 20);
        assert_eq!(lanes[0].domain, "d00.test");
        assert_eq!(
            (
                lanes[0].queries.clone(),
                lanes[0].blocked[1],
                lanes[0].slow[1]
            ),
            (vec![30, 2, 0], 1, 1)
        );
        assert_eq!(lanes[0].total, 32);
        let other = other.unwrap();
        assert_eq!(other.domain, "");
        assert_eq!(
            other.queries[2], 1,
            "reverse names keep their full name, in the rest"
        );
        assert_eq!(
            totals.total,
            (0..22).map(|i| 30 - i).sum::<u64>() + 2 + 1,
            "the bin out of range is skipped"
        );
    }

    #[test]
    fn cache_expires_evicts_and_clears() {
        let c: Ttl<u32> = Ttl::new(60);
        for i in 0..70 {
            c.put(format!("k{i}"), i, 0);
        }
        assert_eq!(c.map.lock().unwrap().len(), CACHE_KEYS);
        assert!(c.get("k0").is_none(), "the oldest went");
        assert_eq!(c.get("k69").as_deref(), Some(&69));
        let before = c.generation();
        c.clear();
        assert!(c.get("k69").is_none());
        assert_eq!(*c.put("late".into(), 7, before), 7);
        assert!(c.get("late").is_none(), "computed before the clear");
        c.put("new".into(), 8, c.generation());
        assert_eq!(c.get("new").as_deref(), Some(&8));
        let short: Ttl<u32> = Ttl::new(0);
        short.put("a".into(), 1, 0);
        assert!(short.get("a").is_none(), "expired");
    }
}
