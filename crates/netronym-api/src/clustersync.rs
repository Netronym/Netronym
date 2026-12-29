//! What a cluster shares besides zones, and keeping secondaries in step with the primary.
//!
//! Shared: the DNS settings in [`SHARED_KEYS`] (and the block page's texts), `[filtering]`,
//! users, roles, per-zone access and API tokens, and the apps' configurations. Everything else
//! in `netronym.toml` (listeners, TLS, the web service, DHCP, log folders, TSIG keys, zone
//! defaults) stays each node's own.
//!
//! Secondaries send the primary a heartbeat every `heartbeat_interval_secs`; the answer names
//! the nodes and the hash of the shared settings, which are fetched and applied (like a
//! reload) when it differs from what was applied last. The primary also tells secondaries when
//! something shared changed, so they sync at once.

use std::sync::Arc;
use std::time::Duration;

use netronym_cluster::ClusterState;
use netronym_cluster::client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::auth::store::SharedAuth;
use crate::cluster::TOKEN_HEADER;
use crate::error::{ApiError, ApiResult};
use crate::{ApiState, Server};

/// Top-level settings the cluster shares.
pub const SHARED_KEYS: &[&str] = &[
    "dnssec_validation",
    "root_trust_anchor_updates",
    "recursion",
    "forwarding",
    "cache",
    "ecs",
    "locally_served_zones",
    "rate_limit",
    "access",
    "default_records",
    "query_log",
    "statistics",
];
/// `[block_page]` keys the cluster shares (the texts, not the listeners or certificates).
pub const SHARED_BLOCK_PAGE: &[&str] = &["title", "heading", "message", "show_reason"];

/// How long a call to another node may take.
pub const NODE_TIMEOUT: Duration = Duration::from_secs(30);

/// The app whose default configuration an older node would write when it installs the app.
const ZONE_ALIAS: &str = "Zone Alias";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SharedApp {
    pub name: String,
    pub config: Option<String>,
}

/// The shared settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedConfig {
    pub settings: serde_json::Map<String, Value>,
    pub filtering: Value,
    pub auth: SharedAuth,
    pub apps: Vec<SharedApp>,
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::internal(e.to_string())
}

fn edit_err(e: netronym_server::reload::EditError) -> ApiError {
    ApiError::bad_request(e.to_string())
}

/// This node's shared settings.
pub async fn gather(state: &ApiState) -> ApiResult<SharedConfig> {
    let server = state.server()?;
    let all = server.reloader.settings().map_err(edit_err)?;
    let mut settings = serde_json::Map::new();
    for k in SHARED_KEYS {
        if let Some(v) = all.get(*k) {
            settings.insert((*k).to_string(), v.clone());
        }
    }
    let mut page = serde_json::Map::new();
    for k in SHARED_BLOCK_PAGE {
        if let Some(v) = all.pointer(&format!("/block_page/{k}")) {
            page.insert((*k).to_string(), v.clone());
        }
    }
    if !page.is_empty() {
        settings.insert("block_page".into(), Value::Object(page));
    }
    let (section, ()) = server
        .reloader
        .edit_filtering(|_| Ok(()))
        .map_err(edit_err)?;
    let filtering = serde_json::to_value(&section).map_err(internal)?;
    let mut apps = Vec::new();
    // Every app is listed, configured or not (`config: None`): a secondary of the previous
    // version uninstalls (deletes the files of) every app it has that is not listed. The one
    // exception is an unconfigured Zone Alias, which that version would install with its old
    // example default; a node of this version clears the configuration of apps not listed.
    for a in server.apps.list().await.into_iter().filter(|a| a.available) {
        let config = server.apps.config(&a.name).await.ok().flatten();
        if config.is_none() && a.name == ZONE_ALIAS {
            continue;
        }
        apps.push(SharedApp {
            name: a.name,
            config,
        });
    }
    Ok(SharedConfig {
        settings,
        filtering,
        auth: state.auth.export_shared(),
        apps,
    })
}

/// A hash of `c`, to tell whether it changed.
pub fn hash(c: &SharedConfig) -> String {
    let bytes = serde_json::to_vec(c).unwrap_or_default();
    let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
    data_encoding::HEXLOWER.encode(d.as_ref())
}

/// An RFC 7386 merge patch turning `old` into `new`.
pub fn diff_patch(old: &Value, new: &Value) -> Value {
    match (old, new) {
        (Value::Object(o), Value::Object(n)) => {
            let mut out = serde_json::Map::new();
            for k in o.keys() {
                if !n.contains_key(k) {
                    out.insert(k.clone(), Value::Null);
                }
            }
            for (k, v) in n {
                match o.get(k) {
                    Some(ov) if ov == v => {}
                    Some(ov) => {
                        out.insert(k.clone(), diff_patch(ov, v));
                    }
                    None => {
                        out.insert(k.clone(), v.clone());
                    }
                }
            }
            Value::Object(out)
        }
        _ => new.clone(),
    }
}

fn is_empty_patch(v: &Value) -> bool {
    v.as_object().is_some_and(|m| m.is_empty())
}

/// The patch making this node's shared settings `wanted`.
fn settings_patch(current: &Value, wanted: &serde_json::Map<String, Value>) -> Value {
    let mut patch = serde_json::Map::new();
    let null = Value::Null;
    for k in SHARED_KEYS {
        let old = current.get(*k).unwrap_or(&null);
        let new = wanted.get(*k).unwrap_or(&null);
        if old != new {
            let p = if new.is_null() {
                Value::Null
            } else {
                diff_patch(old, new)
            };
            patch.insert((*k).to_string(), p);
        }
    }
    let mut page = serde_json::Map::new();
    for k in SHARED_BLOCK_PAGE {
        let old = current
            .pointer(&format!("/block_page/{k}"))
            .unwrap_or(&null);
        let new = wanted
            .get("block_page")
            .and_then(|b| b.get(*k))
            .unwrap_or(&null);
        if old != new {
            page.insert((*k).to_string(), new.clone());
        }
    }
    if !page.is_empty() {
        patch.insert("block_page".into(), Value::Object(page));
    }
    Value::Object(patch)
}

async fn apply_apps(server: &Server, wanted: &[SharedApp]) -> ApiResult<bool> {
    let mut changed = false;
    let local = server.apps.list().await;
    for app in wanted {
        if !local
            .iter()
            .any(|a| a.available && a.name.eq_ignore_ascii_case(&app.name))
        {
            tracing::warn!(app = %app.name, "the cluster's app is not in this build");
            continue;
        }
        let current = server.apps.config(&app.name).await.ok().flatten();
        match &app.config {
            Some(cfg) if current.as_deref() != Some(cfg) => {
                server
                    .apps
                    .set_config(&app.name, cfg)
                    .await
                    .map_err(internal)?;
                changed = true;
            }
            None if current.is_some() => {
                server
                    .apps
                    .clear_config(&app.name)
                    .await
                    .map_err(internal)?;
                changed = true;
            }
            _ => {}
        }
    }
    for a in local.iter().filter(|a| a.configured && a.available) {
        if !wanted.iter().any(|w| w.name.eq_ignore_ascii_case(&a.name)) {
            server.apps.clear_config(&a.name).await.map_err(internal)?;
            changed = true;
        }
    }
    Ok(changed)
}

/// Makes this node's shared settings `c`. Returns what changed.
pub async fn apply(state: &ApiState, c: SharedConfig) -> ApiResult<Vec<&'static str>> {
    let server = state.server()?;
    let mut changed = Vec::new();
    let current = server.reloader.settings().map_err(edit_err)?;
    let patch = settings_patch(&current, &c.settings);
    if !is_empty_patch(&patch) {
        server.reloader.edit_settings(&patch).map_err(edit_err)?;
        changed.push("settings");
    }
    let section: netronym_server::filterlists::FilteringSection =
        serde_json::from_value(c.filtering).map_err(internal)?;
    let (_, filtering_changed) = server
        .reloader
        .edit_filtering(|f| {
            let differs = *f != section;
            *f = section;
            Ok(differs)
        })
        .map_err(edit_err)?;
    if filtering_changed {
        changed.push("filtering");
    }
    if state.auth.import_shared(c.auth).map_err(internal)? {
        changed.push("users");
    }
    if apply_apps(server, &c.apps).await? {
        changed.push("apps");
    }
    Ok(changed)
}

/// The primary's answer to a heartbeat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Heartbeat {
    pub nodes: Vec<netronym_cluster::Node>,
    pub config_hash: String,
    #[serde(default)]
    pub heartbeat_interval_secs: Option<u32>,
    /// The hash of the signed cluster zones' DNSSEC keys.
    #[serde(default)]
    pub dnssec_keys_hash: Option<String>,
}

/// The DNSSEC keys of the cluster's signed zones, with their hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeysReply {
    pub hash: String,
    pub zones: netronym_cluster::keys::SharedKeys,
}

/// The primary's DNSSEC keys of the cluster's signed zones.
pub fn gather_keys(server: &Server, cs: &ClusterState) -> netronym_cluster::keys::SharedKeys {
    let Ok(catalog) = netronym_proto::Name::parse(&format!("{}.", cs.catalog_name())) else {
        return Default::default();
    };
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    netronym_cluster::keys::gather(&zones, &catalog)
}

fn primary_of(cs: &ClusterState) -> ApiResult<netronym_cluster::Node> {
    cs.primary()
        .cloned()
        .ok_or_else(|| ApiError::internal("the cluster has no primary"))
}

/// A call from this node to `node` with the cluster token.
pub async fn call_node(
    cs: &ClusterState,
    node: &netronym_cluster::Node,
    method: &str,
    path: &str,
    body: Option<Vec<u8>>,
) -> Result<client::Reply, client::ClientError> {
    client::send(client::Request {
        method,
        base: &node.url,
        path,
        headers: vec![(TOKEN_HEADER, cs.token.clone())],
        body,
        content_type: None,
        pin: node.certificate_sha256.as_deref(),
        timeout: NODE_TIMEOUT,
    })
    .await
}

fn bad_gateway(m: impl std::fmt::Display) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::BAD_GATEWAY,
        "bad_gateway",
        m.to_string(),
    )
}

/// One round on a secondary: heartbeat, then fetch and apply the shared settings when they
/// changed. Returns what changed.
pub async fn sync_once(state: &ApiState) -> ApiResult<Vec<&'static str>> {
    let _one = state.cluster.syncing.lock().await;
    let Some(cs) = state.cluster.state().filter(|s| !s.is_primary()) else {
        return Ok(Vec::new());
    };
    let primary = primary_of(&cs)?;
    let body =
        serde_json::to_vec(&serde_json::json!({ "node_id": cs.self_id })).map_err(internal)?;
    let r = call_node(
        &cs,
        &primary,
        "POST",
        "api/v1/cluster/node/heartbeat",
        Some(body),
    )
    .await
    .map_err(bad_gateway)?;
    if !r.is_success() {
        return Err(bad_gateway(format!(
            "the primary answered the heartbeat with {}: {}",
            r.status,
            r.error_message()
        )));
    }
    let hb: Heartbeat = serde_json::from_slice(&r.body).map_err(bad_gateway)?;
    let new_primary = hb.nodes.iter().find(|n| n.id == primary.id).cloned();
    let new_state = state
        .cluster
        .update(|s| {
            if let Some(secs) = hb.heartbeat_interval_secs {
                s.heartbeat_interval_secs = secs;
            }
            let old = std::mem::take(&mut s.nodes);
            s.nodes = hb
                .nodes
                .into_iter()
                .map(|mut n| {
                    if let Some(o) = old.iter().find(|o| o.id == n.id) {
                        // Our pins stay ours.
                        n.certificate_sha256 = o.certificate_sha256.clone();
                    }
                    if n.id == primary.id {
                        n.last_seen = Some(netronym_cluster::state::now_secs());
                        // First contact with a new primary: pin what it presented.
                        if n.certificate_sha256.is_none() && !r.certificate_sha256.is_empty() {
                            n.certificate_sha256 = Some(r.certificate_sha256.clone());
                        }
                    }
                    n
                })
                .collect();
        })
        .map_err(internal)?;
    if let (Some(ns), Ok(server)) = (&new_state, state.server()) {
        server
            .pipeline
            .set_cluster_peers(crate::cluster::peers_of(Some(ns)));
        // The primary moved: transfer the cluster's zones from its new addresses.
        if let Some(p) = new_primary.filter(|p| p.addresses != primary.addresses) {
            point_catalog_at(server, ns, &p)?;
        }
    }
    if let Some(h) = &hb.dnssec_keys_hash {
        sync_keys(state, &cs, &primary, h).await?;
    }
    if state.cluster.applied_hash().as_deref() == Some(hb.config_hash.as_str()) {
        return Ok(Vec::new());
    }
    let r = call_node(&cs, &primary, "GET", "api/v1/cluster/node/config", None)
        .await
        .map_err(bad_gateway)?;
    if !r.is_success() {
        return Err(bad_gateway(format!(
            "the primary answered the settings request with {}: {}",
            r.status,
            r.error_message()
        )));
    }
    let reply: ConfigReply = serde_json::from_slice(&r.body).map_err(bad_gateway)?;
    let changed = apply(state, reply.config).await?;
    state.cluster.set_applied_hash(Some(reply.hash));
    if !changed.is_empty() {
        tracing::info!(changed = ?changed, "applied the cluster's shared settings");
    }
    Ok(changed)
}

/// Makes the secondary cluster catalog (and so its member zones) transfer from `primary`.
pub fn point_catalog_at(
    server: &Server,
    state: &ClusterState,
    primary: &netronym_cluster::Node,
) -> ApiResult<()> {
    let catalog = netronym_proto::Name::parse(&format!("{}.", state.catalog_name()))
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let addresses: Vec<String> = primary.addresses.iter().map(ToString::to_string).collect();
    server
        .zones
        .edit(|z| {
            let Some(a) = z.apex(&catalog) else {
                return Ok(((), Vec::new()));
            };
            let mut o = a.options.clone();
            o.primary_name_servers = addresses;
            z.set_zone_options(&catalog, o).map_err(|e| e.to_string())?;
            Ok(((), vec![catalog.clone()]))
        })
        .map_err(ApiError::bad_request)?;
    server.pipeline.refresher().trigger(&catalog);
    Ok(())
}

/// Fetches and saves the primary's DNSSEC keys when their hash is not the one saved here.
async fn sync_keys(
    state: &ApiState,
    cs: &ClusterState,
    primary: &netronym_cluster::Node,
    hash: &str,
) -> ApiResult<()> {
    let server = state.server()?;
    if state.cluster.keys_hash().is_none() {
        let saved = netronym_cluster::keys::load(&server.data_dir).unwrap_or_default();
        if !saved.is_empty() {
            state
                .cluster
                .set_keys_hash(Some(netronym_cluster::keys::hash(&saved)));
        }
    }
    if state.cluster.keys_hash().as_deref() == Some(hash) {
        return Ok(());
    }
    let r = call_node(cs, primary, "GET", "api/v1/cluster/node/dnssec-keys", None)
        .await
        .map_err(bad_gateway)?;
    if !r.is_success() {
        return Err(bad_gateway(format!(
            "the primary answered the DNSSEC keys request with {}: {}",
            r.status,
            r.error_message()
        )));
    }
    let reply: KeysReply = serde_json::from_slice(&r.body).map_err(bad_gateway)?;
    let data_dir = server.data_dir.clone();
    let zones = reply.zones;
    let count = zones.len();
    tokio::task::spawn_blocking(move || {
        if zones.is_empty() {
            netronym_cluster::keys::delete(&data_dir)
        } else {
            netronym_cluster::keys::save(&data_dir, &zones)
        }
    })
    .await
    .map_err(internal)?
    .map_err(ApiError::internal)?;
    state.cluster.set_keys_hash(Some(reply.hash));
    tracing::info!(zones = count, "saved the cluster's DNSSEC keys");
    Ok(())
}

/// The shared settings with their hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigReply {
    pub hash: String,
    pub config: SharedConfig,
}

/// Tells every secondary that shared settings changed (on the primary; in the background).
pub fn notify_secondaries(state: &Arc<ApiState>) {
    let Some(cs) = state.cluster.state().filter(|s| s.is_primary()) else {
        return;
    };
    let state = state.clone();
    tokio::spawn(async move {
        for node in cs.nodes.iter().filter(|n| n.id != cs.self_id) {
            match call_node(&cs, node, "POST", "api/v1/cluster/node/notify", None).await {
                Ok(r) => {
                    if node.certificate_sha256.is_none() && !r.certificate_sha256.is_empty() {
                        let fp = r.certificate_sha256.clone();
                        let id = node.id;
                        let _ = state.cluster.update(|s| {
                            if let Some(n) = s.nodes.iter_mut().find(|n| n.id == id) {
                                n.certificate_sha256 = Some(fp);
                            }
                        });
                    }
                    if !r.is_success() {
                        tracing::warn!(node = %node.name, status = r.status, "the secondary refused the change notice");
                    }
                }
                Err(e) => {
                    tracing::warn!(node = %node.name, error = %e, "cannot tell the secondary about a change")
                }
            }
        }
    });
}

/// Keeps a secondary in step: a round every heartbeat interval or when woken.
pub fn spawn(state: Arc<ApiState>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut failing = false;
        loop {
            let secs = state
                .cluster
                .state()
                .map_or(netronym_cluster::state::HEARTBEAT_INTERVAL_SECS, |s| {
                    s.heartbeat_interval_secs.max(5)
                });
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(u64::from(secs))) => {}
                _ = state.cluster.woken() => {}
            }
            match sync_once(&state).await {
                Ok(_) => {
                    if failing {
                        tracing::info!("the cluster's primary answers again");
                    }
                    failing = false;
                }
                Err(e) => {
                    if !failing {
                        tracing::warn!(error = %e.message, "cannot sync with the cluster's primary");
                    }
                    failing = true;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn diff_patches_remove_and_replace() {
        let old = json!({"a": 1, "b": {"c": 2, "d": 3}, "e": [1]});
        let new = json!({"b": {"c": 2, "d": 4}, "e": [2], "f": true});
        let p = diff_patch(&old, &new);
        assert_eq!(p, json!({"a": null, "b": {"d": 4}, "e": [2], "f": true}));
        let mut applied = old.clone();
        json_patch_merge(&mut applied, &p);
        assert_eq!(applied, new);
    }

    fn json_patch_merge(target: &mut Value, patch: &Value) {
        if let Value::Object(p) = patch {
            if !target.is_object() {
                *target = json!({});
            }
            let t = target.as_object_mut().unwrap();
            for (k, v) in p {
                if v.is_null() {
                    t.remove(k);
                } else {
                    json_patch_merge(t.entry(k.clone()).or_insert(Value::Null), v);
                }
            }
        } else {
            *target = patch.clone();
        }
    }

    #[test]
    fn settings_patch_touches_shared_keys_only() {
        let current = json!({
            "listen": ["0.0.0.0:53"],
            "cache": {"maximum_entries": 10},
            "block_page": {"enabled": true, "title": "old"}
        });
        let wanted = json!({
            "recursion": {"mode": "deny"},
            "block_page": {"title": "new"}
        });
        let p = settings_patch(&current, wanted.as_object().unwrap());
        assert_eq!(
            p,
            json!({"cache": null, "recursion": {"mode": "deny"}, "block_page": {"title": "new"}})
        );
        let same = json!({"cache": {"maximum_entries": 10}, "block_page": {"title": "old"}});
        assert!(is_empty_patch(&settings_patch(
            &current,
            same.as_object().unwrap()
        )));
    }
}
