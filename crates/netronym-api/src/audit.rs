//! The change history for the API: one entry for every successful request that changes
//! something.
//!
//! [`layer`] wraps every route. It names the action from a table (a test checks that every
//! changing route in the OpenAPI document has a row), opens a [`Context`] the hooks in the
//! server (settings, filtering, zones, users) add what they changed to, and writes the entry
//! when the request succeeded. The authenticating extractor tells the context who acts.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{MatchedPath, RawPathParams, Request, State};
use axum::http::{Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use netronym_server::audit::{self, Actor, ActorKind, Change, Context, Via};
use serde_json::Value;

use crate::ApiState;

/// The MCP tool a request is made for (set on the requests the MCP server makes).
#[derive(Clone)]
pub struct McpTool(pub String);

/// The largest body kept (masked) in an entry.
const BODY_LIMIT: usize = 4096;
/// Bodies larger than this, or of a length not announced, are not looked at.
const BODY_READ_LIMIT: usize = 64 << 10;

/// What a successful request writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// An entry.
    Record,
    /// An entry with the masked request body.
    RecordBody,
    /// An entry only when a hook captured a change.
    IfChanged,
    /// Nothing, and no context.
    Skip,
}

use Rule::{IfChanged, Record, RecordBody, Skip};

/// Method, path template (without `/api/v1`), action, rule, and whether `?node=` makes another
/// node do the work (only where the route forwards it).
const RULES: &[(&str, &str, &str, Rule, bool)] = &[
    ("PATCH", "/settings", "settings.update", Record, false),
    ("POST", "/settings/import", "settings.import", Record, false),
    (
        "POST",
        "/settings/restore",
        "backup.restore_staged",
        Record,
        false,
    ),
    ("GET", "/settings/backup", "backup.download", Record, false),
    (
        "PUT",
        "/settings/geoip/files/{file}",
        "geoip.file.upload",
        Record,
        false,
    ),
    (
        "DELETE",
        "/settings/geoip/files/{file}",
        "geoip.file.delete",
        Record,
        false,
    ),
    (
        "PUT",
        "/dnsbl/files/{file}",
        "dnsbl.file.upload",
        Record,
        false,
    ),
    (
        "DELETE",
        "/dnsbl/files/{file}",
        "dnsbl.file.delete",
        Record,
        false,
    ),
    ("PUT", "/dnsbl", "dnsbl.update", Record, false),
    ("PUT", "/zone-aliases", "zone_aliases.update", Record, false),
    ("PATCH", "/filtering", "filtering.update", Record, false),
    (
        "PUT",
        "/filtering/global",
        "filtering.global.save",
        Record,
        false,
    ),
    (
        "PATCH",
        "/filtering/global",
        "filtering.global.update",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/clients",
        "filtering.clients.create",
        Record,
        false,
    ),
    (
        "PUT",
        "/filtering/clients/{name}",
        "filtering.clients.save",
        Record,
        false,
    ),
    (
        "PATCH",
        "/filtering/clients/{name}",
        "filtering.clients.update",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/clients/{name}",
        "filtering.clients.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/groups",
        "filtering.groups.create",
        Record,
        false,
    ),
    (
        "PUT",
        "/filtering/groups/{name}",
        "filtering.groups.save",
        Record,
        false,
    ),
    (
        "PATCH",
        "/filtering/groups/{name}",
        "filtering.groups.update",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/groups/{name}",
        "filtering.groups.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/clients/{name}/pause",
        "filtering.clients.pause",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/filtering/groups/{name}/pause",
        "filtering.groups.pause",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/filtering/pause",
        "filtering.pause",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/filtering/lists",
        "filtering.lists.create",
        Record,
        false,
    ),
    (
        "PUT",
        "/filtering/lists/{id}",
        "filtering.lists.save",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/lists/{id}",
        "filtering.lists.delete",
        Record,
        false,
    ),
    (
        "PUT",
        "/filtering/services/custom/{id}",
        "filtering.services.save",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/services/custom/{id}",
        "filtering.services.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/lists/merge-duplicates",
        "filtering.lists.merge_duplicates",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/lists/refresh",
        "filtering.lists.refresh",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/filtering/catalog/refresh",
        "filtering.catalog.refresh",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/rewrites",
        "filtering.rewrites.add",
        Record,
        false,
    ),
    (
        "PUT",
        "/filtering/rewrites",
        "filtering.rewrites.replace",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/rewrites",
        "filtering.rewrites.delete",
        RecordBody,
        false,
    ),
    (
        "PUT",
        "/filtering/rules",
        "filtering.rules.save",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/rules/quick",
        "filtering.rules.quick",
        Record,
        false,
    ),
    (
        "DELETE",
        "/filtering/suspects",
        "filtering.suspects.clear",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/runtime-clients/identify",
        "filtering.identify",
        Record,
        false,
    ),
    (
        "POST",
        "/filtering/runtime-clients/{ip}/assign",
        "filtering.runtime_clients.assign",
        IfChanged,
        false,
    ),
    ("POST", "/filtering/preview", "", IfChanged, false),
    ("POST", "/zones", "zones.create", RecordBody, false),
    ("PATCH", "/zones/{zone}", "zones.update", Record, false),
    ("DELETE", "/zones/{zone}", "zones.delete", Record, false),
    ("PUT", "/zones/{zone}/access", "zones.access", Record, false),
    (
        "POST",
        "/zones/{zone}/clone",
        "zones.clone",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/convert",
        "zones.convert",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/import",
        "zones.import",
        Record,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/refresh",
        "zones.refresh",
        Record,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/records",
        "zones.records.add",
        Record,
        false,
    ),
    (
        "PUT",
        "/zones/{zone}/records",
        "zones.records.update",
        Record,
        false,
    ),
    (
        "DELETE",
        "/zones/{zone}/records",
        "zones.records.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/sign",
        "zones.dnssec.sign",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/unsign",
        "zones.dnssec.unsign",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/cancel-unsign",
        "zones.dnssec.cancel_unsign",
        RecordBody,
        false,
    ),
    (
        "PUT",
        "/zones/{zone}/dnssec/nx-proof",
        "zones.dnssec.nx_proof",
        RecordBody,
        false,
    ),
    (
        "PUT",
        "/zones/{zone}/dnssec/dnskey-ttl",
        "zones.dnssec.dnskey_ttl",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/keys",
        "zones.dnssec.key.generate",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/keys/import",
        "zones.dnssec.key.import",
        Record,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/keys/publish",
        "zones.dnssec.key.publish",
        RecordBody,
        false,
    ),
    (
        "DELETE",
        "/zones/{zone}/dnssec/keys/{tag}",
        "zones.dnssec.key.delete",
        RecordBody,
        false,
    ),
    (
        "POST",
        "/zones/{zone}/dnssec/keys/{tag}/{action}",
        "zones.dnssec.key.action",
        RecordBody,
        false,
    ),
    (
        "PUT",
        "/zones/{zone}/dnssec/keys/{tag}/rollover-days",
        "zones.dnssec.key.rollover_days",
        RecordBody,
        false,
    ),
    ("POST", "/admin/users", "users.create", Record, false),
    (
        "PATCH",
        "/admin/users/{username}",
        "users.update",
        Record,
        false,
    ),
    (
        "DELETE",
        "/admin/users/{username}",
        "users.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/admin/users/{username}/tokens",
        "users.token.create",
        Record,
        false,
    ),
    ("POST", "/admin/roles", "roles.create", Record, false),
    (
        "PATCH",
        "/admin/roles/{name}",
        "roles.update",
        Record,
        false,
    ),
    (
        "DELETE",
        "/admin/roles/{name}",
        "roles.delete",
        Record,
        false,
    ),
    (
        "DELETE",
        "/admin/sessions/{id}",
        "sessions.delete",
        Record,
        false,
    ),
    (
        "PUT",
        "/session/password",
        "account.password",
        Record,
        false,
    ),
    ("PATCH", "/session", "account.update", Record, false),
    (
        "POST",
        "/session/tokens",
        "account.token.create",
        Record,
        false,
    ),
    (
        "DELETE",
        "/session/tokens/{id}",
        "account.token.delete",
        Record,
        false,
    ),
    ("POST", "/session/totp", "account.totp.begin", Record, false),
    (
        "POST",
        "/session/totp/confirm",
        "account.totp.enable",
        Record,
        false,
    ),
    (
        "DELETE",
        "/session/totp",
        "account.totp.disable",
        Record,
        false,
    ),
    ("POST", "/session", "", Skip, false),
    ("DELETE", "/session", "", Skip, false),
    ("POST", "/setup", "setup", Record, false),
    (
        "POST",
        "/anomalies/acknowledge",
        "anomalies.acknowledge",
        RecordBody,
        true,
    ),
    (
        "POST",
        "/anomalies/relearn",
        "anomalies.relearn",
        RecordBody,
        true,
    ),
    (
        "POST",
        "/anomalies/mutes",
        "anomalies.mute.add",
        Record,
        false,
    ),
    (
        "DELETE",
        "/anomalies/mutes/{name}",
        "anomalies.mute.delete",
        Record,
        false,
    ),
    ("PUT", "/dhcp", "dhcp.update", Record, false),
    (
        "PUT",
        "/dhcp/scopes/{name}",
        "dhcp.scopes.save",
        Record,
        false,
    ),
    (
        "DELETE",
        "/dhcp/scopes/{name}",
        "dhcp.scopes.delete",
        Record,
        false,
    ),
    (
        "DELETE",
        "/dhcp/leases/{scope}/{client_id}",
        "dhcp.leases.delete",
        Record,
        false,
    ),
    (
        "POST",
        "/dhcp/leases/{scope}/{client_id}/reserve",
        "dhcp.leases.reserve",
        Record,
        false,
    ),
    ("POST", "/dhcp/scopes/{name}/probe", "", IfChanged, false),
    ("DELETE", "/cache", "cache.flush", Record, false),
    ("DELETE", "/cache/{name}", "cache.delete", Record, false),
    ("DELETE", "/querylog", "querylog.clear", Record, false),
    ("DELETE", "/stats", "stats.clear", Record, false),
    ("DELETE", "/logs", "logs.delete_all", Record, false),
    ("DELETE", "/logs/{name}", "logs.delete", Record, false),
    ("POST", "/server/restart", "server.restart", Record, false),
    ("POST", "/cluster", "cluster.create", RecordBody, false),
    ("PATCH", "/cluster", "cluster.update", RecordBody, false),
    ("DELETE", "/cluster", "cluster.delete", Record, false),
    ("POST", "/cluster/join", "cluster.join", RecordBody, false),
    ("POST", "/cluster/leave", "cluster.leave", Record, false),
    ("POST", "/cluster/promote", "cluster.promote", Record, false),
    ("POST", "/cluster/sync", "cluster.sync", Record, false),
    (
        "DELETE",
        "/cluster/nodes/{id}",
        "cluster.nodes.remove",
        Record,
        false,
    ),
    (
        "POST",
        "/cluster/node/join",
        "cluster.node.join",
        Record,
        false,
    ),
    (
        "POST",
        "/cluster/node/leave",
        "cluster.node.leave",
        Record,
        false,
    ),
    (
        "POST",
        "/cluster/node/removed",
        "cluster.node.removed",
        Record,
        false,
    ),
    (
        "POST",
        "/cluster/node/primary",
        "cluster.node.primary",
        Record,
        false,
    ),
    (
        "POST",
        "/cluster/node/retire",
        "cluster.node.retire",
        Record,
        false,
    ),
    ("POST", "/cluster/node/heartbeat", "", Skip, false),
    ("POST", "/cluster/node/notify", "", Skip, false),
    ("POST", "/cluster/node/update", "", Skip, false),
    (
        "POST",
        "/tools/dns-query",
        "tools.dns_query",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/tools/test-upstreams",
        "tools.test_upstreams",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/tools/tsig-key",
        "tools.tsig_key",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/settings/client-sources/test",
        "settings.client_sources_test",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/settings/notifications/test",
        "settings.notifications_test",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/settings/backup/sections",
        "backup.sections",
        IfChanged,
        false,
    ),
    (
        "POST",
        "/system/update/check",
        "system.update_check",
        IfChanged,
        true,
    ),
    (
        "POST",
        "/system/support-package",
        "system.support_package",
        Record,
        false,
    ),
    (
        "POST",
        "/system/probes/run",
        "system.probes_run",
        IfChanged,
        false,
    ),
];

/// Request paths no row names, which never change anything an entry is about.
const SKIPPED_PREFIXES: &[&str] = &["/session/oidc/", "/session/totp/verify"];

/// The rule for a request: its action and what to do.
pub fn rule_for(method: &str, template: &str) -> Option<(&'static str, Rule)> {
    find(method, template).map(|(a, r, _)| (a, r))
}

fn find(method: &str, template: &str) -> Option<(&'static str, Rule, bool)> {
    RULES
        .iter()
        .find(|(m, p, ..)| *m == method && *p == template)
        .map(|(_, _, a, r, n)| (*a, *r, *n))
}

/// The paths (with their methods) the rules name, for the test that every one exists.
#[cfg(test)]
fn rule_paths() -> impl Iterator<Item = (&'static str, &'static str)> {
    RULES.iter().map(|(m, p, ..)| (*m, *p))
}

/// Key names whose values never reach an entry.
fn secret_key(k: &str) -> bool {
    let k = k.to_ascii_lowercase();
    k == "key"
        || k == "code"
        || [
            "password", "secret", "token", "private", "pem", "key_data", "totp",
        ]
        .iter()
        .any(|s| k.contains(s))
}

/// `v` with every value under a secret-looking key replaced by `********`, and the credentials
/// and query of every URL in a string hidden.
pub fn mask_body(v: &mut Value) {
    match v {
        Value::String(s) if s.contains("://") => {
            *s = netronym_server::recordtypes::redact_urls(s);
        }
        Value::Object(o) => {
            for (k, v) in o.iter_mut() {
                if secret_key(k) {
                    *v = Value::String(netronym_server::reload::REDACTED.into());
                } else {
                    mask_body(v);
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(mask_body),
        _ => {}
    }
}

/// The request body, masked and small enough to keep.
fn masked_request(bytes: &[u8]) -> Option<Value> {
    let mut v: Value = serde_json::from_slice(bytes).ok()?;
    mask_body(&mut v);
    match serde_json::to_string(&v) {
        Ok(s) if s.len() <= BODY_LIMIT => Some(v),
        Ok(_) => Some(Value::String("(too large)".into())),
        Err(_) => None,
    }
}

/// What an entry is about when the route named nothing: the first path segments of the first
/// change (at most three, then `+N`), or the zone.
fn derive_target(changes: &[Change]) -> String {
    let Some(first) = changes.iter().find(|c| !matches!(c, Change::Note { .. })) else {
        return String::new();
    };
    let ops = match first {
        Change::Zone { zone, .. } | Change::ZoneState { zone, .. } => return zone.clone(),
        Change::Settings { ops, .. }
        | Change::Filtering { ops, .. }
        | Change::Users { ops, .. } => ops,
        Change::Note { .. } => return String::new(),
    };
    let mut segments: Vec<String> = Vec::new();
    for op in ops {
        // The first dotted segment, with the key of an element (`client[laptop]`); every
        // filtering path starts with `filtering.`, which says nothing.
        let path = op.path.strip_prefix("filtering.").unwrap_or(&op.path);
        let s = path.split('.').next().unwrap_or_default().to_string();
        if !s.is_empty() && !segments.contains(&s) {
            segments.push(s);
        }
    }
    match segments.len() {
        0..=3 => segments.join(", "),
        n => format!("{}, +{}", segments[..3].join(", "), n - 3),
    }
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(if b[i] == b'+' { b' ' } else { b[i] });
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The `node` the query names.
fn query_node(query: Option<&str>) -> Option<String> {
    query?
        .split('&')
        .filter_map(|p| p.split_once('='))
        .find(|(k, _)| *k == "node")
        .map(|(_, v)| decode(v))
}

/// Whether `node` names another node of the cluster: it does what it was sent, and records it.
pub fn handled_elsewhere(state: &ApiState, node: Option<&str>) -> bool {
    matches!(
        crate::clusterview::target(state, node),
        Ok(crate::clusterview::Target::Node(..))
    )
}

/// Opens a change context for every request that changes something and writes its entry.
pub async fn layer(
    State(state): State<Arc<ApiState>>,
    matched: Option<MatchedPath>,
    params: Result<RawPathParams, axum::extract::rejection::RawPathParamsRejection>,
    mut req: Request,
    next: Next,
) -> Response {
    let Some(log) = state.audit().cloned() else {
        return next.run(req).await;
    };
    let method = req.method().clone();
    let changing = matches!(
        method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    );
    let Some(matched) = matched else {
        return next.run(req).await;
    };
    let path = matched.as_str();
    let template = path.strip_prefix("/api/v1").unwrap_or(path).to_string();
    let (action, rule, node_aware) = match find(method.as_str(), &template) {
        Some(r) => r,
        None if !changing => return next.run(req).await,
        None if SKIPPED_PREFIXES.iter().any(|p| template.starts_with(p)) => {
            return next.run(req).await;
        }
        // A new route nobody gave a name: still recorded.
        None => ("", Record, false),
    };
    if rule == Skip {
        return next.run(req).await;
    }
    let action = if action.is_empty() {
        format!("{method} {template}")
    } else {
        action.to_string()
    };

    let mut values = Vec::new();
    let mut hints = Vec::new();
    if let Ok(params) = params {
        for (k, v) in params.iter() {
            if k == "zone"
                && let Ok(z) = crate::auth::canonical_zone(v)
            {
                hints.push(z.to_string());
            }
            values.push(v.to_string());
        }
    }
    let ctx = Context::new(&action, &values.join("/"), hints);

    if action == "backup.download"
        && let Some(q) = req.uri().query()
    {
        ctx.set_detail("query", Value::String(q.to_string()));
    }
    if rule == RecordBody {
        let json = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("application/json"));
        let length = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        // Only a body announced as small is read, and this is before the caller is known: any
        // other (a zone file, a body of unknown length) passes untouched and is not recorded.
        if json && length.is_some_and(|l| l <= BODY_READ_LIMIT) {
            let (parts, body) = req.into_parts();
            match axum::body::to_bytes(body, BODY_READ_LIMIT).await {
                Ok(bytes) => {
                    if let Some(v) = masked_request(&bytes) {
                        ctx.set_detail("request", v);
                    }
                    req = Request::from_parts(parts, Body::from(bytes));
                }
                Err(_) => {
                    return crate::error::ApiError::bad_request(
                        "the request body could not be read",
                    )
                    .into_response();
                }
            }
        }
    }
    // Only these routes act on `node`; for the others it means nothing.
    let node = if node_aware {
        query_node(req.uri().query())
    } else {
        None
    };
    // The origin is believed only from a request that proved the cluster token.
    let cluster_origin = req
        .headers()
        .get(crate::cluster::TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|given| {
            state
                .cluster
                .state()
                .is_some_and(|c| c.token_matches(given))
        })
        .map(|_| {
            req.headers()
                .get(crate::cluster::ORIGIN_HEADER)
                .and_then(|v| v.to_str().ok())
                .and_then(audit::sanitize_name)
        });
    req.extensions_mut().insert(ctx.clone());
    // If the request is dropped (the client went away) while blocking work still applies its
    // change, whoever lets go of the context last writes the entry.
    {
        let (log, origin) = (log.clone(), cluster_origin.clone());
        ctx.on_abandon(move |ctx| write_entry(&log, ctx, rule, origin, Value::from("aborted")));
    }
    let resp = audit::scope(ctx.clone(), next.run(req)).await;
    ctx.completed();

    let changed = ctx.has_changes();
    let status = resp.status();
    // A change that was made is recorded even when the request then failed.
    if !changed {
        if !status.is_success() || rule == IfChanged {
            return resp;
        }
        // Another node does what it was sent to, and records it.
        if node.is_some() && handled_elsewhere(&state, node.as_deref()) {
            return resp;
        }
    }
    write_entry(
        &log,
        &ctx,
        rule,
        cluster_origin,
        Value::from(status.as_u16()),
    );
    resp
}

/// Writes the entry of a request: `status` is the response's, or `aborted`.
fn write_entry(
    log: &audit::AuditLog,
    ctx: &Context,
    rule: Rule,
    cluster_origin: Option<Option<String>>,
    status: Value,
) {
    if let Some(origin) = cluster_origin {
        ctx.set_actor_if_empty(Actor::new(
            ActorKind::Cluster,
            origin.unwrap_or_else(|| "a cluster node".into()),
            Via::Cluster,
        ));
    }
    if ctx.target().is_empty() {
        ctx.set_target(&derive_target(&ctx.changes()));
    }
    ctx.set_detail("status", status);
    log.finish(ctx, rule != IfChanged);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_changing_route_has_a_rule() {
        let doc = crate::openapi();
        let mut paths = std::collections::BTreeSet::new();
        for (path, item) in &doc.paths.paths {
            let ops = [
                ("POST", &item.post),
                ("PUT", &item.put),
                ("PATCH", &item.patch),
                ("DELETE", &item.delete),
                ("GET", &item.get),
            ];
            for (method, op) in ops {
                if op.is_none() {
                    continue;
                }
                paths.insert((method.to_string(), path.clone()));
                let changing = method != "GET" || path == "/settings/backup";
                if changing {
                    assert!(
                        rule_for(method, path).is_some(),
                        "{method} {path} changes something but has no rule in audit.rs"
                    );
                }
            }
        }
        for (method, path) in rule_paths() {
            assert!(
                paths.contains(&(method.to_string(), path.to_string())),
                "the rule for {method} {path} names no route"
            );
        }
    }

    #[test]
    fn request_bodies_lose_their_secrets() {
        let mut v = json!({
            "name": "n", "password": "p", "new_password": "q", "token": "t", "join_token": "j",
            "key": "k", "pem": "-----BEGIN", "key_data": "d", "minutes": 5,
            "totp": "123456", "code": "654321", "totp_code": "111111",
            "nested": {"client_secret": "s", "list": [{"private_key": "x", "ok": 1}]},
            "url": "https://u:pw@lists.example/l.txt?auth=zz",
        });
        mask_body(&mut v);
        let text = v.to_string();
        for leaked in [
            "\"p\"", "\"q\"", "\"t\"", "\"j\"", "\"k\"", "BEGIN", "\"d\"", "\"s\"", "\"x\"",
            "123456", "654321", "111111", "pw@", "zz",
        ] {
            assert!(!text.contains(leaked), "{leaked} in {text}");
        }
        assert_eq!(v["minutes"], 5);
        assert_eq!(v["name"], "n");
        assert_eq!(v["nested"]["list"][0]["ok"], 1);
        assert_eq!(v["password"], "********");
        assert_eq!(masked_request(&[b' '; 10]), None);
        let big = serde_json::to_vec(&json!({"x": "y".repeat(5000)})).unwrap_or_default();
        assert_eq!(masked_request(&big), Some(json!("(too large)")));
    }

    #[test]
    fn targets_are_derived_from_what_changed() {
        use netronym_server::audit::Op;
        let op = |p: &str| Op {
            path: p.into(),
            ..Op::default()
        };
        let c = |paths: &[&str]| Change::Settings {
            ops: paths.iter().map(|p| op(p)).collect(),
            truncated: 0,
        };
        assert_eq!(derive_target(&[c(&["cache.ttl", "cache.size"])]), "cache");
        assert_eq!(
            derive_target(&[c(&["a.x", "b[1]", "c", "d", "e"])]),
            "a, b[1], c, +2"
        );
        assert_eq!(
            derive_target(&[Change::Filtering {
                ops: vec![op("filtering.client[laptop].groups")],
                truncated: 0
            }]),
            "client[laptop]"
        );
        assert_eq!(
            derive_target(&[
                Change::Note { text: "x".into() },
                Change::Zone {
                    zone: "example.com.".into(),
                    added: vec![],
                    removed: vec![],
                    truncated: 0
                }
            ]),
            "example.com."
        );
        assert_eq!(query_node(Some("a=1&node=ns%202")), Some("ns 2".into()));
    }

    #[test]
    fn only_the_routes_that_forward_node_honour_it() {
        let aware: Vec<_> = RULES.iter().filter(|r| r.4).map(|r| (r.0, r.1)).collect();
        assert_eq!(
            aware,
            [
                ("POST", "/anomalies/acknowledge"),
                ("POST", "/anomalies/relearn"),
                ("POST", "/system/update/check")
            ]
        );
        assert_eq!(find("PATCH", "/settings").map(|r| r.2), Some(false));
    }
}
