//! Changes to what the cluster shares, made on a secondary, are forwarded to the primary
//! : the secondary checks the user's session, then sends the
//! request to the primary with the cluster token, naming the user; the primary checks that
//! user's permissions. The secondary syncs before answering, so the change shows at once.
//!
//! Forwarded: changes under `/filtering` (but not clearing this node's over-blocking
//! suspects, previews, device recognition or assigning a seen address to a group, which use this
//! node's query log and tables; the assignment itself is made through this API and so reaches
//! the primary), `/admin/users`, `/admin/roles`,
//! `/anomalies/mutes`, `PUT /zone-aliases`, `PUT /dnsbl` (the files stay each node's own), the
//! account's password, two-factor and API tokens, deleting API tokens, the shared keys of
//! `PATCH /settings` (the rest applies here), new primary and forwarder zones and changes to
//! the cluster's zones. On the primary, the same changes tell the secondaries to sync.
//! `If-Match` goes to the primary and the answer's `ETag` comes back. The primary's change
//! history records the change with the secondary as its origin and the user's own address: the
//! forwarded request names both (believed only with the cluster token).

use std::sync::Arc;

use axum::body::Body;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use netronym_cluster::ClusterState;
use netronym_cluster::client;
use netronym_proto::Name;
use serde_json::Value;

use crate::ApiState;
use crate::auth::Auth;
use crate::auth::store::SessionKind;
use crate::cluster::{ADDRESS_HEADER, ORIGIN_HEADER, TOKEN_HEADER, USER_HEADER, VIA_HEADER};
use crate::clustersync::{NODE_TIMEOUT, SHARED_BLOCK_PAGE, SHARED_KEYS};
use crate::error::ApiError;

const MAX_BODY: usize = 64 << 20;

#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// Shared settings (users, filtering, zone aliases, DNSBL lists).
    Shared,
    /// `PATCH /settings`.
    Settings,
    /// `POST /zones`.
    NewZone,
    /// A change to a zone of the cluster.
    Zone(Name),
    Local,
}

fn percent_decode(s: &str) -> String {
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
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Whether a change to `path` is a change to what the cluster shares (besides settings and
/// zones). DNSBL files and GeoIP databases stay each node's own.
fn is_shared_path(method: &Method, path: &str) -> bool {
    let under = |p: &str| path == p || path.starts_with(&format!("{p}/"));
    (under("/filtering")
        && !matches!(
            path,
            "/filtering/suspects" | "/filtering/preview" | "/filtering/runtime-clients/identify"
        )
        && !(path.starts_with("/filtering/runtime-clients/") && path.ends_with("/assign")))
        || under("/admin/users")
        || under("/admin/roles")
        || under("/anomalies/mutes")
        || (*method == Method::PUT && matches!(path, "/zone-aliases" | "/dnsbl"))
        || path == "/session/password"
        || under("/session/totp")
        || under("/session/tokens")
}

fn classify(state: &ApiState, cs: &ClusterState, method: &Method, path: &str) -> Kind {
    if is_shared_path(method, path) {
        return Kind::Shared;
    }
    if *method == Method::DELETE
        && let Some(id) = path.strip_prefix("/admin/sessions/")
        && (cs.is_primary()
            || state.auth.session_kind(&percent_decode(id)) == Some(SessionKind::Api))
    {
        return Kind::Shared;
    }
    if *method == Method::PATCH && path == "/settings" {
        return Kind::Settings;
    }
    if *method == Method::POST && path == "/zones" {
        return Kind::NewZone;
    }
    if let Some(rest) = path.strip_prefix("/zones/")
        && !cs.is_primary()
    {
        let seg = percent_decode(rest.split('/').next().unwrap_or_default()).to_lowercase();
        let text = if seg.ends_with('.') {
            seg
        } else {
            format!("{seg}.")
        };
        if let (Ok(zone), Ok(catalog), Ok(server)) = (
            Name::parse(&text),
            Name::parse(&format!("{}.", cs.catalog_name())),
            state.server(),
        ) {
            let zones = server
                .zones
                .zones()
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let member = zones
                .apex(&zone)
                .is_some_and(|a| a.options.catalog.as_ref() == Some(&catalog));
            if zone == catalog || member {
                return Kind::Zone(zone);
            }
        }
    }
    Kind::Local
}

pub(crate) fn reply_response(r: client::Reply) -> Response {
    let mut resp = Response::new(Body::from(r.body));
    *resp.status_mut() = StatusCode::from_u16(r.status).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Some(ct) = r
        .content_type
        .and_then(|c| header::HeaderValue::from_str(&c).ok())
    {
        resp.headers_mut().insert(header::CONTENT_TYPE, ct);
    }
    if let Some(tag) = r.etag.and_then(|t| header::HeaderValue::from_str(&t).ok()) {
        resp.headers_mut().insert(header::ETAG, tag);
    }
    resp
}

/// The headers sent to the primary: the cluster token, the user, and the request's `If-Match`.
fn forwarded_headers(
    parts: &axum::http::request::Parts,
    token: String,
    user: &str,
    who: Vec<(&'static str, String)>,
) -> Vec<(&'static str, String)> {
    let mut headers = vec![(TOKEN_HEADER, token), (USER_HEADER, user.to_string())];
    headers.extend(who);
    let if_match: Vec<&str> = parts
        .headers
        .get_all(header::IF_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !if_match.is_empty() {
        headers.push(("if-match", if_match.join(", ")));
    }
    headers
}

/// What the primary's change history records of who made the request: this node, the client's
/// address and how the user connected.
fn who_headers(
    cs: &ClusterState,
    parts: &axum::http::request::Parts,
    login: bool,
    client: Option<std::net::IpAddr>,
) -> Vec<(&'static str, String)> {
    let via = if parts.extensions.get::<crate::audit::McpTool>().is_some() {
        "mcp"
    } else if login {
        "web"
    } else {
        "api"
    };
    let mut out = vec![(VIA_HEADER, via.to_string())];
    if let Some(n) = cs.self_node() {
        out.push((ORIGIN_HEADER, n.name.clone()));
    }
    if let Some(ip) = client {
        out.push((ADDRESS_HEADER, ip.to_string()));
    }
    out
}

/// Sends the request to the primary on behalf of `username`.
async fn forward(
    cs: &ClusterState,
    parts: &axum::http::request::Parts,
    body: Vec<u8>,
    username: &str,
    who: Vec<(&'static str, String)>,
) -> Result<client::Reply, ApiError> {
    let primary = cs
        .primary()
        .ok_or_else(|| ApiError::internal("the cluster has no primary"))?;
    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    let path = path_and_query.trim_start_matches('/');
    let content_type = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    client::send(client::Request {
        method: parts.method.as_str(),
        base: &primary.url,
        path,
        headers: forwarded_headers(parts, cs.token.clone(), username, who),
        body: (!body.is_empty()).then_some(body),
        content_type,
        pin: primary.certificate_sha256.as_deref(),
        timeout: NODE_TIMEOUT,
    })
    .await
    .map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("the change goes to the cluster's primary, which could not be reached: {e}"),
        )
    })
}

async fn sync_after(state: &ApiState) {
    if let Err(e) = crate::clustersync::sync_once(state).await {
        tracing::warn!(error = %e.message, "syncing with the primary after a forwarded change failed");
    }
}

/// Splits a settings patch into its shared and local parts.
fn split_settings(
    patch: Value,
) -> (
    serde_json::Map<String, Value>,
    serde_json::Map<String, Value>,
) {
    let mut shared = serde_json::Map::new();
    let mut local = serde_json::Map::new();
    let Value::Object(map) = patch else {
        return (shared, local);
    };
    for (k, v) in map {
        if SHARED_KEYS.contains(&k.as_str()) {
            shared.insert(k, v);
        } else if k == "block_page"
            && let Value::Object(page) = v
        {
            let (mut sp, mut lp) = (serde_json::Map::new(), serde_json::Map::new());
            for (pk, pv) in page {
                if SHARED_BLOCK_PAGE.contains(&pk.as_str()) {
                    sp.insert(pk, pv);
                } else {
                    lp.insert(pk, pv);
                }
            }
            if !sp.is_empty() {
                shared.insert(k.clone(), Value::Object(sp));
            }
            if !lp.is_empty() {
                local.insert(k, Value::Object(lp));
            }
        } else {
            local.insert(k, v);
        }
    }
    (shared, local)
}

/// The middleware.
pub async fn layer(State(state): State<Arc<ApiState>>, req: Request, next: Next) -> Response {
    let Some(cs) = state.cluster.state() else {
        return next.run(req).await;
    };
    let method = req.method().clone();
    if matches!(method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(req).await;
    }
    let Some(path) = req.uri().path().strip_prefix("/api/v1").map(str::to_string) else {
        return next.run(req).await;
    };
    let kind = classify(&state, &cs, &method, &path);
    if kind == Kind::Local {
        return next.run(req).await;
    }
    if cs.is_primary() {
        let resp = next.run(req).await;
        if resp.status().is_success() && matches!(kind, Kind::Shared | Kind::Settings) {
            crate::clustersync::notify_secondaries(&state);
        }
        return resp;
    }
    let (mut parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b.to_vec(),
        Err(e) => return ApiError::bad_request(e.to_string()).into_response(),
    };
    let auth = match Auth::from_request_parts(&mut parts, &state).await {
        Ok(a) => a,
        Err(e) => return e.into_response(),
    };
    let user = auth.0.username.clone();
    let client = crate::auth::ClientAddr::from_request_parts(&mut parts, &state)
        .await
        .ok()
        .map(|c| c.0);
    let who = || who_headers(&cs, &parts, auth.0.kind == SessionKind::Login, client);
    match kind {
        Kind::Shared => match forward(&cs, &parts, bytes, &user, who()).await {
            Ok(r) => {
                if (200..300).contains(&r.status) {
                    sync_after(&state).await;
                }
                reply_response(r)
            }
            Err(e) => e.into_response(),
        },
        Kind::Settings => {
            let patch: Value = match serde_json::from_slice(&bytes) {
                Ok(v) => v,
                // The handler reports the error.
                Err(_) => {
                    return next
                        .run(Request::from_parts(parts, Body::from(bytes)))
                        .await;
                }
            };
            let (shared, local) = split_settings(patch);
            if !shared.is_empty() {
                let body = serde_json::to_vec(&Value::Object(shared)).unwrap_or_default();
                match forward(&cs, &parts, body, &user, who()).await {
                    Ok(r) if (200..300).contains(&r.status) => sync_after(&state).await,
                    Ok(r) => return reply_response(r),
                    Err(e) => return e.into_response(),
                }
            }
            let body = serde_json::to_vec(&Value::Object(local)).unwrap_or_default();
            parts.headers.remove(header::CONTENT_LENGTH);
            next.run(Request::from_parts(parts, Body::from(body))).await
        }
        Kind::NewZone => {
            let v: Value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
            let shared_kind = matches!(
                v.get("kind").and_then(|k| k.as_str()),
                Some("primary" | "forwarder")
            );
            let own_catalog = v.pointer("/options/catalog").is_some_and(|c| !c.is_null());
            if !shared_kind || own_catalog {
                return next
                    .run(Request::from_parts(parts, Body::from(bytes)))
                    .await;
            }
            match forward(&cs, &parts, bytes, &user, who()).await {
                Ok(r) => {
                    if (200..300).contains(&r.status)
                        && let Ok(server) = state.server()
                        && let Ok(catalog) = Name::parse(&format!("{}.", cs.catalog_name()))
                    {
                        server.pipeline.refresher().trigger(&catalog);
                    }
                    reply_response(r)
                }
                Err(e) => e.into_response(),
            }
        }
        Kind::Zone(zone) => match forward(&cs, &parts, bytes, &user, who()).await {
            Ok(r) => {
                if (200..300).contains(&r.status)
                    && let Ok(server) = state.server()
                {
                    server.pipeline.refresher().trigger(&zone);
                }
                reply_response(r)
            }
            Err(e) => e.into_response(),
        },
        Kind::Local => unreachable!("handled above"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn settings_split_into_shared_and_local() {
        let (shared, local) = split_settings(json!({
            "recursion": {"mode": "deny"},
            "listen": ["127.0.0.1:53"],
            "block_page": {"title": "t", "enabled": true}
        }));
        assert_eq!(
            Value::Object(shared),
            json!({"recursion": {"mode": "deny"}, "block_page": {"title": "t"}})
        );
        assert_eq!(
            Value::Object(local),
            json!({"listen": ["127.0.0.1:53"], "block_page": {"enabled": true}})
        );
    }

    #[test]
    fn zone_aliases_and_dnsbl_lists_are_forwarded_but_not_files() {
        for (m, p, shared) in [
            (Method::PUT, "/zone-aliases", true),
            (Method::PUT, "/dnsbl", true),
            (Method::PUT, "/dnsbl/files/ip.txt", false),
            (Method::DELETE, "/dnsbl/files/ip.txt", false),
            (
                Method::PUT,
                "/settings/geoip/files/GeoLite2-City.mmdb",
                false,
            ),
            (Method::PUT, "/filtering/rules", true),
            (Method::POST, "/anomalies/mutes", true),
            (Method::DELETE, "/anomalies/mutes/tv", true),
            (Method::POST, "/anomalies/acknowledge", false),
            (Method::POST, "/anomalies/relearn", false),
            (Method::DELETE, "/filtering/suspects", false),
            (Method::POST, "/filtering/preview", false),
            (Method::POST, "/filtering/runtime-clients/identify", false),
            (
                Method::POST,
                "/filtering/runtime-clients/192.0.2.5/assign",
                false,
            ),
            (Method::POST, "/filtering/clients", true),
        ] {
            assert_eq!(is_shared_path(&m, p), shared, "{m} {p}");
        }
    }

    #[test]
    fn if_match_goes_to_the_primary_and_the_etag_comes_back() {
        let parts = |if_match: Option<&str>| {
            let mut req = axum::http::Request::builder().method("PUT").uri("/x");
            if let Some(v) = if_match {
                req = req.header(header::IF_MATCH, v);
            }
            req.body(()).unwrap().into_parts().0
        };
        let who = vec![
            (VIA_HEADER, "web".to_string()),
            (ORIGIN_HEADER, "ns2".to_string()),
            (ADDRESS_HEADER, "192.0.2.7".to_string()),
        ];
        let with = forwarded_headers(&parts(Some("\"a\"")), "tok".into(), "bob", who.clone());
        assert!(with.contains(&("if-match", "\"a\"".to_string())));
        assert!(with.contains(&(USER_HEADER, "bob".to_string())));
        for h in &who {
            assert!(with.contains(h), "{h:?}");
        }
        let without = forwarded_headers(&parts(None), "tok".into(), "bob", Vec::new());
        assert!(without.iter().all(|(k, _)| *k != "if-match"));

        let r = reply_response(client::Reply {
            status: 200,
            content_type: Some("application/json".into()),
            etag: Some("\"x\"".into()),
            body: Vec::new(),
            certificate_sha256: String::new(),
        });
        assert_eq!(r.headers().get(header::ETAG).unwrap(), "\"x\"");
    }

    #[test]
    fn percent_decoding() {
        assert_eq!(percent_decode("a%2Eb%20c"), "a.b c");
        assert_eq!(percent_decode("bad%zz"), "bad%zz");
    }
}
