//! Calls the HTTP API from inside the server as the caller (MCP tools, assigning a seen address
//! to a group): the request goes through the API router with the caller's credentials and
//! address, so permission checks, validation, cluster forwarding, read-only mode, the access
//! list and the change history apply as they do to the caller's own requests.

use std::net::SocketAddr;

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::ApiState;

/// What the request carried, for the API calls made on its behalf.
pub(crate) struct Caller {
    peer: SocketAddr,
    headers: Vec<(header::HeaderName, HeaderValue)>,
}

impl Caller {
    pub(crate) fn new(
        peer: SocketAddr,
        h: &HeaderMap,
        real_ip: Option<&header::HeaderName>,
    ) -> Caller {
        let mut keep = vec![header::AUTHORIZATION, header::COOKIE, header::USER_AGENT];
        keep.push(header::HeaderName::from_static("x-forwarded-proto"));
        if let Some(r) = real_ip {
            keep.push(r.clone());
        }
        let headers = keep
            .into_iter()
            .flat_map(|k| {
                h.get_all(&k)
                    .iter()
                    .map(|v| (k.clone(), v.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        Caller { peer, headers }
    }
}

/// Makes the request through the API router (`path` is below `/api/v1`, with the query);
/// returns the status, the headers and the decoded body. `mcp_tool` names the MCP tool the
/// change is made for, when there is one.
pub(crate) async fn call(
    state: &ApiState,
    caller: &Caller,
    method: Method,
    path: &str,
    body: Option<Value>,
    mcp_tool: Option<&str>,
) -> (StatusCode, HeaderMap, Value) {
    let fail = |status, msg: &str| (status, HeaderMap::new(), json!(msg));
    let Some(router) = state.router.get().cloned() else {
        return fail(StatusCode::SERVICE_UNAVAILABLE, "the API is not ready");
    };
    let mut b = Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"));
    for (k, v) in &caller.headers {
        b = b.header(k, v);
    }
    let body = match &body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let Ok(mut req) = b.body(body) else {
        return fail(StatusCode::BAD_REQUEST, "invalid request");
    };
    req.extensions_mut().insert(ConnectInfo(caller.peer));
    if let Some(tool) = mcp_tool {
        req.extensions_mut()
            .insert(crate::audit::McpTool(tool.to_string()));
    }
    let Ok(resp) = router.oneshot(req).await;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = match axum::body::to_bytes(resp.into_body(), 16 << 20).await {
        Ok(b) => b,
        Err(e) => return fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()),
    };
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, headers, body)
}
