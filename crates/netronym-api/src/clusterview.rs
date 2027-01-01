//! The dashboard, query log and unusual activity of another node, or of the whole cluster:
//! `?node=NAME` asks that node on the user's behalf, `?node=cluster` asks every node and merges
//! the answers. Changes to what a node keeps for itself (acknowledging a finding) go to that
//! node with [`send_one`] and [`send_all`].

use std::time::Duration;

use axum::response::Response;
use netronym_cluster::{ClusterState, Node, client};
use serde::de::DeserializeOwned;

use crate::ApiState;
use crate::cluster::{ORIGIN_HEADER, TOKEN_HEADER, USER_HEADER};
use crate::error::{ApiError, ApiResult};

/// The cluster token, the user and this node's name (the other node's change history says
/// where a change came from).
fn origin_headers(cs: &ClusterState, username: &str) -> Vec<(&'static str, String)> {
    let mut h = vec![
        (TOKEN_HEADER, cs.token.clone()),
        (USER_HEADER, username.to_string()),
    ];
    if let Some(n) = cs.self_node() {
        h.push((ORIGIN_HEADER, n.name.clone()));
    }
    h
}

/// How long a node may take to answer a dashboard request.
const VIEW_TIMEOUT: Duration = Duration::from_secs(10);

pub enum Target {
    /// This node.
    Local,
    /// Another node.
    Node(ClusterState, Node),
    /// Every node.
    Cluster(ClusterState),
}

/// What `node` names: empty or this node's name is this node; `cluster` (in a cluster) is
/// every node.
pub fn target(state: &ApiState, node: Option<&str>) -> ApiResult<Target> {
    let node = node.map(str::trim).unwrap_or_default();
    if node.is_empty() {
        return Ok(Target::Local);
    }
    let Some(cs) = state.cluster.state() else {
        return if node.eq_ignore_ascii_case("cluster") {
            Ok(Target::Local)
        } else {
            Err(ApiError::not_found(format!(
                "no node {node:?}: this server is not in a cluster"
            )))
        };
    };
    if node.eq_ignore_ascii_case("cluster") {
        return Ok(Target::Cluster(cs));
    }
    let found = cs
        .nodes
        .iter()
        .find(|n| n.name.eq_ignore_ascii_case(node.trim_end_matches('.')))
        .cloned()
        .ok_or_else(|| ApiError::not_found(format!("no node {node:?} in the cluster")))?;
    if found.id == cs.self_id {
        return Ok(Target::Local);
    }
    Ok(Target::Node(cs, found))
}

/// Like [`target`] for what only one node can answer for: `cluster` is refused.
pub fn single(state: &ApiState, node: Option<&str>) -> ApiResult<Target> {
    match target(state, node)? {
        Target::Cluster(_) => Err(ApiError::bad_request(
            "this is per node: name one node, not cluster",
        )),
        t => Ok(t),
    }
}

/// `GET api/v1/{path_and_query}` on `node` as `username`, answered as the node answered
/// (status, content type, body); 502 when it can't be reached.
pub async fn relay(
    cs: &ClusterState,
    node: &Node,
    path_and_query: &str,
    username: &str,
) -> ApiResult<Response> {
    let r = client::send(client::Request {
        method: "GET",
        base: &node.url,
        path: &format!("api/v1/{}", path_and_query.trim_start_matches('/')),
        headers: origin_headers(cs, username),
        body: None,
        content_type: None,
        pin: node.certificate_sha256.as_deref(),
        timeout: VIEW_TIMEOUT,
    })
    .await
    .map_err(|e| {
        ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("node {}: {e}", node.name),
        )
    })?;
    Ok(crate::clusterproxy::reply_response(r))
}

/// `path` with the request's query (without `node` and the paging parameters), for a request
/// sent to another node.
pub fn forward_path(path: &str, raw: Option<&str>) -> String {
    match local_query(raw) {
        q if q.is_empty() => path.to_string(),
        q => format!("{path}?{q}"),
    }
}

/// `GET api/v1/{path_and_query}` on `node` as `username`, decoded.
pub async fn get<T: DeserializeOwned>(
    cs: &ClusterState,
    node: &Node,
    path_and_query: &str,
    username: &str,
) -> Result<T, String> {
    let r = client::send(client::Request {
        method: "GET",
        base: &node.url,
        path: &format!("api/v1/{}", path_and_query.trim_start_matches('/')),
        headers: origin_headers(cs, username),
        body: None,
        content_type: None,
        pin: node.certificate_sha256.as_deref(),
        timeout: VIEW_TIMEOUT,
    })
    .await
    .map_err(|e| e.to_string())?;
    if !r.is_success() {
        return Err(r.error_message());
    }
    serde_json::from_slice(&r.body).map_err(|e| format!("{}: {e}", node.name))
}

/// `POST api/v1/{path}` with a JSON body on `node` as `username`, decoded.
async fn post<T: DeserializeOwned>(
    cs: &ClusterState,
    node: &Node,
    path: &str,
    body: &serde_json::Value,
    username: &str,
) -> Result<T, String> {
    let r = client::send(client::Request {
        method: "POST",
        base: &node.url,
        path: &format!("api/v1/{}", path.trim_start_matches('/')),
        headers: origin_headers(cs, username),
        body: Some(serde_json::to_vec(body).map_err(|e| e.to_string())?),
        content_type: Some("application/json"),
        pin: node.certificate_sha256.as_deref(),
        timeout: VIEW_TIMEOUT,
    })
    .await
    .map_err(|e| e.to_string())?;
    if !r.is_success() {
        return Err(r.error_message());
    }
    serde_json::from_slice(&r.body).map_err(|e| format!("{}: {e}", node.name))
}

/// [`post`] for a single node, as an API error.
pub async fn send_one<T: DeserializeOwned>(
    cs: &ClusterState,
    node: &Node,
    path: &str,
    body: &serde_json::Value,
    username: &str,
) -> ApiResult<T> {
    post(cs, node, path, body, username).await.map_err(|e| {
        ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("node {}: {e}", node.name),
        )
    })
}

/// [`post`] on several nodes at once; the answers in any order.
pub async fn send_all<T: DeserializeOwned + Send + 'static>(
    cs: &ClusterState,
    nodes: impl IntoIterator<Item = Node>,
    path: &str,
    body: &serde_json::Value,
    username: &str,
) -> Vec<(Node, Result<T, String>)> {
    let mut set = tokio::task::JoinSet::new();
    for node in nodes {
        let (cs, user, path, body) = (
            cs.clone(),
            username.to_string(),
            path.to_string(),
            body.clone(),
        );
        set.spawn(async move {
            let r = post::<T>(&cs, &node, &path, &body, &user).await;
            (node, r)
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            out.push(r);
        }
    }
    out
}

/// [`get`] on several nodes at once; the answers in any order.
pub async fn get_all<T: DeserializeOwned + Send + 'static>(
    cs: &ClusterState,
    asks: impl IntoIterator<Item = (Node, String)>,
    username: &str,
) -> Vec<(Node, Result<T, String>)> {
    let mut set = tokio::task::JoinSet::new();
    for (node, path) in asks {
        let (cs, user) = (cs.clone(), username.to_string());
        set.spawn(async move {
            let r = get::<T>(&cs, &node, &path, &user).await;
            (node, r)
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        if let Ok(r) = r {
            out.push(r);
        }
    }
    out
}

/// [`get`] for a single node, as an API error.
pub async fn get_one<T: DeserializeOwned>(
    cs: &ClusterState,
    node: &Node,
    path_and_query: &str,
    username: &str,
) -> ApiResult<T> {
    get(cs, node, path_and_query, username).await.map_err(|e| {
        ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "bad_gateway",
            format!("node {}: {e}", node.name),
        )
    })
}

/// `query` without the `node` and `cursor` parameters (the other nodes answer for
/// themselves).
pub fn local_query(query: Option<&str>) -> String {
    query
        .unwrap_or_default()
        .split('&')
        .filter(|p| {
            let key = p.split('=').next().unwrap_or_default();
            !p.is_empty() && key != "node" && key != "cursor" && key != "before"
        })
        .collect::<Vec<_>>()
        .join("&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_for_the_other_nodes() {
        assert_eq!(
            local_query(Some("span=day&node=cluster&limit=5")),
            "span=day&limit=5"
        );
        assert_eq!(local_query(Some("node=x&cursor=1:2&before=9")), "");
        assert_eq!(local_query(None), "");
        assert_eq!(local_query(Some("nodes=1")), "nodes=1");
        assert_eq!(forward_path("system", Some("node=b")), "system");
        assert_eq!(forward_path("messages", Some("node=b&x=1")), "messages?x=1");
    }
}
