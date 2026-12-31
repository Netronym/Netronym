//! The MCP server at /api/v1/mcp: the protocol, tools listed by role, tools acting through the
//! API with the caller's permissions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use serde_json::{Value, json};

const CONFIG: &str = r#"
listen = ["127.0.0.1:5300"]
data_dir = "data"
server_domain = "ns1.netronym.test"

[recursion]
mode = "deny"

[filtering]
hosts_files = []
rules = ["||ads.test^"]
"#;

async fn rpc(e: &Env, token: &str, body: Value) -> (StatusCode, Value) {
    let r = e
        .client
        .send(ADDR, "POST", "/mcp", Some(token), Some(body))
        .await;
    (r.status, r.body)
}

async fn call(e: &Env, token: &str, tool: &str, args: Value) -> Value {
    let (s, r) = rpc(
        e,
        token,
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    r["result"].clone()
}

fn names(list: &Value) -> Vec<String> {
    list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_server() {
    let e = Env::new(CONFIG).await;
    let admin = e.token.clone();

    // The handshake.
    let (s, r) = rpc(
        &e,
        &admin,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}}),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["result"]["protocolVersion"], "2025-03-26");
    assert_eq!(r["result"]["serverInfo"]["name"], "netronym");
    assert!(r["result"]["capabilities"]["tools"].is_object());
    let (s, _) = rpc(
        &e,
        &admin,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    let (_, r) = rpc(&e, &admin, json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "1999-01-01"}})).await;
    assert_eq!(
        r["result"]["protocolVersion"], "2025-06-18",
        "the newest when unknown"
    );
    let (_, r) = rpc(
        &e,
        &admin,
        json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}),
    )
    .await;
    assert_eq!(r["error"]["code"], -32601);
    let (_, r) = rpc(
        &e,
        &admin,
        json!({"jsonrpc": "2.0", "id": "p", "method": "ping"}),
    )
    .await;
    assert_eq!(
        (r["id"].clone(), r["result"].clone()),
        (json!("p"), json!({}))
    );

    // Without a token: the API's 401.
    let r = e
        .client
        .send(
            ADDR,
            "POST",
            "/mcp",
            None,
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // From another site's page: refused.
    let r = e
        .client
        .send_with(
            ADDR,
            "POST",
            "/mcp",
            Some(&admin),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})),
            &[
                ("origin", "https://evil.example"),
                ("host", "dns.test:8053"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        e.client
            .send(ADDR, "GET", "/mcp", Some(&admin), None)
            .await
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );

    // An administrator sees every tool, with annotations.
    let (_, list) = rpc(
        &e,
        &admin,
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
    )
    .await;
    let all = names(&list);
    assert!(
        all.contains(&"block_domain".into())
            && all.contains(&"search_query_log".into())
            && all.contains(&"list_anomalies".into()),
        "{all:?}"
    );
    let flush = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "flush_cache")
        .unwrap();
    assert_eq!(flush["annotations"]["destructiveHint"], true);
    assert_eq!(flush["inputSchema"]["type"], "object");

    // Read tools.
    let r = call(&e, &admin, "list_anomalies", json!({"state": "open"})).await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["open"], 0, "{r}");
    assert!(
        r["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let r = call(&e, &admin, "get_upstream_health", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["window_seconds"], 600, "{r}");
    let r = call(&e, &admin, "get_operations_status", json!({})).await;
    assert_eq!(r["isError"], false, "{r}");
    for part in ["probes", "certificates", "watchdog"] {
        assert!(
            r["structuredContent"][part].is_object() || r["structuredContent"][part].is_array(),
            "{part}: {r}"
        );
    }
    let r = call(&e, &admin, "check_domain", json!({"name": "x.ads.test"})).await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(r["structuredContent"]["blocked"], true, "{r}");
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ads.test")
    );
    let r = call(&e, &admin, "server_status", json!({})).await;
    assert!(
        r["structuredContent"]["system"]["version"].is_string(),
        "{r}"
    );
    assert_eq!(r["structuredContent"]["protection"]["protection"], true);
    // Write tools change the server.
    let r = call(
        &e,
        &admin,
        "block_domain",
        json!({"domain": "tracker.test"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let r = call(
        &e,
        &admin,
        "check_domain",
        json!({"name": "a.tracker.test"}),
    )
    .await;
    assert_eq!(r["structuredContent"]["blocked"], true);
    let (s, z) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "mcp.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{z}");
    let r = call(
        &e,
        &admin,
        "add_record",
        json!({"zone": "mcp.test", "name": "www", "type": "A", "rdata": "192.0.2.5"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    assert_eq!(e.resolve("www.mcp.test.", "127.0.0.1").await, ["192.0.2.5"]);
    let r = call(
        &e,
        &admin,
        "get_records",
        json!({"zone": "mcp.test", "type": "A"}),
    )
    .await;
    assert!(
        r["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("192.0.2.5"),
        "{r}"
    );
    // API errors and bad arguments are tool errors, not protocol errors.
    let r = call(
        &e,
        &admin,
        "add_record",
        json!({"zone": "nowhere.test", "name": "www", "type": "A", "rdata": "192.0.2.5"}),
    )
    .await;
    assert_eq!(r["isError"], true);
    assert!(
        r["content"][0]["text"].as_str().unwrap().contains("404"),
        "{r}"
    );
    let r = call(&e, &admin, "check_domain", json!({})).await;
    assert_eq!(
        (r["isError"].clone(), r["content"][0]["text"].clone()),
        (json!(true), json!("name is required"))
    );
    let (_, r) = rpc(&e, &admin, json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "no_such_tool"}})).await;
    assert_eq!(r["error"]["code"], -32602);

    // A user who may only view the dashboard and logs sees and uses only those tools.
    let (s, _) = e
        .call("POST", "/admin/roles", Some(json!({"name": "Watchers", "permissions": {"dashboard": ["view"], "logs": ["view"]}})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call("POST", "/admin/users", Some(json!({"username": "watcher", "password": "watcher password", "groups": ["Watchers"]})))
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/watcher/tokens",
            Some(json!({"name": "assistant"})),
        )
        .await;
    let watcher = t["token"].as_str().unwrap().to_string();
    let (_, list) = rpc(
        &e,
        &watcher,
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/list"}),
    )
    .await;
    let seen = names(&list);
    // Read tools of the sections Watchers and the implied Everyone role may view; none of the
    // tools that need Modify or Delete.
    assert!(seen.contains(&"search_query_log".into()), "{seen:?}");
    assert!(seen.contains(&"list_anomalies".into()), "{seen:?}");
    assert!(seen.contains(&"get_upstream_health".into()), "{seen:?}");
    for t in [
        "block_domain",
        "unblock_domain",
        "set_protection",
        "pause_protection",
        "flush_cache",
        "add_rewrite",
    ] {
        assert!(!seen.contains(&t.to_string()), "{t} listed: {seen:?}");
    }
    let r = call(&e, &watcher, "block_domain", json!({"domain": "x.test"})).await;
    assert_eq!(r["isError"], true, "the API refuses: {r}");
    assert!(
        r["content"][0]["text"].as_str().unwrap().contains("403"),
        "{r}"
    );
    let r = call(&e, &watcher, "search_query_log", json!({"limit": 5})).await;
    assert_eq!(r["isError"], false, "{r}");

    // A batch.
    let (_, r) = rpc(
        &e,
        &admin,
        json!([
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "ping"}
        ]),
    )
    .await;
    assert_eq!(r.as_array().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn pause_protection_can_name_a_client_or_group() {
    let e = Env::new(CONFIG).await;
    let t = e.token.clone();
    let (s, _) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Desk Pc", "ids": ["192.0.2.50"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call("POST", "/filtering/groups", Some(json!({"name": "Kids"})))
        .await;
    assert_eq!(s, StatusCode::CREATED);

    let r = call(
        &e,
        &t,
        "pause_protection",
        json!({"minutes": 10, "client": "Desk Pc"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let (_, c) = e.call("GET", "/filtering/clients/Desk%20Pc", None).await;
    assert!(c["paused_until"].is_string(), "{c}");
    let (_, g) = e.call("GET", "/filtering", None).await;
    assert!(
        g.get("paused_until").is_none(),
        "only the client is paused: {g}"
    );

    let r = call(
        &e,
        &t,
        "pause_protection",
        json!({"minutes": 10, "group": "Kids"}),
    )
    .await;
    assert_eq!(r["isError"], false, "{r}");
    let (_, g) = e.call("GET", "/filtering/groups/Kids", None).await;
    assert!(g["paused_until"].is_string(), "{g}");

    let r = call(
        &e,
        &t,
        "pause_protection",
        json!({"minutes": 10, "client": "Desk Pc", "group": "Kids"}),
    )
    .await;
    assert_eq!(r["isError"], true, "{r}");

    let r = call(&e, &t, "pause_protection", json!({"minutes": 10})).await;
    assert_eq!(r["isError"], false, "{r}");
    let (_, g) = e.call("GET", "/filtering", None).await;
    assert!(g["paused_until"].is_string(), "{g}");
}
