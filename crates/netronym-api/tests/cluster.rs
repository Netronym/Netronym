//! Creating and deleting a cluster through the API.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::Env;
use serde_json::json;

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"
server_domain = "dns1.example"

[filtering]
hosts_files = []
"#;

fn new_cluster() -> serde_json::Value {
    json!({
        "domain": "Cluster.Example",
        "url": "https://dns1.cluster.example:8453/",
        "addresses": ["192.0.2.1", "2001:db8::1"]
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn create_and_delete() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("GET", "/cluster", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["initialized"], false);
    let (status, _) = e.call("DELETE", "/cluster", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "before.example", "kind": "primary"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // Bad requests change nothing.
    let mut bad = new_cluster();
    bad["url"] = json!("http://dns1.cluster.example:8053/");
    let (status, v) = e.call("POST", "/cluster", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    let mut bad = new_cluster();
    bad["addresses"] = json!([]);
    let (status, _) = e.call("POST", "/cluster", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let mut bad = new_cluster();
    bad["node_name"] = json!("a.b");
    let (status, _) = e.call("POST", "/cluster", Some(bad)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(!e.file().contains("cluster-catalog"));

    let (status, v) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["initialized"], true);
    assert_eq!(v["domain"], "cluster.example");
    assert_eq!(v["catalog_zone"], "cluster-catalog.cluster.example.");
    assert_eq!(v["role"], "primary");
    assert_eq!(v["nodes"][0]["name"], "dns1.cluster.example");
    assert_eq!(v["nodes"][0]["is_self"], true);
    assert!(v.get("token").is_none() && !v.to_string().contains("token"));
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Anyone can read the cluster's id, name and this node's role.
    let r = e
        .client
        .send(common::ADDR, "GET", "/status", None, None)
        .await;
    let stored = netronym_cluster::ClusterFile::new(&e.data_dir)
        .load()
        .unwrap()
        .unwrap();
    assert_eq!(r.body["cluster"]["name"], "cluster.example");
    assert_eq!(r.body["cluster"]["role"], "primary");
    let id = r.body["cluster"]["id"].as_str().unwrap();
    assert_eq!((id.len(), &id[14..15]), (36, "8"));
    assert_eq!(id, stored.id());

    // The TSIG key is written and in use at once; the state is saved.
    let file = e.file();
    assert!(
        file.contains("name = \"cluster-catalog.cluster.example\""),
        "{file}"
    );
    let key = netronym_proto::Name::parse("cluster-catalog.cluster.example.").unwrap();
    assert!(e.pipeline.tsig_keys().get(&key).is_some());
    let saved = e.client.dir.path().join("data/cluster.json");
    assert!(
        std::fs::read_to_string(&saved)
            .unwrap()
            .contains("\"token\"")
    );

    // Existing and new primary zones are members; a zone named into no catalog stays out.
    let (_, v) = e.call("GET", "/zones/before.example", None).await;
    assert_eq!(
        v["options"]["catalog"], "cluster-catalog.cluster.example.",
        "{v}"
    );
    let (status, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "after.example", "kind": "primary"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, v) = e.call("GET", "/zones/after.example", None).await;
    assert_eq!(v["options"]["catalog"], "cluster-catalog.cluster.example.");
    assert_eq!(v["options"]["override_catalog_zone_transfer"], true, "{v}");
    let (status, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "out.example", "kind": "primary", "options": {"catalog": ""}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, v) = e.call("GET", "/zones/out.example", None).await;
    assert!(v["options"]["catalog"].is_null(), "{v}");

    // The cluster zone names the node.
    let a = e.resolve("dns1.cluster.example", "127.0.0.1").await;
    assert_eq!(a, ["192.0.2.1"]);

    // The catalog goes only with the cluster.
    let (status, _) = e
        .call("DELETE", "/zones/cluster-catalog.cluster.example", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, v) = e.call("DELETE", "/cluster", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{v}");
    let (_, v) = e.call("GET", "/cluster", None).await;
    assert_eq!(v["initialized"], false);
    assert!(!saved.exists());
    let r = e
        .client
        .send(common::ADDR, "GET", "/status", None, None)
        .await;
    assert!(r.body.get("cluster").is_none(), "{}", r.body);
    assert!(!e.file().contains("cluster-catalog"));
    assert!(e.pipeline.tsig_keys().get(&key).is_none());
    let (status, _) = e
        .call("GET", "/zones/cluster-catalog.cluster.example", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, v) = e.call("GET", "/zones/before.example", None).await;
    assert!(v["options"]["catalog"].is_null(), "{v}");
    // The cluster zone stays; new zones join no catalog.
    let (status, _) = e.call("GET", "/zones/cluster.example", None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "later.example", "kind": "primary"})),
        )
        .await;
    let (_, v) = e.call("GET", "/zones/later.example", None).await;
    assert!(v["options"]["catalog"].is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn needs_administration_rights() {
    let e = Env::new(CONFIG).await;
    let r = e
        .client
        .send(common::ADDR, "GET", "/cluster", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

fn joining(name: &str, ip: &str) -> serde_json::Value {
    json!({
        "username": "admin",
        "password": "long enough password",
        "node": {"name": name, "url": format!("https://{name}.cluster.example:8453/"), "addresses": [ip]}
    })
}

/// The primary's side of joining and leaving: node endpoints and removal.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_join_leave_and_are_removed() {
    let e = Env::new(CONFIG).await;
    let anon = |path: &'static str, body: serde_json::Value| {
        let c = &e.client;
        async move { c.send("198.51.100.7", "POST", path, None, Some(body)).await }
    };
    // Not in a cluster yet.
    let r = anon("/cluster/node/join", joining("ns2", "192.0.2.2")).await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{:?}", r.body);
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "shared.example", "kind": "primary"})),
        )
        .await;

    // Wrong password, and a user without Administration rights.
    let mut bad = joining("ns2", "192.0.2.2");
    bad["password"] = json!("wrong password!");
    let r = anon("/cluster/node/join", bad).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let (status, v) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "viewer", "password": "viewer password", "groups": ["Everyone"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let mut viewer = joining("ns2", "192.0.2.2");
    viewer["username"] = json!("viewer");
    viewer["password"] = json!("viewer password");
    let r = anon("/cluster/node/join", viewer).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);

    // A node joins: the state, token and key come back; the DNS server knows the secondary.
    let r = anon("/cluster/node/join", joining("ns2", "192.0.2.2")).await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    let id = r.body["node_id"].as_u64().unwrap();
    assert_eq!(r.body["cluster"]["nodes"].as_array().unwrap().len(), 2);
    let token = r.body["cluster"]["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());
    assert_eq!(r.body["tsig"]["name"], "cluster-catalog.cluster.example");
    let key = netronym_proto::Name::parse("cluster-catalog.cluster.example.").unwrap();
    assert_eq!(
        r.body["tsig"]["secret"],
        e.pipeline.tsig_keys().get(&key).unwrap().secret_base64()
    );
    let peers = e.pipeline.cluster_peers();
    assert_eq!(
        peers.secondaries,
        ["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]
    );
    assert_eq!(peers.key, Some(key.clone()));
    assert_eq!(
        e.resolve("ns2.cluster.example", "127.0.0.1").await,
        ["192.0.2.2"]
    );
    let (_, v) = e.call("GET", "/cluster", None).await;
    assert_eq!(v["nodes"][1]["role"], "secondary");
    assert_eq!(v["nodes"][1]["name"], "ns2.cluster.example");

    // Names and addresses are unique.
    let r = anon("/cluster/node/join", joining("ns2", "192.0.2.9")).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = anon("/cluster/node/join", joining("ns3", "192.0.2.2")).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = anon("/cluster/node/join", joining("ns3", "192.0.2.3")).await;
    assert_eq!(r.status, StatusCode::OK);
    let id3 = r.body["node_id"].as_u64().unwrap();

    // The primary may not be deleted with secondaries left, unless forced.
    let (status, _) = e.call("DELETE", "/cluster", None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Leaving needs the token.
    let leave = |tok: &str, id: u64| {
        let c = &e.client;
        let tok = tok.to_string();
        async move {
            c.send_with(
                "198.51.100.7",
                "POST",
                "/cluster/node/leave",
                None,
                Some(json!({"node_id": id})),
                &[("x-netronym-cluster-token", tok.as_str())],
            )
            .await
        }
    };
    assert_eq!(leave("wrong", id).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(leave(&token, id).await.status, StatusCode::NO_CONTENT);
    assert_eq!(leave(&token, id).await.status, StatusCode::NOT_FOUND);
    assert!(
        e.resolve("ns2.cluster.example", "127.0.0.1")
            .await
            .is_empty()
    );
    let primary_id = e.client.state.cluster.state().unwrap().self_id;
    assert_eq!(
        leave(&token, primary_id.into()).await.status,
        StatusCode::CONFLICT
    );

    // An administrator removes the other one.
    let (status, v) = e
        .call("DELETE", &format!("/cluster/nodes/{id3}"), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["nodes"].as_array().unwrap().len(), 1);
    assert!(e.pipeline.cluster_peers().secondaries.is_empty());
    let (status, _) = e
        .call("DELETE", &format!("/cluster/nodes/{primary_id}"), None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A secondary's endpoints refuse on the primary.
    let (status, _) = e.call("POST", "/cluster/leave", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let mut join = new_cluster();
    join["primary_url"] = json!("https://192.0.2.1:8453/");
    join["username"] = json!("admin");
    join["password"] = json!("x");
    join.as_object_mut().unwrap().remove("domain");
    let (status, _) = e.call("POST", "/cluster/join", Some(join)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = e.call("DELETE", "/cluster", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(*e.pipeline.cluster_peers(), Default::default());
}

/// Shared settings gathered on one node and applied on another.
#[tokio::test(flavor = "multi_thread")]
async fn shared_settings_move_between_nodes() {
    use netronym_api::clustersync::{apply, gather, hash};
    let a = Env::new(CONFIG).await;
    let b = Env::new(
        r#"listen = ["127.0.0.1:5301"]
data_dir = "data"
server_domain = "dns2.example"

[block_page]
enabled = false

[filtering]
hosts_files = []
"#,
    )
    .await;

    let (s, v) = a
        .call(
            "PATCH",
            "/settings",
            Some(json!({"cache": {"maximum_entries": 1234}, "block_page": {"title": "Blocked here"}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, _) = a
        .call(
            "PUT",
            "/filtering/rules",
            Some(json!({"rules": ["||shared-rule.test^"]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = a
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "carol", "password": "carol password"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, v) = a
        .call(
            "PUT",
            "/zone-aliases",
            Some(json!([{"name": "alias.test", "zone": "shared.test"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (s, v) = a
        .call(
            "PATCH",
            "/settings",
            Some(json!({"health_checks": {"check": [
                {"name": "web", "type": "https", "url": "https://user:pw@probe.example/health?token=abc"}
            ]}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    let (s, client_a) = a
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Tab", "ids": ["192.0.2.50"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{client_a}");

    let cfg = gather(&a.client.state).await.unwrap();
    assert_eq!(hash(&cfg), hash(&gather(&a.client.state).await.unwrap()));
    // The record type settings are shared, with the health check URL's secrets.
    assert!(cfg.settings.contains_key("zone_aliases"));
    assert!(
        cfg.settings["health_checks"]
            .to_string()
            .contains("user:pw@probe.example/health?token=abc")
    );
    let changed = apply(&b.client.state, cfg.clone()).await.unwrap();
    assert_eq!(changed, ["settings", "filtering", "users"]);
    let file = b.file();
    assert!(file.contains("maximum_entries = 1234"), "{file}");
    assert!(file.contains("title = \"Blocked here\""), "{file}");
    // Node-specific settings stay.
    assert!(file.contains("listen = [\"127.0.0.1:5301\"]"), "{file}");
    assert!(file.contains("enabled = false"), "{file}");
    assert!(file.contains("server_domain = \"dns2.example\""), "{file}");
    let (_, rules) = b.call("GET", "/filtering/rules", None).await;
    assert_eq!(rules["rules"], json!(["||shared-rule.test^"]));
    let (_, client_b) = b.call("GET", "/filtering/clients/Tab", None).await;
    assert_eq!(
        client_b["id"], client_a["id"],
        "ids travel with the section"
    );
    let (_, users) = b.call("GET", "/admin/users", None).await;
    assert!(users.to_string().contains("carol"), "{users}");
    assert!(
        file.contains("[[zone_aliases.alias]]") && file.contains("name = \"alias.test\""),
        "{file}"
    );
    assert!(
        file.contains("url = \"https://user:pw@probe.example/health?token=abc\""),
        "the secondary got the URL with its secrets"
    );
    let (_, aliases) = b.call("GET", "/zone-aliases", None).await;
    assert_eq!(aliases[0]["zone"], "shared.test");
    let (_, settings) = b.call("GET", "/settings", None).await;
    let shown = settings["health_checks"]["check"][0]["url"]
        .as_str()
        .unwrap();
    assert_eq!(shown, "https://********@probe.example/health?********");
    // B's own login still works: its admin is A's admin now, and the session was kept.
    let (s, _) = b.call("GET", "/session", None).await;
    assert_eq!(s, StatusCode::OK);
    // Applying again changes nothing.
    assert!(apply(&b.client.state, cfg).await.unwrap().is_empty());

    // Removals travel too.
    let (s, _) = a
        .call("PATCH", "/settings", Some(json!({"cache": null})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = a
        .call("PATCH", "/settings", Some(json!({"zone_aliases": null})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = a.call("DELETE", "/admin/users/carol", None).await;
    assert!(s.is_success());
    let changed = apply(&b.client.state, gather(&a.client.state).await.unwrap())
        .await
        .unwrap();
    assert_eq!(changed, ["settings", "users"]);
    let (_, aliases) = b.call("GET", "/zone-aliases", None).await;
    assert_eq!(aliases, json!([]), "the aliases were removed");
    let after = gather(&a.client.state).await.unwrap();
    assert!(
        !after.settings.contains_key("zone_aliases"),
        "no longer shared"
    );
    assert!(!b.file().contains("maximum_entries"));
    let (_, users) = b.call("GET", "/admin/users", None).await;
    assert!(!users.to_string().contains("carol"));
}

/// A secondary acting for a user on the primary: the cluster token and the user's name.
#[tokio::test(flavor = "multi_thread")]
async fn primary_accepts_requests_forwarded_for_users() {
    let e = Env::new(CONFIG).await;
    let as_user = |token: &str, user: &str| {
        let c = &e.client;
        let (token, user) = (token.to_string(), user.to_string());
        async move {
            c.send_with(
                "198.51.100.7",
                "GET",
                "/admin/users",
                None,
                None,
                &[
                    ("x-netronym-cluster-token", token.as_str()),
                    ("x-netronym-cluster-user", user.as_str()),
                ],
            )
            .await
            .status
        }
    };
    // No cluster: refused.
    assert_eq!(as_user("x", "admin").await, StatusCode::UNAUTHORIZED);
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = e.client.state.cluster.state().unwrap().token;
    assert_eq!(as_user(&token, "admin").await, StatusCode::OK);
    assert_eq!(as_user("wrong", "admin").await, StatusCode::UNAUTHORIZED);
    assert_eq!(as_user(&token, "nobody").await, StatusCode::UNAUTHORIZED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "dave", "password": "dave password", "groups": ["Everyone"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    // The user's own permissions apply.
    assert_eq!(as_user(&token, "dave").await, StatusCode::FORBIDDEN);

    // A secondary takes reads for users (the cluster dashboard), not changes.
    let mut cs = e.client.state.cluster.state().unwrap();
    cs.nodes[0].kind = netronym_cluster::NodeKind::Secondary;
    let mut primary = cs.nodes[0].clone();
    primary.id = cs.self_id + 1;
    primary.name = "dns0.cluster.example".into();
    primary.kind = netronym_cluster::NodeKind::Primary;
    cs.nodes.push(primary);
    e.client.state.cluster.set(cs).unwrap();
    assert_eq!(as_user(&token, "admin").await, StatusCode::OK);
    let r = e
        .client
        .send_with(
            "198.51.100.7",
            "DELETE",
            "/stats",
            None,
            None,
            &[
                ("x-netronym-cluster-token", token.as_str()),
                ("x-netronym-cluster-user", "admin"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
}

/// The primary's side of promotion and removal endpoints.
#[tokio::test(flavor = "multi_thread")]
async fn takeover_endpoints_on_the_primary() {
    let e = Env::new(CONFIG).await;
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = e.client.state.cluster.state().unwrap().token;
    let node = |path: &'static str, tok: &str, body: Option<serde_json::Value>| {
        let c = &e.client;
        let tok = tok.to_string();
        async move {
            c.send_with(
                "198.51.100.7",
                "POST",
                path,
                None,
                body,
                &[("x-netronym-cluster-token", tok.as_str())],
            )
            .await
            .status
        }
    };
    // A primary is not promoted, removed or told about another primary.
    let (status, _) = e.call("POST", "/cluster/promote", None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        node("/cluster/node/removed", &token, None).await,
        StatusCode::CONFLICT
    );
    assert_eq!(
        node("/cluster/node/primary", &token, Some(json!({"nodes": []}))).await,
        StatusCode::CONFLICT
    );
    // Retiring needs the token, then deletes the cluster here.
    assert_eq!(
        node("/cluster/node/retire", "wrong", None).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        node("/cluster/node/retire", &token, None).await,
        StatusCode::NO_CONTENT
    );
    let (_, v) = e.call("GET", "/cluster", None).await;
    assert_eq!(v["initialized"], false);
    let (status, _) = e
        .call("GET", "/zones/cluster-catalog.cluster.example", None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        node("/cluster/node/retire", &token, None).await,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dashboard_and_log_of_a_node_or_the_cluster() {
    let e = Env::new(CONFIG).await;
    e.query("www.example.", netronym_proto::Rtype::A, "192.0.2.50")
        .await;
    e.pipeline.stats().unwrap().flush();
    // Outside a cluster: "cluster" is this node, other names do not exist.
    let (status, v) = e.call("GET", "/stats?node=cluster", None).await;
    assert_eq!(
        (status, v["totals"]["total"].clone()),
        (StatusCode::OK, json!(1)),
        "{v}"
    );
    assert_eq!(
        e.call("GET", "/stats?node=other", None).await.0,
        StatusCode::NOT_FOUND
    );
    let (_, v) = e.call("GET", "/cluster/nodes", None).await;
    assert_eq!(v, json!([]));
    let (status, v) = e.call("GET", "/messages?node=cluster", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("node").is_none()),
        "not a cluster: no node on messages"
    );
    for path in ["system", "messages", "filtering", "system/update"] {
        assert_eq!(
            e.call("GET", &format!("/{path}?node=other"), None).await.0,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }

    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, v) = e.call("GET", "/cluster/nodes", None).await;
    assert_eq!(
        v,
        json!([{"name": "dns1.cluster.example", "role": "primary", "is_self": true}])
    );
    for node in [
        "",
        "dns1.cluster.example",
        "DNS1.cluster.example.",
        "cluster",
    ] {
        let (status, v) = e
            .call("GET", &format!("/stats?span=day&node={node}"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{node}: {v}");
        assert_eq!(v["totals"]["total"], 1, "{node}");
        for path in ["stats/flow", "stats/traffic"] {
            let (status, v) = e.call("GET", &format!("/{path}?node={node}"), None).await;
            assert_eq!(status, StatusCode::OK, "{path} {node}: {v}");
            assert_eq!(v["total"], 1, "{path} {node}");
        }
        let (status, v) = e
            .call("GET", &format!("/stats/heatmap?days=1&node={node}"), None)
            .await;
        assert_eq!(status, StatusCode::OK, "{node}: {v}");
        // The last two hours: the query may have been counted across an hour boundary.
        let recent: u64 = (22..24)
            .map(|i| v["queries"][i].as_u64().unwrap_or(0))
            .sum();
        assert_eq!(recent, 1, "{node}");
    }
    // The per-node routes answer for this node by name; `cluster` only merges the messages.
    for node in ["", "dns1.cluster.example", "DNS1.cluster.example."] {
        for path in ["system", "messages", "filtering", "system/update"] {
            let (status, v) = e.call("GET", &format!("/{path}?node={node}"), None).await;
            assert_eq!(status, StatusCode::OK, "{path} {node}: {v}");
            if path == "system" {
                assert!(v["queries_total"].is_u64(), "{v}");
            }
        }
    }
    for path in ["system", "filtering", "system/update"] {
        let (status, v) = e.call("GET", &format!("/{path}?node=cluster"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {v}");
    }
    let (status, v) = e.call("GET", "/messages?node=cluster", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|m| m["node"] == "dns1.cluster.example"),
        "{v}"
    );
    assert_eq!(
        e.call("POST", "/system/update/check?node=nope", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        e.call("POST", "/system/update/check?node=cluster", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        e.call(
            "GET",
            "/querylog/timeline?client=192.0.2.50&node=cluster",
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        e.call(
            "GET",
            "/querylog/timeline?client=192.0.2.50&node=dns1.cluster.example",
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        e.call("GET", "/stats?node=dns9.cluster.example", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    let (status, v) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(json!({"name": "Lab", "networks": ["192.0.2.48/29"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    // The merged log names each entry's node and pages with a cursor.
    e.query("two.example.", netronym_proto::Rtype::A, "192.0.2.50")
        .await;
    e.pipeline.stats().unwrap().flush();
    let (status, p) = e.call("GET", "/querylog?node=cluster&limit=1", None).await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["entries"][0]["node"], "dns1.cluster.example");
    assert_eq!(p["entries"][0]["qname"], "two.example");
    let cursor = p["cursor"].as_str().unwrap().to_string();
    let (_, p) = e
        .call(
            "GET",
            &format!("/querylog?node=cluster&limit=1&cursor={cursor}"),
            None,
        )
        .await;
    assert_eq!(p["entries"][0]["qname"], "www.example", "{p}");
    assert!(p.get("cursor").is_none(), "the last page: {p}");
    let (status, p) = e.call("GET", "/querylog?node=cluster&group=L*", None).await;
    assert_eq!(status, StatusCode::OK, "{p}");
    assert_eq!(p["entries"].as_array().unwrap().len(), 1, "{p}");
    assert_eq!(p["entries"][0]["qname"], "two.example");
    assert_eq!(p["entries"][0]["group"], "Lab");
    assert_eq!(p["entries"][0]["node"], "dns1.cluster.example");
    let (_, p) = e
        .call("GET", "/querylog?node=cluster&group=other", None)
        .await;
    assert!(p["entries"].as_array().unwrap().is_empty(), "{p}");
    assert_eq!(
        e.call("GET", "/querylog?node=cluster&cursor=junk", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_the_interval_and_addresses_after_creation() {
    let e = Env::new(CONFIG).await;
    assert_eq!(
        e.call(
            "PATCH",
            "/cluster",
            Some(json!({"heartbeat_interval_secs": 10}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, v) = e
        .call("PATCH", "/cluster", Some(json!({"heartbeat_interval_secs": 10, "addresses": ["192.0.2.9"], "url": "https://dns1.cluster.example:8443/"})))
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["heartbeat_interval_secs"], 10);
    assert_eq!(v["nodes"][0]["addresses"], json!(["192.0.2.9"]));
    assert_eq!(v["nodes"][0]["url"], "https://dns1.cluster.example:8443/");
    // The node's record in the cluster zone follows.
    assert_eq!(
        e.resolve("dns1.cluster.example.", "127.0.0.1").await,
        ["192.0.2.9"]
    );
    for bad in [
        json!({"heartbeat_interval_secs": 2}),
        json!({"addresses": []}),
        json!({"url": "http://x.example/"}),
    ] {
        let (status, _) = e.call("PATCH", "/cluster", Some(bad.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_primary_shares_dnssec_keys_with_the_cluster_token() {
    let e = Env::new(CONFIG).await;
    let (status, _) = e.call("POST", "/cluster", Some(new_cluster())).await;
    assert_eq!(status, StatusCode::CREATED);
    let token = e.client.state.cluster.state().unwrap().token;
    let keys = |tok: &str| {
        let c = &e.client;
        let tok = tok.to_string();
        async move {
            c.send_with(
                "198.51.100.7",
                "GET",
                "/cluster/node/dnssec-keys",
                None,
                None,
                &[("x-netronym-cluster-token", tok.as_str())],
            )
            .await
        }
    };
    let empty = keys(&token).await;
    assert_eq!(empty.status, StatusCode::OK, "{}", empty.body);
    assert_eq!(empty.body["zones"], json!({}));
    assert_eq!(keys("wrong").await.status, StatusCode::UNAUTHORIZED);
    // A signed cluster zone's keys are shared; a zone outside the cluster's are not.
    for (zone, catalog) in [("signed.example", None), ("own.example", Some(""))] {
        let mut body = json!({"name": zone, "kind": "primary"});
        if let Some(c) = catalog {
            body["options"] = json!({"catalog": c});
        }
        let (status, z) = e.call("POST", "/zones", Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{z}");
        let (status, r) = e
            .call(
                "POST",
                &format!("/zones/{zone}/dnssec/sign"),
                Some(json!({"algorithm": "ecdsa"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{r}");
    }
    let r = keys(&token).await;
    let zones = r.body["zones"].as_object().unwrap();
    assert_eq!(
        zones.keys().collect::<Vec<_>>(),
        ["signed.example."],
        "{}",
        r.body
    );
    assert!(
        zones["signed.example."][0]["private_key"]
            .as_str()
            .unwrap()
            .len()
            > 20
    );
    // The heartbeat names the same hash, so secondaries fetch only on changes.
    let node_id = e.client.state.cluster.state().unwrap().self_id;
    let hb = e
        .client
        .send_with(
            "198.51.100.7",
            "POST",
            "/cluster/node/heartbeat",
            None,
            Some(json!({"node_id": node_id})),
            &[("x-netronym-cluster-token", token.as_str())],
        )
        .await;
    assert_eq!(hb.body["dnssec_keys_hash"], r.body["hash"], "{}", hb.body);
    assert_ne!(r.body["hash"], empty.body["hash"]);
}

/// Pauses are part of the shared state: a secondary takes the primary's, and expiry needs no
/// write.
#[tokio::test(flavor = "multi_thread")]
async fn pauses_move_between_nodes() {
    use netronym_api::clustersync::{apply, gather, hash};
    let a = Env::new(CONFIG).await;
    let b = Env::new(
        r#"listen = ["127.0.0.1:5301"]
data_dir = "data"
server_domain = "dns2.example"

[filtering]
hosts_files = []
"#,
    )
    .await;
    let (s, _) = a
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Desk", "ids": ["192.0.2.50"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let h0 = hash(&gather(&a.client.state).await.unwrap());

    a.call("POST", "/filtering/pause", Some(json!({"minutes": 10})))
        .await;
    let (s, _) = a
        .call(
            "POST",
            "/filtering/clients/Desk/pause",
            Some(json!({"minutes": 30})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let cfg = gather(&a.client.state).await.unwrap();
    assert_ne!(hash(&cfg), h0);

    let changed = apply(&b.client.state, cfg.clone()).await.unwrap();
    assert_eq!(changed, ["filtering", "pauses", "users"]);
    let (_, status) = b.call("GET", "/filtering", None).await;
    assert!(status["paused_until"].is_string(), "{status}");
    let (_, desk) = b.call("GET", "/filtering/clients/Desk", None).await;
    assert!(desk["paused_until"].is_string(), "{desk}");
    assert!(b.data_dir.join("pauses.json").exists());
    assert!(apply(&b.client.state, cfg).await.unwrap().is_empty());

    a.call("POST", "/filtering/pause", Some(json!({"minutes": 0})))
        .await;
    a.call(
        "POST",
        "/filtering/clients/Desk/pause",
        Some(json!({"minutes": 0})),
    )
    .await;
    let changed = apply(&b.client.state, gather(&a.client.state).await.unwrap())
        .await
        .unwrap();
    assert_eq!(changed, ["pauses"]);
    let (_, desk) = b.call("GET", "/filtering/clients/Desk", None).await;
    assert!(desk.get("paused_until").is_none());
    assert!(!b.data_dir.join("pauses.json").exists());
}
