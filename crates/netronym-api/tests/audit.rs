//! The change history through the API: what a change records, what never reaches it, who may
//! read it, export, MCP, the command line and cluster headers.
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

[authoritative]
responsible_person = "hostmaster@netronym.test"

[filtering]
hosts_files = []
rules = ["||ads.test^"]
"#;

async fn audit(e: &Env, query: &str) -> Vec<Value> {
    let (s, v) = e.call("GET", &format!("/audit{query}"), None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    v["entries"].as_array().unwrap().clone()
}

async fn api_token(e: &Env, name: &str) -> String {
    let (s, v) = e
        .call("POST", "/session/tokens", Some(json!({"name": name})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    v["token"].as_str().unwrap().to_string()
}

fn ops<'a>(entry: &'a Value, kind: &str) -> Vec<&'a Value> {
    entry["changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == kind)
        .flat_map(|c| c["ops"].as_array().into_iter().flatten())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_settings_change_names_who_how_and_the_difference() {
    let e = Env::new(CONFIG).await;
    let token = api_token(&e, "ha").await;
    let before = audit(&e, "").await.len();
    let r = e
        .client
        .send(
            "127.0.0.1",
            "PATCH",
            "/settings",
            Some(&token),
            Some(json!({"cache": {"maximum_entries": 4321}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let all = audit(&e, "").await;
    assert_eq!(all.len(), before + 1, "one entry per request");
    let entry = &all[0];
    assert_eq!(entry["action"], "settings.update");
    assert_eq!(entry["actor"]["kind"], "user");
    assert_eq!(entry["actor"]["name"], "admin");
    assert_eq!(entry["actor"]["token"], "ha");
    assert_eq!(entry["actor"]["via"], "api");
    assert_eq!(entry["actor"]["address"], "127.0.0.1");
    assert_eq!(entry["node"], "ns1.netronym.test");
    assert_eq!(entry["target"], "cache");
    assert_eq!(entry["details"]["status"], 200);
    assert!(entry["time_ms"].as_i64().unwrap() > 1_600_000_000_000);
    let op = ops(entry, "settings")[0];
    assert_eq!(op["path"], "cache");
    assert_eq!(op["new"], json!({"maximum_entries": 4321}));

    // The web UI's own session is `web`, without a token name.
    let (s, _) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"cache": {"maximum_entries": 99}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["actor"]["via"], "web");
    assert!(entry["actor"].get("token").is_none());
    let op = ops(entry, "settings")[0];
    assert_eq!(
        (op["path"].as_str(), &op["old"], &op["new"]),
        (Some("cache.maximum_entries"), &json!(4321), &json!(99))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_are_never_stored_and_a_changed_secret_shows_as_changed() {
    let e = Env::new(CONFIG).await;
    let proxy =
        |pw: &str| json!({"proxy": {"type": "http", "address": "127.0.0.1:3128", "password": pw}});
    for pw in ["hunter2-first", "hunter2-second"] {
        let (s, v) = e.call("PATCH", "/settings", Some(proxy(pw))).await;
        assert_eq!(s, StatusCode::OK, "{v}");
    }
    let (s, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"cache": {"maximum_entries": 77}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let all = audit(&e, "?limit=1000").await;
    let text = serde_json::to_string(&all).unwrap();
    assert!(!text.contains("hunter2"), "{text}");
    let changed = all
        .iter()
        .find(|x| {
            x["action"] == "settings.update"
                && ops(x, "settings").iter().any(|o| o["secret"] == true)
        })
        .expect("the second password shows as a changed secret");
    let op = ops(changed, "settings")
        .into_iter()
        .find(|o| o["secret"] == true)
        .unwrap();
    assert_eq!(op["path"], "proxy.password");
    assert_eq!(
        (&op["old"], &op["new"]),
        (&json!("********"), &json!("********"))
    );

    // Nor in the database file or its journal.
    for name in ["audit.db", "audit.db-wal"] {
        if let Ok(bytes) = std::fs::read(e.data_dir.join(name)) {
            assert!(
                !bytes.windows(7).any(|w| w == b"hunter2"),
                "{name} holds a secret"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_changes_show_what_was_added() {
    let e = Env::new(CONFIG).await;
    let (s, v) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "laptop", "ids": ["198.51.100.7"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "filtering.clients.create");
    assert_eq!(entry["target"], "client");
    let op = ops(entry, "filtering")[0];
    assert_eq!(op["path"], "filtering.client");
    assert_eq!(op["new"][0]["name"], "laptop");

    let (s, _) = e
        .call(
            "PUT",
            "/filtering/rules",
            Some(json!({"rules": ["||ads.test^", "||tracker.test^"]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "filtering.rules.save");
    let op = ops(entry, "filtering")[0];
    assert_eq!(op["added"], json!(["||tracker.test^"]));
    assert!(op.get("removed").is_none(), "only what changed: {op}");
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_changes_list_records_and_state() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "example.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "zones.create");
    assert_eq!(entry["details"]["request"]["name"], "example.test");
    let state = entry["changes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["kind"] == "zone_state" && c["zone"] == "example.test.")
        .expect("the zone's creation");
    assert_eq!(state["ops"][0]["new"]["kind"], "primary");
    assert!(state["ops"][0].get("old").is_none());

    let record =
        |ttl: u32, rdata: &str| json!({"name": "www", "type": "A", "ttl": ttl, "rdata": rdata});
    e.call(
        "POST",
        "/zones/example.test/records",
        Some(record(300, "192.0.2.1")),
    )
    .await;
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "zones.records.add");
    assert_eq!(entry["target"], "example.test");
    let zone = &entry["changes"][0];
    assert_eq!(zone["kind"], "zone");
    assert_eq!(
        zone["added"],
        json!(["www.example.test. 300 IN A 192.0.2.1"])
    );
    assert_eq!(zone["removed"], json!([]));
    assert_eq!(
        entry["changes"].as_array().unwrap().len(),
        1,
        "no serial line, no state"
    );

    e.call(
        "PUT",
        "/zones/example.test/records",
        Some(json!({"old": {"name": "www", "type": "A", "rdata": "192.0.2.1"}, "new": record(60, "192.0.2.2")})),
    )
    .await;
    let zone = &audit(&e, "").await[0]["changes"][0];
    assert_eq!(
        zone["added"],
        json!(["www.example.test. 60 IN A 192.0.2.2"])
    );
    assert_eq!(
        zone["removed"],
        json!(["www.example.test. 300 IN A 192.0.2.1"])
    );

    e.call(
        "DELETE",
        "/zones/example.test/records",
        Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.2"})),
    )
    .await;
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "zones.records.delete");
    assert_eq!(
        entry["changes"][0]["removed"],
        json!(["www.example.test. 60 IN A 192.0.2.2"])
    );

    e.call(
        "PATCH",
        "/zones/example.test",
        Some(json!({"disabled": true})),
    )
    .await;
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "zones.update");
    let op = ops(entry, "zone_state")[0];
    assert_eq!(
        (op["path"].as_str(), &op["old"], &op["new"]),
        (Some("disabled"), &json!(false), &json!(true))
    );

    let (s, _) = e.call("DELETE", "/zones/example.test", None).await;
    assert!(s.is_success());
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "zones.delete");
    let op = ops(entry, "zone_state")[0];
    assert!(
        op.get("new").is_none() && op["old"]["kind"] == "primary",
        "{op}"
    );

    // The zone's own history.
    let mine = audit(&e, "?action=zones.&target=example.test&limit=50").await;
    assert!(mine.len() >= 6, "{}", mine.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn users_are_recorded_without_passwords_and_logins_are_entries() {
    let e = Env::new(CONFIG).await;
    let (s, v) = e
        .call(
            "POST",
            "/admin/users",
            Some(
                json!({"username": "bob", "password": "bob's password 1", "groups": ["Everyone"]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "users.create");
    let all = ops(entry, "users");
    assert!(all.iter().any(|o| o["path"] == "users.bob"), "{all:?}");
    assert!(!serde_json::to_string(entry).unwrap().contains("password 1"));
    let created = all.iter().find(|o| o["path"] == "users.bob").unwrap();
    assert_eq!(created["new"]["password"], "********", "{created}");

    // Logging in is an entry; logging out is none.
    let r = e
        .client
        .send(
            "198.51.100.4",
            "POST",
            "/session",
            None,
            Some(json!({"username": "bob", "password": "bob's password 1", "cookie": false})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let bob = r.body["token"].as_str().unwrap().to_string();
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "session.login");
    assert_eq!(
        (
            entry["actor"]["name"].as_str(),
            entry["actor"]["address"].as_str()
        ),
        (Some("bob"), Some("198.51.100.4"))
    );
    let count = audit(&e, "?limit=1000").await.len();

    // A password change shows as a changed secret.
    let r = e
        .client
        .send(
            "198.51.100.4",
            "PUT",
            "/session/password",
            Some(&bob),
            Some(
                json!({"current_password": "bob's password 1", "new_password": "bob's password 2"}),
            ),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT, "{}", r.body);
    let entry = &audit(&e, "").await[0];
    assert_eq!(
        (entry["action"].as_str(), entry["actor"]["name"].as_str()),
        (Some("account.password"), Some("bob"))
    );
    let op = ops(entry, "users")[0];
    assert_eq!(op["path"], "users.bob.password");
    assert_eq!(op["secret"], true);
    assert!(!serde_json::to_string(entry).unwrap().contains("password 2"));

    // An API token is a `tokens.<id>` entry.
    let r = e
        .client
        .send(
            "198.51.100.4",
            "POST",
            "/session/tokens",
            Some(&bob),
            Some(json!({"name": "script"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let entry = &audit(&e, "").await[0];
    let op = ops(entry, "users")[0];
    assert!(op["path"].as_str().unwrap().starts_with("tokens."), "{op}");
    assert_eq!(op["new"]["name"], "script");
    assert!(
        !serde_json::to_string(entry)
            .unwrap()
            .contains(r.body["token"].as_str().unwrap())
    );

    // Logging out writes nothing.
    let before = audit(&e, "?limit=1000").await.len();
    assert_eq!(before, count + 2);
    let r = e
        .client
        .send("198.51.100.4", "DELETE", "/session", Some(&bob), None)
        .await;
    assert!(r.status.is_success(), "{}", r.body);
    assert_eq!(audit(&e, "?limit=1000").await.len(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_requests_that_change_something_succeed_into_an_entry() {
    let e = Env::new(CONFIG).await;
    let (s, v) = e
        .call("POST", "/filtering/pause", Some(json!({"minutes": 10})))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "filtering.pause");
    assert_eq!(entry["details"]["request"]["minutes"], 10);

    let count = audit(&e, "?limit=1000").await.len();
    // A preview, a failed change and reads write nothing.
    let (s, _) = e
        .call(
            "POST",
            "/filtering/preview",
            Some(json!({"rules": ["||x.test^"]})),
        )
        .await;
    assert!(
        s.is_success() || s == StatusCode::UNPROCESSABLE_ENTITY || s == StatusCode::BAD_REQUEST,
        "{s}"
    );
    let (s, _) = e
        .call(
            "PUT",
            "/filtering/rules",
            Some(json!({"rules": ["||bad.test^$unknownmodifier"]})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    for path in [
        "/settings",
        "/filtering",
        "/zones",
        "/admin/users",
        "/audit",
    ] {
        let (s, _) = e.call("GET", path, None).await;
        assert_eq!(s, StatusCode::OK, "{path}");
    }
    assert_eq!(audit(&e, "?limit=1000").await.len(), count);
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_changes_say_which_tool_made_them() {
    let e = Env::new(CONFIG).await;
    let r = e
        .client
        .send(
            ADDR,
            "POST",
            "/mcp",
            Some(&e.token),
            Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "block_domain", "arguments": {"domain": "evil.test"}}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["result"]["isError"], false, "{}", r.body);
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["actor"]["via"], "mcp");
    assert_eq!(entry["details"]["tool"], "block_domain");
    assert!(entry["action"].as_str().unwrap().starts_with("filtering."));

    // The read tool.
    let r = e
        .client
        .send(
            ADDR,
            "POST",
            "/mcp",
            Some(&e.token),
            Some(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "list_changes", "arguments": {"action": "filtering.", "limit": 5}}})),
        )
        .await;
    assert_eq!(r.body["result"]["isError"], false, "{}", r.body);
    let listed = r.body["result"]["structuredContent"]["entries"]
        .as_array()
        .unwrap()
        .clone();
    assert!(
        !listed.is_empty() && listed[0]["details"]["tool"] == "block_domain",
        "{listed:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_command_line_names_its_user_and_headers_are_believed_only_where_proved() {
    let e = Env::new(CONFIG).await;
    let cli = std::fs::read_to_string(e.data_dir.join("cli.token")).unwrap();
    let patch = json!({"cache": {"maximum_entries": 555}});
    let r = e
        .client
        .send_with(
            "127.0.0.1",
            "PATCH",
            "/settings",
            Some(cli.trim()),
            Some(patch),
            &[("x-netronym-cli-user", "lshirley")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let entry = &audit(&e, "").await[0];
    assert_eq!(
        (
            entry["actor"]["kind"].as_str(),
            entry["actor"]["name"].as_str(),
            entry["actor"]["via"].as_str()
        ),
        (Some("cli"), Some("lshirley"), Some("cli"))
    );

    // An administrator's token cannot claim to be someone else, nor name a node or address.
    let r = e
        .client
        .send_with(
            "198.51.100.9",
            "PATCH",
            "/settings",
            Some(&e.token),
            Some(json!({"cache": {"maximum_entries": 556}})),
            &[
                ("x-netronym-cli-user", "root"),
                ("x-netronym-cluster-via", "mcp"),
                ("x-netronym-cluster-address", "10.9.9.9"),
                ("x-netronym-cluster-origin", "ns9"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let a = audit(&e, "").await[0]["actor"].clone();
    assert_eq!(
        (
            a["kind"].as_str(),
            a["name"].as_str(),
            a["via"].as_str(),
            a["address"].as_str()
        ),
        (
            Some("user"),
            Some("admin"),
            Some("web"),
            Some("198.51.100.9")
        )
    );
    assert!(a.get("origin_node").is_none(), "{a}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_primary_records_what_a_secondary_forwarded_with_its_origin_and_the_clients_address() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let token = e.client.state.cluster.state().unwrap().token;
    let r = e
        .client
        .send_with(
            "198.51.100.7",
            "PUT",
            "/filtering/rules",
            None,
            Some(json!({"rules": ["||ads.test^", "||forwarded.test^"]})),
            &[
                ("x-netronym-cluster-token", token.as_str()),
                ("x-netronym-cluster-user", "admin"),
                ("x-netronym-cluster-origin", "ns2.cluster.example"),
                ("x-netronym-cluster-via", "web"),
                ("x-netronym-cluster-address", "203.0.113.5"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let a = audit(&e, "").await[0].clone();
    assert_eq!(a["action"], "filtering.rules.save");
    assert_eq!(a["actor"]["name"], "admin");
    assert_eq!(a["actor"]["via"], "web");
    assert_eq!(a["actor"]["address"], "203.0.113.5");
    assert_eq!(a["actor"]["origin_node"], "ns2.cluster.example");

    // In a cluster, `node=cluster` lists it once, naming the node.
    let (s, v) = e.call("GET", "/audit?node=cluster&limit=3", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["entries"][0]["node"], "ns1.cluster.example");
    assert_eq!(v["entries"][0]["action"], "filtering.rules.save");
    let ids: Vec<_> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["uid"].clone())
        .collect();
    assert_eq!(ids.len(), 3);
    assert!(v["cursor"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_nodes_changes_are_recorded_by_that_node_and_syncs_by_the_applier() {
    use netronym_api::clustersync::{apply, gather};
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
    a.call(
        "PUT",
        "/filtering/rules",
        Some(json!({"rules": ["||synced.test^"]})),
    )
    .await;
    let changed = apply(&b.client.state, gather(&a.client.state).await.unwrap())
        .await
        .unwrap();
    assert!(changed.contains(&"filtering"), "{changed:?}");
    let entry = &audit(&b, "").await[0];
    assert_eq!(entry["action"], "cluster.sync");
    assert_eq!(entry["actor"]["kind"], "cluster");
    assert_eq!(entry["actor"]["via"], "cluster");
    let rules = ops(entry, "filtering")
        .into_iter()
        .find(|o| o["path"] == "filtering.rules")
        .expect("the rules differ");
    assert!(
        rules["new"].to_string().contains("||synced.test^"),
        "{rules}"
    );
    // A sync that changes nothing writes nothing.
    let n = audit(&b, "?limit=1000").await.len();
    assert!(
        apply(&b.client.state, gather(&a.client.state).await.unwrap())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(audit(&b, "?limit=1000").await.len(), n);
    // Syncs are listed on request and left out of a cluster view.
    assert_eq!(
        audit(&b, "?include_sync=false")
            .await
            .iter()
            .filter(|x| x["action"] == "cluster.sync")
            .count(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_another_node_is_left_to_that_node() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut cs = e.client.state.cluster.state().unwrap();
    let mut other = cs.nodes[0].clone();
    other.id = cs.self_id + 1;
    other.name = "ns2.cluster.example".into();
    other.kind = netronym_cluster::NodeKind::Secondary;
    cs.nodes.push(other);
    e.client.state.cluster.set(cs).unwrap();
    let state = &e.client.state;
    use netronym_api::audit::handled_elsewhere;
    assert!(handled_elsewhere(state, Some("ns2.cluster.example")));
    assert!(handled_elsewhere(state, Some("NS2.cluster.example.")));
    for mine in [None, Some(""), Some("ns1.cluster.example"), Some("cluster")] {
        assert!(!handled_elsewhere(state, mine), "{mine:?}");
    }
    assert!(!handled_elsewhere(state, Some("unknown")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_export_missing_a_node_fails_instead_of_looking_complete() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut cs = e.client.state.cluster.state().unwrap();
    let mut other = cs.nodes[0].clone();
    other.id = cs.self_id + 1;
    other.name = "ns2.cluster.example".into();
    other.url = "https://127.0.0.1:1/".into();
    other.kind = netronym_cluster::NodeKind::Secondary;
    cs.nodes.push(other);
    e.client.state.cluster.set(cs).unwrap();

    let (s, v) = e.call("GET", "/audit?node=cluster&limit=3", None).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["unreachable_nodes"], json!(["ns2.cluster.example"]));

    for format in ["csv", "jsonl"] {
        let (s, v) = e
            .call(
                "GET",
                &format!("/audit/export?node=cluster&format={format}"),
                None,
            )
            .await;
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{v}");
        assert!(v.to_string().contains("ns2.cluster.example"), "{v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn reading_needs_administration_view() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "dnsadmin", "password": "dnsadmin password", "groups": ["DNS Administrators"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "Auditors", "permissions": {"administration": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "auditor", "password": "auditor password", "groups": ["Auditors"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let login = |u: &'static str, p: &'static str| {
        let e = &e;
        async move {
            e.client
                .send(
                    ADDR,
                    "POST",
                    "/session",
                    None,
                    Some(json!({"username": u, "password": p, "cookie": false})),
                )
                .await
                .body["token"]
                .as_str()
                .unwrap()
                .to_string()
        }
    };
    let dns = login("dnsadmin", "dnsadmin password").await;
    let auditor = login("auditor", "auditor password").await;
    for path in ["/audit", "/audit/export"] {
        let r = e.client.send(ADDR, "GET", path, Some(&dns), None).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
        let r = e.client.send(ADDR, "GET", path, Some(&auditor), None).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        let r = e.client.send(ADDR, "GET", path, None, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn filters_paging_and_exports() {
    let e = Env::new(CONFIG).await;
    e.call(
        "PUT",
        "/filtering/rules",
        Some(json!({"rules": ["||a.test^"]})),
    )
    .await;
    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "example.test", "kind": "primary"})),
    )
    .await;
    e.call(
        "POST",
        "/zones/example.test/records",
        Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.1"})),
    )
    .await;

    assert!(audit(&e, "?action=nothing.").await.is_empty());
    let zones = audit(&e, "?action=zones.,filtering.rules.save").await;
    assert_eq!(zones.len(), 3);
    assert_eq!(audit(&e, "?action=zones.records.*").await.len(), 1);
    assert_eq!(audit(&e, "?target=EXAMPLE").await.len(), 2);
    assert_eq!(
        audit(&e, "?actor=adm*&via=web&action=zones.").await.len(),
        2
    );
    assert!(audit(&e, "?actor=nobody").await.is_empty());
    assert!(audit(&e, "?since=2999-01-01T00:00:00Z").await.is_empty());
    assert_eq!(audit(&e, "?until=2001-01-01T00:00:00Z").await.len(), 0);
    let (s, _) = e.call("GET", "/audit?via=teleport", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = e.call("GET", "/audit?since=yesterday", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    let (_, page) = e.call("GET", "/audit?limit=2", None).await;
    assert_eq!(page["entries"].as_array().unwrap().len(), 2);
    let next = page["next"].as_i64().unwrap();
    let (_, second) = e
        .call("GET", &format!("/audit?limit=2&before={next}"), None)
        .await;
    assert!(second["entries"][0]["id"].as_i64().unwrap() < next);

    let r = e
        .client
        .send(
            ADDR,
            "GET",
            "/audit/export?action=zones.",
            Some(&e.token),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let csv = r.body.as_str().unwrap();
    let mut lines = csv.lines();
    assert_eq!(
        lines.next(),
        Some(
            "time,node,actor_kind,actor,token,via,address,origin_node,action,target,changes,details"
        )
    );
    let rows: Vec<&str> = lines.collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|l| l.contains(",zones.")));
    assert!(
        r.headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("netronym-changes.csv")
    );

    let r = e
        .client
        .send(
            ADDR,
            "GET",
            "/audit/export?format=jsonl&action=filtering.",
            Some(&e.token),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let text = match &r.body {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert_eq!(lines[0]["action"], "filtering.rules.save");
    assert_eq!(
        e.call("GET", "/audit/export?format=xml", None).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn users_changed_beside_the_server_are_noticed() {
    use netronym_api::auth::store::{AuthStore, UserChanges};
    let e = Env::new(CONFIG).await;
    // Another process (`netronymd user`) edits auth.json.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let other = AuthStore::open(&e.data_dir.join("auth.json")).unwrap();
    other
        .update_user(
            "admin",
            UserChanges {
                display_name: Some("The Admin".into()),
                ..UserChanges::default()
            },
        )
        .unwrap();
    drop(other);
    assert!(e.client.state.auth.reload_if_changed());
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "users.changed_outside");
    assert_eq!(
        (
            entry["actor"]["kind"].as_str(),
            entry["actor"]["name"].as_str(),
            entry["actor"]["via"].as_str()
        ),
        (Some("file"), Some("auth.json"), Some("file"))
    );
    let op = ops(entry, "users")[0];
    assert_eq!(op["path"], "users.admin.display_name");
    assert_eq!(op["new"], "The Admin");
}

fn a_change() -> netronym_server::audit::Change {
    use netronym_server::audit::{Change, Op};
    Change::Settings {
        ops: vec![Op {
            path: "cache.maximum_entries".into(),
            new: Some(json!(1)),
            ..Op::default()
        }],
        truncated: 0,
    }
}

/// The router with one route of the rules table, handled by `handler`, behind the audit layer.
fn probe(e: &Env, handler: axum::routing::MethodRouter) -> axum::Router {
    axum::Router::new()
        .route("/api/v1/filtering/rules/quick", handler)
        .route_layer(axum::middleware::from_fn_with_state(
            e.client.state.clone(),
            netronym_api::audit::layer,
        ))
}

fn probe_request() -> axum::http::Request<axum::body::Body> {
    axum::http::Request::post("/api/v1/filtering/rules/quick")
        .body(axum::body::Body::empty())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_for_another_node_is_recorded_unless_the_route_forwards_node() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let mut cs = e.client.state.cluster.state().unwrap();
    let mut other = cs.nodes[0].clone();
    other.id = cs.self_id + 1;
    other.name = "ns2.cluster.example".into();
    other.kind = netronym_cluster::NodeKind::Secondary;
    cs.nodes.push(other);
    e.client.state.cluster.set(cs).unwrap();

    // /settings ignores `node`: this node applied the change, so this node records it.
    let n = audit(&e, "?action=settings.update").await.len();
    let (s, v) = e
        .call(
            "PATCH",
            "/settings?node=ns2.cluster.example",
            Some(json!({"cache": {"maximum_entries": 4242}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let all = audit(&e, "?action=settings.update").await;
    assert_eq!(all.len(), n + 1);
    assert_eq!(
        ops(&all[0], "settings")[0]["new"],
        json!({"maximum_entries": 4242})
    );

    use netronym_api::audit::{Rule, rule_for};
    assert_eq!(
        rule_for("POST", "/anomalies/acknowledge").map(|r| r.1),
        Some(Rule::RecordBody)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_change_is_recorded_even_when_the_request_then_failed() {
    let e = Env::new(CONFIG).await;
    let app = probe(
        &e,
        axum::routing::post(|| async {
            netronym_server::audit::current().unwrap().push(a_change());
            StatusCode::INTERNAL_SERVER_ERROR
        }),
    );
    let resp = tower::ServiceExt::oneshot(app, probe_request())
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let all = audit(&e, "?action=filtering.rules.quick").await;
    assert_eq!(all.len(), 1);
    assert_eq!(all[0]["details"]["status"], 500);

    // A failure that changed nothing writes nothing.
    let app = probe(
        &e,
        axum::routing::post(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
    );
    tower::ServiceExt::oneshot(app, probe_request())
        .await
        .unwrap();
    assert_eq!(audit(&e, "?action=filtering.rules.quick").await.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_dropped_request_whose_blocking_work_changes_something_is_recorded_as_aborted() {
    use std::sync::{Arc, Mutex, mpsc};
    let e = Env::new(CONFIG).await;
    let (started_tx, started_rx) = mpsc::channel::<()>();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let started_tx = Arc::new(Mutex::new(started_tx));
    let go_rx = Arc::new(Mutex::new(go_rx));
    let app = probe(
        &e,
        axum::routing::post(move || {
            let (started, go) = (started_tx.clone(), go_rx.clone());
            async move {
                netronym_server::audit::spawn_blocking(move || {
                    started.lock().unwrap().send(()).unwrap();
                    go.lock().unwrap().recv().unwrap();
                    netronym_server::audit::current().unwrap().push(a_change());
                })
                .await
                .unwrap();
                StatusCode::OK
            }
        }),
    );
    let request = tokio::spawn(tower::ServiceExt::oneshot(app, probe_request()));
    netronym_server::audit::spawn_blocking(move || started_rx.recv().unwrap())
        .await
        .unwrap();
    // The client goes away; the blocking work still applies its change.
    request.abort();
    let _ = request.await;
    assert!(audit(&e, "?action=filtering.rules.quick").await.is_empty());
    go_tx.send(()).unwrap();
    for _ in 0..100 {
        let all = audit(&e, "?action=filtering.rules.quick").await;
        if let Some(entry) = all.first() {
            assert_eq!(all.len(), 1);
            assert_eq!(entry["details"]["status"], "aborted");
            assert_eq!(ops(entry, "settings")[0]["path"], "cache.maximum_entries");
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the dropped request left no entry");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_body_announced_as_small_is_read_for_the_entry() {
    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::{Request, header};
    let e = Env::new(CONFIG).await;
    let send = |length: Option<usize>| {
        let mut req = Request::post("/api/v1/filtering/pause")
            .header(header::AUTHORIZATION, format!("Bearer {}", e.token))
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(l) = length {
            req = req.header(header::CONTENT_LENGTH, l);
        }
        let app = e.client.app.clone().layer(MockConnectInfo(
            "192.0.2.10:40000".parse::<std::net::SocketAddr>().unwrap(),
        ));
        let req = req.body(Body::from(r#"{"minutes": 10}"#)).unwrap();
        async move { tower::ServiceExt::oneshot(app, req).await.unwrap().status() }
    };
    // No announced length: the body goes through untouched and is not kept.
    assert_eq!(send(None).await, StatusCode::OK);
    let entry = &audit(&e, "").await[0];
    assert_eq!(entry["action"], "filtering.pause");
    assert!(entry["details"].get("request").is_none(), "{entry}");
    // A body announced as large is not read either.
    assert_eq!(send(Some(100 << 20)).await, StatusCode::OK);
    assert!(audit(&e, "").await[0]["details"].get("request").is_none());
    // An announced small one is kept.
    assert_eq!(send(Some(15)).await, StatusCode::OK);
    assert_eq!(audit(&e, "").await[0]["details"]["request"]["minutes"], 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_joining_is_acted_for_by_the_administrator_who_logged_in_not_a_claimed_node() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let r = e
        .client
        .send_with(
            "198.51.100.7",
            "POST",
            "/cluster/node/join",
            None,
            Some(json!({
                "username": "admin", "password": "long enough password",
                "node": {"name": "ns2", "url": "https://ns2.cluster.example:8453/", "addresses": ["192.0.2.2"]}
            })),
            &[
                ("x-netronym-cluster-token", "not the token"),
                ("x-netronym-cluster-origin", "ns9.cluster.example"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let entry = audit(&e, "?action=cluster.node.join").await[0].clone();
    assert_eq!(entry["actor"]["kind"], "user");
    assert_eq!(entry["actor"]["name"], "admin");
    assert_eq!(entry["actor"]["address"], "198.51.100.7");
    assert!(entry["actor"].get("origin_node").is_none(), "{entry}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cluster_origin_is_believed_only_with_the_cluster_token() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/cluster",
            Some(json!({"domain": "cluster.example", "url": "https://ns1.cluster.example:8453/", "addresses": ["192.0.2.1"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let token = e.client.state.cluster.state().unwrap().token;
    let handler = || {
        axum::routing::post(|| async {
            netronym_server::audit::current().unwrap().push(a_change());
            StatusCode::OK
        })
    };
    let request = |token: &str| {
        axum::http::Request::post("/api/v1/filtering/rules/quick")
            .header("x-netronym-cluster-token", token)
            .header("x-netronym-cluster-origin", "ns2.cluster.example")
            .body(axum::body::Body::empty())
            .unwrap()
    };
    for (given, kind, name) in [
        ("forged", "system", ""),
        (token.as_str(), "cluster", "ns2.cluster.example"),
    ] {
        let resp = tower::ServiceExt::oneshot(probe(&e, handler()), request(given))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let actor = audit(&e, "?action=filtering.rules.quick").await[0]["actor"].clone();
        assert_eq!(
            (actor["kind"].as_str(), actor["name"].as_str()),
            (Some(kind), Some(name)),
            "{given}"
        );
    }
}
