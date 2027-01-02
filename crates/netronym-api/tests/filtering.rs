//! The filtering endpoints against a real pipeline: every change answers DNS queries at once
//! and lands in `netronym.toml` with the file's comments kept.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use axum::http::StatusCode;
use common::{Client, Env};
use netronym_api::ApiState;
use netronym_server::Config;
use serde_json::{Value, json};

const CONFIG: &str = r#"# Test server
listen = ["127.0.0.1:5300"]
data_dir = "data"
locally_served_zones = false

[recursion]
mode = "allow"
client_timeout_ms = 300

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []   # none in tests
rules = ["||ads.test^"]   # the first rule

# A local list
[[filtering.filter_list]]
id = 1
name = "Local"
url = "lists/local.txt"
"#;

#[tokio::test(flavor = "multi_thread")]
async fn rules_rewrites_and_options() {
    let e = Env::new(CONFIG).await;
    let (status, body) = e.call("GET", "/filtering", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (body["protection"].clone(), body["active"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(body["block_rules"], 2, "custom rule and the local list");
    assert_eq!(body["hosts_files"], json!([]));

    // Custom rules: invalid ones are refused by name, valid ones apply at once.
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/rules",
            Some(json!({"rules": ["||ok.test^", "||bad.test^$unknownmodifier"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("rule 2"),
        "{body}"
    );
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/rules",
            Some(json!({"rules": ["||ads.test^", "  ", "||tracker.test^"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["rules"], json!(["||ads.test^", "||tracker.test^"]));
    assert_eq!(e.resolve("tracker.test.", common::ADDR).await, ["0.0.0.0"]);
    assert!(
        e.file()
            .contains("rules = [\"||ads.test^\", \"||tracker.test^\"]   # the first rule"),
        "{}",
        e.file()
    );

    // Rewrites: add, duplicate refused, answered, deleted.
    let rw = json!({"domain": "nas.lan", "answer": "192.168.1.10"});
    let (status, _) = e
        .call("POST", "/filtering/rewrites", Some(rw.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(
        e.call("POST", "/filtering/rewrites", Some(rw.clone()))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(e.resolve("nas.lan.", common::ADDR).await, ["192.168.1.10"]);
    assert_eq!(
        e.call("GET", "/filtering/rewrites", None).await.1,
        json!([rw])
    );
    assert_eq!(
        e.call("DELETE", "/filtering/rewrites", Some(rw.clone()))
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.call("DELETE", "/filtering/rewrites", Some(rw)).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, _) = e
        .call(
            "PUT",
            "/filtering/rewrites",
            Some(json!([{"domain": "x.lan", "answer": "not an answer!"}])),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "the rewrite table refuses bad answers"
    );

    // Global settings and options.
    let (status, body) = e.call("GET", "/filtering/global", None).await;
    assert_eq!(status, StatusCode::OK);
    let mut global = body;
    global["blocking_mode"] = json!({"mode": "custom_ip", "ipv4": "192.0.2.254"});
    let (status, body) = e.call("PUT", "/filtering/global", Some(global)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(e.resolve("ads.test.", common::ADDR).await, ["192.0.2.254"]);
    let (status, body) = e
        .call(
            "PATCH",
            "/filtering",
            Some(json!({"update_interval_hours": 6, "protection": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (
            body["update_interval_hours"].clone(),
            body["active"].clone()
        ),
        (json!(6), json!(false))
    );
    assert!(
        e.resolve("ads.test.", common::ADDR).await.is_empty(),
        "protection off: resolved normally (no upstream here)"
    );
    assert_eq!(
        e.call("PATCH", "/filtering", Some(json!({"protection": true})))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        e.call("PATCH", "/filtering", Some(json!({"bogus": 1})))
            .await
            .0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Pause and resume.
    let (_, body) = e
        .call("POST", "/filtering/pause", Some(json!({"minutes": 10})))
        .await;
    assert_eq!(body["active"], false);
    assert!(body["paused_until"].is_string());
    let saved: Value =
        serde_json::from_str(&std::fs::read_to_string(e.data_dir.join("pauses.json")).unwrap())
            .unwrap();
    assert!(saved["global"].is_string(), "{saved}");
    let (_, body) = e.call("POST", "/filtering/pause", Some(json!({}))).await;
    assert_eq!(body["active"], true);
    assert!(!e.data_dir.join("pauses.json").exists());

    // The file keeps its comments and the server would read it the same way.
    let text = e.file();
    assert!(text.starts_with("# Test server\n"), "{text}");
    assert!(
        text.contains("hosts_files = []   # none in tests"),
        "{text}"
    );
    assert!(
        text.contains("# A local list\n[[filtering.filter_list]]"),
        "{text}"
    );
    assert!(text.contains("update_interval_hours = 6"), "{text}");
    Config::from_toml(&text, &e.client.dir.path().join("netronym.toml")).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn list_urls_are_shown_without_their_secrets() {
    let e = Env::new(CONFIG).await;
    let secret = "http://u:pw@127.0.0.1:9/l.txt?key=K";
    let shown = "http://********@127.0.0.1:9/l.txt?********";
    let (status, list) = e
        .call("POST", "/filtering/lists", Some(json!({"url": secret})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{list}");
    assert_eq!(list["url"], shown);
    assert!(!list["error"].as_str().unwrap().contains("pw"), "{list}");
    assert!(e.file().contains(secret), "stored as written");
    let (_, lists) = e.call("GET", "/filtering/lists", None).await;
    assert_eq!(lists[1]["url"], shown);
    let (_, one) = e.call("GET", "/filtering/lists/2", None).await;
    assert_eq!(one["url"], shown);
    let (_, messages) = e.call("GET", "/messages", None).await;
    let text = messages
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["code"] == "filter_list_failed")
        .unwrap()["text"]
        .to_string();
    assert!(text.contains(shown), "{text}");
    assert!(!text.contains("pw") && !text.contains("key=K"), "{text}");

    // The redacted URL comes back unchanged: the secrets stay.
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"name": "Renamed", "url": shown, "enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (body["name"].clone(), body["url"].clone()),
        (json!("Renamed"), json!(shown))
    );
    assert!(e.file().contains(secret), "{}", e.file());
    // A URL for another host cannot take the secrets along, and a new list cannot hide any.
    for other in ["http://********@other.example/l.txt?********"] {
        let (status, body) = e
            .call(
                "PUT",
                "/filtering/lists/2",
                Some(json!({"name": "Renamed", "url": other, "enabled": false})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{other}: {body}");
    }
    let (status, _) = e
        .call("POST", "/filtering/lists", Some(json!({"url": shown})))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(e.file().contains(secret), "{}", e.file());
}

#[tokio::test(flavor = "multi_thread")]
async fn list_mirrors_round_trip_and_are_checked() {
    let e = Env::new(CONFIG).await;
    let own = "http://127.0.0.1:9/own.txt";
    let secret = "http://u:pw@127.0.0.1:9/m1.txt?key=K";
    let shown = "http://********@127.0.0.1:9/m1.txt?********";
    let mirrors = json!([secret, "http://127.0.0.1:9/m2.txt"]);

    let (status, list) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": own, "enabled": false, "mirrors": mirrors})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{list}");
    assert_eq!(list["mirrors"], json!([shown, "http://127.0.0.1:9/m2.txt"]));
    assert_eq!(
        list["addresses"],
        json!([
            {"url": shown, "origin": "config", "in_use": false},
            {"url": "http://127.0.0.1:9/m2.txt", "origin": "config", "in_use": false},
        ])
    );
    assert!(
        e.file().contains(&format!("mirrors = [\"{secret}\"")),
        "{}",
        e.file()
    );
    assert!(list.get("served_from").is_none());

    // The redacted mirror comes back unchanged (by position): the secrets stay.
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"url": own, "enabled": false, "mirrors": [shown]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["mirrors"], json!([shown]));
    assert!(e.file().contains(secret), "{}", e.file());
    // A mirror that hides secrets where there were none, or a new list's, is refused.
    let (status, _) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"url": own, "enabled": false, "mirrors": [shown, shown]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": "http://127.0.0.1:9/x.txt", "mirrors": [shown]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Validation.
    for (mirrors, word) in [
        (json!(["ftp://x.test/l"]), "http(s)"),
        (json!([own]), "own URL"),
        (json!(["http://a.test/", "http://a.test/"]), "twice"),
        (
            json!([
                "http://1.test/",
                "http://2.test/",
                "http://3.test/",
                "http://4.test/",
                "http://5.test/"
            ]),
            "at most 4",
        ),
    ] {
        let (status, body) = e
            .call(
                "PUT",
                "/filtering/lists/2",
                Some(json!({"url": own, "enabled": false, "mirrors": mirrors})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{mirrors}: {body}");
        assert!(
            body["error"]["message"].as_str().unwrap().contains(word),
            "{body}"
        );
    }

    // `[]` keeps the key (no catalog mirrors); leaving it out removes it.
    let (_, body) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"url": own, "enabled": false, "mirrors": []})),
        )
        .await;
    assert_eq!(
        (body["mirrors"].clone(), body["addresses"].clone()),
        (json!([]), json!([]))
    );
    assert!(e.file().contains("mirrors = []"), "{}", e.file());
    let (_, body) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"url": own, "enabled": false})),
        )
        .await;
    assert!(body.get("mirrors").is_none(), "{body}");
    assert!(!e.file().contains("mirrors"), "{}", e.file());

    // `catalog_mirrors`.
    let (_, status) = e.call("GET", "/filtering", None).await;
    assert_eq!(status["catalog_mirrors"], true);
    let (code, status) = e
        .call(
            "PATCH",
            "/filtering",
            Some(json!({"catalog_mirrors": false})),
        )
        .await;
    assert_eq!(
        (code, status["catalog_mirrors"].clone()),
        (StatusCode::OK, json!(false))
    );
    assert!(e.file().contains("catalog_mirrors = false"), "{}", e.file());
    e.call(
        "PATCH",
        "/filtering",
        Some(json!({"catalog_mirrors": true})),
    )
    .await;
    assert!(!e.file().contains("catalog_mirrors"), "{}", e.file());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_list_served_from_a_mirror_shows_in_the_list_the_health_and_the_messages() {
    let e = Env::new(CONFIG).await;
    let mirror = "http://u:pw@mirror.test:8443/m.txt?key=K";
    let (status, list) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": "http://127.0.0.1:9/own.txt", "mirrors": [mirror]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{list}");
    // What a refresh that took the mirror's copy leaves behind.
    let path = e.data_dir.join("filters/2.json");
    let mut meta: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    meta["error"] = Value::Null;
    meta["served_from"] = json!(mirror);
    meta["fallback_since"] = json!(1_767_225_600);
    meta["url_error"] = json!("[127.0.0.1:9] returned HTTP status 500");
    std::fs::write(&path, meta.to_string()).unwrap();

    let (_, one) = e.call("GET", "/filtering/lists/2", None).await;
    assert_eq!(one["served_from"], "mirror.test:8443", "{one}");
    assert_eq!(one["served_since"], "2026-01-01T00:00:00Z");
    assert!(one["url_error"].as_str().unwrap().contains("500"));
    assert_eq!(one["addresses"][0]["in_use"], true);
    assert!(
        !one.to_string().contains("pw@") && !one.to_string().contains("key=K"),
        "{one}"
    );

    let (_, health) = e.call("GET", "/filtering/lists/health", None).await;
    let h = health["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["list_id"] == 2)
        .unwrap();
    assert_eq!(h["served_from"], "mirror.test:8443", "{health}");

    let (_, messages) = e.call("GET", "/messages", None).await;
    let m = messages
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["code"] == "filter_list_on_mirror")
        .unwrap_or_else(|| panic!("{messages}"));
    assert_eq!(m["level"], "info");
    assert_eq!(
        m["link"], "/filtering/lists",
        "a list on a mirror is not a failure"
    );
    let text = m["text"].as_str().unwrap();
    assert!(
        text.contains("mirror.test:8443") && text.contains("2026-01-01") && text.contains("500"),
        "{text}"
    );
    assert!(!text.contains("pw") && !text.contains("key=K"), "{text}");
    assert!(
        messages
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["code"] != "filter_list_failed"),
        "a list on a mirror is not a failure: {messages}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_groups_clients_and_check() {
    let e = Env::new(CONFIG).await;

    // Lists: the cached copy's details, adding downloads, deleting clears references.
    let (_, lists) = e.call("GET", "/filtering/lists", None).await;
    assert_eq!(lists[0]["name"], "Local");
    assert_eq!(lists[0]["rule_lines"], 1);
    assert!(lists[0]["updated"].is_string());
    let (status, list) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"name": "Second", "url": "lists/second.txt"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{list}");
    assert_eq!(
        (list["id"].clone(), list["rule_lines"].clone()),
        (json!(2), json!(2))
    );
    assert_eq!(
        e.resolve("more.test.", common::ADDR).await,
        ["0.0.0.0"],
        "downloaded and applied"
    );
    assert_eq!(
        e.call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": "lists/second.txt"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/lists/2",
            Some(json!({"name": "Second", "url": "lists/second.txt", "enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["enabled"], false);
    assert!(
        e.resolve("more.test.", common::ADDR).await.is_empty(),
        "disabled"
    );
    let (_, report) = e
        .call("POST", "/filtering/lists/refresh", Some(json!({"id": 1})))
        .await;
    assert_eq!(report[0]["outcome"], "unchanged");

    // Failed lists: one message for one list, a single grouped message for several.
    let failed = |v: &serde_json::Value| {
        v.as_array()
            .unwrap()
            .iter()
            .filter(|m| m["code"] == "filter_list_failed")
            .map(|m| m["text"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    for (i, name) in ["Gone", "Also gone"].iter().enumerate() {
        let (status, v) = e
            .call(
                "POST",
                "/filtering/lists",
                Some(json!({"name": name, "url": format!("lists/missing-{i}.txt")})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
        assert!(v["error"].is_string(), "{v}");
        let (_, v) = e.call("GET", "/messages", None).await;
        let texts = failed(&v);
        assert_eq!(texts.len(), 1, "{texts:?}");
        if i == 0 {
            assert!(
                texts[0].starts_with("Filter list Gone could not be refreshed"),
                "{texts:?}"
            );
        } else {
            assert!(
                texts[0].starts_with("2 of 3 filter lists could not be refreshed"),
                "{texts:?}"
            );
        }
    }
    for id in [3, 4] {
        assert_eq!(
            e.call("DELETE", &format!("/filtering/lists/{id}"), None)
                .await
                .0,
            StatusCode::NO_CONTENT
        );
    }
    assert_eq!(
        e.call("GET", "/filtering/lists/9", None).await.0,
        StatusCode::NOT_FOUND
    );

    // Groups and clients.
    let kids = json!({
        "name": "kids",
        "networks": ["198.51.100.0/24"],
        "lists": [1, 2],
        "rules": ["||games.test^"],
        "blocking_mode": {"mode": "nxdomain"},
        "safe_search": {"enabled": true},
        "blocked_services": {"ids": ["youtube"]}
    });
    let (status, body) = e
        .call("POST", "/filtering/groups", Some(kids.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(
        e.call("POST", "/filtering/groups", Some(kids)).await.0,
        StatusCode::CONFLICT
    );
    let (status, body) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Tablet", "ids": ["198.51.100.7", "tablet-1"], "group": "kids"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, _) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "broken", "ids": ["192.0.2.1"], "group": "nope"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "unknown group");

    // Check host: the tester names the client, group and rule.
    let (status, c) = e
        .call(
            "GET",
            "/filtering/check?name=games.test&client=198.51.100.7",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        (c["reason"].clone(), c["blocked"].clone()),
        (json!("block_list"), json!(true))
    );
    assert_eq!(
        (c["client"].clone(), c["group"].clone()),
        (json!("Tablet"), json!("kids"))
    );
    assert_eq!(c["rules"][0]["text"], "||games.test^");
    assert_eq!(c["rules"][0]["source"], "group rules");
    let (_, c) = e
        .call(
            "GET",
            "/filtering/check?name=www.youtube.com&client_id=tablet-1",
            None,
        )
        .await;
    assert_eq!(
        (c["reason"].clone(), c["service"].clone()),
        (json!("blocked_service"), json!("youtube"))
    );
    let (_, c) = e
        .call(
            "GET",
            "/filtering/check?name=games.test&client=192.0.2.99",
            None,
        )
        .await;
    assert_eq!(c["reason"], "not_filtered");
    assert!(c.get("group").is_none());
    let (_, c) = e
        .call(
            "GET",
            "/filtering/check?name=more.test&client=198.51.100.7",
            None,
        )
        .await;
    assert_eq!(
        c["reason"], "not_filtered",
        "a disabled list stays off even when the group names it"
    );
    let (_, c) = e.call("GET", "/filtering/check?name=ads.test", None).await;
    assert_eq!(c["rules"][0]["source"], "custom rules");
    assert_eq!(
        e.call("GET", "/filtering/check?name=x.test&type=BOGUS", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert!(
        e.resolve("games.test.", "198.51.100.7").await.is_empty(),
        "NXDOMAIN for the group"
    );

    // Renaming a group carries its clients; deleting it is refused while they remain.
    let (_, mut group) = e.call("GET", "/filtering/groups/KIDS", None).await;
    group["name"] = json!("children");
    let (status, _) = e.call("PUT", "/filtering/groups/kids", Some(group)).await;
    assert_eq!(status, StatusCode::OK);
    let (_, client) = e.call("GET", "/filtering/clients/tablet", None).await;
    assert_eq!(client["group"], "children");
    assert_eq!(
        e.call("DELETE", "/filtering/groups/children", None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        e.call("DELETE", "/filtering/clients/Tablet", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.call("DELETE", "/filtering/groups/children", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.call("DELETE", "/filtering/groups/children", None).await.0,
        StatusCode::NOT_FOUND
    );

    // Deleting a list removes it from the policies that named it.
    let group = json!({"name": "g", "lists": [2]});
    assert_eq!(
        e.call("POST", "/filtering/groups", Some(group)).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        e.call("DELETE", "/filtering/lists/2", None).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, g) = e.call("GET", "/filtering/groups/g", None).await;
    assert_eq!(g["lists"], json!([]));

    // Services catalog.
    let (_, services) = e.call("GET", "/filtering/services", None).await;
    let yt = services
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "youtube")
        .unwrap();
    assert_eq!(yt["name"], "YouTube");
    assert!(yt["icon_svg"].as_str().unwrap().starts_with("<svg"));
}

#[tokio::test(flavor = "multi_thread")]
async fn services_of_your_own() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("GET", "/filtering/services/custom", None).await;
    assert_eq!((status, v), (StatusCode::OK, json!([])));

    // An invalid definition is refused, naming the rule.
    let (status, v) = e
        .call(
            "PUT",
            "/filtering/services/custom/mine",
            Some(json!({"rules": ["@@x.test"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("@@x.test"),
        "{v}"
    );

    // A new id is a service of your own; a policy can block it at once.
    let (status, v) = e
        .call(
            "PUT",
            "/filtering/services/custom/mine",
            Some(
                json!({"name": "Mine", "group": "video", "rules": ["mine.test", "||other.test^"]}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["id"], "mine");
    let (status, v) = e
        .call(
            "PATCH",
            "/filtering/global",
            Some(json!({"blocked_services": {"ids": ["mine", "youtube"]}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(e.resolve("www.mine.test.", common::ADDR).await, ["0.0.0.0"]);
    assert!(e.file().contains("[[filtering.service]]"), "{}", e.file());

    // An extension keeps the catalog's domains.
    let (status, _) = e
        .call(
            "PUT",
            "/filtering/services/custom/youtube",
            Some(json!({"rules": ["yt-extra.test"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(e.resolve("yt-extra.test.", common::ADDR).await, ["0.0.0.0"]);
    assert_eq!(
        e.resolve("www.youtube.com.", common::ADDR).await,
        ["0.0.0.0"]
    );
    let (_, services) = e.call("GET", "/filtering/services", None).await;
    let kind = |id: &str| {
        services
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == id)
            .unwrap()["custom"]
            .clone()
    };
    assert_eq!(kind("mine"), "own");
    assert_eq!(kind("youtube"), "extends");
    assert_eq!(kind("tiktok"), Value::Null);
    let mine = services
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == "mine")
        .unwrap();
    assert_eq!(
        (&mine["name"], &mine["group"], &mine["rules"]),
        (&json!("Mine"), &json!("video"), &json!(2))
    );

    // A service of your own that a policy names cannot be deleted; an extension can.
    let (status, v) = e
        .call("DELETE", "/filtering/services/custom/mine", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert!(
        v["error"]["message"].as_str().unwrap().contains("global"),
        "{v}"
    );
    assert_eq!(
        e.call("DELETE", "/filtering/services/custom/youtube", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert!(e.resolve("yt-extra.test.", common::ADDR).await.is_empty());
    assert_eq!(
        e.resolve("www.youtube.com.", common::ADDR).await,
        ["0.0.0.0"]
    );
    e.call(
        "PATCH",
        "/filtering/global",
        Some(json!({"blocked_services": {"ids": ["youtube"]}})),
    )
    .await;
    assert_eq!(
        e.call("DELETE", "/filtering/services/custom/mine", None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.call("DELETE", "/filtering/services/custom/mine", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert!(!e.file().contains("filtering.service"), "{}", e.file());
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_users_and_no_server() {
    let e = Env::new(CONFIG).await;
    // A user in the Everyone role only.
    let auth = e.client.dir.path().join("data/auth.json");
    let mut data: Value = serde_json::from_str(&std::fs::read_to_string(&auth).unwrap()).unwrap();
    data["users"].as_array_mut().unwrap().push(json!({
        "username": "viewer", "display_name": "Viewer",
        "password": {"pbkdf2_sha256": {"iterations": 1, "salt": "73616c74",
            "hash": "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"}},
        "created": "2026-01-01T00:00:00Z"
    }));
    std::fs::write(&auth, data.to_string()).unwrap();
    let state = ApiState::open(&e.client.dir.path().join("data")).unwrap();
    let viewer = Client::with_state(tempfile::tempdir().unwrap(), Arc::new(state));
    let r = viewer
        .send(
            common::ADDR,
            "POST",
            "/session",
            None,
            Some(json!({"username": "viewer", "password": "passwd", "cookie": false})),
        )
        .await;
    let token = r.body["token"].as_str().unwrap().to_string();
    // Without a DNS server attached: 503 once authorized.
    let r = viewer
        .send(common::ADDR, "GET", "/filtering", Some(&token), None)
        .await;
    assert_eq!(
        (r.status, r.body["error"]["code"].as_str()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("unavailable"))
    );
    let r = viewer
        .send(
            common::ADDR,
            "PUT",
            "/filtering/rules",
            Some(&token),
            Some(json!({"rules": []})),
        )
        .await;
    assert_eq!(
        (r.status, r.body["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );
    for path in ["/filtering/clients/x/pause", "/filtering/groups/x/pause"] {
        let r = viewer
            .send(
                common::ADDR,
                "POST",
                path,
                Some(&token),
                Some(json!({"minutes": 5})),
            )
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
    let r = viewer
        .send(
            common::ADDR,
            "POST",
            "/filtering/runtime-clients/192.0.2.5/assign",
            Some(&token),
            Some(json!({"group": "x"})),
        )
        .await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "assigning needs Filtering Modify"
    );
    let r = viewer
        .send(
            common::ADDR,
            "GET",
            "/filtering/services",
            Some(&token),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn device_recognition() {
    use netronym_server::clients::Mac;
    use netronym_stats::Kind;
    let e = Env::new(CONFIG).await;
    let mac = Mac::new(&netronym_filter::parse_mac("08:05:81:aa:bb:01").unwrap()).unwrap();
    e.pipeline.clients().set_tables(
        Vec::new(),
        vec![(
            "192.168.1.40".parse().unwrap(),
            mac,
            Some("Roku-Ultra".into()),
        )],
    );
    let stats = e.pipeline.stats().unwrap().clone();
    let now = netronym_stats::now_ms();
    for _ in 0..3 {
        stats.record(logged(
            now - 1000,
            "192.168.1.40",
            "api.roku.com.",
            Kind::Recursive,
        ));
    }
    stats.record(logged(
        now - 1000,
        "192.168.1.40",
        "time.rokutime.com.",
        Kind::Recursive,
    ));
    stats.record(logged(
        now - 1000,
        "192.168.1.40",
        "example.org.",
        Kind::Recursive,
    ));
    stats.flush();
    let row = |body: &Value| {
        body.as_array()
            .unwrap()
            .iter()
            .find(|c| c["ip"] == "192.168.1.40")
            .unwrap_or_else(|| panic!("{body}"))
            .clone()
    };

    // Nothing is guessed before a pass.
    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    assert_eq!(row(&body)["device"], Value::Null);
    let (status, r) = e
        .call("POST", "/filtering/runtime-clients/identify", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(r["identified"].as_u64().unwrap() >= 1, "{r}");
    assert!(r["devices"].as_u64().unwrap() >= r["identified"].as_u64().unwrap());

    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    let d = row(&body)["device"].clone();
    assert_eq!(d["product_id"], "roku-player", "{d}");
    assert_eq!(
        (&d["confidence"], &d["source"], &d["class"]),
        (&json!("likely"), &json!("inferred"), &json!("streaming"))
    );
    let kinds: std::collections::BTreeSet<&str> = d["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["domain", "name", "vendor"].into_iter().collect());
    let domain = &d["reasons"][0];
    assert_eq!(
        (&domain["value"], &domain["queries"]),
        (&json!("roku.com"), &json!(3))
    );
    assert_eq!(d["suggested_name"], "Roku-Ultra");
    assert_eq!(d["suggested_group"], Value::Null);
    assert!(d["computed_ms"].as_i64().unwrap() > 0);

    // A group that claims the class is suggested; a second one is refused.
    let (status, r) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(json!({"name": "iot", "device_classes": ["streaming"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{r}");
    assert_eq!(r["device_classes"], json!(["streaming"]));
    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    assert_eq!(row(&body)["device"]["suggested_group"], "iot");
    let (status, r) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(json!({"name": "media", "device_classes": ["streaming"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("device class \"streaming\" is claimed by groups \"iot\" and \"media\""),
        "{r}"
    );
    let (status, _) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(json!({"name": "bad", "device_classes": ["unknown"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // A client with a kind overrides the guess; the name is not suggested for a client.
    let (status, r) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Den", "ids": ["192.168.1.40"], "kind": "tv"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{r}");
    assert_eq!(r["kind"], "tv");
    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    let d = row(&body)["device"].clone();
    assert_eq!(
        (
            &d["source"],
            &d["confidence"],
            &d["class"],
            &d["override_client"]
        ),
        (
            &json!("override"),
            &json!("set"),
            &json!("tv"),
            &json!("Den")
        )
    );
    assert_eq!(
        (&d["suggested_name"], &d["product_id"], &d["score"]),
        (&Value::Null, &Value::Null, &json!(1.0))
    );
    assert_eq!(d["reasons"], json!([]));

    // Switched off: no passes, no guesses (an override still shows).
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"runtime_clients": {"identify": false}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, r) = e
        .call("POST", "/filtering/runtime-clients/identify", None)
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{r}");
    assert!(
        r["error"]["message"].as_str().unwrap().contains("identify"),
        "{r}"
    );
    let (status, _) = e.call("DELETE", "/filtering/clients/Den", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    assert_eq!(row(&body)["device"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signatures_file_that_does_not_load_is_refused_and_reported() {
    const GOOD: &str = "[[device]]\nid = \"our-thing\"\nname = \"Our thing\"\ndomains = [{ name = \"thing.example\", weight = 1.0 }]\n";
    let e = Env::with_files(
        CONFIG,
        &[
            ("good.toml", GOOD),
            ("bad.toml", "[[device]]\nid = \"x\"\n"),
        ],
    )
    .await;
    let save = |file: &str| {
        e.call(
            "PATCH",
            "/settings",
            Some(json!({"runtime_clients": {"identify_signatures": file}})),
        )
    };
    for file in ["bad.toml", "missing.toml"] {
        let (status, r) = save(file).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
        assert!(
            r["error"]["message"].as_str().unwrap().contains(file),
            "{r}"
        );
    }
    assert!(!e.file().contains("identify_signatures"));
    let (status, r) = save("good.toml").await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (status, r) = e
        .call("POST", "/filtering/runtime-clients/identify", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(r.get("signatures_error").is_none(), "{r}");

    // The file breaks later: a later save still works, the previous signatures stay, and the
    // report says why the file isn't in use.
    std::fs::write(
        e.client.dir.path().join("good.toml"),
        "[[device]]\nid = \"x\"\n",
    )
    .unwrap();
    let (status, r) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"runtime_clients": {"mdns": false}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(
        !e.pipeline
            .identifier()
            .catalog()
            .domains_of("thing.example")
            .is_empty()
    );
    let (status, r) = e
        .call("POST", "/filtering/runtime-clients/identify", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(
        r["signatures_error"]
            .as_str()
            .unwrap()
            .contains("good.toml"),
        "{r}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn runtime_clients_include_the_logged_addresses() {
    use netronym_stats::Kind;
    let e = Env::new(CONFIG).await;
    let stats = e.pipeline.stats().unwrap().clone();
    let now = netronym_stats::now_ms();
    stats.record(logged(
        now - 9000,
        "203.0.113.77",
        "a.test.",
        Kind::Recursive,
    ));
    stats.record(logged(now - 5000, "203.0.113.77", "b.test.", Kind::Blocked));
    stats.record(logged(
        now - 1000,
        "203.0.113.77",
        "c.test.",
        Kind::Recursive,
    ));
    stats.flush();
    let (status, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let c = body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ip"] == "203.0.113.77")
        .unwrap_or_else(|| panic!("{body}"));
    assert_eq!(c["queries"], 3, "{c}");
    assert_eq!(c["first_seen_ms"], now - 9000, "{c}");
    assert_eq!(c["last_seen_ms"], now - 1000, "{c}");
}

#[tokio::test(flavor = "multi_thread")]
async fn runtime_clients_and_mac_checks() {
    use netronym_server::clients::Mac;
    let e = Env::new(CONFIG).await;
    let (status, _) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(
                json!({"name": "Phone", "ids": ["aa:bb:cc:dd:ee:01"], "rules": ["||games.test^"]}),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let mac = |s: &str| Mac::new(&netronym_filter::parse_mac(s).unwrap()).unwrap();
    e.pipeline.clients().set_tables(
        vec![("192.168.1.20".parse().unwrap(), mac("aa:bb:cc:dd:ee:01"))],
        vec![(
            "192.168.1.30".parse().unwrap(),
            mac("00:00:0c:dd:ee:02"),
            Some("laptop.home.arpa".into()),
        )],
    );
    let (status, mut body) = e.call("GET", "/filtering/runtime-clients", None).await;
    assert_eq!(status, StatusCode::OK);
    let (_, phone) = e.call("GET", "/filtering/clients/Phone", None).await;
    assert_eq!(body[0]["client_id"], phone["id"]);
    for row in body.as_array_mut().unwrap() {
        row.as_object_mut().unwrap().remove("client_id");
        row.as_object_mut().unwrap().remove("group_id");
    }
    assert_eq!(
        body,
        json!([
            {"ip": "192.168.1.20", "mac": "aa:bb:cc:dd:ee:01", "vendor": "private address",
             "name": null, "source": null, "source_name": null, "source_type": null,
             "client": "Phone", "group": null,
             "last_seen_ms": null, "first_seen_ms": null, "queries": 0, "device": null},
            {"ip": "192.168.1.30", "mac": "00:00:0c:dd:ee:02", "vendor": "Cisco Systems, Inc",
             "name": "laptop.home.arpa", "source": "dhcp", "source_name": null,
             "source_type": null, "client": null, "group": null,
             "last_seen_ms": null, "first_seen_ms": null, "queries": 0, "device": null},
        ])
    );
    // An address that queries is listed too, with no MAC address or name known.
    e.query("example.test.", netronym_proto::Rtype::A, "203.0.113.9")
        .await;
    e.query("example.test.", netronym_proto::Rtype::A, "203.0.113.9")
        .await;
    let (_, body) = e.call("GET", "/filtering/runtime-clients", None).await;
    let c = body
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["ip"] == "203.0.113.9")
        .unwrap_or_else(|| panic!("{body}"));
    assert_eq!(c["queries"], 2, "{c}");
    assert!(c["last_seen_ms"].as_u64().unwrap() >= c["first_seen_ms"].as_u64().unwrap());
    assert!(c["mac"].is_null() && c["name"].is_null());
    // The check uses the MAC address the server knows, or the one given.
    let (_, c) = e
        .call(
            "GET",
            "/filtering/check?name=games.test&client=192.168.1.20",
            None,
        )
        .await;
    assert_eq!(
        (c["client"].clone(), c["blocked"].clone()),
        (json!("Phone"), json!(true))
    );
    let (_, c) = e
        .call(
            "GET",
            "/filtering/check?name=games.test&client=192.168.1.99&mac=AA-BB-CC-DD-EE-01",
            None,
        )
        .await;
    assert_eq!(c["client"], "Phone");
    let (status, _) = e
        .call("GET", "/filtering/check?name=games.test&mac=nope", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A DNS query from the address gets the client's rules.
    assert_eq!(e.resolve("games.test.", "192.168.1.20").await, ["0.0.0.0"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn local_files_must_be_in_safe_places() {
    let e = Env::new(CONFIG).await;
    for (url, ok) in [
        ("/etc/passwd", false),
        ("file:///etc/shadow", false),
        ("lists/../../outside.txt", false),
        ("lists/second.txt", true),
        ("https://lists.example/block.txt", true),
    ] {
        let (status, v) = e
            .call(
                "POST",
                "/filtering/lists",
                Some(json!({"url": url, "name": url, "kind": "block", "enabled": false})),
            )
            .await;
        if ok {
            assert_eq!(status, StatusCode::CREATED, "{url}: {v}");
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{url}: {v}");
            assert!(
                v["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains(url.trim_start_matches("file://")),
                "{v}"
            );
        }
    }
    let (status, _) = e
        .call(
            "PATCH",
            "/filtering",
            Some(json!({"hosts_files": ["/etc/hosts"]})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = e
        .call(
            "PATCH",
            "/filtering",
            Some(json!({"hosts_files": ["/etc/shadow"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn check_names_every_list_behind_a_block() {
    let config = format!(
        "{CONFIG}
[[filtering.filter_list]]
id = 2
name = \"Shared\"
url = \"lists/shared.txt\"
[[filtering.filter_list]]
id = 3
url = \"lists/third.txt\"
[[filtering.group]]
name = \"kids\"
networks = [\"198.51.100.0/24\"]
lists = [2, 3]
"
    );
    let e = Env::with_files(
        &config,
        &[
            ("lists/local.txt", "||tracker.test^\n"),
            ("lists/shared.txt", "||tracker.test^\n"),
            (
                "lists/third.txt",
                "||tracker.test^\n0.0.0.0 x.tracker.test\n",
            ),
        ],
    )
    .await;
    // The kids use lists 2 and 3: the rule is reported from 2, also in 3, not 1.
    let (status, c) = e
        .call(
            "GET",
            "/filtering/check?name=x.tracker.test&client=198.51.100.7",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{c}");
    assert_eq!(c["reason"], "block_list", "{c}");
    assert_eq!(c["rules"][0]["text"], "||tracker.test^");
    assert_eq!(c["rules"][0]["list_id"], 2);
    assert_eq!(c["rules"][0]["source"], "Shared");
    let unnamed = |v: &serde_json::Value| v.as_str().unwrap().ends_with("lists/third.txt");
    assert_eq!(c["rules"][0]["also"].as_array().unwrap().len(), 1);
    assert_eq!(c["rules"][0]["also"][0]["list_id"], 3);
    assert!(unnamed(&c["rules"][0]["also"][0]["source"]), "{c}");
    // Every rule for the name, in every list, and whether each list applies to this client.
    let traced = c["traced"].as_array().unwrap();
    let shared = traced
        .iter()
        .find(|r| r["text"] == "||tracker.test^")
        .unwrap();
    let lists: Vec<(u64, bool)> = shared["lists"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| {
            (
                l["list_id"].as_u64().unwrap(),
                l["applies"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(lists, [(1, false), (2, true), (3, true)]);
    assert_eq!(shared["lists"][0]["source"], "Local");
    assert!(unnamed(&shared["lists"][2]["source"]));
    let hosts = traced
        .iter()
        .find(|r| r["text"] == "0.0.0.0 x.tracker.test")
        .unwrap();
    assert_eq!(hosts["lists"][0]["list_id"], 3);
    assert_eq!(hosts["allow"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_lists_are_refused_and_merged() {
    let config = format!(
        "{}
[[filtering.filter_list]]
id = 2
url = \"https://Lists.Example/block.txt\"
enabled = false
[[filtering.filter_list]]
id = 3
name = \"Same again\"
url = \"https://lists.example/block.txt\"
enabled = false
[[filtering.filter_list]]
id = 4
url = \"https://lists.example/block.txt\"
kind = \"allow\"
enabled = false
[[filtering.filter_list]]
id = 5
url = \"https://lists.example/block.txt\"
mode = \"trial\"
enabled = false
[[filtering.group]]
name = \"kids\"
networks = [\"198.51.100.0/24\"]
lists = [2, 3, 4, 5]
",
        CONFIG.replace(
            "rules = [\"||ads.test^\"]",
            "rules = [\"||ads.test^\"]\nlists = [1, 3]"
        )
    );
    let e = Env::new(&config).await;
    let (_, v) = e.call("GET", "/messages", None).await;
    let dup = v
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["code"] == "filter_list_duplicates")
        .unwrap_or_else(|| panic!("{v}"));
    assert!(
        dup["text"].as_str().unwrap().starts_with("1 filter lists"),
        "{dup}"
    );
    // The host's case doesn't make another list.
    let (status, body) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": " https://LISTS.example/block.txt", "enabled": false})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    // The same URL once per mode: a trial copy and an enforced copy are not duplicates.
    let new = |url: &str, mode: &str| json!({"url": url, "mode": mode, "enabled": false});
    let other = "https://other.example/x.txt";
    let (status, body) = e
        .call("POST", "/filtering/lists", Some(new(other, "enforce")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = e
        .call("POST", "/filtering/lists", Some(new(other, "trial")))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let trial_id = body["id"].as_u64().unwrap();
    let (status, body) = e
        .call("POST", "/filtering/lists", Some(new(other, "trial")))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let put = |mode: &str| json!({"url": other, "kind": "block", "mode": mode, "enabled": false});
    let (status, body) = e
        .call(
            "PUT",
            &format!("/filtering/lists/{trial_id}"),
            Some(put("enforce")),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    let (status, body) = e
        .call(
            "PUT",
            &format!("/filtering/lists/{trial_id}"),
            Some(put("trial")),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for id in [trial_id, trial_id - 1] {
        let (status, _) = e
            .call("DELETE", &format!("/filtering/lists/{id}"), None)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }

    let (status, merged) = e
        .call("POST", "/filtering/lists/merge-duplicates", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{merged}");
    assert_eq!(merged, json!([{"kept": 2, "removed": [3]}]));
    let (_, lists) = e.call("GET", "/filtering/lists", None).await;
    let ids: Vec<u64> = lists
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["id"].as_u64().unwrap())
        .collect();
    assert_eq!(
        ids,
        [1, 2, 4, 5],
        "the allowlist and the trial copy with the same URL are other lists"
    );
    assert_eq!(lists[1]["name"], "Same again");
    // The disabled trial copy did not merge into the enforced list or turn it on.
    assert_ne!(lists[1]["mode"], "trial");
    assert_eq!(lists[1]["enabled"], false);
    assert_eq!(lists[3]["mode"], "trial");
    let (_, global) = e.call("GET", "/filtering/global", None).await;
    assert_eq!(global["lists"], json!([1, 2]));
    let (_, groups) = e.call("GET", "/filtering/groups", None).await;
    assert_eq!(groups[0]["lists"], json!([2, 4, 5]));
    let (_, v) = e.call("GET", "/messages", None).await;
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|m| m["code"] != "filter_list_duplicates")
    );
    let (_, again) = e
        .call("POST", "/filtering/lists/merge-duplicates", None)
        .await;
    assert_eq!(again, json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn effective_settings_follow_inheritance() {
    let config = format!(
        "{}
[[filtering.filter_list]]
id = 2
url = \"lists/second.txt\"
[[filtering.group]]
name = \"kids\"
networks = [\"198.51.100.0/24\"]
lists = [2]
blocking_mode = {{ mode = \"nxdomain\" }}
[[filtering.client]]
name = \"Tablet\"
ids = [\"198.51.100.7\"]
group = \"kids\"
blocked_response_ttl = 99
[[filtering.client]]
name = \"Roamer\"
ids = [\"aa:bb:cc:dd:ee:01\"]
",
        CONFIG.replace(
            "rules = [\"||ads.test^\"]",
            "rules = [\"||ads.test^\"]\nblocked_response_ttl = 30"
        )
    );
    let e = Env::new(&config).await;
    let get = |q: &'static str| {
        let e = &e;
        async move {
            e.call("GET", &format!("/filtering/effective{q}"), None)
                .await
        }
    };
    let (status, g) = get("").await;
    assert_eq!(status, StatusCode::OK, "{g}");
    assert_eq!(
        (g["lists"].clone(), g["blocked_response_ttl"].clone()),
        (json!([1, 2]), json!(30))
    );
    assert_eq!(g["blocking_mode"]["mode"], "default");
    let (_, k) = get("?group=kids").await;
    assert_eq!(k["lists"], json!([2]));
    assert_eq!(k["blocking_mode"]["mode"], "nxdomain");
    assert_eq!(k["blocked_response_ttl"], 30, "from global");
    let (_, t) = get("?client=Tablet").await;
    assert_eq!(t["lists"], json!([2]), "from its group");
    assert_eq!(t["blocking_mode"]["mode"], "nxdomain");
    assert_eq!(t["blocked_response_ttl"], 99, "its own");
    // A client without a group: global, or the group of the network it comes from.
    let (_, r) = get("?client=Roamer").await;
    assert_eq!(r["lists"], json!([1, 2]));
    let (_, r) = get("?client=Roamer&group=kids").await;
    assert_eq!(
        (r["lists"].clone(), r["group"].clone()),
        (json!([2]), json!("kids"))
    );
    assert_eq!(get("?group=nope").await.0, StatusCode::NOT_FOUND);
}

const PAUSE_CONFIG_TAIL: &str = r#"
[[filtering.group]]
name = "Kids Room"
networks = ["198.51.100.0/24"]
safe_search = { enabled = true }

[[filtering.client]]
name = "Desk"
ids = ["192.0.2.10"]

[[filtering.client]]
name = "Tablet"
ids = ["198.51.100.7"]
group = "Kids Room"
"#;

async fn check_reason(e: &Env, client: &str) -> Value {
    let (status, body) = e
        .call(
            "GET",
            &format!("/filtering/check?name=ads.test&client={client}"),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn client_and_group_pauses() {
    let e = Env::new(&format!("{CONFIG}{PAUSE_CONFIG_TAIL}")).await;
    let pauses_file = e.data_dir.join("pauses.json");
    let in_30 = |v: &Value| {
        let until: jiff::Timestamp = v.as_str().unwrap().parse().unwrap();
        let mins = until.duration_since(jiff::Timestamp::now()).as_secs() / 60;
        (28..=30).contains(&mins)
    };

    let r = e
        .call_with(
            "POST",
            "/filtering/clients/desk/pause",
            Some(json!({"minutes": 30})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["name"], "Desk");
    assert!(r.body["paused_until"].as_str().unwrap().ends_with('Z'));
    assert!(in_30(&r.body["paused_until"]));
    assert!(r.headers.contains_key("etag"));

    let (_, list) = e.call("GET", "/filtering/clients", None).await;
    let list = list.as_array().unwrap();
    assert!(
        list.iter()
            .any(|c| c["name"] == "Desk" && c["paused_until"].is_string())
    );
    assert!(
        list.iter()
            .any(|c| c["name"] == "Tablet" && c.get("paused_until").is_none())
    );
    let (_, desk) = e.call("GET", "/filtering/clients/Desk", None).await;
    assert!(desk["paused_until"].is_string());

    assert_ne!(e.resolve("ads.test.", common::ADDR).await, ["0.0.0.0"]);
    let c = check_reason(&e, common::ADDR).await;
    assert_eq!(
        (
            c["reason"].as_str(),
            c["blocked"].as_bool(),
            c["paused_by"].as_str()
        ),
        (Some("paused"), Some(false), Some("client"))
    );
    assert!(c["paused_until"].is_string());
    let (_, eff) = e
        .call("GET", "/filtering/effective?client=Desk", None)
        .await;
    assert_eq!(
        (eff["paused"].as_bool(), eff["paused_by"].as_str()),
        (Some(true), Some("client"))
    );

    // Home Assistant sends the whole object back, paused_until included.
    let (status, put) = e
        .call("PUT", "/filtering/clients/Desk", Some(desk.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{put}");
    assert!(put["paused_until"].is_string());
    assert!(!e.file().contains("paused_until"));

    // Resume; resuming what isn't paused is fine too.
    let (status, body) = e
        .call(
            "POST",
            "/filtering/clients/Desk/pause",
            Some(json!({"minutes": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(body.get("paused_until").is_none());
    assert_eq!(check_reason(&e, common::ADDR).await["reason"], "block_list");
    let (status, _) = e
        .call(
            "POST",
            "/filtering/clients/Desk/pause",
            Some(json!({"minutes": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(!pauses_file.exists());

    // A group pause covers its client and the unconfigured devices on its network.
    let (status, g) = e
        .call(
            "POST",
            "/filtering/groups/Kids%20Room/pause",
            Some(json!({"minutes": 60})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{g}");
    assert!(g["paused_until"].is_string());
    for ip in ["198.51.100.7", "198.51.100.99"] {
        let c = check_reason(&e, ip).await;
        assert_eq!(
            (c["reason"].as_str(), c["paused_by"].as_str()),
            (Some("paused"), Some("group")),
            "{ip}"
        );
    }
    assert_eq!(
        check_reason(&e, "203.0.113.1").await["reason"],
        "block_list"
    );

    for path in [
        "/filtering/clients/Nobody/pause",
        "/filtering/groups/Nobody/pause",
    ] {
        let (status, body) = e.call("POST", path, Some(json!({"minutes": 5}))).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{path}"
        );
    }

    // A rename keeps the group's pause; deleting a client ends its pause.
    let (status, mut kids) = e.call("GET", "/filtering/groups/Kids%20Room", None).await;
    assert_eq!(status, StatusCode::OK);
    kids["name"] = json!("Kids");
    let (status, body) = e
        .call("PUT", "/filtering/groups/Kids%20Room", Some(kids))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, g) = e.call("GET", "/filtering/groups/Kids", None).await;
    assert!(g["paused_until"].is_string());
    let saved = std::fs::read_to_string(&pauses_file).unwrap();
    assert!(
        saved.contains("\"Kids\"") && !saved.contains("Kids Room"),
        "{saved}"
    );
    e.call(
        "POST",
        "/filtering/clients/Desk/pause",
        Some(json!({"minutes": 30})),
    )
    .await;
    assert!(
        std::fs::read_to_string(&pauses_file)
            .unwrap()
            .contains("Desk")
    );
    let (status, _) = e.call("DELETE", "/filtering/clients/Desk", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        !std::fs::read_to_string(&pauses_file)
            .unwrap()
            .contains("Desk")
    );
    let (status, body) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Desk", "ids": ["192.0.2.10"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert!(body.get("paused_until").is_none());
    assert_eq!(check_reason(&e, common::ADDR).await["reason"], "block_list");

    let (_, doc) = e.call("GET", "/openapi.json", None).await;
    for path in [
        "/filtering/clients/{name}/pause",
        "/filtering/groups/{name}/pause",
    ] {
        assert!(doc["paths"].get(path).is_some(), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn etags_if_match_and_merge_patch() {
    let e = Env::new(&format!("{CONFIG}{PAUSE_CONFIG_TAIL}")).await;
    let etag = |r: &common::Reply| r.headers.get("etag").unwrap().to_str().unwrap().to_string();
    let get = |path: &'static str| e.call_with("GET", path, None, &[]);

    let r = get("/filtering/clients/Desk").await;
    let e1 = etag(&r);
    let mut desk = r.body.clone();
    desk["comment"] = json!("one");
    let r = e
        .call_with(
            "PUT",
            "/filtering/clients/Desk",
            Some(desk.clone()),
            &[("if-match", &e1)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let e2 = etag(&r);
    assert_ne!(e1, e2);
    desk["comment"] = json!("two");
    let r = e
        .call_with(
            "PUT",
            "/filtering/clients/Desk",
            Some(desk.clone()),
            &[("if-match", &e1)],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(r.body["error"]["code"], "precondition_failed");
    assert_eq!(get("/filtering/clients/Desk").await.body["comment"], "one");
    // `*`, a weak tag and a list all match the current tag.
    for form in ["*", "weak", "list"] {
        let current = etag(&get("/filtering/clients/Desk").await);
        let header = match form {
            "*" => "*".to_string(),
            "weak" => format!("W/{current}"),
            _ => format!("\"nope\", {current}"),
        };
        desk["comment"] = json!(form);
        let r = e
            .call_with(
                "PUT",
                "/filtering/clients/Desk",
                Some(desk.clone()),
                &[("if-match", &header)],
            )
            .await;
        assert_eq!(r.status, StatusCode::OK, "{header}: {}", r.body);
    }
    desk["comment"] = json!("three");
    let r = e
        .call_with("PUT", "/filtering/clients/Desk", Some(desk.clone()), &[])
        .await;
    assert_eq!(r.status, StatusCode::OK);

    // Pausing doesn't change the tag.
    let before = etag(&get("/filtering/clients/Desk").await);
    e.call(
        "POST",
        "/filtering/clients/Desk/pause",
        Some(json!({"minutes": 5})),
    )
    .await;
    assert_eq!(etag(&get("/filtering/clients/Desk").await), before);
    e.call(
        "POST",
        "/filtering/clients/Desk/pause",
        Some(json!({"minutes": 0})),
    )
    .await;
    assert_eq!(etag(&get("/filtering/clients/Desk").await), before);

    // Merge patch.
    let r = e
        .call_with(
            "PATCH",
            "/filtering/clients/Desk",
            Some(json!({"filtering": false})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        (
            r.body["filtering"].clone(),
            r.body["ids"].clone(),
            r.body["comment"].clone()
        ),
        (json!(false), json!(["192.0.2.10"]), json!("three"))
    );
    let patch = |body: Value, headers: &'static [(&'static str, &'static str)]| {
        e.call_with("PATCH", "/filtering/clients/Desk", Some(body), headers)
    };
    let r = patch(json!({"safe_search": {"enabled": true}}), &[]).await;
    assert_eq!(r.body["safe_search"]["enabled"], true);
    let r = patch(json!({"safe_search": null}), &[]).await;
    assert!(r.body.get("safe_search").is_none(), "{}", r.body);
    let r = patch(json!({"paused_until": "2030-01-01T00:00:00Z"}), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.get("paused_until").is_none());
    assert_eq!(
        patch(json!({"bogus": 1}), &[]).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(patch(json!([1]), &[]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        patch(json!({"rules": ["||x.test^$nope"]}), &[])
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let r = patch(json!({"filtering": true}), &[("if-match", "\"stale\"")]).await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    let r = e
        .call_with(
            "PATCH",
            "/filtering/clients/Nobody",
            Some(json!({"filtering": true})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let current = etag(&get("/filtering/clients/Desk").await);
    let r = e
        .call_with(
            "PATCH",
            "/filtering/clients/Desk",
            Some(json!({"filtering": true})),
            &[("if-match", &current)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_ne!(etag(&r), current);

    // A group rename through PATCH is followed by its clients.
    let r = e
        .call_with(
            "PATCH",
            "/filtering/groups/Kids%20Room",
            Some(json!({"name": "Kids2"})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        get("/filtering/clients/Tablet").await.body["group"],
        "Kids2"
    );

    // The global settings.
    let r = get("/filtering/global").await;
    let old = etag(&r);
    let rules = r.body["rules"].clone();
    let r = e
        .call_with(
            "PATCH",
            "/filtering/global",
            Some(json!({"blocked_services": {"ids": ["tiktok"]}})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.body["rules"], rules);
    assert_eq!(r.body["blocked_services"]["ids"], json!(["tiktok"]));
    let r = e
        .call_with(
            "PUT",
            "/filtering/global",
            Some(json!({"rules": []})),
            &[("if-match", &old)],
        )
        .await;
    assert_eq!(r.status, StatusCode::PRECONDITION_FAILED);
    assert_eq!(get("/filtering/global").await.body["rules"], rules);
    assert!(e.resolve("www.tiktok.com.", "203.0.113.50").await == ["0.0.0.0"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn suspects_list_their_devices_named_and_anonymized() {
    let e = Env::with_files(CONFIG, &[("lists/local.txt", "||blocked.test^\n")]).await;
    let (status, body) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Tablet", "ids": ["198.51.100.7"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    let retry = |name: &'static str, from: &'static str| {
        let e = &e;
        async move {
            for _ in 0..10 {
                assert_eq!(e.resolve(name, from).await, ["0.0.0.0"]);
            }
        }
    };
    retry("x.blocked.test.", "203.0.113.9").await;
    retry("x.blocked.test.", "198.51.100.7").await;
    let (status, s) = e.call("GET", "/filtering/suspects", None).await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(
        (s[0]["devices"].clone(), s[0]["devices_capped"].clone()),
        (json!(2), json!(false))
    );
    // In address order; the configured client is named, the stranger is not.
    assert_eq!(
        s[0]["device_list"],
        json!([{"address": "198.51.100.7", "name": "Tablet"}, {"address": "203.0.113.9"}]),
        "{s}"
    );

    // With anonymized addresses the devices are their networks, as the query log stores them,
    // and none is named. Addresses recorded before are not shown any more, cleared or not.
    let (status, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"query_log": {"anonymize_client_ip": true}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let (_, s) = e.call("GET", "/filtering/suspects", None).await;
    assert_eq!(s[0]["device_list"], json!([]), "{s}");
    assert_eq!(
        (s[0]["devices"].clone(), s[0]["devices_capped"].clone()),
        (json!(0), json!(false))
    );
    let (status, _) = e.call("DELETE", "/filtering/suspects", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // Another name: the blocks of the first are remembered for ten minutes.
    retry("y.blocked.test.", "203.0.113.9").await;
    retry("y.blocked.test.", "198.51.100.7").await;
    let (_, s) = e.call("GET", "/filtering/suspects", None).await;
    assert_eq!(
        s[0]["device_list"],
        json!([{"address": "198.51.100.0"}, {"address": "203.0.113.0"}]),
        "{s}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn trial_lists_and_overblocking() {
    let config = format!(
        "{CONFIG}
[[filtering.filter_list]]
id = 2
name = \"Trial\"
url = \"lists/trial.txt\"
mode = \"trial\"
"
    );
    let e = Env::with_files(
        &config,
        &[
            ("lists/local.txt", "||blocked.test^\n"),
            ("lists/trial.txt", "||trial.test^\n"),
        ],
    )
    .await;
    let addr = common::ADDR;

    let (status, lists) = e.call("GET", "/filtering/lists", None).await;
    assert_eq!(status, StatusCode::OK, "{lists}");
    assert!(lists[0].get("mode").is_none(), "{lists}");
    assert_eq!(lists[1]["mode"], "trial", "{lists}");

    // A trial list never blocks; it counts.
    assert_ne!(e.resolve("trial.test.", addr).await, ["0.0.0.0"]);
    let (status, t) = e.call("GET", "/filtering/lists/trial", None).await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t.as_array().unwrap().len(), 1, "{t}");
    assert_eq!(
        (t[0]["list_id"].clone(), t[0]["queries"].clone()),
        (json!(2), json!(1))
    );
    assert_eq!(t[0]["devices"], 1);
    assert_eq!(t[0]["devices_capped"], false);
    assert_eq!(
        t[0]["top_names"][0],
        json!({"name": "trial.test", "count": 1})
    );
    assert!(
        t[0]["last_at"].is_string() && t[0]["since"].is_string(),
        "{t}"
    );

    // The check page says which trial lists would block.
    let (status, c) = e
        .call("GET", "/filtering/check?name=trial.test", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{c}");
    assert_eq!(c["reason"], "not_filtered", "{c}");
    assert_eq!(c["trial_lists"][0]["list_id"], 2, "{c}");
    let traced = c["traced"].as_array().unwrap();
    assert_eq!(traced[0]["lists"][0]["trial"], true, "{c}");
    assert_eq!(traced[0]["lists"][0]["applies"], true, "{c}");
    let (_, eff) = e.call("GET", "/filtering/effective", None).await;
    assert_eq!(
        (eff["lists"].clone(), eff["trial_lists"].clone()),
        (json!([1]), json!([2]))
    );

    // Over-blocking: a device retries a blocked name, then it is allowed.
    for _ in 0..10 {
        assert_eq!(e.resolve("x.blocked.test.", addr).await, ["0.0.0.0"]);
    }
    let (status, s) = e.call("GET", "/filtering/suspects", None).await;
    assert_eq!(status, StatusCode::OK, "{s}");
    assert_eq!(s.as_array().unwrap().len(), 1, "{s}");
    assert_eq!(s[0]["name"], "x.blocked.test");
    assert_eq!(
        (s[0]["retry_bursts"].clone(), s[0]["lists"].clone()),
        (json!(1), json!([1]))
    );
    assert_eq!(s[0]["devices"], 1);
    let (status, _) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "x.blocked.test", "action": "unblock"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_ne!(e.resolve("x.blocked.test.", addr).await, ["0.0.0.0"]);
    let (_, s) = e.call("GET", "/filtering/suspects?limit=1", None).await;
    assert_eq!(s[0]["allowed_after_block"], 1, "{s}");
    let (status, _) = e.call("DELETE", "/filtering/suspects", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, s) = e.call("GET", "/filtering/suspects", None).await;
    assert_eq!(s, json!([]));

    // Enforcing the list blocks and stops the counting; a trial list starts at zero again.
    let url = lists[1]["url"].as_str().unwrap().to_string();
    let put = |mode: &str| json!({"name": "Trial", "url": url, "kind": "block", "enabled": true, "mode": mode});
    let (status, l) = e
        .call("PUT", "/filtering/lists/2", Some(put("enforce")))
        .await;
    assert_eq!(status, StatusCode::OK, "{l}");
    assert!(l.get("mode").is_none(), "{l}");
    assert_eq!(e.resolve("trial.test.", addr).await, ["0.0.0.0"]);
    let (_, t) = e.call("GET", "/filtering/lists/trial", None).await;
    assert_eq!(t, json!([]));
    let (_, l) = e
        .call("PUT", "/filtering/lists/2", Some(put("trial")))
        .await;
    assert_eq!(l["mode"], "trial", "{l}");
    let (_, t) = e.call("GET", "/filtering/lists/trial", None).await;
    assert_eq!(
        (t.as_array().unwrap().len(), t[0]["queries"].clone()),
        (1, json!(0))
    );
    assert!(e.file().contains("mode = \"trial\""), "{}", e.file());

    // Allowlists can't be trial lists.
    let (status, body) = e
        .call(
            "PUT",
            "/filtering/lists/1",
            Some(json!({"url": lists[0]["url"], "kind": "allow", "mode": "trial"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let (status, _) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"url": "lists/new.txt", "kind": "allow", "mode": "trial"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn list_health() {
    let config = format!(
        "{CONFIG}
[[filtering.filter_list]]
id = 2
name = \"Two\"
url = \"lists/two.txt\"

[[filtering.filter_list]]
id = 3
name = \"Three\"
url = \"lists/three.txt\"
"
    );
    let e = Env::with_files(
        &config,
        &[
            ("lists/local.txt", "||only1.test^\n"),
            ("lists/two.txt", "||shared.test^\n||only2.test^\n"),
            ("lists/three.txt", "||shared.test^\n"),
        ],
    )
    .await;
    let addr = common::ADDR;
    for name in ["shared.test.", "shared.test.", "only2.test."] {
        assert_eq!(e.resolve(name, addr).await, ["0.0.0.0"], "{name}");
    }
    e.pipeline.stats().unwrap().flush();

    let (status, h) = e.call("GET", "/filtering/lists/health?days=1", None).await;
    assert_eq!(status, StatusCode::OK, "{h}");
    assert_eq!(
        (h["days"].clone(), h["stale_after_days"].clone()),
        (json!(1), json!(30))
    );
    let l = |id: usize| h["lists"][id - 1].clone();
    assert_eq!(
        (l(1)["list_id"].clone(), l(3)["list_id"].clone()),
        (json!(1), json!(3))
    );
    assert_eq!(
        (l(2)["hits"].clone(), l(2)["sole_hits"].clone()),
        (json!(3), json!(1)),
        "{h}"
    );
    assert_eq!(
        (l(3)["hits"].clone(), l(3)["sole_hits"].clone()),
        (json!(2), json!(0)),
        "{h}"
    );
    assert_eq!(l(1)["hits"], 0);
    assert_eq!(
        l(3)["covered_by"],
        json!({"list_id": 2, "percent": 100}),
        "{h}"
    );
    assert_eq!(l(2)["unique_rules"], 1);
    assert_eq!(l(2)["rules"], 2);
    assert_eq!(l(2)["overlaps"], json!([{"list_id": 3, "rules": 1}]));
    assert!(l(2).get("covered_by").is_none(), "{h}");
    assert!(h["counted_since"].is_string(), "{h}");
    assert!(
        h["lists"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["idle"] == false),
        "just loaded: {h}"
    );
    for days in ["0", "91"] {
        let (status, _) = e
            .call("GET", &format!("/filtering/lists/health?days={days}"), None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "days={days}");
    }

    // Top rules: list 3 is credited although list 2 was the one reported.
    let (status, t) = e
        .call("GET", "/filtering/lists/3/top-rules?days=1", None)
        .await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["query_log"], true);
    assert_eq!(
        t["rules"],
        json!([{"rule": "||shared.test^", "count": 2}]),
        "{t}"
    );
    let (_, t) = e
        .call("GET", "/filtering/lists/2/top-rules?days=1&limit=1", None)
        .await;
    assert_eq!(
        t["rules"],
        json!([{"rule": "||shared.test^", "count": 2}]),
        "{t}"
    );
    let (status, _) = e.call("GET", "/filtering/lists/99/top-rules", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A list whose content has not changed for 40 days raises a message.
    let url = "http://127.0.0.1:9/stale.txt";
    let (status, added) = e
        .call(
            "POST",
            "/filtering/lists",
            Some(json!({"name": "Old", "url": url})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    let id = added["id"].as_u64().unwrap();
    let now = jiff::Timestamp::now().as_second();
    std::fs::write(
        e.data_dir.join(format!("filters/{id}.txt")),
        "||old.test^\n",
    )
    .unwrap();
    std::fs::write(
        e.data_dir.join(format!("filters/{id}.json")),
        json!({"source": url, "checked": now, "updated": now - 40 * 86_400}).to_string(),
    )
    .unwrap();
    let stale = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|m| m["code"] == "filter_list_stale")
            .cloned()
    };
    let (_, v) = e.call("GET", "/messages", None).await;
    let m = stale(&v).unwrap_or_else(|| panic!("{v}"));
    assert_eq!(m["level"], "info");
    assert!(
        m["text"]
            .as_str()
            .unwrap()
            .starts_with("Filter list Old has not changed since "),
        "{m}"
    );
    assert_eq!(m["link"], "/filtering/lists?stale=1");
    let (_, h) = e.call("GET", "/filtering/lists/health", None).await;
    let old = h["lists"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["list_id"] == id)
        .unwrap();
    assert!(old["stale_since"].is_string(), "{old}");

    let (status, _) = e
        .call(
            "PUT",
            &format!("/filtering/lists/{id}"),
            Some(json!({"name": "Old", "url": url, "stale_after_days": 0})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = e.call("GET", "/messages", None).await;
    assert!(stale(&v).is_none(), "{v}");
    let (status, _) = e
        .call(
            "PATCH",
            "/filtering",
            Some(json!({"stale_after_days": 4000})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, o) = e
        .call("PATCH", "/filtering", Some(json!({"stale_after_days": 10})))
        .await;
    assert_eq!(
        (status, o["stale_after_days"].clone()),
        (StatusCode::OK, json!(10))
    );
    assert!(e.file().contains("stale_after_days = 10"), "{}", e.file());
}

#[tokio::test(flavor = "multi_thread")]
async fn list_health_needs_filtering_view() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e
        .call(
            "PATCH",
            "/admin/roles/Everyone",
            Some(json!({"permissions": {"dashboard": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let (s, r) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "Watchers", "permissions": {"dashboard": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = e
        .call(
            "POST",
            "/admin/users",
            Some(
                json!({"username": "wanda", "password": "wanda password", "groups": ["Watchers"]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let login = e
        .client
        .send(
            common::ADDR,
            "POST",
            "/session",
            None,
            Some(json!({"username": "wanda", "password": "wanda password", "cookie": false})),
        )
        .await;
    let token = login.body["token"].as_str().unwrap().to_string();
    for path in ["/filtering/lists/health", "/filtering/lists/1/top-rules"] {
        let r = e
            .client
            .send(common::ADDR, "GET", path, Some(&token), None)
            .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{path}");
    }
}

const PREVIEW_CONFIG: &str = r#"
listen = ["127.0.0.1:5300"]
data_dir = "data"
locally_served_zones = false

[recursion]
mode = "allow"
client_timeout_ms = 300

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []

[[filtering.filter_list]]
id = 1
url = "lists/local.txt"

[[filtering.filter_list]]
id = 2
url = "lists/second.txt"
enabled = false

[[filtering.group]]
name = "kids"
networks = ["192.0.2.128/25"]
"#;

fn logged(
    at_ms: i64,
    client: &str,
    qname: &str,
    kind: netronym_stats::Kind,
) -> netronym_stats::Entry {
    netronym_stats::Entry {
        time_ms: at_ms,
        client: client.parse().unwrap(),
        client_name: None,
        persistent: false,
        dns_client_id: None,
        group: None,
        client_id: None,
        group_id: None,
        protocol: "udp".into(),
        qname: qname.into(),
        qtype: "A".into(),
        rcode: "NOERROR".into(),
        kind,
        reason: None,
        rule: None,
        list: None,
        also_lists: Vec::new(),
        upstream: None,
        dnssec: None,
        service: None,
        answer: None,
        elapsed_us: 1000,
        log: true,
        count: true,
    }
}

async fn preview(e: &Env, change: Value) -> (StatusCode, Value) {
    e.call(
        "POST",
        "/filtering/preview",
        Some(json!({"change": change})),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_preview() {
    use netronym_stats::Kind;
    let e = Env::with_files(PREVIEW_CONFIG, &[("lists/extra.txt", "||new.test^\n")]).await;
    let stats = e.pipeline.stats().unwrap().clone();
    let now = netronym_stats::now_ms();
    let hour = now - 3_600_000;
    for _ in 0..3 {
        stats.record(logged(hour, "192.0.2.10", "new.test", Kind::Recursive));
    }
    stats.record(logged(hour, "192.0.2.200", "new.test", Kind::Recursive));
    for _ in 0..2 {
        stats.record(logged(hour, "192.0.2.10", "local-list.test", Kind::Blocked));
    }
    stats.record(logged(hour, "192.0.2.10", "second.test", Kind::Recursive));
    stats.record(logged(
        now - 30 * 3_600_000,
        "192.0.2.10",
        "old.test",
        Kind::Recursive,
    ));
    stats.record(logged(hour, "192.0.2.10", "new.test", Kind::Authoritative));
    stats.flush();
    let file_before = e.file();
    let rules_before = e.call("GET", "/filtering/rules", None).await.1;

    // A new custom rule.
    let (status, r) = preview(
        &e,
        json!({"op": "put_rules", "body": {"rules": ["||new.test^"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        r["queries"], 7,
        "recursive, cached, blocked and rewritten rows in the window"
    );
    assert_eq!(r["newly_blocked"]["queries"], 4, "{r}");
    assert_eq!(r["unchanged"], 3);
    assert_eq!(r["no_change"], false);
    let top = &r["newly_blocked"]["top_names"][0];
    assert_eq!(
        (
            top["name"].clone(),
            top["queries"].clone(),
            top["clients"].clone()
        ),
        (json!("new.test"), json!(4), json!(2))
    );
    assert!(
        top["after"].as_str().unwrap().contains("||new.test^"),
        "{top}"
    );
    assert_eq!(r["newly_blocked"]["samples"][0]["qname"], "new.test");

    // A longer window reads the older row too.
    let (_, r) = e
        .call(
            "POST",
            "/filtering/preview",
            Some(json!({"change": {"op": "put_rules", "body": {"rules": ["||new.test^"]}}, "hours": 48})),
        )
        .await;
    assert_eq!(r["queries"], 8);

    // Deleting the list allows what it blocked.
    let (status, r) = preview(&e, json!({"op": "delete_list", "id": 1})).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["newly_allowed"]["queries"], 2, "{r}");
    assert!(
        r["newly_allowed"]["top_names"][0]["before"]
            .as_str()
            .unwrap()
            .contains("local.txt"),
        "{r}"
    );

    // Enabling a list reads its file without storing anything.
    let (status, r) = preview(
        &e,
        json!({"op": "put_list", "id": 2, "body": {"url": "lists/second.txt", "enabled": true}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["newly_blocked"]["queries"], 1, "{r}");
    assert_eq!(r["newly_blocked"]["top_names"][0]["name"], "second.test");
    assert!(!e.data_dir.join("filters/2.txt").exists());

    // A new list.
    let (status, r) = preview(
        &e,
        json!({"op": "add_list", "body": {"url": "lists/extra.txt"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["newly_blocked"]["queries"], 4, "{r}");
    let (_, lists) = e.call("GET", "/filtering/lists", None).await;
    assert_eq!(lists.as_array().unwrap().len(), 2);
    assert!(!e.data_dir.join("filters/3.txt").exists());

    // A rewrite changes the answer.
    let (_, r) = preview(
        &e,
        json!({"op": "add_rewrite", "body": {"domain": "new.test", "answer": "10.0.0.5"}}),
    )
    .await;
    assert_eq!(r["changed_answer"]["queries"], 4, "{r}");
    assert!(
        r["changed_answer"]["top_names"][0]["after"]
            .as_str()
            .unwrap()
            .contains("10.0.0.5"),
        "{r}"
    );

    // A group's own rule reaches only its members.
    let (_, r) = preview(
        &e,
        json!({"op": "patch_group", "name": "kids", "patch": {"rules": ["||new.test^"]}}),
    )
    .await;
    assert_eq!(r["newly_blocked"]["queries"], 1, "{r}");
    assert_eq!(
        r["newly_blocked"]["top_clients"][0]["client"],
        "192.0.2.200"
    );
    assert!(
        r["newly_blocked"]["top_names"][0]["after"]
            .as_str()
            .unwrap()
            .contains("rules of group kids"),
        "{r}"
    );

    // A change that changes nothing is not replayed.
    let (_, r) = preview(&e, json!({"op": "put_rules", "body": {"rules": []}})).await;
    assert_eq!(
        (r["no_change"].clone(), r["queries"].clone()),
        (json!(true), json!(0))
    );

    // The edit endpoints' own errors.
    let (status, _) = preview(
        &e,
        json!({"op": "put_rules", "body": {"rules": ["||bad^$unknownmod"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = preview(&e, json!({"op": "delete_group", "name": "nope"})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = preview(&e, json!({"op": "delete_everything"})).await;
    assert!(
        status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
        "{status}"
    );

    // Nothing was saved.
    assert_eq!(e.file(), file_before);
    assert_eq!(
        e.call("GET", "/filtering/rules", None).await.1,
        rules_before
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_preview_waits_for_a_cancelled_one_to_let_go() {
    let e = Env::new(PREVIEW_CONFIG).await;
    let change = json!({"op": "put_rules", "body": {"rules": ["||new.test^"]}});

    // A preview that is still wanted keeps the slot: busy at once.
    let held = e.filters.try_preview().unwrap();
    let started = std::time::Instant::now();
    let (status, r) = preview(&e, change.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{r}");
    assert_eq!(r["error"]["code"], "preview_busy");
    assert!(started.elapsed() < std::time::Duration::from_secs(1));

    // One whose request is gone is stopping: the next waits for it.
    held.cancel_flag()
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let release = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(400));
        drop(held);
    });
    let started = std::time::Instant::now();
    let (status, r) = preview(&e, change).await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(started.elapsed() >= std::time::Duration::from_millis(300));
    release.join().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_preview_refuses_an_unsupported_list_url_like_save() {
    let e = Env::new(PREVIEW_CONFIG).await;
    let body = json!({"url": "ftp://lists.example/x.txt"});
    let (status, r) = preview(&e, json!({"op": "add_list", "body": body})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unsupported URL"),
        "{r}"
    );
    let (status, _) = e.call("POST", "/filtering/lists", Some(body)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_preview_reads_the_query_log_so_it_needs_that_permission() {
    let e = Env::new(PREVIEW_CONFIG).await;
    let (s, r) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "Editors", "permissions": {"filtering": ["view", "modify"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "edith", "password": "edith password", "groups": ["Editors"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let login = e
        .client
        .send(
            common::ADDR,
            "POST",
            "/session",
            None,
            Some(json!({"username": "edith", "password": "edith password", "cookie": false})),
        )
        .await;
    let token = login.body["token"].as_str().unwrap().to_string();
    let r = e
        .client
        .send(
            common::ADDR,
            "POST",
            "/filtering/preview",
            Some(&token),
            Some(json!({"change": {"op": "put_rules", "body": {"rules": ["||x.test^"]}}})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{:?}", r.body);
    let (s, _) = e
        .call(
            "POST",
            "/filtering/preview",
            Some(json!({"change": {"op": "put_rules", "body": {"rules": ["||x.test^"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_and_groups_have_stable_ids() {
    let e = Env::new(CONFIG).await;
    let is_id = |v: &Value| netronym_filter::is_object_id(v.as_str().unwrap_or_default());

    // Clients: the server makes the id; a body's id is ignored everywhere.
    let r = e
        .call_with(
            "POST",
            "/filtering/clients",
            Some(json!({"id": "not-mine", "name": "Tab", "ids": ["192.0.2.50"]})),
            &[],
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(r.headers.contains_key("etag"));
    let id = r.body["id"].clone();
    assert!(is_id(&id), "{id}");
    assert!(e.file().contains(&format!("id = {id}")));
    let (status, got) = e
        .call(
            "GET",
            &format!("/filtering/clients/{}", id.as_str().unwrap()),
            None,
        )
        .await;
    assert_eq!((status, &got["name"]), (StatusCode::OK, &json!("Tab")));

    let other = "11111111-2222-4333-8444-555555555555";
    let (status, put) = e
        .call(
            "PUT",
            "/filtering/clients/Tab",
            Some(json!({"id": other, "name": "Tab", "ids": ["192.0.2.50"], "comment": "x"})),
        )
        .await;
    assert_eq!((status, &put["id"]), (StatusCode::OK, &id), "{put}");
    let (status, patch) = e
        .call(
            "PATCH",
            "/filtering/clients/Tab",
            Some(json!({"id": other, "comment": "y"})),
        )
        .await;
    assert_eq!((status, &patch["id"]), (StatusCode::OK, &id), "{patch}");
    let (_, patch) = e
        .call("PATCH", "/filtering/clients/Tab", Some(json!({"id": null})))
        .await;
    assert_eq!(patch["id"], id);

    // A rename keeps the id; the id works as a path, the old name does not.
    let path = format!("/filtering/clients/{}", id.as_str().unwrap());
    let (status, put) = e
        .call(
            "PUT",
            &path,
            Some(json!({"name": "Tablet", "ids": ["192.0.2.50"]})),
        )
        .await;
    assert_eq!((status, &put["id"]), (StatusCode::OK, &id), "{put}");
    assert_eq!(e.call("GET", &path, None).await.1["name"], "Tablet");
    let (status, by_name) = e.call("GET", "/filtering/clients/tablet", None).await;
    assert_eq!((status, &by_name["id"]), (StatusCode::OK, &id));
    assert_eq!(
        e.call("GET", "/filtering/clients/Tab", None).await.0,
        StatusCode::NOT_FOUND
    );
    let (status, paused) = e
        .call(
            "POST",
            &format!("{path}/pause"),
            Some(json!({"minutes": 5})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert!(paused["paused_until"].is_string());
    assert_eq!(paused["id"], id);

    // Groups, and clients follow a renamed group.
    let (status, group) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(json!({"name": "Kids", "networks": ["192.0.2.0/24"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{group}");
    let gid = group["id"].clone();
    assert!(is_id(&gid));
    let gpath = format!("/filtering/groups/{}", gid.as_str().unwrap());
    e.call("PATCH", &path, Some(json!({"group": "Kids"}))).await;
    let (status, put) = e
        .call(
            "PUT",
            &gpath,
            Some(json!({"id": other, "name": "Children", "networks": ["192.0.2.0/24"]})),
        )
        .await;
    assert_eq!((status, &put["id"]), (StatusCode::OK, &gid), "{put}");
    assert_eq!(e.call("GET", &path, None).await.1["group"], "Children");
    let (status, paused) = e
        .call(
            "POST",
            &format!("{gpath}/pause"),
            Some(json!({"minutes": 5})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{paused}");
    assert!(paused["paused_until"].is_string());

    // A name that looks like an id would make paths ambiguous.
    for (path, body) in [
        (
            "/filtering/clients",
            json!({"name": other, "ids": ["192.0.2.9"]}),
        ),
        ("/filtering/groups", json!({"name": other})),
    ] {
        let (status, body) = e.call("POST", path, Some(body)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    }

    assert_eq!(
        e.call("DELETE", &path, None).await.0,
        StatusCode::NO_CONTENT
    );
    let (status, body) = e.call("DELETE", &gpath, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(e.call("GET", &gpath, None).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_seen_address_can_be_put_in_a_group() {
    let e = Env::new(CONFIG).await;
    let assign = |ip: &str, body: Value| {
        let path = format!("/filtering/runtime-clients/{ip}/assign");
        let e = &e;
        async move { e.call_with("POST", &path, Some(body), &[]).await }
    };
    let (s, guests) = e
        .call("POST", "/filtering/groups", Some(json!({"name": "Guests"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{guests}");
    let (_, other) = e
        .call("POST", "/filtering/groups", Some(json!({"name": "Other"})))
        .await;
    for ip in ["192.0.2.77", "192.0.2.78", "192.0.2.79"] {
        e.query("nas.lan.", netronym_proto::Rtype::A, ip).await;
    }
    e.pipeline.stats().unwrap().flush();

    let r = assign("192.0.2.77", json!({"group": "Guests"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert!(r.headers.contains_key("etag"));
    assert_eq!(r.body["group"], "Guests");
    assert_eq!(r.body["ids"], json!(["192.0.2.77"]));
    assert!(netronym_filter::is_object_id(
        r.body["id"].as_str().unwrap()
    ));
    let client_id = r.body["id"].clone();

    // Again, by the other group's id: the client that holds the address is updated.
    let r = assign("192.0.2.77", json!({"group": other["id"]})).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        (&r.body["id"], &r.body["group"]),
        (&client_id, &json!("Other"))
    );
    let (_, seen) = e.call("GET", "/filtering/runtime-clients", None).await;
    let row = seen
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["ip"] == "192.0.2.77")
        .unwrap();
    assert_eq!(
        (&row["client_id"], &row["group_id"]),
        (&client_id, &other["id"])
    );

    // A client that matches only through a network is left alone: the device gets its own.
    let (s, lan) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "LAN", "ids": ["192.0.2.0/24"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{lan}");
    let r = assign("192.0.2.78", json!({"group": "Guests", "name": "LAN"})).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    assert_eq!(r.body["name"], "LAN (2)", "a taken name gets a suffix");
    let (_, lan_now) = e.call("GET", "/filtering/clients/LAN", None).await;
    assert_eq!(lan_now, lan);

    for (ip, body, status) in [
        (
            "192.0.2.79",
            json!({"group": "Nobody"}),
            StatusCode::NOT_FOUND,
        ),
        (
            "192.0.2.200",
            json!({"group": "Guests"}),
            StatusCode::NOT_FOUND,
        ),
        (
            "not-an-ip",
            json!({"group": "Guests"}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let r = assign(ip, body).await;
        assert_eq!(r.status, status, "{ip}: {}", r.body);
    }

    // The change was made as the caller, through the client routes; nothing else is recorded.
    let (_, log) = e.call("GET", "/audit?limit=50", None).await;
    let actions: Vec<&str> = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["action"].as_str().unwrap())
        .collect();
    assert!(actions.contains(&"filtering.clients.create"), "{actions:?}");
    assert!(!actions.iter().any(|a| a.contains("assign")), "{actions:?}");
    let create = log["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["action"] == "filtering.clients.create")
        .unwrap();
    assert_eq!(create["actor"]["name"], "admin", "{create}");
}
