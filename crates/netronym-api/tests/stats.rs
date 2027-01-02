//! The dashboard statistics and the query log through the API.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::Env;
use netronym_proto::Rtype;

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
rules = ["||ads.test^"]
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]

[query_log]
ignored = ["ignored.test"]
"#;

#[tokio::test(flavor = "multi_thread")]
async fn query_log_and_stats() {
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    e.query("ads.test.", Rtype::AAAA, "192.0.2.50").await;
    e.query("ignored.test.", Rtype::A, "192.0.2.50").await;
    e.pipeline.stats().unwrap().flush();

    let (status, v) = e.call("GET", "/querylog?kind=blocked", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["qtype"], "AAAA");
    assert_eq!(entries[0]["rule"], "||ads.test^");
    assert_eq!(entries[0]["kind"], "blocked");
    let (_, v) = e
        .call("GET", "/querylog?client=192.0.2.51&limit=10", None)
        .await;
    assert_eq!(v["entries"][0]["kind"], "rewritten");
    assert_eq!(v["entries"][0]["answer"], "A 192.168.1.10");
    let (_, v) = e.call("GET", "/querylog?limit=1", None).await;
    assert_eq!(v["entries"].as_array().unwrap().len(), 1);
    assert!(v["next"].is_i64());
    let (status, _) = e.call("GET", "/querylog?kind=bogus", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (status, v) = e.call("GET", "/stats?span=hour", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["totals"]["total"], 3, "{v}");
    assert_eq!(v["totals"]["blocked"], 2);
    assert_eq!(v["top_blocked"][0]["name"], "ads.test");
    assert_eq!(v["series"].as_array().unwrap().len(), 60);
    let (_, v) = e.call("GET", "/stats", None).await;
    assert_eq!(v["series"].as_array().unwrap().len(), 24);

    // Settings changes apply at once.
    let (status, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(serde_json::json!({"query_log": {"enabled": false}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["applied"], serde_json::json!(["query_log"]));
    e.query("later.test.", Rtype::A, "192.0.2.50").await;
    e.pipeline.stats().unwrap().flush();
    let (_, v) = e.call("GET", "/querylog?name=later", None).await;
    assert!(v["entries"].as_array().unwrap().is_empty());

    let (status, _) = e.call("DELETE", "/querylog", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, v) = e.call("GET", "/querylog", None).await;
    assert!(v["entries"].as_array().unwrap().is_empty());
    let (status, _) = e.call("DELETE", "/stats", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, v) = e.call("GET", "/stats?span=hour", None).await;
    assert_eq!(v["totals"]["total"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_by_group_and_client_name() {
    let config = format!(
        r#"{CONFIG}
[[filtering.group]]
name = "Lab"
networks = ["192.0.2.48/29"]

[[filtering.client]]
name = "Laptop"
ids = ["192.0.2.60", "192.0.2.61"]
"#
    );
    let e = Env::new(&config).await;
    for (name, from) in [
        ("lab1.ads.test.", "192.0.2.50"),
        ("lab2.ads.test.", "192.0.2.51"),
        ("lap1.ads.test.", "192.0.2.60"),
        ("lap2.ads.test.", "192.0.2.61"),
        ("none.ads.test.", "192.0.2.70"),
    ] {
        e.query(name, Rtype::A, from).await;
    }
    e.pipeline.stats().unwrap().flush();

    for (filter, count) in [
        ("group=Lab", 2),
        ("group=lab", 2),
        ("group=L*", 2),
        ("group=x*", 0),
    ] {
        let (status, v) = e.call("GET", &format!("/querylog?{filter}"), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let entries = v["entries"].as_array().unwrap();
        assert_eq!(entries.len(), count, "{filter}: {v}");
        assert!(entries.iter().all(|x| x["group"] == "Lab"), "{v}");
    }
    let (_, v) = e.call("GET", "/querylog?client=Laptop", None).await;
    let entries = v["entries"].as_array().unwrap();
    let mut clients: Vec<&str> = entries
        .iter()
        .map(|x| x["client"].as_str().unwrap())
        .collect();
    clients.sort();
    assert_eq!(clients, ["192.0.2.60", "192.0.2.61"], "{v}");
    assert!(entries.iter().all(|x| x["client_name"] == "Laptop"), "{v}");

    let (status, _, body) = e
        .client
        .raw(
            "GET",
            "/querylog/export?format=jsonl&group=Lab",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let lines = body
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .count();
    assert_eq!(lines, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn server_log_files() {
    let e = Env::new(&format!("{CONFIG}\n[log]\ndir = \"logs\"\n")).await;
    let dir = e.client.dir.path().join("logs");
    std::fs::create_dir_all(&dir).unwrap();
    let text: String = (1..=5).map(|i| format!("line {i}\n")).collect();
    std::fs::write(dir.join("netronym.2026-12-24.log"), &text).unwrap();
    std::fs::write(dir.join("netronym.2026-12-25.log"), "today\n").unwrap();
    std::fs::write(dir.join("other.txt"), "x").unwrap();

    let (status, v) = e.call("GET", "/logs", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let names: Vec<&str> = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["netronym.2026-12-25.log", "netronym.2026-12-24.log"]
    );
    let (status, _, body) = e
        .client
        .raw(
            "GET",
            "/logs/netronym.2026-12-24.log?lines=2",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"line 4\nline 5");
    let (_, headers, body) = e
        .client
        .raw(
            "GET",
            "/logs/netronym.2026-12-24.log?download=true",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(body, text.as_bytes());
    assert!(
        headers[axum::http::header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("attachment")
    );
    let (status, _) = e.call("GET", "/logs/..%2Fnetronym.toml", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = e.call("GET", "/logs/other.txt", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = e
        .call("DELETE", "/logs/netronym.2026-12-24.log", None)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = e.call("GET", "/logs/netronym.2026-12-24.log", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Delete all: today's file is emptied, the rest go, other files stay.
    let today = format!("netronym.{}.log", jiff::Zoned::now().strftime("%Y-%m-%d"));
    std::fs::write(dir.join(&today), "now\n").unwrap();
    let (status, v) = e.call("DELETE", "/logs", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["deleted"], 1, "netronym.2026-12-25.log");
    assert_eq!(std::fs::read(dir.join(&today)).unwrap(), b"");
    assert!(!dir.join("netronym.2026-12-25.log").exists());
    assert!(dir.join("other.txt").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_keeps_the_client_id_and_whether_the_name_is_persistent() {
    let config = format!(
        r#"{CONFIG}
[[filtering.client]]
name = "Kid phone"
ids = ["192.0.2.60", "kidphone"]
"#
    );
    let e = Env::new(&config).await;
    e.query("a.ads.test.", Rtype::A, "192.0.2.60").await;
    e.query_as("b.ads.test.", Rtype::A, "192.0.2.70", Some("kidphone"))
        .await;
    e.query_as("c.ads.test.", Rtype::A, "192.0.2.71", Some("guest"))
        .await;
    e.query("d.ads.test.", Rtype::A, "192.0.2.72").await;
    e.pipeline.stats().unwrap().flush();

    let (_, v) = e.call("GET", "/querylog?limit=10", None).await;
    let row = |qname: &str| {
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["qname"] == qname)
            .unwrap()
            .clone()
    };
    let a = row("a.ads.test");
    assert_eq!(
        (&a["client_name"], &a["persistent"]),
        (&"Kid phone".into(), &true.into()),
        "{a}"
    );
    assert!(a.get("dns_client_id").is_none(), "{a}");
    let b = row("b.ads.test");
    assert_eq!(b["client_name"], "Kid phone", "{b}");
    assert_eq!(
        (&b["persistent"], &b["dns_client_id"]),
        (&true.into(), &"kidphone".into()),
        "{b}"
    );
    let c = row("c.ads.test");
    assert_eq!(
        (&c["persistent"], &c["dns_client_id"]),
        (&false.into(), &"guest".into()),
        "{c}"
    );
    assert!(c["client_name"].is_null(), "{c}");
    assert_eq!(row("d.ads.test")["persistent"], false);

    for (filter, qnames) in [
        ("client=guest", vec!["c.ads.test"]),
        ("client=kidp*", vec!["b.ads.test"]),
    ] {
        let (_, v) = e.call("GET", &format!("/querylog?{filter}"), None).await;
        let got: Vec<&str> = v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["qname"].as_str().unwrap())
            .collect();
        assert_eq!(got, qnames, "{filter}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn query_log_export_and_row_actions() {
    use serde_json::json;
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    e.pipeline.stats().unwrap().flush();

    let (status, headers, body) = e
        .client
        .raw(
            "GET",
            "/querylog/export?kind=filtered",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .contains("netronym-querylog.csv")
    );
    let text = String::from_utf8(body).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].starts_with("time,client,client_name,"));
    assert!(
        lines[0].ends_with(",dnssec,persistent,dns_client_id"),
        "{}",
        lines[0]
    );
    assert!(
        lines[1].contains(",nas.lan,A,NOERROR,rewritten,"),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].contains(",ads.test,A,NOERROR,blocked,block_list,||ads.test^,"),
        "{}",
        lines[2]
    );
    let (status, _, body) = e
        .client
        .raw(
            "GET",
            "/querylog/export?format=jsonl&client=192.0.2.50",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let row: serde_json::Value =
        serde_json::from_slice(body.split(|&b| b == b'\n').next().unwrap()).unwrap();
    assert_eq!(row["qname"], "ads.test");
    let (status, _) = e.call("GET", "/querylog/export?format=xml", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Unblocking a name blocked by a custom rule removes the rule.
    let (status, v) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "ads.test.", "action": "unblock"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["removed"], "||ads.test^");
    assert_eq!(v["rules"], json!([]));
    assert_eq!(
        e.resolve("ads.test.", "192.0.2.50").await,
        Vec::<String>::new()
    );
    // Blocking adds one; unblocking a name blocked elsewhere adds an exception.
    let (_, v) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "Tracker.test", "action": "block"})),
        )
        .await;
    assert_eq!(v["added"], "||tracker.test^");
    assert_eq!(e.resolve("tracker.test.", "192.0.2.50").await, ["0.0.0.0"]);
    let (_, v) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "tracker.test", "action": "block"})),
        )
        .await;
    assert_eq!(
        (v["added"].clone(), v["removed"].clone()),
        (json!(null), json!(null)),
        "already blocked"
    );
    // For one client only.
    let (status, _) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "Kid", "ids": ["192.0.2.60"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    let (_, v) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "tracker.test", "action": "unblock", "client": "Kid"})),
        )
        .await;
    assert_eq!(v["added"], "@@||tracker.test^");
    assert_eq!(
        e.resolve("tracker.test.", "192.0.2.60").await,
        Vec::<String>::new()
    );
    assert_eq!(e.resolve("tracker.test.", "192.0.2.50").await, ["0.0.0.0"]);
    for bad in [
        json!({"domain": "a b", "action": "block"}),
        json!({"domain": "x.test", "action": "nuke"}),
    ] {
        let (status, _) = e.call("POST", "/filtering/rules/quick", Some(bad)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = e
        .call(
            "POST",
            "/filtering/rules/quick",
            Some(json!({"domain": "x.test", "action": "block", "group": "nope"})),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn system_messages_metrics_and_ranges() {
    let e = Env::new(CONFIG).await;
    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    e.pipeline.stats().unwrap().flush();

    let (status, v) = e.call("GET", "/system", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    assert!(v["host"]["cpus"].as_u64().unwrap() >= 1);
    assert_eq!(v["listeners"]["dns"][0], "127.0.0.1:5300");
    assert!(v["query_log_bytes"].as_u64().unwrap() > 0);

    let (status, v) = e.call("GET", "/messages", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|m| m["code"] != "restart_needed")
    );
    // A setting that needs a restart shows up.
    let (status, _) = e
        .call(
            "PATCH",
            "/settings",
            Some(serde_json::json!({"cache": {"maximum_entries": 5000}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = e.call("GET", "/messages", None).await;
    let m = v
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["code"] == "restart_needed")
        .expect("restart message");
    assert_eq!(m["level"], "warning");
    assert!(m["text"].as_str().unwrap().contains("cache"));

    let (status, _, body) = e
        .client
        .raw("GET", "/metrics", &e.token, "text/plain", Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK);
    let text = String::from_utf8(body).unwrap();
    assert!(
        text.contains("netronym_queries_total{outcome=\"blocked\"} 1"),
        "{text}"
    );
    assert!(
        text.contains("netronym_queries_total{outcome=\"rewritten\"} 1"),
        "{text}"
    );
    assert!(text.contains("# TYPE netronym_response_seconds histogram"));
    assert!(text.contains("netronym_protection_active 1"));
    let (status, _, _) = e
        .client
        .raw("GET", "/metrics", "nrm_wrong", "text/plain", Vec::new())
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, v) = e.call("GET", "/stats?span=hour&limit=1", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["top_clients"].as_array().unwrap().len(), 1);
    assert_eq!(v["top_blocked_clients"][0]["name"], "192.0.2.50");
    let since = netronym_stats::now_ms() - 3_600_000;
    let (status, v) = e.call("GET", &format!("/stats?since={since}"), None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["totals"]["total"], 2);
    let (status, _) = e.call("GET", "/stats?since=yesterday", None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, v) = e.call("GET", "/querylog/clients", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v.as_array().unwrap().len(), 2);
    let of = |ip: &str| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|c| c["client"] == ip)
            .unwrap()
            .clone()
    };
    assert_eq!(
        (
            of("192.0.2.50")["blocked"].clone(),
            of("192.0.2.50")["queries"].clone()
        ),
        (1.into(), 1.into())
    );
    assert_eq!(of("192.0.2.51")["blocked"], 0);
    let row = of("192.0.2.50");
    let mut keys: Vec<&str> = row
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "blocked",
            "client",
            "client_name",
            "first_ms",
            "last_ms",
            "queries"
        ]
    );

    // The per-client totals belong to the query log: clearing the statistics leaves them,
    // clearing the log empties them.
    let (status, _) = e.call("DELETE", "/stats", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, after) = e.call("GET", "/querylog/clients", None).await;
    assert_eq!(after, v);
    let (status, _) = e.call("DELETE", "/querylog", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, after) = e.call("GET", "/querylog/clients", None).await;
    assert_eq!(status, StatusCode::OK, "{after}");
    assert!(after.as_array().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn certificates_setup_guide_and_profiles() {
    let cert = rcgen::generate_simple_self_signed(vec!["dns.netronym.test".to_string()]).unwrap();
    let config = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"
dot_listen = ["127.0.0.1:8853"]
doh_listen = ["127.0.0.1:8443"]

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []

[tls]
certificate = "cert.pem"
private_key = "key.pem"
server_name = "dns.netronym.test"
"#;
    let e = Env::with_files(
        config,
        &[
            ("cert.pem", &cert.cert.pem()),
            ("key.pem", &cert.signing_key.serialize_pem()),
        ],
    )
    .await;
    let (status, v) = e.call("GET", "/settings/tls-status", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let c = &v[0]["certificate"];
    assert_eq!(c["names"], serde_json::json!(["dns.netronym.test"]));
    assert!(c["days_left"].as_i64().unwrap() > 300);
    assert_eq!(c["self_signed"], true);

    let (status, v) = e.call("GET", "/setup-guide", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["server_name"], "dns.netronym.test");
    assert_eq!(v["dot"][0], "tls://dns.netronym.test:8853");
    assert_eq!(v["doh"][0], "https://dns.netronym.test:8443/dns-query");
    assert_eq!(v["encrypted"], true);

    let (status, headers, body) = e
        .client
        .raw(
            "GET",
            "/setup-guide/mobileconfig?protocol=doh&client_id=Phone",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "application/x-apple-aspen-config");
    let text = String::from_utf8(body).unwrap();
    assert!(
        text.contains("<string>https://dns.netronym.test:8443/dns-query/phone</string>"),
        "{text}"
    );
    assert!(text.contains("<string>HTTPS</string>"));
    let (_, _, body) = e
        .client
        .raw(
            "GET",
            "/setup-guide/mobileconfig?protocol=dot",
            &e.token,
            "text/plain",
            Vec::new(),
        )
        .await;
    assert!(
        String::from_utf8(body)
            .unwrap()
            .contains("<key>ServerName</key>")
    );
    let (status, _) = e
        .call("GET", "/setup-guide/mobileconfig?client_id=bad_id", None)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // DDR: the server announces its encrypted listeners.
    let r = e
        .query("_dns.resolver.arpa.", Rtype::SVCB, "127.0.0.1")
        .await;
    assert_eq!(r.answers.len(), 2, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn update_check_against_a_release_server() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = axum::Router::new().route(
        "/repos/Netronym/Netronym/releases/latest",
        axum::routing::get(|| async {
            axum::Json(serde_json::json!({
                "tag_name": "v99.0.0",
                "html_url": "https://github.com/Netronym/Netronym/releases/tag/v99.0.0",
                "published_at": "2030-01-01T00:00:00Z",
                "draft": false,
                "prerelease": false,
            }))
        }),
    );
    tokio::spawn(async move { axum::serve(listener, app).await });
    let config = format!(
        "{CONFIG}\n[update_check]\nurl = \"http://{addr}/repos/Netronym/Netronym/releases/latest\"\n"
    );
    let e = Env::new(&config).await;

    let (status, v) = e.call("GET", "/system/update", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["current"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["enabled"], true);

    let (status, v) = e.call("POST", "/system/update/check", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["latest"], "99.0.0");
    assert_eq!(v["update_available"], true, "{v}");
    assert!(v["error"].is_null(), "{v}");

    let (_, v) = e.call("GET", "/messages", None).await;
    let m = v
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["code"] == "update_available")
        .expect("update message");
    assert!(m["text"].as_str().unwrap().contains("99.0.0"));
    assert_eq!(
        m["link"],
        "https://github.com/Netronym/Netronym/releases/tag/v99.0.0"
    );

    // Turned off: no message, and a bad URL is refused.
    let (status, _) = e
        .call(
            "PATCH",
            "/settings",
            Some(serde_json::json!({"update_check": {"enabled": false}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = e.call("GET", "/messages", None).await;
    assert!(
        v.as_array()
            .unwrap()
            .iter()
            .all(|m| m["code"] != "update_available")
    );
    let (status, _) = e
        .call(
            "PATCH",
            "/settings",
            Some(serde_json::json!({"update_check": {"url": "ftp://example.com/x"}})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_health_needs_the_dashboard_and_starts_empty() {
    let e = Env::new(
        "listen = [\"127.0.0.1:5300\"]\ndata_dir = \"data\"\n[recursion]\nmode = \"allow\"\n",
    )
    .await;
    let (status, v) = e.call("GET", "/stats/upstreams", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["window_seconds"], 600);
    assert_eq!(v["strategy"], "parallel");
    assert!(v["upstreams"].as_array().unwrap().is_empty(), "{v}");
    let (status, v) = e.call("GET", "/stats/upstreams?node=cluster", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let r = e
        .client
        .send(common::ADDR, "GET", "/stats/upstreams", None, None)
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let (s, _) = e
        .call(
            "PATCH",
            "/admin/roles/Everyone",
            Some(serde_json::json!({"permissions": {"zones": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(serde_json::json!({"name": "Readers", "permissions": {"logs": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(serde_json::json!({"username": "reader", "password": "reader password", "groups": ["Readers"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/reader/tokens",
            Some(serde_json::json!({"name": "t"})),
        )
        .await;
    let token = t["token"].as_str().unwrap().to_string();
    let r = e
        .client
        .send(common::ADDR, "GET", "/stats/upstreams", Some(&token), None)
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_health_reports_a_forwarder_after_a_query() {
    use netronym_proto::{Message, Rdata, ResourceRecord};
    let stub = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = stub.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        while let Ok((n, from)) = stub.recv_from(&mut buf).await {
            let Ok(req) = Message::from_wire(&buf[..n]) else {
                continue;
            };
            let mut r = Message::response_to(&req);
            r.header.ra = true;
            if let Some(q) = req.questions.first() {
                r.answers.push(ResourceRecord::new(
                    q.name.clone(),
                    60,
                    Rdata::A("192.0.2.1".parse().unwrap()),
                ));
            }
            r.edns = req.edns.clone();
            let _ = stub.send_to(&r.to_wire().unwrap(), from).await;
        }
    });
    let e = Env::new(&format!(
        "listen = [\"127.0.0.1:5300\"]\ndata_dir = \"data\"\ndnssec_validation = false\n[recursion]\nmode = \"allow\"\n[forwarding]\nforwarders = [\"127.0.0.1:{port};weight=3\"]\nstrategy = \"fastest\"\n"
    ))
    .await;
    let r = e.query("up.example.org.", Rtype::A, "192.0.2.50").await;
    assert_eq!(r.rcode, netronym_proto::Rcode::NOERROR, "{r:?}");
    assert_eq!(r.answers.len(), 1, "{r:?}");
    let (status, v) = e.call("GET", "/stats/upstreams", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["strategy"], "fastest");
    let u = &v["upstreams"][0];
    assert_eq!(u["address"], format!("127.0.0.1:{port}"), "{v}");
    assert_eq!(u["roles"], serde_json::json!(["forwarder"]));
    assert_eq!(
        (u["weight"].as_u64(), u["breaker"].as_str()),
        (Some(3), Some("closed"))
    );
    assert!(u["requests"].as_u64().unwrap() >= 1, "{v}");
    assert_eq!(u["share"], 1.0);
    assert_eq!(u["error_rate"], 0.0);
    assert!(u["p50_ms"].is_number(), "{v}");
    assert_eq!(v["checks"]["enabled"], false, "{v}");
    assert_eq!(v["checks"]["recent"], serde_json::json!([]));
    assert_eq!(u["dnssec"]["secure"], 0, "{v}");
    assert_eq!(u["ede"], serde_json::json!([]));
    assert_eq!(u["checks"]["same"], 0);
    assert_eq!(u["checks"]["recent"], 0);
    let (_, v) = e.call("GET", "/stats", None).await;
    assert!(v.is_object());
}

#[tokio::test(flavor = "multi_thread")]
async fn system_has_lifetime_counters() {
    let e = Env::new(CONFIG).await;
    let (status, v) = e.call("GET", "/system", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["queries_total"], 0);
    let since: jiff::Timestamp = v["counters_since"].as_str().unwrap().parse().unwrap();
    assert!(since <= jiff::Timestamp::now());

    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    let (_, v) = e.call("GET", "/system", None).await;
    assert_eq!(
        (v["queries_total"].as_u64(), v["blocked_total"].as_u64()),
        (Some(2), Some(1))
    );
    e.query("nas.lan.", Rtype::A, "192.0.2.51").await;
    let (_, v) = e.call("GET", "/system", None).await;
    assert_eq!(v["queries_total"], 3);

    // Clearing the statistics does not touch the lifetime counters.
    e.pipeline.stats().unwrap().flush();
    let (status, _) = e.call("DELETE", "/stats", None).await;
    assert!(status.is_success());
    let (_, v) = e.call("GET", "/system", None).await;
    assert_eq!(v["queries_total"], 3);
    assert_eq!(
        v["counters_since"]
            .as_str()
            .unwrap()
            .parse::<jiff::Timestamp>()
            .unwrap(),
        since
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn counts_per_client_and_group_follow_renames() {
    let e = Env::new(CONFIG).await;
    let (s, v) = e
        .call(
            "POST",
            "/filtering/groups",
            Some(serde_json::json!({"name": "Kids", "networks": ["192.0.2.0/24"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    for (name, ip, group) in [
        ("Tab", "192.0.2.50", Some("Kids")),
        ("Spare", "192.0.2.99", None),
    ] {
        let (s, v) = e
            .call(
                "POST",
                "/filtering/clients",
                Some(serde_json::json!({"name": name, "ids": [ip], "group": group})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED, "{v}");
    }
    e.query("nas.lan.", Rtype::A, "192.0.2.50").await;
    e.query("ads.test.", Rtype::A, "192.0.2.50").await;
    e.query("nas.lan.", Rtype::A, "192.0.2.60").await;
    e.pipeline.stats().unwrap().flush();

    let find = |v: &serde_json::Value, list: &str, name: &str| {
        let o = v[list]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == name)
            .unwrap()
            .clone();
        (
            o["queries"].as_u64().unwrap(),
            o["blocked"].as_u64().unwrap(),
        )
    };
    let (status, v) = e.call("GET", "/stats/clients?span=day", None).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(find(&v, "clients", "Tab"), (2, 1));
    assert_eq!(find(&v, "clients", "Spare"), (0, 0));
    assert_eq!(find(&v, "groups", "Kids"), (3, 1));
    assert!(v["since_ms"].as_i64().unwrap() < v["until_ms"].as_i64().unwrap());

    let (_, clients) = e.call("GET", "/filtering/clients/Tab", None).await;
    let (status, _) = e
        .call(
            "PUT",
            &format!("/filtering/clients/{}", clients["id"].as_str().unwrap()),
            Some(serde_json::json!({"name": "Tablet", "ids": ["192.0.2.50"], "group": "Kids"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v) = e.call("GET", "/stats/clients", None).await;
    assert_eq!(
        find(&v, "clients", "Tablet"),
        (2, 1),
        "the history follows the rename"
    );

    // Outside a cluster `cluster` is this node; a custom range works; other names don't exist.
    let (_, same) = e.call("GET", "/stats/clients?node=cluster", None).await;
    assert_eq!(same, v);
    let since = netronym_stats::now_ms() - 3_600_000;
    let (status, v) = e
        .call("GET", &format!("/stats/clients?since={since}"), None)
        .await;
    assert_eq!(
        (status, find(&v, "groups", "Kids")),
        (StatusCode::OK, (3, 1))
    );
    assert_eq!(
        e.call("GET", "/stats/clients?node=nope", None).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        e.call("GET", "/stats/clients?since=9&until=1", None)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
}
