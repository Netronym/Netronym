//! The live streams: `GET /querylog/stream` and `GET /events`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use axum::http::StatusCode;
use common::{Env, SseReader};
use netronym_proto::Rtype;
use serde_json::{Value, json};

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
rules = ["||ads.test^"]
"#;

const PRIVACY: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []

[[filtering.client]]
name = "private"
ids = ["192.0.2.77"]
query_log = false

[query_log]
anonymize_client_ip = true
ignored = ["secret.test"]
"#;

const S: Duration = Duration::from_secs(5);

async fn flush(e: &Env) {
    let stats = e.pipeline.stats().unwrap().clone();
    netronym_server::audit::spawn_blocking(move || stats.flush())
        .await
        .unwrap();
}

/// A user whose role has `permissions`; returns a token.
async fn user_with(e: &Env, name: &str, permissions: Value) -> String {
    let role = format!("{name}-role");
    let (s, r) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": role, "permissions": permissions})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (s, r) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": name, "password": "some long password", "groups": [role]})),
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
            Some(json!({"username": name, "password": "some long password", "cookie": false})),
        )
        .await;
    login.body["token"].as_str().unwrap().to_string()
}

async fn open(e: &Env, path: &str, headers: &[(&str, &str)]) -> SseReader {
    e.client.stream(path, Some(&e.token), headers).await
}

/// The next frame, which must be `name`.
async fn expect(r: &mut SseReader, name: &str) -> (Option<String>, Value) {
    let (event, id, data) = r
        .event(S)
        .await
        .unwrap_or_else(|| panic!("no {name} frame"));
    assert_eq!(event, name, "{data}");
    (id, data)
}

async fn names(r: &mut SseReader, wait: Duration) -> Vec<String> {
    let mut out = Vec::new();
    while let Some((ev, _, data)) = r.event(wait).await {
        assert_eq!(ev, "queries", "{data}");
        for row in data["entries"].as_array().unwrap() {
            out.push(row["qname"].as_str().unwrap().to_string());
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn the_query_log_stream_filters_and_sets_its_headers() {
    let e = Env::new(CONFIG).await;
    let r = e.client.stream("/querylog/stream", None, &[]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let viewer = user_with(&e, "dash", json!({"dashboard": ["view"]})).await;
    let mut r = e
        .client
        .stream("/querylog/stream", Some(&viewer), &[])
        .await;
    let status = r.status;
    assert_eq!(status, StatusCode::FORBIDDEN, "{}", r.error_body().await);

    let mut r = open(&e, "/querylog/stream?client=192.0.2.5", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "text/event-stream");
    assert_eq!(r.headers["cache-control"], "no-cache");
    assert_eq!(r.headers["x-accel-buffering"], "no");
    let (id, ready) = expect(&mut r, "ready").await;
    assert_eq!(id, None);
    assert_eq!(ready["type"], "ready");
    assert_eq!(
        (
            ready["enabled"].clone(),
            ready["rate"].clone(),
            ready["after"].clone()
        ),
        (json!(true), json!(100), Value::Null)
    );
    assert!(ready["time"].as_str().unwrap().ends_with('Z'));
    assert_eq!(r.retry, Some(5000));

    e.query("a.test.", Rtype::A, "192.0.2.5").await;
    e.query("b.test.", Rtype::A, "192.0.2.6").await;
    flush(&e).await;
    let (id, q) = expect(&mut r, "queries").await;
    assert_eq!(q["type"], "queries");
    assert_eq!(
        (q["skipped"].clone(), q["gap"].clone()),
        (json!(0), json!(false))
    );
    let entries = q["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{q}");
    assert_eq!(entries[0]["qname"], "a.test");
    let (first_id, newest) = (
        entries[0]["id"].as_i64().unwrap(),
        id.unwrap().parse::<i64>().unwrap(),
    );
    let (_, stored) = e.call("GET", "/querylog?client=192.0.2.5", None).await;
    assert_eq!(
        stored["entries"][0]["id"], entries[0]["id"],
        "the stored row"
    );
    // b.test (the next id) may have been stored in the same batch or in the next one.
    assert!(
        (first_id..=first_id + 1).contains(&newest),
        "the frame id is the newest row considered: {first_id} {newest}"
    );
    assert!(
        r.event(Duration::from_millis(300)).await.is_none(),
        "b.test is not ours"
    );

    // Wildcards and kinds work as in /querylog.
    let mut r = open(&e, "/querylog/stream?name=*.test&kind=filtered", &[]).await;
    expect(&mut r, "ready").await;
    e.query("ads.test.", Rtype::A, "192.0.2.7").await;
    e.query("fine.test.", Rtype::A, "192.0.2.7").await;
    flush(&e).await;
    assert_eq!(
        names(&mut r, Duration::from_millis(500)).await,
        ["ads.test"]
    );

    let (s, _) = e.call("GET", "/querylog/stream?kind=bogus", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test(flavor = "multi_thread")]
async fn live_rows_are_the_stored_rows() {
    let e = Env::new(PRIVACY).await;
    let mut r = open(&e, "/querylog/stream", &[]).await;
    expect(&mut r, "ready").await;
    e.query("one.test.", Rtype::A, "192.0.2.5").await;
    e.query("secret.test.", Rtype::A, "192.0.2.5").await;
    e.query("private.test.", Rtype::A, "192.0.2.77").await;
    flush(&e).await;
    let (_, q) = expect(&mut r, "queries").await;
    let entries = q["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{q}");
    assert_eq!(entries[0]["qname"], "one.test");
    assert_eq!(entries[0]["client"], "192.0.2.0", "anonymized as stored");
    assert!(r.event(Duration::from_millis(300)).await.is_none());

    // With the log off nothing is stored, so nothing is sent.
    let (s, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"query_log": {"enabled": false}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let mut off = open(&e, "/querylog/stream", &[]).await;
    let (_, ready) = expect(&mut off, "ready").await;
    assert_eq!(ready["enabled"], false);
    e.query("two.test.", Rtype::A, "192.0.2.5").await;
    flush(&e).await;
    assert!(off.event(Duration::from_millis(300)).await.is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stream_resumes_from_the_stored_log() {
    let e = Env::new(CONFIG).await;
    for n in ["r1.test.", "r2.test.", "r3.test."] {
        e.query(n, Rtype::A, "192.0.2.5").await;
    }
    flush(&e).await;
    let (_, v) = e.call("GET", "/querylog", None).await;
    let ids: Vec<i64> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_i64().unwrap())
        .collect();
    let first = ids[2];

    let mut r = open(
        &e,
        "/querylog/stream",
        &[("last-event-id", &first.to_string())],
    )
    .await;
    let (_, ready) = expect(&mut r, "ready").await;
    assert_eq!(ready["after"], first);
    let (id, q) = expect(&mut r, "queries").await;
    let got: Vec<&str> = q["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["qname"].as_str().unwrap())
        .collect();
    assert_eq!(got, ["r2.test", "r3.test"], "oldest first");
    assert_eq!(id.unwrap(), ids[0].to_string());
    assert_eq!(q["gap"], false);
    e.query("r4.test.", Rtype::A, "192.0.2.5").await;
    flush(&e).await;
    let (_, q) = expect(&mut r, "queries").await;
    assert_eq!(q["entries"][0]["qname"], "r4.test");

    // The header wins over ?after=.
    let mut r = open(
        &e,
        &format!("/querylog/stream?after={}", ids[0]),
        &[("last-event-id", &first.to_string())],
    )
    .await;
    expect(&mut r, "ready").await;
    assert_eq!(names(&mut r, Duration::from_millis(500)).await.len(), 3);
    let mut r = open(&e, &format!("/querylog/stream?after={}", ids[0]), &[]).await;
    expect(&mut r, "ready").await;
    assert_eq!(names(&mut r, Duration::from_millis(500)).await, ["r4.test"]);
    let r = open(&e, "/querylog/stream", &[("last-event-id", "abc")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

/// Live rows reach a stream a batch at a time, and the writer publishes a batch as soon as 500 ms
/// have passed since its last one. The rate cap works on a batch, so a burst is judged as one only
/// when it lands in one: each attempt first resets that clock with a stored row, and a burst that
/// was split anyway (a stall of half a second) is tried again once the bucket has refilled.
#[tokio::test(flavor = "multi_thread")]
async fn the_rate_cap_keeps_the_newest_live_rows_and_marks_the_gap() {
    let e = Env::new(CONFIG).await;
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        e.query(&format!("p{attempt}.test."), Rtype::A, "192.0.2.5")
            .await;
        flush(&e).await;
        let mut r = open(&e, "/querylog/stream?rate=1", &[]).await;
        let (_, ready) = expect(&mut r, "ready").await;
        assert_eq!(ready["rate"], 1);
        for i in 0..5 {
            e.query(&format!("c{attempt}{i}.test."), Rtype::A, "192.0.2.5")
                .await;
        }
        flush(&e).await;
        let (_, q) = expect(&mut r, "queries").await;
        if q["skipped"] != 4 {
            continue;
        }
        let entries = q["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 1, "{q}");
        assert_eq!(
            entries[0]["qname"],
            format!("c{attempt}4.test"),
            "the newest is kept"
        );
        assert_eq!(q["gap"], true, "older rows are missing before it");
        return;
    }
    panic!("the burst was split into several batches in every attempt");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_resume_is_not_rate_limited() {
    let e = Env::new(CONFIG).await;
    for i in 0..5 {
        e.query(&format!("b{i}.test."), Rtype::A, "192.0.2.5").await;
    }
    flush(&e).await;
    let mut r = open(&e, "/querylog/stream?rate=1&after=0", &[]).await;
    expect(&mut r, "ready").await;
    let (_, q) = expect(&mut r, "queries").await;
    assert_eq!(q["entries"].as_array().unwrap().len(), 5, "{q}");
    assert_eq!(
        (q["skipped"].as_u64(), q["gap"].as_bool()),
        (Some(0), Some(false))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cleared_log_is_announced_and_the_stream_goes_on() {
    let e = Env::new(CONFIG).await;
    let mut r = open(&e, "/querylog/stream", &[]).await;
    expect(&mut r, "ready").await;
    for n in ["k1.test.", "k2.test.", "k3.test."] {
        e.query(n, Rtype::A, "192.0.2.5").await;
    }
    flush(&e).await;
    // The rows may come in more than one frame; the last frame's id is the newest row.
    let (mut seen, mut last) = (0, None);
    while seen < 3 {
        let (id, q) = expect(&mut r, "queries").await;
        seen += q["entries"].as_array().unwrap().len();
        last = id;
    }
    assert_eq!(seen, 3);
    let old_max: i64 = last.unwrap().parse().unwrap();

    let (s, _) = e.call("DELETE", "/querylog", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (id, cleared) = expect(&mut r, "cleared").await;
    assert_eq!(cleared["type"], "cleared");
    assert_eq!(
        id.as_deref(),
        Some("0"),
        "a reconnect resumes from the start"
    );

    e.query("k4.test.", Rtype::A, "192.0.2.5").await;
    flush(&e).await;
    let (id, q) = expect(&mut r, "queries").await;
    assert_eq!(q["entries"][0]["qname"], "k4.test");
    let new_id = q["entries"][0]["id"].as_i64().unwrap();
    assert!(new_id > old_max, "ids go on: {new_id} after {old_max}");
    assert_eq!(id.unwrap(), new_id.to_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_are_limited_per_user() {
    let e = Env::new(CONFIG).await;
    let mut open_streams = Vec::new();
    for _ in 0..8 {
        let r = open(&e, "/events", &[]).await;
        assert_eq!(r.status, StatusCode::OK);
        open_streams.push(r);
    }
    let mut ninth = open(&e, "/querylog/stream", &[]).await;
    assert_eq!(ninth.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        ninth.error_body().await["error"]["code"],
        "too_many_streams"
    );
    drop(open_streams.pop());
    let r = open(&e, "/querylog/stream", &[]).await;
    assert_eq!(r.status, StatusCode::OK, "a dropped stream frees its slot");
}

#[tokio::test]
async fn an_idle_stream_sends_keep_alive_comments() {
    let e = Env::new(CONFIG).await;
    let mut r = open(&e, "/events", &[]).await;
    expect(&mut r, "ready").await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(16)).await;
    assert!(r.next(Duration::from_millis(50)).await.is_none());
    assert!(r.comments >= 1, "a keep-alive comment came");
}

#[tokio::test]
async fn a_stream_ends_when_its_session_does() {
    let e = Env::new(CONFIG).await;
    let (s, api) = e
        .call("POST", "/session/tokens", Some(json!({"name": "watcher"})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{api}");
    let token = api["token"].as_str().unwrap().to_string();
    let me = e
        .client
        .send(common::ADDR, "GET", "/session", Some(&token), None)
        .await;
    let id = me.body["session_id"].as_str().unwrap().to_string();
    let mut r = e.client.stream("/events", Some(&token), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    expect(&mut r, "ready").await;
    let (s, _) = e
        .call("DELETE", &format!("/session/tokens/{id}"), None)
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    let (_, end) = expect(&mut r, "end").await;
    assert_eq!(end["reason"], "unauthorized");
    assert!(r.next(Duration::from_millis(50)).await.is_none());
    assert!(r.ended, "the body ended");
}

#[tokio::test]
async fn a_stream_ends_when_its_permission_goes() {
    let e = Env::new(CONFIG).await;
    let token = user_with(&e, "watcher", json!({"logs": ["view"]})).await;
    let mut r = e.client.stream("/querylog/stream", Some(&token), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    expect(&mut r, "ready").await;
    let (s, v) = e
        .call(
            "PATCH",
            "/admin/roles/watcher-role",
            Some(json!({"permissions": {"dashboard": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    let (_, end) = expect(&mut r, "end").await;
    assert_eq!(end["reason"], "forbidden");
    assert!(r.next(Duration::from_millis(50)).await.is_none() && r.ended);
}

#[tokio::test(flavor = "multi_thread")]
async fn events_are_chosen_and_checked_per_type() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e.call("GET", "/events?types=bogus", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Everyone reads most sections; narrow it so roles decide.
    let (s, v) = e
        .call(
            "PATCH",
            "/admin/roles/Everyone",
            Some(json!({"permissions": {"zones": ["view"]}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let dash = user_with(&e, "dash", json!({"dashboard": ["view"]})).await;
    let r = e
        .client
        .stream("/events?types=dhcp_lease", Some(&dash), &[])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = e
        .client
        .stream("/events?types=message,filtering", Some(&dash), &[])
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let mut r = e.client.stream("/events", Some(&dash), &[]).await;
    assert_eq!(r.status, StatusCode::OK);
    let (_, ready) = expect(&mut r, "ready").await;
    assert_eq!(ready["types"], json!(["message"]));
    let nothing = user_with(&e, "nobody", json!({"cache": ["view"]})).await;
    let r = e.client.stream("/events", Some(&nothing), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "no type is permitted");
}

#[tokio::test(flavor = "multi_thread")]
async fn filtering_changes_are_pushed_with_their_revision() {
    let e = Env::new(CONFIG).await;
    let (_, f) = e.call("GET", "/filtering", None).await;
    let revision = f["revision"].as_u64().unwrap();
    let mut r = open(&e, "/events", &[]).await;
    assert_eq!(r.headers["content-type"], "text/event-stream");
    let (id, ready) = expect(&mut r, "ready").await;
    assert_eq!(id, None);
    assert_eq!(ready["revision"], revision);
    assert_eq!(ready["last_event_id"], Value::Null);
    assert_eq!(ready["resumed"], false);
    assert_eq!(ready["node"], Value::Null);
    assert_eq!(ready["instance_id"].as_str().unwrap().len(), 36);
    assert_eq!(
        ready["types"],
        json!([
            "protection",
            "pause",
            "filtering",
            "message",
            "client",
            "dhcp_lease"
        ])
    );

    let (s, _) = e
        .call("PATCH", "/filtering", Some(json!({"protection": false})))
        .await;
    assert_eq!(s, StatusCode::OK);
    let (id, p) = expect(&mut r, "protection").await;
    assert!(id.is_some());
    assert_eq!(p["type"], "protection");
    assert_eq!(p["cause"], "switch");
    assert_eq!(
        (p["protection"].clone(), p["active"].clone()),
        (json!(false), json!(false))
    );
    let (_, f2) = expect(&mut r, "filtering").await;
    let (_, now) = e.call("GET", "/filtering", None).await;
    assert_eq!(f2["revision"], now["revision"]);
    assert_eq!(p["revision"], now["revision"]);
    assert_ne!(now["revision"].as_u64().unwrap(), revision);

    let (s, _) = e
        .call(
            "POST",
            "/filtering/clients",
            Some(json!({"name": "x", "ids": ["192.0.2.99"]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    expect(&mut r, "filtering").await;
    let (s, v) = e
        .call(
            "POST",
            "/filtering/clients/x/pause",
            Some(json!({"minutes": 5})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, p) = expect(&mut r, "pause").await;
    assert_eq!(
        (p["level"].clone(), p["name"].clone(), p["cause"].clone()),
        (json!("client"), json!("x"), json!("pause"))
    );
    assert!(p["paused_until"].is_string());
    let (_, now) = e.call("GET", "/filtering", None).await;
    assert_eq!(p["revision"], now["revision"]);

    // A setting that is not about filtering changes nothing.
    let (s, v) = e
        .call(
            "PATCH",
            "/settings",
            Some(json!({"query_log": {"retention_days": 7}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let (_, after) = e.call("GET", "/filtering", None).await;
    assert_eq!(after["revision"], now["revision"]);
    assert!(r.event(Duration::from_millis(400)).await.is_none());

    // Only the asked types.
    let mut only = open(&e, "/events?types=client", &[]).await;
    let (_, ready) = expect(&mut only, "ready").await;
    assert_eq!(ready["types"], json!(["client"]));
    let (s, _) = e
        .call("POST", "/filtering/clients/x/pause", Some(json!({})))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(only.event(Duration::from_millis(400)).await.is_none());
    e.query("who.test.", Rtype::A, "192.0.2.123").await;
    let (_, c) = expect(&mut only, "client").await;
    assert_eq!(
        (c["action"].clone(), c["ip"].clone()),
        (json!("appeared"), json!("192.0.2.123"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reconnecting_client_gets_what_it_missed() {
    let e = Env::new(CONFIG).await;
    let mut r = open(&e, "/events", &[]).await;
    expect(&mut r, "ready").await;
    e.call("PATCH", "/filtering", Some(json!({"protection": false})))
        .await;
    expect(&mut r, "protection").await;
    let (id, _) = expect(&mut r, "filtering").await;
    let n = id.unwrap();
    drop(r);
    e.call("PATCH", "/filtering", Some(json!({"protection": true})))
        .await;
    e.call("POST", "/filtering/pause", Some(json!({"minutes": 3})))
        .await;

    let mut r = open(&e, "/events", &[("last-event-id", &n)]).await;
    let (_, ready) = expect(&mut r, "ready").await;
    assert_eq!(ready["resumed"], true);
    let mut got = Vec::new();
    while let Some((ev, _, _)) = r.event(Duration::from_millis(400)).await {
        got.push(ev);
    }
    assert_eq!(got, ["protection", "filtering", "protection"]);

    let mut r = open(&e, "/events", &[("last-event-id", "5")]).await;
    let (_, ready) = expect(&mut r, "ready").await;
    assert_eq!(ready["resumed"], false);
    let (id, resync) = expect(&mut r, "resync").await;
    assert_eq!(resync["reason"], "unknown_last_event_id");
    assert!(id.is_some());
    let mut r = open(&e, "/events", &[("last-event-id", "junk")]).await;
    expect(&mut r, "ready").await;
    expect(&mut r, "resync").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_open_streams() {
    let e = Env::new(CONFIG).await;
    let mut ev = open(&e, "/events", &[]).await;
    let mut log = open(&e, "/querylog/stream", &[]).await;
    expect(&mut ev, "ready").await;
    expect(&mut log, "ready").await;
    e.client.state.close_streams();
    let (_, end) = expect(&mut ev, "end").await;
    assert_eq!(end["reason"], "shutdown");
    let (_, end) = expect(&mut log, "end").await;
    assert_eq!(end["reason"], "shutdown");
    assert!(ev.next(Duration::from_millis(200)).await.is_none() && ev.ended);
    // Streams opened later end at once too.
    let mut late = open(&e, "/events", &[]).await;
    expect(&mut late, "ready").await;
    expect(&mut late, "end").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_live_stream_is_for_this_node() {
    let e = Env::new(CONFIG).await;
    for node in ["cluster", "Cluster"] {
        let (s, v) = e
            .call("GET", &format!("/querylog/stream?node={node}"), None)
            .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    let (s, _) = e.call("GET", "/querylog/stream?node=nosuch", None).await;
    assert!(s.is_client_error());
    let r = open(&e, "/querylog/stream", &[]).await;
    assert_eq!(r.status, StatusCode::OK);
}
