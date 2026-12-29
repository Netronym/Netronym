//! The apps endpoints: the always-running catalog, configuration, reset, files, secrets in
//! configurations and who may read what.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use netronym_proto::{Rcode, Rdata, Rtype};
use serde_json::json;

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
"#;

const WIMD_RECORD: &str = "\"What Is My Dns\" \"WhatIsMyDns.App\" -";

#[tokio::test(flavor = "multi_thread")]
async fn always_available() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e.call("GET", "/apps", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let find = |r: &serde_json::Value, name: &str| {
        r.as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == name)
            .cloned()
            .unwrap()
    };
    let wimd = find(&r, "What Is My Dns");
    assert_eq!(
        (
            wimd["installed"].clone(),
            wimd["available"].clone(),
            wimd["configured"].clone(),
            wimd["retired"].clone()
        ),
        (json!(true), json!(true), json!(false), json!(false))
    );
    assert_eq!(wimd["classes"][0]["class_path"], "WhatIsMyDns.App");
    assert_eq!(find(&r, "Split Horizon")["retired"], true);
    assert!(find(&r, "Failover")["default_config"].is_string());

    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "example.test", "kind": "primary"})),
    )
    .await;
    // The record names the app and class; the data is base64 ("-" for none). It answers with no
    // set-up step.
    let (s, r) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "whoami", "type": "APP", "ttl": 60, "rdata": WIMD_RECORD})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let answers = async || {
        let m = e.query("whoami.example.test.", Rtype::A, ADDR).await;
        assert_eq!(m.rcode, Rcode::NOERROR);
        assert!(matches!(&m.answers[0].rdata, Rdata::A(a) if a.to_string() == ADDR));
    };
    answers().await;
    assert!(
        !e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns")
            .exists()
    );

    // Installing is a no-op that returns the app.
    let (s, r) = e.call("PUT", "/apps/what%20is%20my%20dns", None).await;
    assert_eq!(
        (s, r["name"].clone()),
        (StatusCode::OK, json!("What Is My Dns")),
        "{r}"
    );
    assert!(
        !e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns")
            .exists()
    );

    // Adding another APP record at the name replaces it.
    let (s, _) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "whoami", "type": "APP", "ttl": 30, "rdata": WIMD_RECORD})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, r) = e
        .call(
            "GET",
            "/zones/example.test/records?name=whoami&type=APP",
            None,
        )
        .await;
    assert_eq!(r.as_array().unwrap().len(), 1, "{r}");

    let (s, r) = e
        .call("GET", "/apps/What%20Is%20My%20Dns/config", None)
        .await;
    assert_eq!((s, r["config"].clone()), (StatusCode::OK, json!(null)));
    let (s, r) = e
        .call(
            "PUT",
            "/apps/What%20Is%20My%20Dns/config",
            Some(json!({"config": "{}"})),
        )
        .await;
    assert_eq!((s, r["configured"].clone()), (StatusCode::OK, json!(true)));
    let (_, r) = e
        .call("GET", "/apps/What%20Is%20My%20Dns/config", None)
        .await;
    assert_eq!(r["config"], "{}");
    assert!(
        e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns/dnsApp.config")
            .is_file()
    );

    // Deleting the configuration keeps the app running with its defaults.
    let (s, r) = e
        .call("DELETE", "/apps/What%20Is%20My%20Dns/config", None)
        .await;
    assert_eq!((s, r["configured"].clone()), (StatusCode::OK, json!(false)));
    assert!(
        !e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns/dnsApp.config")
            .exists()
    );
    answers().await;

    // A reset deletes the folder; the app still runs.
    e.call(
        "PUT",
        "/apps/What%20Is%20My%20Dns/config",
        Some(json!({"config": "{}"})),
    )
    .await;
    let (s, _) = e.call("DELETE", "/apps/What%20Is%20My%20Dns", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(
        !e.client
            .dir
            .path()
            .join("data/apps/What Is My Dns")
            .exists()
    );
    answers().await;

    for method in ["GET", "PUT", "DELETE"] {
        let (s, _) = e.call(method, "/apps/Nope", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method}");
    }
    let (s, _) = e.call("DELETE", "/apps/Nope/config", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

/// "Delete folder" on a duplicate folder in another case removes that folder, never the app's.
#[tokio::test(flavor = "multi_thread")]
async fn duplicate_folders_are_told_from_the_app() {
    let e = Env::with_files(
        CONFIG,
        &[
            ("data/apps/Failover/dnsApp.config", FAILOVER),
            ("data/apps/failover/dnsApp.config", "{}"),
            ("data/apps/FAILOVER/other.txt", "x"),
        ],
    )
    .await;
    let apps = e.client.dir.path().join("data/apps");
    let (_, list) = e.call("GET", "/apps", None).await;
    let dups: Vec<_> = list
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["name"].as_str().unwrap().eq_ignore_ascii_case("failover"))
        .map(|a| {
            (
                a["name"].as_str().unwrap(),
                a["available"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        dups,
        [("Failover", true), ("FAILOVER", false), ("failover", false)]
    );

    // Each duplicate is reachable by its own name.
    let (_, r) = e.call("GET", "/apps/failover", None).await;
    assert_eq!(
        (r["name"].clone(), r["available"].clone()),
        (json!("failover"), json!(false))
    );
    let (_, r) = e.call("GET", "/apps/Failover", None).await;
    assert_eq!(r["available"], true);

    // Resetting the app while duplicates exist is refused (the next start would adopt one of
    // them as the app's folder), naming them.
    let (s, r) = e.call("DELETE", "/apps/Failover", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    let msg = r["error"].to_string();
    assert!(msg.contains("failover") && msg.contains("FAILOVER"), "{r}");
    assert!(apps.join("Failover/dnsApp.config").is_file());

    let (s, _) = e.call("DELETE", "/apps/failover", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!apps.join("failover").exists());
    assert!(
        apps.join("Failover/dnsApp.config").is_file(),
        "the app's folder stays"
    );
    assert!(apps.join("FAILOVER").exists());
    let (s, _) = e.call("DELETE", "/apps/FAILOVER", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(apps.join("Failover/dnsApp.config").is_file());

    // A name that only matches the app's folder in another case does not reset it.
    let (s, r) = e.call("DELETE", "/apps/failover", None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(apps.join("Failover/dnsApp.config").is_file());
    let (s, _) = e.call("DELETE", "/apps/Failover", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(!apps.join("Failover").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn app_files() {
    let e = Env::new(CONFIG).await;
    // Geo Country needs a MaxMind database: it is not running until one is added.
    let (s, r) = e.call("GET", "/apps/Geo%20Country", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("GeoLite2-Country.mmdb"),
        "{r}"
    );
    let (_, r) = e.call("GET", "/apps/Geo%20Country/files", None).await;
    assert_eq!(r, json!([]));
    assert!(!e.client.dir.path().join("data/apps/Geo Country").exists());
    let (status, _, body) = e
        .client
        .raw(
            "PUT",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            &e.token,
            "application/octet-stream",
            b"not a database".to_vec(),
        )
        .await;
    let r: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(e.client.dir.path().join("data/apps/Geo Country").is_dir());
    assert!(
        r["error"]
            .as_str()
            .unwrap_or_default()
            .contains("GeoLite2-Country.mmdb"),
        "a bad file is reported: {r}"
    );
    let (_, r) = e.call("GET", "/apps/Geo%20Country/files", None).await;
    assert_eq!(r, json!([{"name": "GeoLite2-Country.mmdb", "size": 14}]));
    let (status, headers, body) = e
        .client
        .raw(
            "GET",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            &e.token,
            "application/octet-stream",
            Vec::new(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, b"not a database");
    assert_eq!(headers["content-type"], "application/octet-stream");
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment"),
        "{headers:?}"
    );
    for bad in ["dnsApp.config", ".hidden", "a%2Fb"] {
        let (status, _, _) = e
            .client
            .raw(
                "PUT",
                &format!("/apps/Geo%20Country/files/{bad}"),
                &e.token,
                "application/octet-stream",
                b"x".to_vec(),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
    let (s, _) = e
        .call(
            "DELETE",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = e
        .call(
            "DELETE",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, _) = e
        .client
        .raw(
            "GET",
            "/apps/Geo%20Country/files/GeoLite2-Country.mmdb",
            &e.token,
            "application/octet-stream",
            Vec::new(),
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

const FAILOVER: &str = r#"{
  // alerts
  "healthChecks": [{"name": "ping", "type": "ping"}],
  "emailAlerts": [{
    "name": "ops", "enabled": false, "alertTo": ["a@example.com"],
    "smtpServer": "smtp.example.com", "username": "alerts", "password": "hunter2",
    "mailFrom": "alerts@example.com"
  }],
  "webHooks": []
}"#;

#[tokio::test(flavor = "multi_thread")]
async fn secrets_in_configurations_stay_secret() {
    let e = Env::new(CONFIG).await;
    let file = e.client.dir.path().join("data/apps/Failover/dnsApp.config");
    let (s, r) = e
        .call(
            "PUT",
            "/apps/Failover/config",
            Some(json!({"config": FAILOVER})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");

    // Reading it shows the secret as ********, comments and the rest as they were.
    let (s, r) = e.call("GET", "/apps/Failover/config", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let shown = r["config"].as_str().unwrap().to_string();
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("\"password\": \"********\""), "{shown}");
    assert!(
        shown.contains("// alerts") && shown.contains("alerts@example.com"),
        "{shown}"
    );

    // Sending it back unchanged keeps the secret.
    let (s, r) = e
        .call(
            "PUT",
            "/apps/Failover/config",
            Some(json!({"config": shown})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), FAILOVER);

    // The secret is not sent elsewhere: another SMTP server with the kept password is refused,
    // with a message naming the field, and nothing changes.
    let (s, r) = e
        .call(
            "PUT",
            "/apps/Failover/config",
            Some(json!({"config": shown.replace("smtp.example.com", "evil.example.net")})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(
        r["error"]
            .to_string()
            .contains("smtpServer changed: enter the password again"),
        "{r}"
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), FAILOVER);

    // A new value replaces it.
    let changed = shown.replace("********", "n3w pass");
    e.call(
        "PUT",
        "/apps/Failover/config",
        Some(json!({"config": changed})),
    )
    .await;
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("\"n3w pass\"")
    );

    // Users who only view apps (the Everyone role) may see the apps but not their
    // configurations or files.
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "viewer", "password": "viewer password"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/viewer/tokens",
            Some(json!({"name": "t"})),
        )
        .await;
    let viewer = t["token"].as_str().unwrap().to_string();
    let call = |method: &'static str, path: &'static str| {
        let (client, viewer) = (&e.client, viewer.clone());
        async move {
            client
                .raw(
                    method,
                    path,
                    &viewer,
                    "application/octet-stream",
                    Vec::new(),
                )
                .await
                .0
        }
    };
    assert_eq!(call("GET", "/apps").await, StatusCode::OK);
    assert_eq!(call("GET", "/apps/Failover").await, StatusCode::OK);
    assert_eq!(call("GET", "/apps/Failover/files").await, StatusCode::OK);
    assert_eq!(
        call("GET", "/apps/Failover/config").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call("GET", "/apps/Failover/files/data.txt").await,
        StatusCode::FORBIDDEN
    );
}

/// What the web form sends for `{name, enabled, smtpServer, password}` after an unrelated edit:
/// the same keys, an empty username allowed; the kept password stays.
#[tokio::test(flavor = "multi_thread")]
async fn kept_secret_survives_edits_that_do_not_move_it() {
    let e = Env::new(CONFIG).await;
    let file = e.client.dir.path().join("data/apps/Failover/dnsApp.config");
    let stored = r#"{"healthChecks": [], "webHooks": [], "emailAlerts": [
        {"name": "ops", "enabled": true, "smtpServer": "smtp.example.com", "password": "hunter2"}]}"#;
    let put = |config: String| {
        let e = &e;
        async move {
            e.call(
                "PUT",
                "/apps/Failover/config",
                Some(json!({"config": config})),
            )
            .await
        }
    };
    let (s, r) = put(stored.to_string()).await;
    assert_eq!(s, StatusCode::OK, "{r}");

    let edit = |extra: &str, enabled: bool| {
        format!(
            r#"{{"healthChecks": [], "webHooks": [], "emailAlerts": [{{"name": "ops", "enabled": {enabled},
            "smtpServer": "smtp.example.com", "password": "********"{extra}}}]}}"#
        )
    };
    // Unset values written as "" or null are the same as absent.
    for extra in [
        r#", "username": """#,
        r#", "username": null"#,
        r#", "mailFrom": "a@example.com""#,
    ] {
        let (s, r) = put(edit(extra, false)).await;
        assert_eq!(s, StatusCode::OK, "{extra}: {r}");
        assert!(
            std::fs::read_to_string(&file)
                .unwrap()
                .contains("\"hunter2\""),
            "{extra}"
        );
    }
    // A transport setting that was not there is a change: the password has to be entered again.
    let (s, r) = put(edit(r#", "smtpPort": 587"#, true)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(r["error"].to_string().contains("smtpPort changed"), "{r}");
    assert!(
        std::fs::read_to_string(&file)
            .unwrap()
            .contains("\"hunter2\"")
    );

    // Renaming the entry cannot keep the secret: refused, nothing written.
    let before = std::fs::read_to_string(&file).unwrap();
    let renamed = edit("", true).replace("\"ops\"", "\"ops2\"");
    let (s, r) = put(renamed).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    assert!(r["error"].to_string().contains("enter it again"), "{r}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
}

/// An app that does not start does not tell the secrets of its configuration, neither when
/// loaded nor in the answer to a save.
#[tokio::test(flavor = "multi_thread")]
async fn app_errors_do_not_leak_secrets() {
    let bad = r#"{"emailAlerts": [], "webHooks": [{"name": "w", "urls": ["ftp://hook:hookpw@h.example/x?tok=hooktok"]}],
        "healthChecks": [{"name": "c", "type": "https", "url": "ftp://user:userpw@c.example/p?key=querykey"}]}"#;
    let e = Env::with_files(CONFIG, &[("data/apps/Failover/dnsApp.config", bad)]).await;
    let secrets = ["hookpw", "hooktok", "userpw", "querykey"];
    let (_, r) = e.call("GET", "/apps/Failover", None).await;
    let error = r["error"].as_str().unwrap_or_default().to_string();
    assert!(error.contains("not a valid http(s) URL"), "{r}");
    for s in secrets {
        assert!(!error.contains(s), "{s} in {error}");
    }
    let (_, list) = e.call("GET", "/apps", None).await;
    for s in secrets {
        assert!(!list.to_string().contains(s), "{s} in {list}");
    }
    let (s, r) = e
        .call("PUT", "/apps/Failover/config", Some(json!({"config": bad})))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    for s in secrets {
        assert!(!r.to_string().contains(s), "{s} in {r}");
    }
}
