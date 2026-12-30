//! The record kinds, zone aliases, DNSBL lists and files, and GeoIP databases: what each
//! endpoint offers, who may use it, and that DNS answers follow.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use netronym_proto::{Rcode, Rdata, Rtype};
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
"#;

/// A token of a user with `permissions` (an empty list: only the Everyone role's).
async fn user_token(e: &Env, name: &str, permissions: Value) -> String {
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": format!("{name} role"), "description": "t", "permissions": permissions})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": name, "password": "user password", "groups": [format!("{name} role")]})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let (_, t) = e
        .call(
            "POST",
            &format!("/admin/users/{name}/tokens"),
            Some(json!({"name": "t"})),
        )
        .await;
    t["token"].as_str().unwrap().to_string()
}

async fn as_user(
    e: &Env,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let r = e.client.send(ADDR, method, path, Some(token), body).await;
    (r.status, r.body)
}

async fn zone(e: &Env) {
    let (s, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "example.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
}

async fn add(e: &Env, name: &str, rdata: &str) -> Value {
    let (s, r) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": name, "type": "APP", "ttl": 60, "rdata": rdata})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    r
}

#[tokio::test(flavor = "multi_thread")]
async fn kinds_suggestions_and_unknown_records() {
    let e = Env::new(CONFIG).await;
    zone(&e).await;
    let (_, t) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "viewer", "password": "viewer password"})),
        )
        .await;
    let _ = t;
    let (_, t) = e
        .call(
            "POST",
            "/admin/users/viewer/tokens",
            Some(json!({"name": "t"})),
        )
        .await;
    let viewer = t["token"].as_str().unwrap().to_string();

    // An Everyone member (Zones view) sees the kinds.
    let (s, r) = as_user(&e, &viewer, "GET", "/record-kinds", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let kinds = r["kinds"].as_array().unwrap();
    assert_eq!(kinds.len(), 14, "{r}");
    let failover = kinds
        .iter()
        .find(|k| k["id"] == "failover_address")
        .unwrap();
    assert_eq!(failover["technitium_app"], "Failover");
    assert_eq!(failover["class_path"], "Failover.Address");
    assert!(
        failover["template"]
            .as_str()
            .unwrap()
            .contains("healthCheck")
    );
    assert_eq!(failover["settings"], "health_checks");
    assert!(failover.get("error").is_none(), "{failover}");
    let names: Vec<&str> = r["suggestions"]["health_checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["ping", "tcp80", "tcp443", "http", "https"]);
    let geo = kinds
        .iter()
        .find(|k| k["id"] == "geo_country_address")
        .unwrap();
    assert!(geo["error"].as_str().unwrap().contains("MaxMind"), "{geo}");
    assert_eq!(geo["settings"], "geoip");

    // Records show their kind; ones this build lacks have none and are kept as they are.
    let r = add(&e, "fo", "\"Failover\" \"Failover.Address\" -").await;
    assert_eq!(r["kind"], "failover_address");
    let split = "\"Split Horizon\" \"SplitHorizon.SimpleAddress\" -";
    let foo = "\"Foo\" \"Bar.Baz\" -";
    for (name, rdata) in [("sh", split), ("foo", foo)] {
        let r = add(&e, name, rdata).await;
        assert!(r.get("kind").is_none(), "{r}");
        assert_eq!(r["rdata"], rdata);
        // Saved again unchanged, it stays as it is.
        let (s, r) = e
            .call(
                "PUT",
                "/zones/example.test/records",
                Some(json!({
                    "old": {"name": name, "type": "APP", "rdata": rdata},
                    "new": {"name": name, "type": "APP", "ttl": 60, "rdata": rdata}
                })),
            )
            .await;
        assert_eq!(s, StatusCode::OK, "{r}");
        assert!(r.get("kind").is_none(), "{r}");
        let (_, list) = e
            .call(
                "GET",
                &format!("/zones/example.test/records?name={name}&type=APP"),
                None,
            )
            .await;
        assert_eq!(list[0]["rdata"], rdata, "{list}");
    }
    let m = e.query("sh.example.test.", Rtype::A, ADDR).await;
    assert_eq!(m.rcode, Rcode::SERVFAIL, "a record type this build lacks");

    // /apps is gone, and so is the apps permission.
    let (s, _) = e.call("GET", "/apps", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, r) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "old", "description": "t", "permissions": {"apps": ["view"]}})),
        )
        .await;
    // A serde error, answered like any other invalid body.
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{r}");
    assert!(r.to_string().contains("unknown variant `apps`"), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_aliases() {
    let e = Env::new(CONFIG).await;
    zone(&e).await;
    let (s, r) = e.call("GET", "/zone-aliases", None).await;
    assert_eq!((s, r), (StatusCode::OK, json!([])));
    let q = async || e.query("www.alias.test.", Rtype::A, ADDR).await;
    assert_eq!(q().await.rcode, Rcode::REFUSED);
    let (s, r) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.80"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");

    let (s, r) = e
        .call(
            "PUT",
            "/zone-aliases",
            Some(json!([{"name": "alias.test", "zone": "example.test"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_ne!(
        r[0]["enabled"],
        json!(false),
        "enabled unless it says no: {r}"
    );
    let m = q().await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(matches!(&m.answers[0].rdata, Rdata::A(a) if a.to_string() == "192.0.2.80"));
    let text = e.file();
    assert!(
        text.contains("[[zone_aliases.alias]]") && text.contains("name = \"alias.test\""),
        "{text}"
    );

    // Invalid lists change nothing.
    let (s, _) = e
        .call(
            "PUT",
            "/zone-aliases",
            Some(json!([{"name": "same.test", "zone": "same.test"}])),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(q().await.rcode, Rcode::NOERROR);

    // Only Zones modify may change them; viewing needs Zones view.
    let viewer = user_token(&e, "viewer", json!({"zones": ["view"]})).await;
    let (s, _) = as_user(&e, &viewer, "GET", "/zone-aliases", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = as_user(&e, &viewer, "PUT", "/zone-aliases", Some(json!([]))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, r) = e.call("PUT", "/zone-aliases", Some(json!([]))).await;
    assert_eq!((s, r), (StatusCode::OK, json!([])));
    assert_eq!(q().await.rcode, Rcode::REFUSED);
    assert!(!e.file().contains("zone_aliases"));
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_aliases_follow_zone_access_lists() {
    let e = Env::new(CONFIG).await;
    zone(&e).await;
    let (s, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "other.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    let editor = user_token(&e, "editor", json!({"zones": ["view", "modify"]})).await;
    let keeper = user_token(&e, "keeper", json!({"zones": ["view", "modify"]})).await;
    // example.test: only keeper may use it; other.test: no list of its own.
    let (s, r) = e
        .call(
            "PUT",
            "/zones/example.test/access",
            Some(json!({"access": {"users": {"keeper": ["view", "modify"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let put = |t: String, body: Value| {
        let e = &e;
        async move { as_user(e, &t, "PUT", "/zone-aliases", Some(body)).await.0 }
    };
    let hijack = json!([{"name": "example.test", "zone": "other.test"}]);
    let below = json!([{"name": "www.example.test", "zone": "other.test"}]);
    let from_denied = json!([{"name": "alias.test", "zone": "example.test"}]);
    for body in [hijack.clone(), below, from_denied.clone()] {
        assert_eq!(put(editor.clone(), body).await, StatusCode::FORBIDDEN);
    }
    let (_, r) = e.call("GET", "/zone-aliases", None).await;
    assert_eq!(r, json!([]));

    // An alias elsewhere to a zone the user may view is theirs to make.
    let ok = json!([{"name": "alias.test", "zone": "other.test"}]);
    assert_eq!(put(editor.clone(), ok.clone()).await, StatusCode::OK);

    // Dropping or changing an alias of a zone the user is denied is refused too.
    let (s, _) = e.call("PUT", "/zone-aliases", Some(hijack.clone())).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(put(editor.clone(), json!([])).await, StatusCode::FORBIDDEN);
    assert_eq!(put(editor.clone(), ok).await, StatusCode::FORBIDDEN);
    let (_, r) = e.call("GET", "/zone-aliases", None).await;
    assert_eq!(r[0]["name"], "example.test");

    // A user the list names may drop it, and an administrator add one.
    assert_eq!(put(keeper.clone(), json!([])).await, StatusCode::OK);
    assert_eq!(put(keeper, hijack.clone()).await, StatusCode::OK);
    let (s, _) = e.call("PUT", "/zone-aliases", Some(from_denied)).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn dnsbl_lists_and_files() {
    let e = Env::new(CONFIG).await;
    zone(&e).await;
    add(
        &e,
        "dnsbl",
        "\"DNS Block List (DNSBL)\" \"DnsBlockList.App\" eyJkbnNCbG9ja0xpc3RzIjogWyJibDEiXX0=",
    )
    .await;
    let q = async || {
        e.query("66.2.0.192.dnsbl.example.test.", Rtype::A, ADDR)
            .await
    };
    assert_eq!(q().await.rcode, Rcode::NXDOMAIN);

    let put_file = |name: &str, text: &str| {
        let e = &e;
        let (name, text) = (name.to_string(), text.as_bytes().to_vec());
        async move {
            e.client
                .raw(
                    "PUT",
                    &format!("/dnsbl/files/{name}"),
                    &e.token,
                    "text/plain",
                    text,
                )
                .await
        }
    };
    let (s, _, body) = put_file("ip.txt", "192.0.2.66\n").await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (s, r) = e
        .call(
            "PUT",
            "/dnsbl",
            Some(json!([{"name": "bl1", "type": "ip", "file": "ip.txt"}])),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["files"][0]["name"], "ip.txt");
    let m = q().await;
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(matches!(&m.answers[0].rdata, Rdata::A(a) if a.to_string() == "127.0.0.2"));
    let (s, _, text) = e
        .client
        .raw("GET", "/dnsbl/files/ip.txt", &e.token, "text/plain", vec![])
        .await;
    assert_eq!((s, text), (StatusCode::OK, b"192.0.2.66\n".to_vec()));

    // A changed file applies at once.
    put_file("ip.txt", "192.0.2.99\n").await;
    assert_eq!(q().await.rcode, Rcode::NXDOMAIN);

    // Names that are not plain are refused.
    for bad in [".hidden", "a%2Fb", "..", "x%20y"] {
        let (s, _, _) = put_file(bad, "x").await;
        assert!(
            s == StatusCode::BAD_REQUEST || s == StatusCode::NOT_FOUND,
            "{bad}: {s}"
        );
    }
    let (s, _, _) = put_file(".hidden", "x").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = e
        .call(
            "PUT",
            "/dnsbl",
            Some(json!([{"name": "bad", "type": "ip", "file": "../x"}])),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!e.data_dir.join("x").exists());

    // Users: Zones modify without delete may not delete files; view-only may not change.
    let editor = user_token(&e, "editor", json!({"zones": ["view", "modify"]})).await;
    let (s, _) = as_user(&e, &editor, "DELETE", "/dnsbl/files/ip.txt", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let viewer = user_token(&e, "viewer", json!({"zones": ["view"]})).await;
    let (s, _) = as_user(&e, &viewer, "GET", "/dnsbl", None).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = as_user(&e, &viewer, "PUT", "/dnsbl", Some(json!([]))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _) = e.call("DELETE", "/dnsbl/files/ip.txt", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = e.call("DELETE", "/dnsbl/files/ip.txt", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, r) = e.call("GET", "/dnsbl", None).await;
    assert_eq!(r["files"], json!([]));
    assert_eq!(r["lists"][0]["name"], "bl1");
}

/// A valid MaxMind database of `database_type` with no addresses in it.
fn mmdb(database_type: &str) -> Vec<u8> {
    fn ctrl(kind: u8, len: usize) -> Vec<u8> {
        assert!(len < 29);
        if kind <= 7 {
            vec![kind << 5 | len as u8]
        } else {
            vec![len as u8, kind - 7]
        }
    }
    fn string(s: &str) -> Vec<u8> {
        [ctrl(2, s.len()), s.as_bytes().to_vec()].concat()
    }
    fn uint(kind: u8, v: u64) -> Vec<u8> {
        let bytes: Vec<u8> = v
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        [ctrl(kind, bytes.len()), bytes].concat()
    }
    let mut meta = ctrl(7, 9);
    for (key, value) in [
        ("node_count", uint(6, 1)),
        ("record_size", uint(5, 24)),
        ("ip_version", uint(5, 4)),
        ("database_type", string(database_type)),
        ("languages", [ctrl(11, 1), string("en")].concat()),
        ("binary_format_major_version", uint(5, 2)),
        ("binary_format_minor_version", uint(5, 0)),
        ("build_epoch", uint(9, 1_700_000_000)),
        (
            "description",
            [ctrl(7, 1), string("en"), string("test")].concat(),
        ),
    ] {
        meta.extend(string(key));
        meta.extend(value);
    }
    // One node whose two records both say "no data", then the 16-byte separator.
    let mut db = vec![0, 0, 1, 0, 0, 1];
    db.extend([0u8; 16]);
    db.extend(b"\xab\xcd\xefMaxMind.com");
    db.extend(meta);
    db
}

#[tokio::test(flavor = "multi_thread")]
async fn geoip_databases() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e.call("GET", "/settings/geoip", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        (&r["files"], &r["country"], &r["city"], &r["asn"]),
        (&json!([]), &json!(false), &json!(false), &json!(false))
    );
    assert!(r["error"].as_str().unwrap().contains("MaxMind"), "{r}");

    let put = |name: &str| {
        let e = &e;
        let name = name.to_string();
        async move {
            e.client
                .raw(
                    "PUT",
                    &format!("/settings/geoip/files/{name}"),
                    &e.token,
                    "application/octet-stream",
                    b"not a database".to_vec(),
                )
                .await
        }
    };
    let (s, _, _) = put("evil.mmdb").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!e.data_dir.join("geoip/evil.mmdb").exists());
    // Bytes that are no database are refused, and a stored file is left alone.
    let (s, _, _) = put("GeoLite2-Country.mmdb").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(!e.data_dir.join("geoip/GeoLite2-Country.mmdb").exists());

    let put_bytes = |name: &str, bytes: Vec<u8>| {
        let e = &e;
        let name = name.to_string();
        async move {
            e.client
                .raw(
                    "PUT",
                    &format!("/settings/geoip/files/{name}"),
                    &e.token,
                    "application/octet-stream",
                    bytes,
                )
                .await
        }
    };
    let (s, _, body) = put_bytes("GeoLite2-Country.mmdb", mmdb("GeoLite2-Country")).await;
    assert_eq!(s, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let r: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(r["country"], true);
    assert_eq!(r["files"][0]["name"], "GeoLite2-Country.mmdb");
    let stored = std::fs::read(e.data_dir.join("geoip/GeoLite2-Country.mmdb")).unwrap();
    assert_eq!(stored, mmdb("GeoLite2-Country"));

    // A database of another kind, or garbage, does not replace the working one.
    let (s, _, body) = put_bytes("GeoLite2-Country.mmdb", mmdb("GeoLite2-City")).await;
    assert_eq!(
        s,
        StatusCode::BAD_REQUEST,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let (s, _, _) = put("GeoLite2-Country.mmdb").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        std::fs::read(e.data_dir.join("geoip/GeoLite2-Country.mmdb")).unwrap(),
        stored
    );
    let (s, _, _) = put_bytes("GeoLite2-ASN.mmdb", mmdb("GeoLite2-ASN")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = put_bytes("GeoIP2-ISP.mmdb", mmdb("GeoIP2-ISP")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = put_bytes("GeoIP2-City.mmdb", mmdb("GeoIP2-City")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, _) = put_bytes("GeoIP2-City.mmdb", mmdb("GeoLite2-ASN")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // Only Settings may change them.
    let zones_only = user_token(&e, "zoner", json!({"zones": ["view", "modify", "delete"]})).await;
    let (s, _) = as_user(&e, &zones_only, "GET", "/settings/geoip", None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = as_user(
        &e,
        &zones_only,
        "DELETE",
        "/settings/geoip/files/GeoLite2-Country.mmdb",
        None,
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, r) = e
        .call(
            "DELETE",
            "/settings/geoip/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["country"], false);
    assert_eq!(r["files"].as_array().unwrap().len(), 3, "{r}");
    let (s, _) = e
        .call(
            "DELETE",
            "/settings/geoip/files/GeoLite2-Country.mmdb",
            None,
        )
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}
