//! The zones endpoints against a real pipeline and zone store: changes answer at once, are
//! saved, and configured zone files stay read-only.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use netronym_proto::{Rcode, Rtype};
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

[[zone]]
name = "file.test"
file = "file.zone"
"#;

const FILE_ZONE: &str =
    "$TTL 300\n@ SOA ns hostmaster 1 3600 600 86400 60\n@ NS ns\nns A 192.0.2.53\n";

async fn env() -> Env {
    Env::with_files(CONFIG, &[("file.zone", FILE_ZONE)]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn primary_zone_and_records() {
    let e = env().await;
    let (status, z) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "Example.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    assert_eq!(
        (z["name"].clone(), z["kind"].clone(), z["source"].clone()),
        (json!("example.test."), json!("primary"), json!("store"))
    );
    assert_eq!(
        e.call(
            "POST",
            "/zones",
            Some(json!({"name": "example.test", "kind": "primary"}))
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    let (_, records) = e.call("GET", "/zones/example.test/records", None).await;
    let soa = records
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["type"] == "SOA")
        .unwrap();
    assert!(
        soa["rdata"]
            .as_str()
            .unwrap()
            .starts_with("ns1.netronym.test. hostmaster.netronym.test."),
        "{soa}"
    );
    assert_eq!(soa["ttl"], 900);

    // Add, answered authoritatively; structured data for forms.
    let (status, r) = e
        .call("POST", "/zones/example.test/records", Some(json!({"name": "www", "type": "a", "ttl": 300, "rdata": "192.0.2.1", "comments": "web"})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{r}");
    assert_eq!(
        (
            r["name"].clone(),
            r["rdata"].clone(),
            r["data"]["ipAddress"].clone()
        ),
        (
            json!("www.example.test."),
            json!("192.0.2.1"),
            json!("192.0.2.1")
        )
    );
    let m = e.query("www.example.test.", Rtype::A, ADDR).await;
    assert!(m.header.aa);
    assert_eq!(m.answers[0].rdata.to_string(), "192.0.2.1");
    let (_, r) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "@", "type": "MX", "rdata": "10 mail"})),
        )
        .await;
    assert_eq!(
        (r["ttl"].clone(), r["rdata"].clone()),
        (json!(3600), json!("10 mail.example.test.")),
        "default TTL, relative name"
    );

    // Bad input.
    let (status, body) = e
        .call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "www", "type": "A", "rdata": "not-an-ip"})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(
        e.call(
            "POST",
            "/zones/example.test/records",
            Some(json!({"name": "x.other.test.", "type": "A", "rdata": "192.0.2.9"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST,
        "outside the zone"
    );
    assert_eq!(
        e.call("GET", "/zones/nope.test/records", None).await.0,
        StatusCode::NOT_FOUND
    );

    // Update, filter, delete.
    let (status, r) = e
        .call(
            "PUT",
            "/zones/example.test/records",
            Some(json!({
                "old": {"name": "www", "type": "A", "rdata": "192.0.2.1"},
                "new": {"name": "www", "type": "A", "ttl": 60, "rdata": "192.0.2.2"}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        e.query("www.example.test.", Rtype::A, ADDR).await.answers[0]
            .rdata
            .to_string(),
        "192.0.2.2"
    );
    let (status, _) = e
        .call(
            "PUT",
            "/zones/example.test/records",
            Some(json!({
                "old": {"name": "www", "type": "A", "rdata": "192.0.2.1"},
                "new": {"name": "www", "type": "A", "rdata": "192.0.2.3"}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, only) = e
        .call("GET", "/zones/example.test/records?name=www&type=A", None)
        .await;
    assert_eq!(only.as_array().unwrap().len(), 1);
    assert_eq!(
        e.call(
            "DELETE",
            "/zones/example.test/records",
            Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.2"}))
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.query("www.example.test.", Rtype::A, ADDR).await.rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(
        e.call(
            "DELETE",
            "/zones/example.test/records",
            Some(json!({"name": "www", "type": "A", "rdata": "192.0.2.2"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    // Import and export.
    let (status, z) = e
        .call(
            "POST",
            "/zones/example.test/import",
            Some(json!({"zone_file": "api 300 A 192.0.2.7\napi 300 TXT \"hello\"\n"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{z}");
    let r = e
        .client
        .send(
            ADDR,
            "GET",
            "/zones/example.test/export",
            Some(&e.token),
            None,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let text = r.body.as_str().unwrap();
    assert!(
        text.contains("$ORIGIN example.test.")
            && text.contains("api.example.test.\t300\tIN\tTXT\t\"hello\"")
            || text.contains("\"hello\""),
        "{text}"
    );

    // Disable, enable, saved to the store.
    let (_, z) = e
        .call(
            "PATCH",
            "/zones/example.test",
            Some(json!({"disabled": true})),
        )
        .await;
    assert_eq!(z["disabled"], true);
    assert!(!e.query("api.example.test.", Rtype::A, ADDR).await.header.aa);
    let (_, z) = e
        .call("PATCH", "/zones/example.test", Some(json!({"disabled": false, "options": {"zone_transfer": "allow", "publish_zonemd": true}})))
        .await;
    assert_eq!(
        (
            z["disabled"].clone(),
            z["options"]["zone_transfer"].clone(),
            z["options"]["publish_zonemd"].clone()
        ),
        (json!(false), json!("allow"), json!(true))
    );
    assert_eq!(
        e.call(
            "PATCH",
            "/zones/example.test",
            Some(json!({"options": {"zone_transfer": "sometimes"}}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    e.zones.flush();
    let saved = e.client.dir.path().join("data/zones");
    let files: Vec<String> = std::fs::read_dir(&saved)
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        files.iter().any(|f| f.starts_with("example.test")),
        "{files:?}"
    );

    // A zone created from a zone file, then deleted.
    let (status, z) = e
        .call("POST", "/zones", Some(json!({"name": "two.test", "kind": "primary", "zone_file": "@ 300 SOA ns h 7 3600 600 86400 60\n@ 300 NS ns\nns 300 A 192.0.2.8\n"})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    assert_eq!(z["serial"], 7);
    assert_eq!(
        e.call("DELETE", "/zones/two.test", None).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        e.call("GET", "/zones/two.test", None).await.0,
        StatusCode::NOT_FOUND
    );
    e.zones.flush();
    let files: Vec<String> = std::fs::read_dir(&saved)
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !files.iter().any(|f| f.starts_with("two.test")),
        "{files:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn other_kinds_and_file_zones() {
    let e = env().await;
    let (_, list) = e.call("GET", "/zones", None).await;
    assert_eq!(list[0]["name"], "file.test.");
    assert_eq!(list[0]["source"], "file");
    let (status, body) = e
        .call(
            "POST",
            "/zones/file.test/records",
            Some(json!({"name": "x", "type": "A", "rdata": "192.0.2.1"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        e.call("DELETE", "/zones/file.test", None).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        e.call("GET", "/zones/file.test", None).await.0,
        StatusCode::OK
    );

    // Forwarder with an apex FWD record.
    let (status, z) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "corp.test", "kind": "forwarder", "forwarder": "udp 192.0.2.53"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    let (_, records) = e
        .call("GET", "/zones/corp.test/records?type=FWD", None)
        .await;
    assert!(
        records[0]["rdata"].as_str().unwrap().contains("192.0.2.53"),
        "{records}"
    );
    // A quoted address with a TLS name and its IP (as the quick select writes it).
    let (status, z) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "tls.test", "kind": "forwarder", "forwarder": "tls \"dns.google (8.8.8.8)\""})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    let (_, records) = e
        .call("GET", "/zones/tls.test/records?type=FWD", None)
        .await;
    assert!(
        records[0]["rdata"]
            .as_str()
            .unwrap()
            .contains("dns.google (8.8.8.8)"),
        "{records}"
    );
    assert_eq!(
        e.call(
            "POST",
            "/zones",
            Some(json!({"name": "bad.test", "kind": "primary", "forwarder": "udp 192.0.2.53"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // Catalog with a member.
    assert_eq!(
        e.call(
            "POST",
            "/zones",
            Some(json!({"name": "cat.test", "kind": "catalog"}))
        )
        .await
        .0,
        StatusCode::CREATED
    );
    let (status, z) = e
        .call("POST", "/zones", Some(json!({"name": "member.test", "kind": "primary", "options": {"catalog": "cat.test"}})))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    assert_eq!(z["catalog"], "cat.test.");
    let (_, records) = e
        .call("GET", "/zones/cat.test/records?type=PTR", None)
        .await;
    assert!(
        records
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["rdata"] == "member.test."),
        "{records}"
    );
    // Deleting the catalog releases its member.
    assert_eq!(
        e.call("DELETE", "/zones/cat.test", None).await.0,
        StatusCode::NO_CONTENT
    );
    let (_, z) = e.call("GET", "/zones/member.test", None).await;
    assert!(z.get("catalog").is_none(), "{z}");

    // Secondary: the primary does not answer.
    let secondary = json!({"name": "sec.test", "kind": "secondary", "options": {"primary_name_servers": ["127.0.0.1:9"]}});
    let (status, body) = e.call("POST", "/zones", Some(secondary.clone())).await;
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
    assert_eq!(
        e.call(
            "POST",
            "/zones",
            Some(json!({"name": "sec.test", "kind": "secondary"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST,
        "primaries required"
    );
    let mut forced = secondary;
    forced["ignore_soa_failure"] = json!(true);
    let (status, z) = e.call("POST", "/zones", Some(forced)).await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    assert_eq!(z["kind"], "secondary");
    assert!(z["refresh"].is_object());
    assert_eq!(
        e.call(
            "POST",
            "/zones/sec.test/refresh",
            Some(json!({"resync": true}))
        )
        .await
        .0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        e.call("POST", "/zones/corp.test/refresh", Some(json!({})))
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        e.call(
            "POST",
            "/zones/sec.test/records",
            Some(json!({"name": "x", "type": "A", "rdata": "192.0.2.1"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST,
        "secondary zones are not edited here"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn converting_zones() {
    let e = env().await;
    // A secondary (its primary never answers) taken over as the primary.
    let secondary = json!({"name": "sec.test", "kind": "secondary", "ignore_soa_failure": true,
        "options": {"primary_name_servers": ["127.0.0.1:9"]}});
    let (status, z) = e.call("POST", "/zones", Some(secondary)).await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    assert_eq!(z["conversions"], json!(["primary", "forwarder"]));
    let (status, r) = e
        .call(
            "POST",
            "/zones/sec.test/convert",
            Some(json!({"kind": "primary"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        r["converted"],
        json!([{"name": "sec.test.", "kind": "primary"}])
    );
    assert_eq!(r["unsigned"], json!([]));
    let (_, z) = e.call("GET", "/zones/sec.test", None).await;
    assert_eq!(z["kind"], "primary");
    assert!(z.get("refresh").is_none(), "no longer refreshed: {z}");
    assert_eq!(z["conversions"], json!(["forwarder"]));
    // Now it can be edited.
    let (status, _) = e
        .call(
            "POST",
            "/zones/sec.test/records",
            Some(json!({"name": "www", "type": "A", "ttl": 60, "rdata": "192.0.2.1"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);

    // Primary → forwarder → primary.
    let (status, r) = e
        .call(
            "POST",
            "/zones/sec.test/convert",
            Some(json!({"kind": "forwarder"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    let (_, z) = e.call("GET", "/zones/sec.test", None).await;
    assert_eq!(z["kind"], "forwarder");

    // Refused: the same kind, a conversion that doesn't exist, a file zone, a missing zone.
    for (zone, kind, want) in [
        ("sec.test", "forwarder", StatusCode::BAD_REQUEST),
        ("sec.test", "stub", StatusCode::BAD_REQUEST),
        ("file.test", "forwarder", StatusCode::CONFLICT),
        ("nope.test", "primary", StatusCode::NOT_FOUND),
    ] {
        let (status, r) = e
            .call(
                "POST",
                &format!("/zones/{zone}/convert"),
                Some(json!({"kind": kind})),
            )
            .await;
        assert_eq!(status, want, "{zone} → {kind}: {r}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn dnssec_signing_and_keys() {
    let e = env().await;
    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "signed.test", "kind": "primary"})),
    )
    .await;
    let (status, r) = e
        .call(
            "POST",
            "/zones/signed.test/dnssec/sign",
            Some(json!({"algorithm": "ecdsa"})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(r["zone"]["dnssec"], "nsec");
    assert_eq!(r["zone"]["keys"].as_array().unwrap().len(), 2);
    assert!(r["message"].as_str().unwrap().contains("DS"));
    let m = e.query("signed.test.", Rtype::DNSKEY, ADDR).await;
    assert_eq!(m.answers.len(), 2);
    let (_, ds) = e.call("GET", "/zones/signed.test/dnssec/ds", None).await;
    assert!(
        ds["records"][0].as_str().unwrap().contains("IN\tDS\t")
            || ds["records"][0].as_str().unwrap().contains(" DS "),
        "{ds}"
    );
    assert_eq!(
        e.call(
            "POST",
            "/zones/signed.test/dnssec/sign",
            Some(json!({"algorithm": "rot13"}))
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    let (_, r) = e
        .call(
            "PUT",
            "/zones/signed.test/dnssec/nx-proof",
            Some(json!({"nx_proof": "nsec3"})),
        )
        .await;
    assert_eq!(r["zone"]["dnssec"], "nsec3");
    let (status, _) = e
        .call(
            "PUT",
            "/zones/signed.test/dnssec/nx-proof",
            Some(json!({"nx_proof": "nsec3", "iterations": 1})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "parameters of an NSEC3 zone");
    // The DNSKEY TTL changes only once every key is Ready or Active.
    let (status, r) = e
        .call(
            "PUT",
            "/zones/signed.test/dnssec/dnskey-ttl",
            Some(json!({"ttl": 7200})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("Ready or Active"),
        "{r}"
    );

    let (_, r) = e
        .call(
            "POST",
            "/zones/signed.test/dnssec/keys",
            Some(json!({"type": "zsk"})),
        )
        .await;
    let keys = r["zone"]["keys"].as_array().unwrap();
    let new = keys
        .iter()
        .find(|k| k["state"] == "generated")
        .expect("a generated key");
    let tag = new["tag"].as_u64().unwrap();
    let (_, r) = e
        .call(
            "PUT",
            &format!("/zones/signed.test/dnssec/keys/{tag}/rollover-days"),
            Some(json!({"days": 60})),
        )
        .await;
    assert!(
        r["zone"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["tag"] == tag && k["rollover_days"] == 60),
        "{r}"
    );
    assert_eq!(
        e.call(
            "DELETE",
            &format!("/zones/signed.test/dnssec/keys/{tag}"),
            None
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        e.call(
            "DELETE",
            &format!("/zones/signed.test/dnssec/keys/{tag}"),
            None
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // Bring your own key.
    let pem = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../netronym-dnssec/tests/throwaway-keys/ed25519.pem"
    ))
    .unwrap();
    let body = json!({"type": "zsk", "algorithm": "eddsa", "pem": pem});
    let (status, r) = e
        .call(
            "POST",
            "/zones/signed.test/dnssec/keys/import",
            Some(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert!(
        r["message"].as_str().unwrap().starts_with("imported zsk"),
        "{r}"
    );
    assert!(
        r["zone"]["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["state"] == "generated" && k["algorithm"].to_string().contains("15")),
        "{r}"
    );
    let (status, r) = e
        .call("POST", "/zones/signed.test/dnssec/keys/import", Some(body))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        r["error"]["message"]
            .as_str()
            .unwrap()
            .contains("already has a key"),
        "{r}"
    );
    let (status, _) = e
        .call(
            "POST",
            "/zones/signed.test/dnssec/keys/import",
            Some(json!({"type": "zsk", "algorithm": "ecdsa", "pem": pem})),
        )
        .await;
    assert_eq!(
        status,
        StatusCode::BAD_REQUEST,
        "an Ed25519 key is not ECDSA"
    );

    assert_eq!(
        e.call("POST", "/zones/signed.test/dnssec/keys/1/explode", None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );

    // Safe unsign, cancel, then at once.
    let (_, r) = e
        .call("POST", "/zones/signed.test/dnssec/unsign", Some(json!({})))
        .await;
    assert!(r["zone"]["unsigning"].is_string(), "{r}");
    let (_, r) = e
        .call("POST", "/zones/signed.test/dnssec/cancel-unsign", None)
        .await;
    assert!(r["zone"].get("unsigning").is_none());
    let (_, r) = e
        .call(
            "POST",
            "/zones/signed.test/dnssec/unsign",
            Some(json!({"now": true})),
        )
        .await;
    assert_eq!(r["zone"]["dnssec"], "unsigned");
    assert_eq!(
        e.call("GET", "/zones/signed.test/dnssec/ds", None).await.0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ptr_glue_hints_clone_import_and_list_filters() {
    let e = env().await;
    for z in ["home.test", "other.test"] {
        let (status, v) = e
            .call(
                "POST",
                "/zones",
                Some(json!({"name": z, "kind": "primary"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{v}");
    }
    // A PTR needs a reverse zone; created on request.
    let a = json!({"name": "nas", "type": "A", "rdata": "192.168.7.10", "ptr": true});
    let (status, v) = e
        .call("POST", "/zones/home.test/records", Some(a.clone()))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
    let mut a2 = a.clone();
    a2["create_ptr_zone"] = json!(true);
    let (status, v) = e.call("POST", "/zones/home.test/records", Some(a2)).await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let (status, v) = e
        .call(
            "GET",
            "/zones/7.168.192.in-addr.arpa/records?type=PTR",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v[0]["name"], "10.7.168.192.in-addr.arpa.");
    assert_eq!(v[0]["rdata"], "nas.home.test.");
    let r = e
        .query("10.7.168.192.in-addr.arpa.", Rtype::PTR, ADDR)
        .await;
    assert_eq!(r.rcode, Rcode::NOERROR);
    let (status, _) = e
        .call(
            "POST",
            "/zones/home.test/records",
            Some(json!({"name": "x", "type": "TXT", "rdata": "\"t\"", "ptr": true})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Glue for an NS record, hints for HTTPS records.
    let (status, v) = e
        .call(
            "POST",
            "/zones/home.test/records",
            Some(json!({"name": "sub", "type": "NS", "rdata": "ns.sub.home.test.", "glue": ["192.0.2.9", "2001:db8::9"]})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["glue"], json!(["192.0.2.9", "2001:db8::9"]));
    let (status, _) = e
        .call(
            "POST",
            "/zones/home.test/records",
            Some(json!({"name": "y", "type": "A", "rdata": "192.0.2.1", "glue": ["192.0.2.2"]})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "glue only for NS");
    let (status, v) = e
        .call(
            "POST",
            "/zones/home.test/records",
            Some(json!({"name": "@", "type": "HTTPS", "rdata": "1 . alpn=h2", "auto_ipv4_hint": true})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    assert_eq!(v["auto_ipv4_hint"], true);
    // Answering a record marks it used.
    e.query("nas.home.test.", Rtype::A, ADDR).await;
    let (_, v) = e
        .call("GET", "/zones/home.test/records?name=nas&type=A", None)
        .await;
    assert!(v[0]["last_used"].as_u64().is_some(), "{v}");

    // Clone: records move under the new name; DNSSEC and the catalog do not come along.
    let (status, v) = e
        .call(
            "POST",
            "/zones/home.test/clone",
            Some(json!({"name": "copy.test"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{v}");
    let r = e.query("nas.copy.test.", Rtype::A, ADDR).await;
    assert_eq!(r.answers.len(), 1);
    let (status, _) = e
        .call(
            "POST",
            "/zones/home.test/clone",
            Some(json!({"name": "copy.test"})),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Import replacing the zone, keeping the file's serial.
    let (status, v) = e
        .call(
            "POST",
            "/zones/other.test/import",
            Some(json!({
                "zone_file": "@ 3600 SOA ns1.netronym.test. hostmaster.netronym.test. 4242 3600 600 86400 60\n@ 3600 NS ns1.netronym.test.\nwww 300 A 192.0.2.80\n",
                "replace_zone": true,
                "keep_serial": true
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["serial"], 4242);

    // List filters and paging.
    let (_, v) = e.call("GET", "/zones?filter=*.test", None).await;
    assert!(v.as_array().unwrap().len() >= 4);
    let (_, v) = e.call("GET", "/zones?filter=copy", None).await;
    assert_eq!(v.as_array().unwrap().len(), 1);
    let (_, v) = e
        .call("GET", "/zones?filter=in-addr.arpa&kind=primary", None)
        .await;
    assert_eq!(v[0]["name"], "7.168.192.in-addr.arpa.");
    let (_, all) = e.call("GET", "/zones", None).await;
    let (_, page) = e.call("GET", "/zones?offset=1&limit=2", None).await;
    assert_eq!(page.as_array().unwrap().len(), 2);
    assert_eq!(page[0]["name"], all[1]["name"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_ip_records_take_the_callers_address() {
    let e = env().await;
    let (status, z) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "dyn.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{z}");
    let (status, r) = e
        .call(
            "POST",
            "/zones/dyn.test/records",
            Some(json!({"name": "home", "type": "A", "rdata": "request-ip"})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{r}");
    assert_eq!(r["rdata"], ADDR);
    let (status, r) = e
        .call(
            "PUT",
            "/zones/dyn.test/records",
            Some(json!({
                "old": {"name": "home", "type": "A", "rdata": ADDR},
                "new": {"name": "home", "type": "A", "rdata": "request-ip-address", "ttl": 60}
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{r}");
    assert_eq!(
        (r["rdata"].clone(), r["ttl"].clone()),
        (json!(ADDR), json!(60))
    );
    for (rtype, why) in [("AAAA", "an IPv4 caller"), ("TXT", "not an address record")] {
        let (status, r) = e
            .call(
                "POST",
                "/zones/dyn.test/records",
                Some(json!({"name": "home", "type": rtype, "rdata": "request-ip"})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{why}: {r}");
    }
}
