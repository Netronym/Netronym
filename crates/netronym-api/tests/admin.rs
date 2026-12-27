//! Administration: users, roles, sessions, per-zone access lists and two-factor login.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use axum::http::StatusCode;
use common::{ADDR, Env};
use netronym_api::auth::totp;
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

async fn login(e: &Env, user: &str, password: &str, code: Option<&str>) -> (StatusCode, Value) {
    let mut body = json!({"username": user, "password": password, "cookie": false});
    if let Some(c) = code {
        body["totp"] = json!(c);
    }
    let r = e
        .client
        .send(ADDR, "POST", "/session", None, Some(body))
        .await;
    (r.status, r.body)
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

fn now_step() -> u64 {
    totp::step_at(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn users_roles_and_safety_rules() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e
        .call("POST", "/admin/roles", Some(json!({"name": "Zone editors", "description": "Edit zones", "permissions": {"zones": ["modify", "view", "view"]}})))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(r["permissions"]["zones"], json!(["view", "modify"]));
    assert_eq!(r["builtin"], false);
    let (s, _) = e
        .call(
            "POST",
            "/admin/roles",
            Some(json!({"name": "zone EDITORS"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, r) = e
        .call(
            "POST",
            "/admin/users",
            Some(
                json!({"username": "Bob", "password": "bob password", "groups": ["zone editors"]}),
            ),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    assert_eq!(
        (r["username"].as_str(), r["groups"].clone()),
        (Some("bob"), json!(["Zone editors"]))
    );
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "x", "password": "long enough", "groups": ["Nope"]})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "bob", "password": "long enough"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    let (s, r) = login(&e, "bob", "bob password", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["totp_enabled"], false);
    let bob = r["token"].as_str().unwrap().to_string();
    assert_eq!(
        as_user(&e, &bob, "GET", "/admin/users", None).await.0,
        StatusCode::FORBIDDEN
    );
    let (s, _) = as_user(
        &e,
        &bob,
        "POST",
        "/zones",
        Some(json!({"name": "bob.test", "kind": "primary"})),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);

    // Renaming a role carries its members along.
    let (s, r) = e
        .call(
            "PATCH",
            "/admin/roles/zone%20editors",
            Some(json!({"name": "Editors"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["members"], json!(["bob"]));
    let (_, r) = e.call("GET", "/admin/users/bob", None).await;
    assert_eq!(r["groups"], json!(["Editors"]));

    // Safety rules.
    for (method, path, body, status) in [
        ("DELETE", "/admin/users/admin", None, StatusCode::CONFLICT),
        (
            "PATCH",
            "/admin/users/admin",
            Some(json!({"disabled": true})),
            StatusCode::CONFLICT,
        ),
        (
            "PATCH",
            "/admin/users/admin",
            Some(json!({"groups": []})),
            StatusCode::CONFLICT,
        ),
        (
            "PATCH",
            "/admin/roles/Administrators",
            Some(json!({"description": "x"})),
            StatusCode::CONFLICT,
        ),
        (
            "PATCH",
            "/admin/roles/Everyone",
            Some(json!({"name": "All"})),
            StatusCode::CONFLICT,
        ),
        (
            "DELETE",
            "/admin/roles/Everyone",
            None,
            StatusCode::CONFLICT,
        ),
        (
            "DELETE",
            "/admin/roles/Administrators",
            None,
            StatusCode::CONFLICT,
        ),
        (
            "PATCH",
            "/admin/users/bob",
            Some(json!({"session_timeout_secs": 99_999_999})),
            StatusCode::BAD_REQUEST,
        ),
        (
            "PATCH",
            "/admin/users/nobody",
            Some(json!({})),
            StatusCode::NOT_FOUND,
        ),
    ] {
        let (s, r) = e.call(method, path, body).await;
        assert_eq!(s, status, "{method} {path}: {r}");
    }
    // A second administrator can take the first one's role away.
    let (s, _) = e
        .call(
            "PATCH",
            "/admin/users/bob",
            Some(json!({"groups": ["Administrators"]})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, r) = e
        .call("PATCH", "/admin/users/admin", Some(json!({"groups": []})))
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let (s, _) = e
        .call(
            "PATCH",
            "/admin/users/admin",
            Some(json!({"groups": ["Administrators"]})),
        )
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "no longer an administrator");
    let (s, _) = as_user(
        &e,
        &bob,
        "PATCH",
        "/admin/users/admin",
        Some(json!({"groups": ["Administrators"]})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);

    // Sessions: every user's, deletable; disabling a user ends their tokens.
    let (_, r) = e.call("GET", "/admin/sessions", None).await;
    assert!(r.as_array().unwrap().iter().any(|t| t["username"] == "bob"));
    let (s, r) = e
        .call("PATCH", "/admin/users/bob", Some(json!({"disabled": true})))
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(
        as_user(&e, &bob, "GET", "/session", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login(&e, "bob", "bob password", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    let (s, _) = e
        .call(
            "PATCH",
            "/admin/users/bob",
            Some(json!({"disabled": false, "password": "new bob password"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let (s, r) = login(&e, "bob", "new bob password", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let id = r["session_id"].as_str().unwrap().to_string();
    assert_eq!(
        e.call("DELETE", &format!("/admin/sessions/{id}"), None)
            .await
            .0,
        StatusCode::NO_CONTENT
    );

    let (s, _) = e.call("DELETE", "/admin/users/bob", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, _) = e.call("DELETE", "/admin/roles/Editors", None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, r) = e.call("GET", "/admin/roles", None).await;
    let names: Vec<&str> = r
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Administrators",
            "DNS Administrators",
            "DHCP Administrators",
            "Everyone"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_access_lists() {
    let e = Env::new(CONFIG).await;
    for z in ["a.test.", "b.test."] {
        let (s, _) = e
            .call(
                "POST",
                "/zones",
                Some(json!({"name": z, "kind": "primary"})),
            )
            .await;
        assert_eq!(s, StatusCode::CREATED);
    }
    e.call("POST", "/admin/users", Some(json!({"username": "carol", "password": "carol password", "groups": ["DNS Administrators"]}))).await;
    let carol = login(&e, "carol", "carol password", None).await.1["token"]
        .as_str()
        .unwrap()
        .to_string();
    let record = json!({"name": "www", "type": "A", "ttl": 60, "rdata": "192.0.2.1"});
    let zones = |t: String| {
        let e = &e;
        async move {
            let (_, r) = as_user(e, &t, "GET", "/zones", None).await;
            r.as_array()
                .unwrap()
                .iter()
                .map(|z| z["name"].as_str().unwrap().to_string())
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(zones(carol.clone()).await, ["a.test.", "b.test."]);

    // b.test: carol may only view it.
    let (s, r) = e
        .call(
            "PUT",
            "/zones/B.test./access",
            Some(json!({"access": {"users": {"Carol": ["view"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["access"]["users"]["carol"], json!(["view"]));
    let (s, _) = as_user(
        &e,
        &carol,
        "POST",
        "/zones/b.test/records",
        Some(record.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (_, r) = as_user(&e, &carol, "GET", "/zones/b.test", None).await;
    assert_eq!(r["my_access"], json!(["view"]));
    let (_, r) = as_user(&e, &carol, "GET", "/zones/a.test", None).await;
    assert_eq!(r["my_access"], json!(["view", "modify", "delete"]));
    let (s, _) = as_user(
        &e,
        &carol,
        "POST",
        "/zones/a.test/records",
        Some(record.clone()),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED);
    // a.test: only Administrators (always) and the DHCP role: carol loses it.
    let (s, _) = e
        .call(
            "PUT",
            "/zones/a.test/access",
            Some(json!({"access": {"groups": {"dhcp administrators": ["view"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(zones(carol.clone()).await, ["b.test."]);
    assert_eq!(
        as_user(&e, &carol, "GET", "/zones/a.test", None).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        e.call("GET", "/zones/a.test/records", None).await.0,
        StatusCode::OK,
        "administrators always"
    );
    assert_eq!(
        as_user(
            &e,
            &carol,
            "PUT",
            "/zones/a.test/access",
            Some(json!({"access": null}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (s, _) = e
        .call(
            "PUT",
            "/zones/a.test/access",
            Some(json!({"access": {"users": {"nobody": ["view"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Removed: the section permissions apply again.
    let (s, r) = e
        .call("PUT", "/zones/a.test/access", Some(json!({"access": null})))
        .await;
    assert_eq!((s, r["access"].clone()), (StatusCode::OK, Value::Null));
    assert_eq!(zones(carol.clone()).await, ["a.test.", "b.test."]);
    // Deleting the zone drops its list.
    assert_eq!(
        e.call("DELETE", "/zones/b.test", None).await.0,
        StatusCode::NO_CONTENT
    );
    e.call(
        "POST",
        "/zones",
        Some(json!({"name": "b.test", "kind": "primary"})),
    )
    .await;
    let (_, r) = e.call("GET", "/zones/b.test/access", None).await;
    assert_eq!(r["access"], Value::Null);
}

#[tokio::test(flavor = "multi_thread")]
async fn zone_access_lists_hold_for_every_spelling() {
    let e = Env::new(CONFIG).await;
    let (s, _) = e
        .call(
            "POST",
            "/zones",
            Some(json!({"name": "bank.test", "kind": "primary"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED);
    e.call("POST", "/admin/users", Some(json!({"username": "carol", "password": "carol password", "groups": ["DNS Administrators"]}))).await;
    let carol = login(&e, "carol", "carol password", None).await.1["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, _) = e
        .call(
            "PUT",
            "/zones/bank.test/access",
            Some(json!({"access": {"users": {"carol": ["view"]}}})),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    let record = json!({"name": "www", "type": "A", "ttl": 60, "rdata": "192.0.2.1"});
    // U+212A KELVIN SIGN folds to "k" under Unicode lower-casing: refused, not a way around
    // the list. ASCII case and a trailing dot reach the list as well.
    for spelling in ["ban%E2%84%AA.test", "BANK.test", "bank.test.", "Bank.Test."] {
        let (s, r) = as_user(
            &e,
            &carol,
            "POST",
            &format!("/zones/{spelling}/records"),
            Some(record.clone()),
        )
        .await;
        assert!(
            s == StatusCode::FORBIDDEN || s == StatusCode::BAD_REQUEST,
            "{spelling}: {s} {r}"
        );
        let (s, _) = as_user(&e, &carol, "DELETE", &format!("/zones/{spelling}"), None).await;
        assert!(
            s == StatusCode::FORBIDDEN || s == StatusCode::BAD_REQUEST,
            "{spelling}: {s}"
        );
    }
    let (s, _) = as_user(&e, &carol, "GET", "/zones/bank.test", None).await;
    assert_eq!(s, StatusCode::OK, "her view access still works");
}

#[tokio::test(flavor = "multi_thread")]
async fn two_factor_login() {
    let e = Env::new(CONFIG).await;
    e.call(
        "POST",
        "/admin/users",
        Some(json!({"username": "dave", "password": "dave password"})),
    )
    .await;
    let dave = login(&e, "dave", "dave password", None).await.1["token"]
        .as_str()
        .unwrap()
        .to_string();
    let (s, r) = as_user(&e, &dave, "POST", "/session/totp", None).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let secret = r["secret"].as_str().unwrap().to_string();
    assert!(
        r["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Netronym:dave?secret=")
    );
    assert!(r["qr_svg"].as_str().unwrap().contains("<svg"));
    // Pending: logins don't need a code yet.
    assert_eq!(
        login(&e, "dave", "dave password", None).await.0,
        StatusCode::OK
    );
    let (s, _) = as_user(
        &e,
        &dave,
        "POST",
        "/session/totp/confirm",
        Some(json!({"code": "000000"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let step = now_step();
    let code = |st: u64| format!("{:06}", totp::code(&secret, st).unwrap());
    let (s, r) = as_user(
        &e,
        &dave,
        "POST",
        "/session/totp/confirm",
        Some(json!({"code": code(step)})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    let recovery: Vec<String> = serde_json::from_value(r["recovery_codes"].clone()).unwrap();
    assert_eq!(recovery.len(), 10);
    let (_, r) = as_user(&e, &dave, "GET", "/session", None).await;
    assert_eq!(
        (r["totp_enabled"].clone(), r["recovery_codes_left"].clone()),
        (json!(true), json!(10))
    );
    assert_eq!(
        as_user(&e, &dave, "POST", "/session/totp", None).await.0,
        StatusCode::CONFLICT
    );

    let (s, r) = login(&e, "dave", "dave password", None).await;
    assert_eq!(
        (s, r["error"]["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("totp_required"))
    );
    let (s, r) = login(&e, "dave", "dave password", Some(&code(step))).await;
    assert_eq!(
        (s, r["error"]["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("totp_invalid")),
        "used once"
    );
    let (s, r) = login(&e, "dave", "dave password", Some(&code(step + 1))).await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["totp_enabled"], true);
    let (s, _) = login(
        &e,
        "dave",
        "dave password",
        Some(&recovery[0].to_uppercase()),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login(&e, "dave", "dave password", Some(&recovery[0])).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a recovery code works once");
    let (_, r) = e.call("GET", "/admin/users/dave", None).await;
    assert_eq!(r["totp_enabled"], true);

    // An administrator resets it for a user who lost the device.
    let (s, r) = e
        .call(
            "PATCH",
            "/admin/users/dave",
            Some(json!({"reset_totp": true})),
        )
        .await;
    assert_eq!(
        (s, r["totp_enabled"].clone()),
        (StatusCode::OK, json!(false))
    );
    let (s, r) = login(&e, "dave", "dave password", None).await;
    assert_eq!(s, StatusCode::OK);
    let dave = r["token"].as_str().unwrap().to_string();
    // Turning it off needs the password.
    as_user(&e, &dave, "POST", "/session/totp", None).await;
    let (s, _) = as_user(
        &e,
        &dave,
        "DELETE",
        "/session/totp",
        Some(json!({"password": "wrong password"})),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = as_user(
        &e,
        &dave,
        "DELETE",
        "/session/totp",
        Some(json!({"password": "dave password"})),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_user_tokens_for_users_and_profile() {
    let e = Env::new(CONFIG).await;
    let (s, r) = e
        .call(
            "POST",
            "/admin/users",
            Some(json!({"username": "carol", "password": "carol password"})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{r}");
    let (_, r) = login(&e, "carol", "carol password", None).await;
    let carol = r["token"].as_str().unwrap().to_string();

    // A service token made by an administrator works with carol's permissions.
    let (s, t) = e
        .call(
            "POST",
            "/admin/users/carol/tokens",
            Some(json!({"name": "backup script", "expires_in_days": 30})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    let script = t["token"].as_str().unwrap().to_string();
    let (s, me) = as_user(&e, &script, "GET", "/session", None).await;
    assert_eq!(s, StatusCode::OK, "{me}");
    assert_eq!(me["username"], "carol");
    for bad in [
        json!({"name": ""}),
        json!({"name": "x", "expires_in_days": 0}),
    ] {
        assert_eq!(
            e.call("POST", "/admin/users/carol/tokens", Some(bad))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        e.call(
            "POST",
            "/admin/users/nobody/tokens",
            Some(json!({"name": "x"}))
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        as_user(
            &e,
            &carol,
            "POST",
            "/admin/users/carol/tokens",
            Some(json!({"name": "x"}))
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // Renaming keeps her sessions and tokens.
    let (s, r) = e
        .call(
            "PATCH",
            "/admin/users/carol",
            Some(json!({"username": "Caroline"})),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{r}");
    assert_eq!(r["username"], "caroline");
    assert_eq!(
        e.call("GET", "/admin/users/carol", None).await.0,
        StatusCode::NOT_FOUND
    );
    let (s, me) = as_user(&e, &script, "GET", "/session", None).await;
    assert_eq!(
        (s, me["username"].clone()),
        (StatusCode::OK, json!("caroline"))
    );
    assert_eq!(
        login(&e, "caroline", "carol password", None).await.0,
        StatusCode::OK
    );
    let (s, _) = e
        .call(
            "PATCH",
            "/admin/users/caroline",
            Some(json!({"username": "admin"})),
        )
        .await;
    assert_eq!(s, StatusCode::CONFLICT);

    // Her own profile.
    let (s, me) = as_user(
        &e,
        &carol,
        "PATCH",
        "/session",
        Some(json!({"display_name": "Caroline K", "session_timeout_secs": 3600})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{me}");
    let (_, u) = e.call("GET", "/admin/users/caroline", None).await;
    assert_eq!(
        (u["display_name"].clone(), u["session_timeout_secs"].clone()),
        (json!("Caroline K"), json!(3600))
    );
    assert_eq!(
        as_user(
            &e,
            &carol,
            "PATCH",
            "/session",
            Some(json!({"groups": ["Administrators"]}))
        )
        .await
        .0,
        StatusCode::UNPROCESSABLE_ENTITY,
        "no way to change her own permissions"
    );
}
