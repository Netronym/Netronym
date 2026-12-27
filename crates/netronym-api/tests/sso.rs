//! Single sign-on against a mock OpenID Connect provider (discovery, JWKS, token endpoint) on
//! loopback.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::{StatusCode, header};
use axum::routing::{get, post};
use common::Client;
use netronym_api::ApiState;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};

fn enc(b: &[u8]) -> String {
    data_encoding::BASE64URL_NOPAD.encode(b)
}

/// The provider: codes waiting to be exchanged (code → claims besides the standard ones).
struct Idp {
    issuer: String,
    key: EcdsaKeyPair,
    codes: Mutex<HashMap<String, Value>>,
    /// Signs with a key the JWKS does not list.
    wrong_key: Option<EcdsaKeyPair>,
}

fn key() -> EcdsaKeyPair {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap()
}

impl Idp {
    fn jwt(&self, claims: &Value) -> String {
        let h = enc(br#"{"alg":"ES256","kid":"k1","typ":"JWT"}"#);
        let p = enc(claims.to_string().as_bytes());
        let signer = self.wrong_key.as_ref().unwrap_or(&self.key);
        let sig = signer
            .sign(
                &ring::rand::SystemRandom::new(),
                format!("{h}.{p}").as_bytes(),
            )
            .unwrap();
        format!("{h}.{p}.{}", enc(sig.as_ref()))
    }
}

async fn start_idp() -> Arc<Mutex<Option<Arc<Idp>>>> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let idp = Arc::new(Idp {
        issuer: issuer.clone(),
        key: key(),
        codes: Mutex::new(HashMap::new()),
        wrong_key: None,
    });
    let slot = Arc::new(Mutex::new(Some(idp)));
    let s = slot.clone();
    let app = axum::Router::new()
        .route(
            "/.well-known/openid-configuration",
            get({
                let issuer = issuer.clone();
                move || async move {
                    axum::Json(json!({
                        "issuer": issuer,
                        "authorization_endpoint": format!("{issuer}/authorize"),
                        "token_endpoint": format!("{issuer}/token"),
                        "jwks_uri": format!("{issuer}/jwks"),
                    }))
                }
            }),
        )
        .route(
            "/jwks",
            get({
                let s = s.clone();
                move || async move {
                    let idp = s.lock().unwrap().clone().unwrap();
                    let point = idp.key.public_key().as_ref().to_vec();
                    axum::Json(json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
                        "x": enc(&point[1..33]), "y": enc(&point[33..])}]}))
                }
            }),
        )
        .route(
            "/token",
            post({
                let s = s.clone();
                move |body: String| async move {
                    let idp = s.lock().unwrap().clone().unwrap();
                    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
                        .into_owned()
                        .collect();
                    assert_eq!(form["client_secret"], "s3cret");
                    assert!(form["code_verifier"].len() >= 43, "PKCE");
                    let Some(claims) = idp.codes.lock().unwrap().remove(&form["code"]) else {
                        return (
                            StatusCode::BAD_REQUEST,
                            axum::Json(json!({"error": "invalid_grant", "error_description": "unknown code"})),
                        );
                    };
                    (StatusCode::OK, axum::Json(json!({"access_token": "x", "token_type": "Bearer", "id_token": idp.jwt(&claims)})))
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    slot
}

fn state(issuer: &str, dir: &std::path::Path) -> Arc<ApiState> {
    let mut map = std::collections::BTreeMap::new();
    map.insert("dns-admins".to_string(), "Administrators".to_string());
    let oidc = netronym_server::config::OidcConfig {
        enabled: true,
        issuer: issuer.to_string(),
        client_id: "netronym".into(),
        client_secret: "s3cret".into(),
        allow_signup: true,
        group_map: map,
        ..Default::default()
    };
    let http = netronym_client::http::HttpSettings {
        tls: netronym_client::TlsSettings::system(),
        resolver: Arc::new(netronym_client::SystemResolver),
        ipv6_mode: netronym_client::Ipv6Mode::Disabled,
        proxy: None,
        timeout: std::time::Duration::from_secs(5),
        max_size: 1 << 20,
        user_agent: "netronym-test".into(),
    };
    Arc::new(
        ApiState::open(dir)
            .unwrap()
            .with_external_auth(Some(oidc), None, http),
    )
}

/// Starts a sign-in: the provider URL's parameters and the state cookie.
async fn begin(c: &Client) -> (HashMap<String, String>, String) {
    let r = c
        .send_with(
            "192.0.2.9",
            "GET",
            "/session/oidc/login?return_to=/zones",
            None,
            None,
            &[("host", "dns.test:8053")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.headers[header::LOCATION].to_str().unwrap();
    let url = url::Url::parse(loc).unwrap();
    let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
    let cookie = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        cookie.contains("SameSite=Lax") && cookie.contains("HttpOnly"),
        "{cookie}"
    );
    let cookie = cookie.split(';').next().unwrap().to_string();
    (q, cookie)
}

/// The provider's redirect back; returns where the page continues and its cookies.
async fn callback(c: &Client, state: &str, code: &str, cookie: &str) -> (String, Vec<String>) {
    let r = c
        .send_with(
            "192.0.2.9",
            "GET",
            &format!("/session/oidc/callback?state={state}&code={code}"),
            None,
            None,
            &[("cookie", cookie)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let html = r.body.as_str().unwrap().to_string();
    let to = html
        .split("url=")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .unwrap()
        .replace("&amp;", "&");
    let cookies = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_string())
        .collect();
    (to, cookies)
}

#[tokio::test(flavor = "multi_thread")]
async fn single_sign_on() {
    let slot = start_idp().await;
    let idp = slot.lock().unwrap().clone().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let st = state(&idp.issuer, dir.path());
    let c = Client::with_state(dir, st);
    let token = c.admin_token().await;
    let r = c.send("192.0.2.9", "GET", "/status", None, None).await;
    assert_eq!(r.body["sso"], true);

    let claims = |nonce: &str, user: &str, groups: &[&str]| {
        json!({"iss": idp.issuer, "aud": "netronym", "exp": jiff::Timestamp::now().as_second() + 300,
            "iat": jiff::Timestamp::now().as_second(), "nonce": nonce, "sub": user,
            "preferred_username": user, "name": "Alice Example", "groups": groups})
    };

    // A mapped user signs up and lands where they were going, signed in.
    let (q, cookie) = begin(&c).await;
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(
        q["redirect_uri"],
        "http://dns.test:8053/api/v1/session/oidc/callback"
    );
    idp.codes
        .lock()
        .unwrap()
        .insert("c1".into(), claims(&q["nonce"], "Alice", &["dns-admins"]));
    let (to, cookies) = callback(&c, &q["state"], "c1", &cookie).await;
    assert_eq!(to, "/zones");
    let session = cookies
        .iter()
        .find(|c| c.starts_with("netronym_session="))
        .expect("a session cookie");
    assert!(session.contains("SameSite=Strict"));
    let session = session.split(';').next().unwrap();
    let r = c
        .send("192.0.2.9", "GET", "/session", Some(session), None)
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        (r.body["username"].clone(), r.body["display_name"].clone()),
        (json!("alice"), json!("Alice Example"))
    );
    let r = c
        .send("127.0.0.1", "GET", "/admin/users/alice", Some(&token), None)
        .await;
    assert_eq!(r.body["groups"], json!(["Administrators"]), "{}", r.body);
    assert_eq!(r.body["source"], "oidc");
    // No local password: the password login refuses.
    let r = c
        .send(
            "192.0.2.10",
            "POST",
            "/session",
            None,
            Some(json!({"username": "alice", "password": "anything long"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    // The state is used once, and only with its browser's cookie.
    let (to, _) = callback(&c, &q["state"], "c1", &cookie).await;
    assert!(to.starts_with("/login?sso_error="), "{to}");
    let (q, _) = begin(&c).await;
    idp.codes
        .lock()
        .unwrap()
        .insert("c2".into(), claims(&q["nonce"], "alice", &["dns-admins"]));
    let (to, _) = callback(&c, &q["state"], "c2", "netronym_oidc=someone-else").await;
    assert!(to.contains("not+started+in+this+browser"), "{to}");

    // A wrong nonce, and a user in no mapped group.
    let (q, cookie) = begin(&c).await;
    idp.codes
        .lock()
        .unwrap()
        .insert("c3".into(), claims("replayed", "alice", &["dns-admins"]));
    let (to, _) = callback(&c, &q["state"], "c3", &cookie).await;
    assert!(to.contains("nonce"), "{to}");
    let (q, cookie) = begin(&c).await;
    idp.codes
        .lock()
        .unwrap()
        .insert("c4".into(), claims(&q["nonce"], "bob", &["staff"]));
    let (to, _) = callback(&c, &q["state"], "c4", &cookie).await;
    assert!(to.contains("none+of+the+mapped+groups"), "{to}");
    assert_eq!(
        c.send("127.0.0.1", "GET", "/admin/users/bob", Some(&token), None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    // A local user is never taken over.
    let (q, cookie) = begin(&c).await;
    idp.codes
        .lock()
        .unwrap()
        .insert("c5".into(), claims(&q["nonce"], "admin", &["dns-admins"]));
    let (to, _) = callback(&c, &q["state"], "c5", &cookie).await;
    assert!(to.contains("local+user"), "{to}");

    // A signature by a key the provider does not publish.
    let forged = Arc::new(Idp {
        issuer: idp.issuer.clone(),
        key: key(),
        codes: Mutex::new(HashMap::new()),
        wrong_key: Some(key()),
    });
    let (q, cookie) = begin(&c).await;
    forged
        .codes
        .lock()
        .unwrap()
        .insert("c6".into(), claims(&q["nonce"], "alice", &["dns-admins"]));
    *slot.lock().unwrap() = Some(forged.clone());
    let (to, _) = callback(&c, &q["state"], "c6", &cookie).await;
    assert!(to.contains("ID+token"), "{to}");
}
