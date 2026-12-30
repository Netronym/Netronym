//! The session endpoints over HTTP: setup, login, cookies and tokens, limits, the error
//! envelope, and the checked-in OpenAPI document.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::{StatusCode, header};
use common::{Client, Reply};
use netronym_api::ApiState;
use serde_json::json;

fn cookie(r: &Reply) -> String {
    let set = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        set.contains("HttpOnly") && set.contains("SameSite=Strict"),
        "{set}"
    );
    set.split(';').next().unwrap().to_string()
}

const REMOTE: &str = "192.0.2.10";

async fn setup_locally(c: &Client) {
    let r = c
        .send(
            "127.0.0.1",
            "POST",
            "/setup",
            None,
            Some(json!({"username": "Admin", "password": "long enough password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn setup_needs_the_code_except_locally() {
    let c = Client::new();
    let r = c.send(REMOTE, "GET", "/status", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body["setup_required"], true);
    assert_eq!(r.body["setup_code_required"], true);
    let local = c.send("127.0.0.1", "GET", "/status", None, None).await;
    assert_eq!(local.body["setup_code_required"], false);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");

    let admin = json!({"username": "admin", "password": "long enough password"});
    let r = c
        .send(REMOTE, "POST", "/setup", None, Some(admin.clone()))
        .await;
    assert_eq!(
        (r.status, r.body["error"]["code"].as_str()),
        (StatusCode::FORBIDDEN, Some("forbidden"))
    );
    let mut with_code = admin.clone();
    with_code["setup_code"] = json!(c.state.setup_code().unwrap().to_lowercase());
    with_code["password"] = json!("short");
    let r = c
        .send(REMOTE, "POST", "/setup", None, Some(with_code.clone()))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    with_code["password"] = json!("long enough password");
    let r = c
        .send(REMOTE, "POST", "/setup", None, Some(with_code.clone()))
        .await;
    assert_eq!(r.status, StatusCode::OK, "{:?}", r.body);
    assert_eq!(r.body["username"], "admin");
    assert!(
        r.body.get("token").is_none(),
        "cookie sessions don't expose the token"
    );
    let session = cookie(&r);
    let me = c
        .send(REMOTE, "GET", "/session", Some(&session), None)
        .await;
    assert_eq!(
        me.body["permissions"]["administration"],
        json!(["view", "modify", "delete"])
    );

    // Done once only.
    let r = c
        .send("127.0.0.1", "POST", "/setup", None, Some(admin))
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(
        c.send(REMOTE, "GET", "/status", None, None).await.body["setup_required"],
        false
    );
}

#[tokio::test]
async fn login_tokens_and_logout() {
    let c = Client::new();
    setup_locally(&c).await;

    // Unauthenticated and malformed requests use the envelope.
    let r = c.send(REMOTE, "GET", "/session", None, None).await;
    assert_eq!(
        (r.status, r.body["error"]["code"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("unauthorized"))
    );
    let r = c.send(REMOTE, "GET", "/nothing-here", None, None).await;
    assert_eq!(r.body["error"]["code"], "not_found");
    let r = c
        .send(
            REMOTE,
            "POST",
            "/session",
            None,
            Some(json!({"username": 1})),
        )
        .await;
    assert_eq!(r.body["error"]["code"], "bad_request");
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);

    // A script logs in without a cookie and creates an API token.
    let r = c
        .send(
            REMOTE,
            "POST",
            "/session",
            None,
            Some(json!({"username": "ADMIN", "password": "long enough password", "cookie": false})),
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.headers.get(header::SET_COOKIE).is_none());
    let login = r.body["token"].as_str().unwrap().to_string();
    let r = c
        .send(
            REMOTE,
            "POST",
            "/session/tokens",
            Some(&login),
            Some(json!({"name": "backup", "expires_in_days": 30})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED);
    let api = r.body["token"].as_str().unwrap().to_string();
    assert_eq!(r.body["kind"], "api");
    assert!(r.body["expires"].is_string());
    let r = c
        .send(REMOTE, "GET", "/session/tokens", Some(&api), None)
        .await;
    let list = r.body.as_array().unwrap();
    assert_eq!(list.len(), 3, "setup login, script login, API token");
    assert!(
        list.iter()
            .all(|t| t.get("token").is_none() && t.get("token_hash").is_none())
    );
    assert_eq!(list.iter().filter(|t| t["current"] == true).count(), 1);

    // Logging out ends only that session.
    assert_eq!(
        c.send(REMOTE, "DELETE", "/session", Some(&login), None)
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        c.send(REMOTE, "GET", "/session", Some(&login), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let me = c.send(REMOTE, "GET", "/session", Some(&api), None).await;
    assert_eq!(me.body["kind"], "api");

    // Password change: wrong current password refused, new one works.
    let r = c
        .send(
            REMOTE,
            "PUT",
            "/session/password",
            Some(&api),
            Some(json!({"current_password": "nope nope", "new_password": "another password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = c
        .send(
            REMOTE,
            "PUT",
            "/session/password",
            Some(&api),
            Some(json!({"current_password": "long enough password", "new_password": "another password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::NO_CONTENT);

    let id = c
        .send(REMOTE, "GET", "/session", Some(&api), None)
        .await
        .body["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        c.send(
            REMOTE,
            "DELETE",
            &format!("/session/tokens/{id}"),
            Some(&api),
            None
        )
        .await
        .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        c.send(REMOTE, "GET", "/session", Some(&api), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test(start_paused = true)]
async fn an_own_login_does_not_reset_the_guess_count() {
    let c = Client::new();
    let admin = c.admin_token().await;
    let r = c
        .send(
            "127.0.0.1",
            "POST",
            "/admin/users",
            Some(&admin),
            Some(json!({"username": "mallory", "password": "mallory password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::CREATED, "{:?}", r.body);
    let guess = json!({"username": "admin", "password": "a guess"});
    let own = json!({"username": "mallory", "password": "mallory password", "cookie": false});
    for _ in 0..4 {
        let r = c
            .send(REMOTE, "POST", "/session", None, Some(guess.clone()))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    // Her own login works, but takes back only itself, not the four guesses.
    let r = c
        .send(REMOTE, "POST", "/session", None, Some(own.clone()))
        .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = c
        .send(REMOTE, "POST", "/session", None, Some(guess.clone()))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let r = c.send(REMOTE, "POST", "/session", None, Some(guess)).await;
    assert_eq!(
        r.status,
        StatusCode::TOO_MANY_REQUESTS,
        "the sixth guess is refused"
    );
}

#[tokio::test(start_paused = true)]
async fn failed_logins_block_the_address() {
    let c = Client::new();
    setup_locally(&c).await;
    let bad = json!({"username": "admin", "password": "wrong password"});
    for _ in 0..5 {
        let r = c
            .send(REMOTE, "POST", "/session", None, Some(bad.clone()))
            .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    }
    let good = json!({"username": "admin", "password": "long enough password"});
    let r = c
        .send(REMOTE, "POST", "/session", None, Some(good.clone()))
        .await;
    assert_eq!(
        (r.status, r.body["error"]["code"].as_str()),
        (StatusCode::TOO_MANY_REQUESTS, Some("too_many_attempts"))
    );
    // Other addresses are not affected.
    let r = c
        .send("192.0.2.11", "POST", "/session", None, Some(good))
        .await;
    assert_eq!(r.status, StatusCode::OK);
}

#[tokio::test]
async fn openapi_document_is_current() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("openapi.json");
    let doc = serde_json::to_string_pretty(&netronym_api::openapi()).unwrap() + "\n";
    if std::env::var_os("UPDATE_OPENAPI").is_some() {
        std::fs::write(&path, &doc).unwrap();
    }
    let checked_in = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        checked_in == doc,
        "openapi.json is out of date: run `UPDATE_OPENAPI=1 cargo test -p netronym-api --test session openapi`"
    );
    // Operation ids name the generated client's functions: unique.
    let parsed: serde_json::Value = serde_json::from_str(&doc).unwrap();
    let mut ids: Vec<&str> = parsed["paths"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|p| p.as_object().unwrap().values())
        .filter_map(|op| op["operationId"].as_str())
        .collect();
    let n = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), n, "duplicate operation ids");
    // Served too.
    let c = Client::new();
    let r = c.send(REMOTE, "GET", "/openapi.json", None, None).await;
    assert_eq!(r.body["info"]["title"], "Netronym API");
    for p in [
        "/status",
        "/setup",
        "/session",
        "/session/password",
        "/session/tokens",
        "/session/tokens/{id}",
        "/filtering/clients/{name}/pause",
        "/filtering/groups/{name}/pause",
    ] {
        assert!(r.body["paths"].get(p).is_some(), "{p} documented");
    }
}

async fn id(c: &Client) -> String {
    let r = c.send(REMOTE, "GET", "/status", None, None).await;
    r.body["instance_id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn status_has_a_stable_instance_id() {
    let c = Client::new();
    let first = id(&c).await;
    assert_eq!((first.len(), &first[14..15]), (36, "4"));
    assert_eq!(id(&c).await, first);
    let saved = std::fs::read_to_string(c.dir.path().join(netronym_api::INSTANCE_ID_FILE)).unwrap();
    assert_eq!(saved, format!("{first}\n"));
    assert!(
        c.send(REMOTE, "GET", "/status", None, None)
            .await
            .body
            .get("cluster")
            .is_none()
    );

    // The same folder, opened again (a restart).
    let again = Client::with_state(
        tempfile::tempdir().unwrap(),
        Arc::new(ApiState::open(c.dir.path()).unwrap()),
    );
    assert_eq!(id(&again).await, first);
    // Another installation has its own; a broken file is replaced.
    assert_ne!(id(&Client::new()).await, first);
    std::fs::write(c.dir.path().join(netronym_api::INSTANCE_ID_FILE), "garbage").unwrap();
    let repaired = Client::with_state(
        tempfile::tempdir().unwrap(),
        Arc::new(ApiState::open(c.dir.path()).unwrap()),
    );
    let new = id(&repaired).await;
    assert_ne!(new, first);
    assert_eq!(new.len(), 36);
}

fn plain(addrs: &[SocketAddr]) -> netronym_api::WebListeners {
    netronym_api::WebListeners {
        http: addrs.to_vec(),
        ..Default::default()
    }
}

async fn http_get(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    path: &str,
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = stream;
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn https_with_redirect_from_plain_http() {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) =
        netronym_api::listen::self_signed(&dir.path().join("web-tls"), &["localhost".into()])
            .unwrap();
    // Generated once, then kept.
    let again =
        netronym_api::listen::self_signed(&dir.path().join("web-tls"), &["other".into()]).unwrap();
    assert_eq!(again.0, cert);
    let pem = std::fs::read(&cert).unwrap();
    let certs = netronym_server::tls::Certificates::load(
        &netronym_server::tls::TlsConfig {
            certificate: cert.clone(),
            private_key: key,
            server_name: None,
        },
        "localhost",
    )
    .unwrap();
    let state = Arc::new(
        ApiState::open(dir.path())
            .unwrap()
            .with_trusted_proxies(vec!["192.0.2.1".parse().unwrap()], "X-Forwarded-For"),
    );
    let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let running = netronym_api::serve(
        state,
        &netronym_api::WebListeners {
            http: vec![local],
            https: vec![local],
            tls: Some(certs.server_config(&[b"h2", b"http/1.1"]).unwrap()),
            redirect_to_https: true,
        },
    )
    .await
    .unwrap();
    let https = running.https_addrs[0];
    let plain = tokio::net::TcpStream::connect(running.addrs[0])
        .await
        .unwrap();
    let out = http_get(plain, "/api/v1/status?x=1").await;
    assert!(out.starts_with("HTTP/1.1 308"), "{out}");
    assert!(
        out.to_ascii_lowercase().contains(&format!(
            "location: https://localhost:{}/api/v1/status?x=1",
            https.port()
        )),
        "{out}"
    );

    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(&pem).unwrap())
        .unwrap();
    let config = rustls::ClientConfig::builder_with_provider(netronym_client::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tcp = tokio::net::TcpStream::connect(https).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect("localhost".try_into().unwrap(), tcp)
        .await
        .unwrap();
    let out = http_get(tls, "/api/v1/status").await;
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    running.shutdown().await;
}

#[tokio::test]
async fn trusted_proxies_name_the_client() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(
        ApiState::open(dir.path())
            .unwrap()
            .with_trusted_proxies(vec!["192.0.2.0/24".parse().unwrap()], "X-Forwarded-For"),
    );
    let c = Client::with_state(dir, state);
    let needs_code = |r: &Reply| r.body["setup_code_required"].as_bool().unwrap();
    // A trusted proxy forwarding a loopback client: no setup code needed. The rightmost
    // address that is not a proxy counts; the spoofed left one is ignored.
    let xff = [("x-forwarded-for", "203.0.113.9, 127.0.0.1, 192.0.2.7")];
    let r = c
        .send_with("192.0.2.1", "GET", "/status", None, None, &xff)
        .await;
    assert!(!needs_code(&r));
    let spoof = [("x-forwarded-for", "127.0.0.1, 203.0.113.9")];
    let r = c
        .send_with("192.0.2.1", "GET", "/status", None, None, &spoof)
        .await;
    assert!(needs_code(&r), "203.0.113.9 is the client");
    // Untrusted peers' headers mean nothing.
    let r = c
        .send_with("198.51.100.1", "GET", "/status", None, None, &xff)
        .await;
    assert!(needs_code(&r));

    setup_locally(&c).await;
    let login = json!({"username": "admin", "password": "long enough password"});
    let proto = [("x-forwarded-proto", "https")];
    let r = c
        .send_with(
            "192.0.2.1",
            "POST",
            "/session",
            None,
            Some(login.clone()),
            &proto,
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("; Secure")
    );
    let r = c
        .send_with(
            "198.51.100.1",
            "POST",
            "/session",
            None,
            Some(login),
            &proto,
        )
        .await;
    assert!(
        !r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Secure")
    );
}

#[tokio::test]
async fn serves_ipv4_and_ipv6_on_one_port() {
    let dir = tempfile::tempdir().unwrap();
    let state = Arc::new(ApiState::open(dir.path()).unwrap());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let v4: SocketAddr = format!("0.0.0.0:{port}").parse().unwrap();
    let v6: SocketAddr = format!("[::]:{port}").parse().unwrap();
    if std::net::TcpListener::bind("[::1]:0").is_err() {
        eprintln!("no IPv6 here; only IPv4 checked");
        let r = netronym_api::serve(state, &plain(&[v4])).await.unwrap();
        r.shutdown().await;
        return;
    }
    let running = netronym_api::serve(state, &plain(&[v4, v6])).await.unwrap();
    assert_eq!(running.addrs, vec![v4, v6]);
    for addr in [format!("127.0.0.1:{port}"), format!("[::1]:{port}")] {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = tokio::net::TcpStream::connect(&addr).await.unwrap();
        s.write_all(b"GET /api/v1/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.1 200"), "{addr}: {out}");
        assert!(
            out.contains("\"setup_code_required\":false"),
            "loopback: {out}"
        );
    }
    running.shutdown().await;
}

#[tokio::test]
async fn serves_the_web_ui() {
    let c = Client::new();
    let get = |path: &'static str| {
        let app = c.app.clone();
        async move {
            use axum::extract::connect_info::MockConnectInfo;
            use http_body_util::BodyExt;
            use tower::ServiceExt;
            let resp = app
                .layer(MockConnectInfo(
                    "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
                ))
                .oneshot(
                    axum::http::Request::get(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let headers = resp.headers().clone();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, headers, String::from_utf8_lossy(&body).into_owned())
        }
    };
    let (status, headers, body) = get("/").await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/html")
    );
    assert!(body.contains("Netronym"));
    assert!(
        headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("default-src 'self'")
    );
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    // UI routes get the page; unknown API paths and missing assets do not.
    let (status, _, routed) = get("/filtering/rules").await;
    assert_eq!((status, routed == body), (StatusCode::OK, true));
    let (status, _, api) = get("/api/nothing").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(api.contains("not_found"));
    let (status, _, _) = get("/assets/missing-0000.js").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn base_path_behind_a_reverse_proxy() {
    let dir = tempfile::tempdir().unwrap();
    let policy = netronym_api::WebPolicy {
        base_path: "/netronym".into(),
        ..Default::default()
    };
    let state = Arc::new(ApiState::open(dir.path()).unwrap().with_web_policy(
        policy,
        5,
        std::time::Duration::from_secs(60),
    ));
    let c = Client::with_state(dir, state);
    let get = |path: &'static str| {
        let app = c.app.clone();
        async move {
            use axum::extract::connect_info::MockConnectInfo;
            use http_body_util::BodyExt;
            use tower::ServiceExt;
            let resp = app
                .layer(MockConnectInfo(
                    "127.0.0.1:1".parse::<SocketAddr>().unwrap(),
                ))
                .oneshot(
                    axum::http::Request::get(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = resp.status();
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            (status, String::from_utf8_lossy(&body).into_owned())
        }
    };
    // With the prefix (a proxy passing the path) and without it (one stripping it).
    for path in ["/netronym/api/v1/status", "/api/v1/status"] {
        let (status, body) = get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
    }
    let (status, _) = get("/netronym/api/v1/nothing?x=1").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // The page names its base, so its assets and API calls carry the prefix.
    for path in [
        "/netronym",
        "/netronym/",
        "/netronym/zones/example.test",
        "/zones",
    ] {
        let (status, body) = get(path).await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert!(
            body.contains("<head><base href=\"/netronym/\">"),
            "{path}: {body}"
        );
    }
    // A path that only starts with the same letters is not under the base: a UI route.
    let (_, body) = get("/netronymx/api/v1/status").await;
    assert!(body.contains("<base href"), "{body}");
}

#[tokio::test]
async fn web_policy_acl_read_only_framing_headers_and_login_limits() {
    let dir = tempfile::tempdir().unwrap();
    let policy = netronym_api::WebPolicy {
        base_path: String::new(),
        acl: vec![
            "127.0.0.0/8".parse().unwrap(),
            "192.0.2.0/24".parse().unwrap(),
        ],
        read_only: true,
        frame_ancestors: vec!["https://ha.example:8123".into()],
        headers: vec![("x-netronym-test".parse().unwrap(), "yes".parse().unwrap())],
    };
    let state = Arc::new(ApiState::open(dir.path()).unwrap().with_web_policy(
        policy,
        2,
        std::time::Duration::from_secs(60),
    ));
    let c = Client::with_state(dir, state);
    // Logging in works in read-only mode.
    let token = c.admin_token().await;

    let r = c.send("198.51.100.1", "GET", "/status", None, None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "outside the access list");
    let r = c.send("192.0.2.5", "GET", "/status", None, None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["x-netronym-test"], "yes");

    let r = c
        .send(
            "192.0.2.5",
            "POST",
            "/session/tokens",
            Some(&token),
            Some(json!({"name": "x"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(
        r.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("read-only")
    );
    let r = c
        .send("192.0.2.5", "GET", "/session", Some(&token), None)
        .await;
    assert_eq!(r.status, StatusCode::OK);

    // The UI may be framed by the listed page.
    let r = c.send("192.0.2.5", "GET", "/", None, None).await;
    assert!(r.headers.get(header::X_FRAME_OPTIONS).is_none());
    // Test builds may embed no UI (no index.html, so no CSP); check it when it is there.
    if let Some(csp) = r.headers.get(header::CONTENT_SECURITY_POLICY) {
        let csp = csp.to_str().unwrap();
        assert!(
            csp.contains("frame-ancestors https://ha.example:8123"),
            "{csp}"
        );
    }

    // Two failures block the address.
    for _ in 0..2 {
        c.send(
            "192.0.2.77",
            "POST",
            "/session",
            None,
            Some(json!({"username": "admin", "password": "wrong password!"})),
        )
        .await;
    }
    let r = c
        .send(
            "192.0.2.77",
            "POST",
            "/session",
            None,
            Some(json!({"username": "admin", "password": "long enough password"})),
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{:?}", r.body);
}
