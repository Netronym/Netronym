//! Downloads against a minimal HTTP/1.1 server.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use netronym_client::http::{Download, HttpSettings, Validators, download, request};
use netronym_client::{Ipv6Mode, SystemResolver, TlsSettings};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves: `/list` (ETag "v1", 304 when If-None-Match matches), `/old` (redirect to `/list`),
/// `/big` (2000 bytes), anything else 404.
async fn server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let lower = req.to_ascii_lowercase();
                let response = match path.as_str() {
                    "/list" if lower.contains("if-none-match: \"v1\"") => "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n".to_string(),
                    "/list" => {
                        let body = "||ads.example^\n";
                        format!(
                            "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nLast-Modified: Thu, 24 Dec 2026 10:00:00 GMT\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    }
                    "/signed" => "HTTP/1.1 302 Found\r\nLocation: /x?sig=S\r\nContent-Length: 0\r\n\r\n".to_string(),
                    x if x.starts_with("/x?") => "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_string(),
                    "/old" => "HTTP/1.1 301 Moved Permanently\r\nLocation: /list\r\nContent-Length: 0\r\n\r\n".to_string(),
                    "/big" => format!("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n{}", "x".repeat(2000)),
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                sock.write_all(response.as_bytes()).await.unwrap();
            });
        }
    });
    format!("http://{addr}")
}

fn settings() -> HttpSettings {
    HttpSettings {
        tls: TlsSettings::system(),
        resolver: Arc::new(SystemResolver),
        ipv6_mode: Ipv6Mode::Disabled,
        proxy: None,
        timeout: Duration::from_secs(5),
        max_size: 1000,
        user_agent: "netronym-test".into(),
    }
}

#[tokio::test]
async fn conditional_redirects_and_limits() {
    let base = server().await;
    let s = settings();
    let Download::Body { body, validators } =
        download(&format!("{base}/list"), &Validators::default(), &s)
            .await
            .unwrap()
    else {
        panic!("expected a body")
    };
    assert_eq!(body, b"||ads.example^\n");
    assert_eq!(validators.etag.as_deref(), Some("\"v1\""));
    assert_eq!(
        validators.last_modified.as_deref(),
        Some("Thu, 24 Dec 2026 10:00:00 GMT")
    );
    assert_eq!(
        download(&format!("{base}/list"), &validators, &s)
            .await
            .unwrap(),
        Download::NotModified
    );
    assert!(matches!(
        download(&format!("{base}/old"), &Validators::default(), &s)
            .await
            .unwrap(),
        Download::Body { .. }
    ));
    let err = download(&format!("{base}/missing"), &Validators::default(), &s)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
    let err = download(&format!("{base}/big"), &Validators::default(), &s)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("limit"), "{err}");
    assert!(
        download("ftp://example/x", &Validators::default(), &s)
            .await
            .is_err()
    );
}

/// Errors name the URL without its credentials and query, also after a redirect.
#[tokio::test]
async fn errors_do_not_carry_url_secrets() {
    let base = server().await;
    let s = settings();
    let with_userinfo = base.replacen("http://", "http://u:p@", 1);
    let err = download(
        &format!("{with_userinfo}/l.txt?token=T"),
        &Validators::default(),
        &s,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(err.contains("404") && err.contains("********"), "{err}");
    assert!(!err.contains("u:p") && !err.contains("token=T"), "{err}");
    let err = download(&format!("{base}/signed"), &Validators::default(), &s)
        .await
        .unwrap_err()
        .to_string();
    assert!(err.contains("500") && err.contains("/x?********"), "{err}");
    assert!(!err.contains("sig=S"), "{err}");
}

/// `request` sends the method, headers and body as given and returns any status with its body.
#[tokio::test]
async fn requests_with_a_method_headers_and_body() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut buf = vec![0u8; 4096];
        while !String::from_utf8_lossy(&req).contains("{\"a\":1}") {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        sock.write_all(b"HTTP/1.1 418 I'm a teapot\r\nContent-Length: 4\r\n\r\nnope")
            .await
            .unwrap();
        let _ = tx.send(String::from_utf8_lossy(&req).to_string());
    });
    let (status, body) = request(
        "PUT",
        &format!("http://{addr}/hook?x=1"),
        "application/json",
        br#"{"a":1}"#.to_vec(),
        &[("X-Token".into(), "s3cret".into())],
        &settings(),
    )
    .await
    .unwrap();
    assert_eq!((status, body.as_slice()), (418, &b"nope"[..]));
    let req = rx.await.unwrap();
    let lower = req.to_ascii_lowercase();
    assert!(req.starts_with("PUT /hook?x=1 HTTP/1.1\r\n"), "{req}");
    assert!(lower.contains("x-token: s3cret\r\n"), "{req}");
    assert!(
        lower.contains("content-type: application/json\r\n"),
        "{req}"
    );
    assert!(req.ends_with("\r\n\r\n{\"a\":1}"), "{req}");
    assert!(
        request(
            "BAD METHOD",
            "http://127.0.0.1:9/",
            "text/plain",
            Vec::new(),
            &[],
            &settings()
        )
        .await
        .is_err()
    );
}

/// A real HTTPS download with a conditional repeat (needs the Internet).
#[tokio::test]
#[ignore]
async fn live_https_download() {
    let s = HttpSettings {
        max_size: 64 << 20,
        timeout: Duration::from_secs(30),
        ..settings()
    };
    let url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt";
    let Download::Body { body, validators } =
        download(url, &Validators::default(), &s).await.unwrap()
    else {
        panic!()
    };
    assert!(body.len() > 100_000 && String::from_utf8_lossy(&body).contains("||"));
    assert!(validators.etag.is_some() || validators.last_modified.is_some());
    assert_eq!(
        download(url, &validators, &s).await.unwrap(),
        Download::NotModified
    );
}

/// An HTTPS server with a self-signed certificate for `unifi.local` (not the address it is
/// reached at), answering every request with 200 and the request's headers; returns its URL
/// and the certificate as PEM.
async fn self_signed_server() -> (String, String) {
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let ck = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
    let pem = ck.cert.pem();
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![ck.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(sock).await else {
                    return;
                };
                let mut buf = vec![0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nSet-Cookie: a=1; path=/\r\nSet-Cookie: b=2\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}",
                    head.len()
                );
                let _ = tls.write_all(reply.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (format!("https://{addr}/x"), pem)
}

#[tokio::test]
async fn pinned_and_unchecked_certificates() {
    use netronym_client::http::exchange;
    let (url, pem) = self_signed_server().await;
    let mut s = settings();
    s.max_size = 1 << 16;
    let accept = [("accept".to_string(), "application/json".to_string())];
    assert!(
        exchange("GET", &url, None, &accept, &s).await.is_err(),
        "not trusted"
    );
    s.tls = Arc::new(TlsSettings::system_and_pinned_pem(pem.as_bytes()).unwrap());
    let r = exchange("GET", &url, None, &accept, &s).await.unwrap();
    assert_eq!(r.status, 200);
    let echoed = String::from_utf8_lossy(&r.body).to_ascii_lowercase();
    assert!(echoed.contains("accept: application/json"), "{echoed}");
    assert!(!echoed.contains("accept: */*"), "{echoed}");
    assert_eq!(r.headers_named("set-cookie").count(), 2);
    let other = rcgen::generate_simple_self_signed(vec!["unifi.local".into()]).unwrap();
    s.tls = Arc::new(TlsSettings::system_and_pinned_pem(other.cert.pem().as_bytes()).unwrap());
    assert!(
        exchange("GET", &url, None, &[], &s).await.is_err(),
        "another certificate"
    );
    s.tls = Arc::new(TlsSettings::insecure());
    assert_eq!(
        exchange("GET", &url, None, &[], &s).await.unwrap().status,
        200
    );
    assert!(TlsSettings::system_and_pinned_pem(b"nothing").is_err());
}
