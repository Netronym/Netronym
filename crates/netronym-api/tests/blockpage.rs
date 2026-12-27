//! The block page web server over HTTP and HTTPS, against a real pipeline.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::Env;
use netronym_server::features::BlockPageConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const CONFIG: &str = r#"listen = ["127.0.0.1:5300"]
data_dir = "data"

[recursion]
mode = "allow"

[forwarding]
forwarders = ["127.0.0.1:9"]

[filtering]
hosts_files = []
rules = ["||ads.test^"]

[[filtering.group]]
name = "quiet"
networks = ["127.0.0.2/32"]
blocking_report = false
"#;

async fn get(
    stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    host: &str,
) -> String {
    let mut s = stream;
    s.write_all(
        format!("GET /some/path?x=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn block_page_over_http_and_https() {
    let e = Env::new(CONFIG).await;
    let data = e.client.dir.path().join("data");
    let config = BlockPageConfig {
        enabled: true,
        listen: vec!["127.0.0.1:0".parse().unwrap()],
        https_listen: vec!["127.0.0.1:0".parse().unwrap()],
        heading: "Nope <here>".into(),
        ..BlockPageConfig::default()
    };
    let running = netronym_api::blockpage::start(&config, &data, "dns.test", e.pipeline.clone())
        .await
        .unwrap()
        .unwrap();
    let http = running.addrs[0];
    let https = running.https_addrs[0];

    // HTTP: the page with the reason, escaped text, no caching.
    let r = get(
        tokio::net::TcpStream::connect(http).await.unwrap(),
        "ads.test",
    )
    .await;
    assert!(r.starts_with("HTTP/1.1 200"), "{r}");
    assert!(
        r.contains("text/html; charset=utf-8") && r.contains("no-store"),
        "{r}"
    );
    assert!(r.contains("<h1>Nope &lt;here&gt;</h1>"), "{r}");
    assert!(
        r.contains("blocked by rule &quot;||ads.test^&quot; in custom rules"),
        "{r}"
    );
    // A name that is not blocked: no reason.
    let r = get(
        tokio::net::TcpStream::connect(http).await.unwrap(),
        "fine.test",
    )
    .await;
    assert!(
        r.starts_with("HTTP/1.1 200") && !r.contains("class=\"reason\""),
        "{r}"
    );
    // A client whose policy has the blocking report off gets no reason either.
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let r = get(sock.connect(http).await.unwrap(), "ads.test").await;
    assert!(!r.contains("class=\"reason\""), "{r}");

    // HTTPS: a certificate for the name, signed by the local CA, which the API hands out.
    let (status, _) = e.call("GET", "/settings/block-page-ca", None).await;
    assert_eq!(status, axum::http::StatusCode::OK);
    let ca = netronym_api::blockpage::ca_certificate(&data).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    use rustls::pki_types::pem::PemObject;
    roots
        .add(rustls::pki_types::CertificateDer::from_pem_slice(ca.as_bytes()).unwrap())
        .unwrap();
    let tls = rustls::ClientConfig::builder_with_provider(netronym_client::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls));
    for name in ["ads.test", "other.ads.test"] {
        let tcp = tokio::net::TcpStream::connect(https).await.unwrap();
        let stream = connector
            .connect(name.to_string().try_into().unwrap(), tcp)
            .await
            .expect("the certificate verifies against the local CA");
        let r = get(stream, name).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("Website Blocked"), "{r}");
    }
    running.shutdown().await;

    // Off: nothing starts.
    assert!(
        netronym_api::blockpage::start(
            &BlockPageConfig::default(),
            &data,
            "dns.test",
            e.pipeline.clone()
        )
        .await
        .unwrap()
        .is_none()
    );
}
