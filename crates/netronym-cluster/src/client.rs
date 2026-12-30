//! HTTPS requests between nodes. The other node's certificate is pinned by its SHA-256
//! fingerprint instead of checked against certificate authorities (nodes often use the web
//! service's self-signed certificate); the first contact, when joining, learns it.
//!
//! Derived from Technitium DNS Server `DnsServerCore.HttpApi/HttpApiClient.cs` and
//! `DnsServerCore/Cluster/ClusterNode.cs` (GPL-3.0), translated to Rust and modified.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

/// Largest answer accepted.
const MAX_BODY: usize = 64 << 20;

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("{0}")]
    Invalid(String),
    #[error("cannot connect to {0}")]
    Connect(String),
    #[error("TLS with {host} failed: {message}")]
    Tls { host: String, message: String },
    #[error(
        "{host} presented a certificate with SHA-256 {got}, not the pinned {expected}; if the node's certificate changed on purpose, remove and add the node again"
    )]
    Pin {
        host: String,
        expected: String,
        got: String,
    },
    #[error("HTTP with {host} failed: {message}")]
    Http { host: String, message: String },
    #[error("{0} did not answer in time")]
    Timeout(String),
}

/// An answer.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub content_type: Option<String>,
    /// The answer's `ETag`.
    pub etag: Option<String>,
    pub body: Vec<u8>,
    /// SHA-256 of the node's certificate (hex).
    pub certificate_sha256: String,
}

impl Reply {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// The error envelope's message, or the body.
    pub fn error_message(&self) -> String {
        serde_json::from_slice::<serde_json::Value>(&self.body)
            .ok()
            .and_then(|v| v.pointer("/error/message")?.as_str().map(str::to_string))
            .unwrap_or_else(|| String::from_utf8_lossy(&self.body).into_owned())
    }
}

/// The ring provider, as for every other TLS connection (see `netronym_client::tls::provider`).
#[allow(deprecated)]
fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// SHA-256 of a DER certificate, hex.
pub fn fingerprint(der: &[u8]) -> String {
    let d = ring::digest::digest(&ring::digest::SHA256, der);
    data_encoding::HEXLOWER.encode(d.as_ref())
}

/// Normalizes a fingerprint as people write it (`AB:CD:…`, spaces) to lowercase hex.
pub fn normalize_fingerprint(s: &str) -> Option<String> {
    let hex: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect::<String>()
        .to_ascii_lowercase();
    (hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit())).then_some(hex)
}

#[derive(Debug)]
struct Pinned {
    pin: Option<String>,
    seen: Mutex<Option<String>>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got = fingerprint(end_entity);
        *self.seen.lock().unwrap_or_else(|e| e.into_inner()) = Some(got.clone());
        match &self.pin {
            Some(p) if *p != got => Err(rustls::Error::General("pin mismatch".into())),
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A request to another node.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub method: &'a str,
    /// The node's base URL (`https://ns1.cluster.example:8453/`).
    pub base: &'a str,
    /// The path below it (`api/v1/cluster/node/join`).
    pub path: &'a str,
    pub headers: Vec<(&'a str, String)>,
    /// A body; JSON unless `content_type` says otherwise.
    pub body: Option<Vec<u8>>,
    pub content_type: Option<&'a str>,
    /// The fingerprint the node's certificate must have; `None` accepts any (and reports it).
    pub pin: Option<&'a str>,
    pub timeout: Duration,
}

/// Sends `req`.
pub async fn send(req: Request<'_>) -> Result<Reply, ClientError> {
    let base =
        crate::state::check_url(req.base).map_err(|e| ClientError::Invalid(e.to_string()))?;
    let host = base.host_str().unwrap_or_default().to_string();
    tokio::time::timeout(req.timeout, send_inner(&req, &base, &host))
        .await
        .map_err(|_| ClientError::Timeout(host.clone()))?
}

async fn send_inner(req: &Request<'_>, base: &url::Url, host: &str) -> Result<Reply, ClientError> {
    let url = base
        .join(req.path.trim_start_matches('/'))
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    let port = url.port_or_known_default().unwrap_or(443);
    let connect_host = host.trim_start_matches('[').trim_end_matches(']');
    let tcp = tokio::net::TcpStream::connect((connect_host, port))
        .await
        .map_err(|e| ClientError::Connect(format!("{host}:{port}: {e}")))?;
    let provider = provider();
    let verifier = Arc::new(Pinned {
        pin: req.pin.map(str::to_string),
        seen: Mutex::new(None),
        provider: provider.clone(),
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ClientError::Invalid(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(connect_host.to_string())
        .map_err(|e| ClientError::Invalid(format!("{host}: {e}")))?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await;
    let seen = verifier
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();
    let tls = match tls {
        Ok(t) => t,
        Err(e) => {
            if let Some(p) = req.pin
                && !seen.is_empty()
                && seen != p
            {
                return Err(ClientError::Pin {
                    host: host.to_string(),
                    expected: p.to_string(),
                    got: seen,
                });
            }
            return Err(ClientError::Tls {
                host: host.to_string(),
                message: e.to_string(),
            });
        }
    };
    let http = |e: hyper::Error| ClientError::Http {
        host: host.to_string(),
        message: e.to_string(),
    };
    let (mut sender, conn) = http1::handshake(TokioIo::new(tls)).await.map_err(http)?;
    tokio::spawn(conn);
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    };
    let mut builder = hyper::Request::builder()
        .method(req.method)
        .uri(path)
        .header(hyper::header::HOST, authority)
        .header(hyper::header::USER_AGENT, "netronym-cluster")
        .header(hyper::header::ACCEPT, "application/json");
    if req.body.is_some() {
        builder = builder.header(
            hyper::header::CONTENT_TYPE,
            req.content_type.unwrap_or("application/json"),
        );
    }
    for (k, v) in &req.headers {
        builder = builder.header(*k, v.as_str());
    }
    let request = builder
        .body(Full::new(Bytes::from(req.body.clone().unwrap_or_default())))
        .map_err(|e| ClientError::Invalid(e.to_string()))?;
    let resp = sender.send_request(request).await.map_err(http)?;
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(hyper::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let etag = resp
        .headers()
        .get(hyper::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = Limited::new(resp.into_body(), MAX_BODY)
        .collect()
        .await
        .map_err(|e| ClientError::Http {
            host: host.to_string(),
            message: e.to_string(),
        })?
        .to_bytes()
        .to_vec();
    Ok(Reply {
        status,
        content_type,
        etag,
        body,
        certificate_sha256: seen,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A one-request-per-connection HTTPS server answering `{"ok":true}`; returns its port and
    /// certificate fingerprint.
    async fn server() -> (u16, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = cert.der().clone();
        let fp = fingerprint(&der);
        let cfg = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![der],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut buf = vec![0u8; 4096];
                    let mut got = Vec::new();
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        let Ok(n) = tls.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        got.extend_from_slice(&buf[..n]);
                    }
                    let _ = tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}")
                        .await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        (port, fp)
    }

    fn req<'a>(base: &'a str, pin: Option<&'a str>) -> Request<'a> {
        Request {
            method: "GET",
            base,
            path: "api/v1/cluster",
            headers: vec![("x-test", "1".into())],
            body: None,
            content_type: None,
            pin,
            timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn learns_then_pins_the_certificate() {
        let (port, fp) = server().await;
        let base = format!("https://localhost:{port}/");
        let r = send(req(&base, None)).await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"ok\":true}");
        assert_eq!(r.certificate_sha256, fp);
        let r = send(req(&base, Some(&fp))).await.unwrap();
        assert!(r.is_success());
        let wrong = "0".repeat(64);
        match send(req(&base, Some(&wrong))).await {
            Err(ClientError::Pin { got, .. }) => assert_eq!(got, fp),
            other => panic!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn refuses_plain_http_and_reports_unreachable_nodes() {
        assert!(matches!(
            send(req("http://localhost:1/", None)).await,
            Err(ClientError::Invalid(_))
        ));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let base = format!("https://127.0.0.1:{port}/");
        assert!(matches!(
            send(req(&base, None)).await,
            Err(ClientError::Connect(_))
        ));
    }

    #[test]
    fn fingerprints_as_people_write_them() {
        let hex = "ab".repeat(32);
        let colons = hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(normalize_fingerprint(&colons), Some(hex));
        assert_eq!(normalize_fingerprint("abc"), None);
    }
}
