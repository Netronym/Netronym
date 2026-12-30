//! The block page web server, configured in `[block_page]`
//! (`netronym_server::features::BlockPageConfig`).
//!
//! Derived from Technitium DNS Server `Apps/BlockPageApp/App.cs` (GPL-3.0), translated to Rust and
//! modified.
//!
//! Every request gets the block page, whatever the host and path. With `show_reason`, the
//! page asks this server why the request's host is blocked for the browser's address (an A
//! query as that client) and shows the Extended DNS Error text, which is there only when the
//! client's policy has the blocking report on.
//!
//! HTTPS: a configured certificate serves every name; otherwise a local CA
//! (`<data_dir>/block-page/ca.pem`, generated once) signs a certificate for each server name
//! asked for, valid for seven days and cached. Browsers warn unless the CA is trusted on the
//! device; it can be downloaded from the settings page.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::{Message, Name, Question, Rtype};
use netronym_server::features::BlockPageConfig;
use netronym_server::{Pipeline, Protocol, RequestContext};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::listen::{Running, WebListeners};

const CA_NAME: &str = "Netronym Block Page CA";
const LEAF_DAYS: i64 = 7;
/// Certificates are reissued this long before they expire.
const RENEW_BEFORE: Duration = Duration::from_secs(3600);
const CACHE_LIMIT: usize = 10_000;

const DEFAULT_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>{TITLE}</title>
<style>
body { font-family: system-ui, sans-serif; background: #f4f5f7; color: #1f2933; margin: 0; }
main { max-width: 36rem; margin: 12vh auto; padding: 2rem; background: #fff; border-radius: 12px; box-shadow: 0 2px 12px rgba(0,0,0,.08); }
h1 { margin-top: 0; color: #c92a2a; font-size: 1.6rem; }
.reason { margin-top: 1.5rem; padding: .75rem 1rem; background: #f8f9fa; border-left: 4px solid #c92a2a; font-size: .9rem; word-break: break-word; }
@media (prefers-color-scheme: dark) { body { background: #1a1b1e; color: #e9ecef; } main { background: #25262b; } .reason { background: #2c2e33; } }
</style>
</head>
<body>
<main>
<h1>{HEADING}</h1>
<p>{MESSAGE}</p>
{REASON}
</main>
</body>
</html>
"#;

/// Minimal HTML escaping for text placed in the page.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

struct PageState {
    config: BlockPageConfig,
    pipeline: Arc<Pipeline>,
}

/// The blocking reasons this server gives `client` for `host`, from the Extended DNS Errors.
async fn reasons(pipeline: &Pipeline, host: &str, client: IpAddr) -> Vec<String> {
    let Ok(name) = Name::parse(&format!("{}.", host.trim_end_matches('.'))) else {
        return Vec::new();
    };
    let mut req = Message::query(0, Question::new(name, Rtype::A));
    req.header.rd = true;
    req.edns = Some(Edns::default());
    let any = std::net::SocketAddr::from(([0, 0, 0, 0], 0));
    let ctx = RequestContext {
        remote: std::net::SocketAddr::new(client, 0),
        local: any,
        protocol: Protocol::Tcp,
        client_id: None,
    };
    let Ok(wire) = req.to_wire() else {
        return Vec::new();
    };
    let answer = tokio::time::timeout(Duration::from_millis(1500), pipeline.handle(&ctx, &wire));
    let Ok(Some(raw)) = answer.await else {
        return Vec::new();
    };
    let Ok(resp) = Message::from_wire(&raw) else {
        return Vec::new();
    };
    resp.edns
        .map(|e| {
            e.options
                .into_iter()
                .filter_map(|o| match o {
                    EdnsOption::ExtendedError { extra_text, .. } if !extra_text.is_empty() => {
                        Some(extra_text)
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn host_of(headers: &HeaderMap) -> Option<String> {
    let h = headers.get(header::HOST)?.to_str().ok()?;
    let a: axum::http::uri::Authority = h.parse().ok()?;
    let host = a.host().trim_start_matches('[').trim_end_matches(']');
    (host.parse::<IpAddr>().is_err() && !host.is_empty()).then(|| host.to_ascii_lowercase())
}

async fn page(
    State(s): State<Arc<PageState>>,
    ConnectInfo(peer): ConnectInfo<std::net::SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let c = &s.config;
    let template = match &c.page {
        Some(p) => match tokio::fs::read_to_string(p).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(page = %p.display(), error = %e, "block page file unreadable; using the built-in page");
                DEFAULT_PAGE.to_string()
            }
        },
        None => DEFAULT_PAGE.to_string(),
    };
    let reason = match (c.show_reason, host_of(&headers)) {
        (true, Some(host)) => {
            let r = reasons(&s.pipeline, &host, peer.ip().to_canonical()).await;
            if r.is_empty() {
                String::new()
            } else {
                format!(
                    "<p class=\"reason\"><b>{}</b><br>{}</p>",
                    escape(&host),
                    r.iter().map(|t| escape(t)).collect::<Vec<_>>().join("<br>")
                )
            }
        }
        _ => String::new(),
    };
    let body = template
        .replace("{TITLE}", &escape(&c.title))
        .replace("{HEADING}", &escape(&c.heading))
        .replace("{MESSAGE}", &escape(&c.message))
        .replace("{REASON}", &reason);
    let mut resp = (StatusCode::OK, body).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow"),
    );
    resp
}

/// The local CA: certificate (PEM, DER) and key, created in `dir` when missing.
pub struct LocalCa {
    pub cert_pem: String,
    cert_der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
}

fn ca_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, CA_NAME);
    dn.push(DnType::OrganizationName, "Netronym");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    p
}

impl LocalCa {
    pub fn open(dir: &Path) -> Result<LocalCa, String> {
        let cert = dir.join("ca.pem");
        let key = dir.join("ca-key.pem");
        let io = |p: &PathBuf, e: std::io::Error| format!("{}: {e}", p.display());
        if !(cert.exists() && key.exists()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let kp = KeyPair::generate().map_err(|e| e.to_string())?;
            let mut p = ca_params();
            let now = time_now();
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::days(3650);
            let c = p.self_signed(&kp).map_err(|e| e.to_string())?;
            write_private(&key, kp.serialize_pem().as_bytes()).map_err(|e| io(&key, e))?;
            std::fs::write(&cert, c.pem()).map_err(|e| io(&cert, e))?;
            tracing::info!(ca = %cert.display(), "generated the block page CA; trust it on devices to avoid HTTPS warnings");
        }
        let cert_pem = std::fs::read_to_string(&cert).map_err(|e| io(&cert, e))?;
        let key_pem = std::fs::read_to_string(&key).map_err(|e| io(&key, e))?;
        let kp = KeyPair::from_pem(&key_pem).map_err(|e| format!("{}: {e}", key.display()))?;
        let cert_der = rustls::pki_types::pem::PemObject::from_pem_slice(cert_pem.as_bytes())
            .map_err(|e| format!("{}: {e}", cert.display()))?;
        Ok(LocalCa {
            cert_pem,
            cert_der,
            issuer: Issuer::new(ca_params(), kp),
        })
    }

    /// A certificate for `name`, signed by the CA, with the chain.
    fn issue(&self, name: &str) -> Result<CertifiedKey, String> {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, name);
        p.distinguished_name = dn;
        p.subject_alt_names = vec![match name.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(name.try_into().map_err(|e: rcgen::Error| e.to_string())?),
        }];
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time_now();
        p.not_before = now - time::Duration::minutes(30);
        p.not_after = now + time::Duration::days(LEAF_DAYS);
        let kp = KeyPair::generate().map_err(|e| e.to_string())?;
        let c = p.signed_by(&kp, &self.issuer).map_err(|e| e.to_string())?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));
        let signer = any_supported_type(&key).map_err(|e| e.to_string())?;
        Ok(CertifiedKey::new(
            vec![c.der().clone(), self.cert_der.clone()],
            signer,
        ))
    }
}

fn time_now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    opts.open(path)?.write_all(data)
}

/// Signs a certificate for each server name on demand.
struct OnDemand {
    ca: LocalCa,
    fallback: Arc<CertifiedKey>,
    cache: Mutex<HashMap<String, (Arc<CertifiedKey>, Instant)>>,
}

impl std::fmt::Debug for OnDemand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OnDemand")
    }
}

impl ResolvesServerCert for OnDemand {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let Some(name) = hello.server_name().map(str::to_ascii_lowercase) else {
            return Some(self.fallback.clone());
        };
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((k, expires)) = cache.get(&name)
            && *expires > Instant::now() + RENEW_BEFORE
        {
            return Some(k.clone());
        }
        match self.ca.issue(&name) {
            Ok(k) => {
                let k = Arc::new(k);
                if cache.len() >= CACHE_LIMIT {
                    let now = Instant::now();
                    cache.retain(|_, (_, e)| *e > now + RENEW_BEFORE);
                    if cache.len() >= CACHE_LIMIT {
                        cache.clear();
                    }
                }
                let valid = Duration::from_secs(LEAF_DAYS as u64 * 86_400);
                cache.insert(name, (k.clone(), Instant::now() + valid));
                Some(k)
            }
            Err(e) => {
                tracing::warn!(name, error = %e, "block page certificate not issued");
                Some(self.fallback.clone())
            }
        }
    }
}

/// The local CA's certificate (PEM), creating the CA when needed.
pub fn ca_certificate(data_dir: &Path) -> Result<String, String> {
    LocalCa::open(&data_dir.join("block-page")).map(|ca| ca.cert_pem)
}

fn tls_config(
    c: &BlockPageConfig,
    data_dir: &Path,
    server_name: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let alpn: &[&[u8]] = &[b"h2", b"http/1.1"];
    if let (Some(cert), Some(key)) = (&c.certificate, &c.private_key) {
        let certs = netronym_server::tls::Certificates::load(
            &netronym_server::tls::TlsConfig {
                certificate: cert.clone(),
                private_key: key.clone(),
                server_name: None,
            },
            server_name,
        )?;
        return certs.server_config(alpn);
    }
    let ca = LocalCa::open(&data_dir.join("block-page"))?;
    let fallback = Arc::new(ca.issue(server_name)?);
    let resolver = OnDemand {
        ca,
        fallback,
        cache: Mutex::new(HashMap::new()),
    };
    let mut config = rustls::ServerConfig::builder_with_provider(netronym_client::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(config))
}

/// Starts the block page server when `[block_page]` is enabled.
pub async fn start(
    config: &BlockPageConfig,
    data_dir: &Path,
    server_name: &str,
    pipeline: Arc<Pipeline>,
) -> Result<Option<Running>, String> {
    if !config.enabled {
        return Ok(None);
    }
    let tls = if config.https_listen.is_empty() {
        None
    } else {
        Some(tls_config(config, data_dir, server_name)?)
    };
    let state = Arc::new(PageState {
        config: config.clone(),
        pipeline,
    });
    let app = Router::new().fallback(page).with_state(state);
    let listeners = WebListeners {
        http: config.listen.clone(),
        https: config.https_listen.clone(),
        tls,
        redirect_to_https: false,
    };
    let running = crate::listen::serve(app, &listeners, Arc::new(|_| false))
        .await
        .map_err(|e| format!("block page: {e}"))?;
    Ok(Some(running))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_hosts() {
        assert_eq!(
            escape("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("Ads.Example:8080"));
        assert_eq!(host_of(&h).as_deref(), Some("ads.example"));
        h.insert(header::HOST, HeaderValue::from_static("192.0.2.1"));
        assert_eq!(host_of(&h), None);
        h.insert(header::HOST, HeaderValue::from_static("[2001:db8::1]:443"));
        assert_eq!(host_of(&h), None);
    }

    #[test]
    fn local_ca_issues_chained_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let ca = LocalCa::open(dir.path()).unwrap();
        assert!(ca.cert_pem.contains("BEGIN CERTIFICATE"));
        let k = ca.issue("ads.example").unwrap();
        assert_eq!(k.cert.len(), 2);
        assert_eq!(k.cert[1], ca.cert_der);
        // Reopening keeps the same CA.
        let again = LocalCa::open(dir.path()).unwrap();
        assert_eq!(again.cert_pem, ca.cert_pem);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("ca-key.pem"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
