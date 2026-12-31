//! The TLS certificate of the encrypted listeners.
//!
//! ```toml
//! [tls]
//! certificate = "/etc/netronym/tls/fullchain.pem"   # PEM: the certificate, then its chain
//! private_key = "/etc/netronym/tls/privkey.pem"      # PEM: PKCS#8, PKCS#1 or SEC1
//! server_name = "dns.example.com"   # ClientIDs are <id>.<server_name>; default: server_domain
//! ```
//!
//! Netronym takes the PEM files that ACME clients (certbot, acme.sh, Caddy) write
//! (`openssl pkcs12 -in cert.pfx -nodes` converts a PKCS#12 .pfx). The files are checked every
//! minute and a changed certificate is used for new connections at once, so renewals need no
//! restart.

use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime};

use rustls::crypto::ring::sign::any_supported_type;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::Deserialize;

/// The `[tls]` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub certificate: PathBuf,
    pub private_key: PathBuf,
    #[serde(default)]
    pub server_name: Option<String>,
}

/// ALPN of DNS-over-TLS (RFC 7858) and DNS-over-QUIC (RFC 9250).
pub const ALPN_DOT: &[u8] = b"dot";
pub const ALPN_DOQ: &[u8] = b"doq";

fn load(cert: &Path, key: &Path) -> Result<CertifiedKey, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{}: {e}", cert.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if chain.is_empty() {
        return Err(format!("{}: no certificate", cert.display()));
    }
    let der = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{}: {e}", key.display()))?;
    let signing = any_supported_type(&der).map_err(|e| format!("{}: {e}", key.display()))?;
    let ck = CertifiedKey::new(chain, signing);
    ck.keys_match().map_err(|e| {
        format!(
            "{} does not belong to {}: {e}",
            key.display(),
            cert.display()
        )
    })?;
    Ok(ck)
}

fn modified(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

/// Where the certificate comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Source {
    cert: PathBuf,
    key: PathBuf,
    server_name: String,
}

/// The current certificate, reloaded when its files change.
#[derive(Debug)]
pub struct Certificates {
    source: RwLock<Source>,
    current: RwLock<(Arc<CertifiedKey>, Option<SystemTime>, Option<SystemTime>)>,
}

fn source_of(c: &TlsConfig, default_server_name: &str) -> Source {
    let server_name = c
        .server_name
        .clone()
        .unwrap_or_else(|| default_server_name.to_string());
    Source {
        cert: c.certificate.clone(),
        key: c.private_key.clone(),
        server_name: server_name.trim_end_matches('.').to_ascii_lowercase(),
    }
}

impl Certificates {
    /// Loads the certificate; `default_server_name` applies when the configuration has none.
    pub fn load(c: &TlsConfig, default_server_name: &str) -> Result<Arc<Certificates>, String> {
        let source = source_of(c, default_server_name);
        let ck = load(&source.cert, &source.key)?;
        Ok(Arc::new(Certificates {
            current: RwLock::new((Arc::new(ck), modified(&source.cert), modified(&source.key))),
            source: RwLock::new(source),
        }))
    }

    fn source(&self) -> Source {
        self.source
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// The name ClientIDs are prefixed to.
    pub fn server_name(&self) -> String {
        self.source().server_name
    }

    /// Reloads the files if either changed. `Ok(true)` when a new certificate is in use; on an
    /// error the previous one stays.
    pub fn reload_if_changed(&self) -> Result<bool, String> {
        let src = self.source();
        let (cm, km) = (modified(&src.cert), modified(&src.key));
        {
            let cur = self.current.read().unwrap_or_else(|e| e.into_inner());
            if cur.1 == cm && cur.2 == km {
                return Ok(false);
            }
        }
        let ck = load(&src.cert, &src.key)?;
        *self.current.write().unwrap_or_else(|e| e.into_inner()) = (Arc::new(ck), cm, km);
        Ok(true)
    }

    /// Takes reloaded settings: other files or another server name. `Ok(true)` when something
    /// changed; on an error the current certificate stays.
    pub fn reconfigure(&self, c: &TlsConfig, default_server_name: &str) -> Result<bool, String> {
        let new = source_of(c, default_server_name);
        let old = self.source();
        if new == old {
            return self.reload_if_changed();
        }
        if (new.cert.as_path(), new.key.as_path()) != (old.cert.as_path(), old.key.as_path()) {
            let ck = load(&new.cert, &new.key)?;
            *self.current.write().unwrap_or_else(|e| e.into_inner()) =
                (Arc::new(ck), modified(&new.cert), modified(&new.key));
        }
        *self.source.write().unwrap_or_else(|e| e.into_inner()) = new;
        Ok(true)
    }

    /// Checks the files every minute.
    pub fn spawn_watcher(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                tick.tick().await;
                match this.reload_if_changed() {
                    Ok(true) => {
                        tracing::info!(certificate = %this.source().cert.display(), "TLS certificate reloaded")
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "TLS certificate not reloaded"),
                }
            }
        })
    }

    /// A server configuration offering `alpn` (TLS 1.2 and 1.3).
    pub fn server_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
    ) -> Result<Arc<rustls::ServerConfig>, String> {
        let mut config =
            rustls::ServerConfig::builder_with_provider(netronym_client::tls::provider())
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_no_client_auth()
                .with_cert_resolver(self.clone());
        config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Ok(Arc::new(config))
    }
}

impl ResolvesServerCert for Certificates {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(
            self.current
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .0
                .clone(),
        )
    }
}

/// What a certificate says, for the settings page.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct CertificateInfo {
    pub file: String,
    pub subject: String,
    pub issuer: String,
    /// RFC 3339.
    pub not_before: String,
    pub not_after: String,
    /// Days until it expires (negative once expired).
    pub days_left: i64,
    /// Subject alternative names.
    pub names: Vec<String>,
    /// Issued by itself.
    pub self_signed: bool,
    /// When it expires, in Unix seconds.
    #[serde(skip)]
    pub not_after_unix: i64,
}

/// Reads the first certificate of a PEM file.
pub fn describe(path: &Path) -> Result<CertificateInfo, String> {
    let der = CertificateDer::pem_file_iter(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .next()
        .ok_or_else(|| format!("{}: no certificate", path.display()))?
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let ts = |t: x509_parser::time::ASN1Time| {
        jiff::Timestamp::from_second(t.timestamp())
            .map(|t| t.to_string())
            .unwrap_or_default()
    };
    let not_after = cert.validity().not_after.timestamp();
    let now = jiff::Timestamp::now().as_second();
    let names = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|san| {
            san.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    x509_parser::extensions::GeneralName::DNSName(d) => Some((*d).to_string()),
                    x509_parser::extensions::GeneralName::IPAddress(b) => match b.len() {
                        4 => <[u8; 4]>::try_from(*b)
                            .ok()
                            .map(|a| std::net::IpAddr::from(a).to_string()),
                        16 => <[u8; 16]>::try_from(*b)
                            .ok()
                            .map(|a| std::net::IpAddr::from(a).to_string()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(CertificateInfo {
        file: path.display().to_string(),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        not_before: ts(cert.validity().not_before),
        not_after: ts(cert.validity().not_after),
        days_left: (not_after - now).div_euclid(86_400),
        names,
        self_signed: cert.subject() == cert.issuer(),
        not_after_unix: not_after,
    })
}
