//! TLS client configuration for DoT, DoH and DoQ (rustls with the `ring` provider).
//!
//! The `ring` provider is used although rustls 0.23.48 deprecated it for lacking post-quantum key
//! exchange: the alternative, `aws-lc-rs`, bundles AWS-LC, which carries OpenSSL-licensed code that
//! is not GPL-3.0 compatible.
//!
//! Certificates are validated with the server's host name (or address) as the target. The trust
//! store is Mozilla's root set
//! (`webpki-roots`) plus the system's native roots; callers can supply their own roots instead.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};

use crate::error::ClientError;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static SYSTEM: LazyLock<Arc<TlsSettings>> =
    LazyLock::new(|| Arc::new(TlsSettings::from_roots(system_roots())));

/// Mozilla roots plus the system's native roots.
fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let native = rustls_native_certs::load_native_certs();
    let (added, _) = roots.add_parsable_certificates(native.certs);
    tracing::debug!(native_roots = added, "loaded TLS trust anchors");
    roots
}

pub const ALPN_DOQ: &[u8] = b"doq";
pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Trust anchors and the per-transport client configurations built from them.
#[derive(Debug)]
pub struct TlsSettings {
    id: u64,
    dot: Arc<ClientConfig>,
    doh: Arc<ClientConfig>,
    doq: Arc<ClientConfig>,
}

/// The crypto provider of every TLS connection (ring), also for the server's listeners.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn config(roots: Arc<RootCertStore>, alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let builder = match ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b,
        // The ring provider supports TLS 1.2 and 1.3, so this cannot fail.
        Err(e) => unreachable!("ring provider rejected the default TLS versions: {e}"),
    };
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Arc::new(cfg)
}

impl TlsSettings {
    /// Mozilla roots plus the system's native roots (shared, built once).
    pub fn system() -> Arc<TlsSettings> {
        SYSTEM.clone()
    }

    pub fn from_roots(roots: RootCertStore) -> Self {
        let roots = Arc::new(roots);
        TlsSettings {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            dot: config(roots.clone(), &[]),
            doh: config(roots.clone(), &[ALPN_H2, ALPN_HTTP11]),
            doq: config(roots, &[ALPN_DOQ]),
        }
    }

    /// Trusts exactly the given certificates (for private resolvers and tests).
    pub fn from_certificates(
        certs: impl IntoIterator<Item = CertificateDer<'static>>,
    ) -> Result<Self, ClientError> {
        let mut roots = RootCertStore::empty();
        for c in certs {
            roots.add(c).map_err(|e| ClientError::Tls(e.to_string()))?;
        }
        Ok(Self::from_roots(roots))
    }

    /// The system roots plus the CA certificates in a PEM bundle (for private primaries and
    /// resolvers with their own CA).
    pub fn system_with_pem(pem: &[u8]) -> Result<Self, ClientError> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = system_roots();
        let mut added = 0;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| ClientError::Tls(format!("invalid PEM: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| ClientError::Tls(e.to_string()))?;
            added += 1;
        }
        if added == 0 {
            return Err(ClientError::Tls("no certificates in PEM data".into()));
        }
        Ok(Self::from_roots(roots))
    }

    /// The system roots plus the CA certificates in a PEM bundle; a server whose certificate
    /// is an exact copy of one in the bundle is also accepted, whatever its names and dates
    /// (routers with self-signed certificates).
    pub fn system_and_pinned_pem(pem: &[u8]) -> Result<Self, ClientError> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = system_roots();
        let mut pins = Vec::new();
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| ClientError::Tls(format!("invalid PEM: {e}")))?;
            // A leaf certificate is not a valid trust anchor; it is still pinned.
            let _ = roots.add(cert.clone());
            pins.push(cert);
        }
        if pins.is_empty() {
            return Err(ClientError::Tls("no certificates in PEM data".into()));
        }
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            provider(),
        )
        .build()
        .map_err(|e| ClientError::Tls(e.to_string()))?;
        Ok(Self::with_verifier(Arc::new(PinnedVerifier {
            pins,
            webpki: Some(webpki),
            provider: provider(),
        })))
    }

    /// Accepts any certificate: the connection is encrypted but the server is not checked.
    pub fn insecure() -> Self {
        Self::with_verifier(Arc::new(PinnedVerifier {
            pins: Vec::new(),
            webpki: None,
            provider: provider(),
        }))
    }

    fn with_verifier(verifier: Arc<PinnedVerifier>) -> Self {
        let config = |alpn: &[&[u8]]| {
            let builder = match ClientConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
            {
                Ok(b) => b,
                Err(e) => unreachable!("ring provider rejected the default TLS versions: {e}"),
            };
            let mut cfg = builder
                .dangerous()
                .with_custom_certificate_verifier(verifier.clone())
                .with_no_client_auth();
            cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
            Arc::new(cfg)
        };
        TlsSettings {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            dot: config(&[]),
            doh: config(&[ALPN_H2, ALPN_HTTP11]),
            doq: config(&[ALPN_DOQ]),
        }
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    /// A client configuration without ALPN (DNS over TLS, and other TLS streams such as syslog).
    pub fn dot(&self) -> Arc<ClientConfig> {
        self.dot.clone()
    }

    pub(crate) fn doh(&self) -> Arc<ClientConfig> {
        self.doh.clone()
    }

    pub(crate) fn doq(&self) -> Arc<ClientConfig> {
        self.doq.clone()
    }
}

pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>, ClientError> {
    ServerName::try_from(host.to_string())
        .map_err(|e| ClientError::Tls(format!("invalid server name {host}: {e}")))
}

/// Accepts a server certificate that is one of `pins`, else asks `webpki` (none: accepts any).
#[derive(Debug)]
struct PinnedVerifier {
    pins: Vec<CertificateDer<'static>>,
    webpki: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if self.pins.iter().any(|p| p.as_ref() == end_entity.as_ref()) {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        match &self.webpki {
            Some(v) => {
                v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            }
            None => Ok(rustls::client::danger::ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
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
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
