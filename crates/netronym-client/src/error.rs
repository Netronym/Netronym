//! The client's errors.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient*Exception.cs` (GPL-3.0): the
//! failure kinds of a query.
use std::io;

/// Why a query failed.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// No response within the timeout and retries (`DnsClientNoResponseException`).
    #[error("request timed out for name server [{0}]")]
    NoResponse(String),
    /// The response did not match the request (`DnsClientResponseValidationException`).
    #[error("invalid response from [{server}]: {reason}")]
    Validation { server: String, reason: String },
    /// Possible spoofing: ID mismatch or an oversized UDP response
    /// (`DnsClientResponseSpoofedException`); triggers TCP fallback.
    #[error("possibly spoofed response from [{server}]: {reason}")]
    Spoofed { server: String, reason: String },
    /// The response could not be parsed.
    #[error("malformed response from [{server}]: {reason}")]
    Malformed { server: String, reason: String },
    #[error("request exceeds the UDP payload size limit of {0} bytes")]
    RequestTooLarge(usize),
    #[error("cannot encode request: {0}")]
    Encode(String),
    #[error("cannot resolve name server address {host}: {reason}")]
    NameServerLookup { host: String, reason: String },
    #[error("TLS: {0}")]
    Tls(String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("[{server}] returned HTTP status {status}")]
    HttpStatus { server: String, status: u16 },
    /// A download is larger than the limit.
    #[error("{url}: the download exceeds the limit of {limit} bytes")]
    BodyTooLarge { url: String, limit: usize },
    #[error("QUIC: {0}")]
    Quic(String),
    #[error("proxy: {0}")]
    Proxy(String),
    #[error("not supported: {0}")]
    Unsupported(String),
    #[error("no name servers configured")]
    NoServers,
    /// A response the caller's validator rejected as not preferred: other servers are tried, and
    /// it is returned only if nothing better arrives.
    #[error("response from [{}] was not preferred", .0.server.as_ref().map(ToString::to_string).unwrap_or_default())]
    NotPreferred(Box<crate::client::ClientResponse>),
    /// DNSSEC validation of the responses failed.
    #[error("DNSSEC validation failed: {}", .0.reason)]
    Dnssec(Box<crate::client::DnssecFailure>),
    /// A TSIG-signed response failed verification (or the server rejected the signature).
    #[error("TSIG: {0}")]
    Tsig(String),
    #[error("{0}")]
    Io(#[from] io::Error),
}

impl ClientError {
    /// Errors that make the client retry the server over TCP when they happen on UDP.
    pub fn is_validation(&self) -> bool {
        matches!(
            self,
            ClientError::Validation { .. } | ClientError::Spoofed { .. }
        )
    }
}
