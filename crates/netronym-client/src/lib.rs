//! netronym-client: outbound DNS over UDP, TCP, DNS-over-TLS, DNS-over-HTTPS and DNS-over-QUIC,
//! optionally through SOCKS5/HTTP proxies, with forwarder failover.
//!
//! Derived from TechnitiumLibrary `Dns/DnsClient.cs` (non-recursive parts),
//! `Dns/NameServerAddress.cs`, `Dns/NameServerMetadata.cs`, `Dns/ClientConnection/*` and `Proxy/*`.

pub mod address;
pub mod client;
pub mod connection;
pub mod cookie;
pub mod error;
pub mod health;
pub mod http;
pub mod metadata;
pub mod observe;
pub mod ping;
pub mod proxy;
pub mod quality;
mod random;
pub mod resolve;
pub mod statuslog;
pub mod strategy;
pub mod tls;
pub mod xfr;

pub use address::{AddressError, DomainEndpoint, Endpoint, NameServerAddress, Protocol};
pub use client::{
    ClientResponse, ClientSettings, DnsClient, DnssecFailure, ExtendedError, Ipv6Mode,
};
pub use connection::{ConnectionPool, SourceAddresses};
pub use error::ClientError;
pub use health::{Breaker, HealthRegistry, HealthSnapshot};
pub use proxy::{BypassItem, Proxy, ProxyKind};
pub use quality::{CheckResult, DnssecVerdict, Quality, QualitySnapshot};
pub use resolve::{HostResolver, SystemResolver};
pub use strategy::{Strategy, Upstream, UpstreamOptions, parse_entry};
pub use tls::TlsSettings;
pub use xfr::{XfrResponse, XfrSettings, stream_exchange, zone_transfer};
