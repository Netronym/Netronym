//! Looking up the addresses of name servers configured by name.
//!
//! The server's resolver implements [`HostResolver`]; [`SystemResolver`] uses the operating
//! system (for the command line tools).

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use crate::Ipv6Mode;
use crate::address::{IP_ENDPOINT_DEFAULT_TTL, NameServerAddress};
use crate::error::ClientError;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Resolves a host name to one address and the TTL to cache it for.
pub trait HostResolver: Send + Sync + fmt::Debug {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        ipv6: Ipv6Mode,
    ) -> BoxFuture<'a, Result<(IpAddr, u32), ClientError>>;
}

/// The operating system's resolver (`getaddrinfo`). TTLs are unknown, so addresses are kept for
/// [`IP_ENDPOINT_DEFAULT_TTL`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl HostResolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        ipv6: Ipv6Mode,
    ) -> BoxFuture<'a, Result<(IpAddr, u32), ClientError>> {
        Box::pin(async move {
            let err = |reason: String| ClientError::NameServerLookup {
                host: host.to_string(),
                reason,
            };
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
                .await
                .map_err(|e| err(e.to_string()))?
                .collect();
            let v6 = addrs.iter().find(|a| a.is_ipv6()).map(SocketAddr::ip);
            let v4 = addrs.iter().find(|a| a.is_ipv4()).map(SocketAddr::ip);
            let chosen = match ipv6 {
                Ipv6Mode::Disabled => v4,
                Ipv6Mode::Enabled | Ipv6Mode::Preferred => v6.or(v4),
            };
            chosen
                .map(|ip| (ip, IP_ENDPOINT_DEFAULT_TTL))
                .ok_or_else(|| err("no IP address was found".into()))
        })
    }
}

/// Makes sure `server` has a usable address, looking it up when needed.
pub async fn ensure_address(
    server: &NameServerAddress,
    resolver: &dyn HostResolver,
    ipv6: Ipv6Mode,
) -> Result<SocketAddr, ClientError> {
    if !server.is_ip_endpoint_stale()
        && let Some(a) = server.ip_endpoint()
    {
        return Ok(a);
    }
    let host = server
        .lookup_name()
        .ok_or_else(|| ClientError::NameServerLookup {
            host: server.to_string(),
            reason: "no address or name".into(),
        })?;
    let (ip, ttl) = if host.eq_ignore_ascii_case("localhost") {
        let ip = if ipv6 == Ipv6Mode::Disabled {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        (ip, u32::MAX)
    } else {
        resolver.resolve(&host, ipv6).await?
    };
    server.set_resolved(ip, ttl);
    Ok(SocketAddr::new(ip, server.port()))
}
