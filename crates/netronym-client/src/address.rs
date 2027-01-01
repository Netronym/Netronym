//! Name server addresses.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/NameServerAddress.cs`. Accepted forms:
//!
//! - `1.1.1.1`, `1.1.1.1:53`, `[2606:4700::1111]`, `[2606:4700::1111]:53`, `2606:4700::1111`
//! - `dns.example`, `dns.example:5353`
//! - `udp://…`, `tcp://…` (default port 53), `tls://…`, `quic://…` (default port 853)
//! - `https://dns.example/dns-query`, `http://…`, `h3://…` (DNS-over-HTTPS)
//! - `domain (address)`, e.g. `dns.google (8.8.8.8)`, `tls://dns.google (8.8.8.8)` or
//!   `https://dns.google/dns-query (8.8.8.8)`: the name is used for TLS and the address is
//!   connected to, so no lookup is needed.
//!
//! Without an explicit protocol the transport is guessed: DoH for URLs, the scheme when present,
//! TLS for port 853, UDP otherwise.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use url::Url;

use crate::metadata::NameServerMetadata;

/// Minimum lifetime of a looked-up address.
pub const IP_ENDPOINT_DEFAULT_TTL: u32 = 300;

/// DNS transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Udp,
    Tcp,
    /// DNS-over-TLS (RFC 7858).
    Tls,
    /// DNS-over-HTTPS (RFC 8484).
    Https,
    /// DNS-over-QUIC (RFC 9250).
    Quic,
}

impl Protocol {
    pub fn default_port(self) -> u16 {
        match self {
            Protocol::Udp | Protocol::Tcp => 53,
            Protocol::Tls | Protocol::Quic => 853,
            Protocol::Https => 443,
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Protocol::Udp => "Udp",
            Protocol::Tcp => "Tcp",
            Protocol::Tls => "Tls",
            Protocol::Https => "Https",
            Protocol::Quic => "Quic",
        })
    }
}

impl FromStr for Protocol {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "udp" => Ok(Protocol::Udp),
            "tcp" => Ok(Protocol::Tcp),
            "tls" => Ok(Protocol::Tls),
            "https" => Ok(Protocol::Https),
            "quic" => Ok(Protocol::Quic),
            _ => Err(AddressError(s.to_string())),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid name server address: {0}")]
pub struct AddressError(pub String);

/// A host name and port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DomainEndpoint {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for DomainEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// Where to connect: an address, or a name for a proxy to resolve.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Ip(SocketAddr),
    Domain(DomainEndpoint),
}

impl Endpoint {
    pub fn port(&self) -> u16 {
        match self {
            Endpoint::Ip(a) => a.port(),
            Endpoint::Domain(d) => d.port,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Endpoint::Ip(a) => write!(f, "{a}"),
            Endpoint::Domain(d) => write!(f, "{d}"),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Resolved {
    addr: SocketAddr,
    expires: Option<Instant>,
}

/// A name server and the transport used to reach it.
///
/// Clones share the server's performance [metadata](NameServerMetadata) and its looked-up address.
/// Equality and hashing use the protocol and the configured
/// endpoints, not the looked-up address.
#[derive(Debug, Clone)]
pub struct NameServerAddress {
    protocol: Protocol,
    original: String,
    doh: Option<Url>,
    domain: Option<DomainEndpoint>,
    ip: Option<SocketAddr>,
    resolved: Arc<Mutex<Option<Resolved>>>,
    metadata: Arc<NameServerMetadata>,
}

impl PartialEq for NameServerAddress {
    fn eq(&self, other: &Self) -> bool {
        self.protocol == other.protocol
            && self.doh == other.doh
            && self.domain == other.domain
            && self.ip == other.ip
    }
}

impl Eq for NameServerAddress {}

impl Hash for NameServerAddress {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.protocol.hash(state);
        self.doh.as_ref().map(Url::as_str).hash(state);
        self.domain.hash(state);
        self.ip.hash(state);
    }
}

fn split_scheme(s: &str) -> Option<(String, &str)> {
    let (scheme, rest) = s.split_once("://")?;
    Some((scheme.to_ascii_lowercase(), rest))
}

/// Parses `host[:port]` or `[v6][:port]` after a `udp://`-style scheme (path and query ignored).
fn parse_authority(rest: &str, original: &str) -> Result<(String, Option<u16>), AddressError> {
    let err = || AddressError(original.to_string());
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if let Some(v6) = authority.strip_prefix('[') {
        let (host, after) = v6.split_once(']').ok_or_else(err)?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().map_err(|_| err())?),
            None if after.is_empty() => None,
            None => return Err(err()),
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host.to_string(), Some(port.parse().map_err(|_| err())?))),
        None => Ok((authority.to_string(), None)),
    }
}

fn parse_doh(s: &str, original: &str) -> Result<Url, AddressError> {
    let url = Url::parse(s).map_err(|_| AddressError(original.to_string()))?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(AddressError(original.to_string()));
    }
    Ok(url)
}

fn doh_host(url: &Url) -> String {
    match url.host() {
        Some(url::Host::Ipv6(a)) => a.to_string(),
        Some(h) => h.to_string(),
        None => String::new(),
    }
}

fn doh_port(url: &Url) -> u16 {
    match url.port() {
        Some(p) => p,
        None if url.scheme().eq_ignore_ascii_case("h3") => 443,
        None => url.port_or_known_default().unwrap_or(443),
    }
}

fn is_doh_scheme(scheme: &str) -> bool {
    matches!(scheme, "https" | "http" | "h3")
}

fn format_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(a) => format!("[{a}]"),
        IpAddr::V4(a) => a.to_string(),
    }
}

impl NameServerAddress {
    fn blank(protocol: Protocol) -> Self {
        NameServerAddress {
            protocol,
            original: String::new(),
            doh: None,
            domain: None,
            ip: None,
            resolved: Arc::new(Mutex::new(None)),
            metadata: Arc::new(NameServerMetadata::default()),
        }
    }

    /// Parses an address and guesses its transport.
    pub fn parse(address: &str) -> Result<Self, AddressError> {
        let mut ns = Self::blank(Protocol::Udp);
        ns.internal_parse(address.trim())?;
        ns.guess_protocol();
        Ok(ns)
    }

    /// Parses an address for an explicit transport.
    pub fn parse_with_protocol(address: &str, protocol: Protocol) -> Result<Self, AddressError> {
        let mut ns = Self::blank(protocol);
        ns.internal_parse(address.trim())?;
        ns.validate_protocol()?;
        Ok(ns)
    }

    /// A server at a fixed address.
    pub fn from_socket_addr(addr: SocketAddr, protocol: Protocol) -> Result<Self, AddressError> {
        let mut ns = Self::blank(protocol);
        ns.ip = Some(addr);
        ns.original = ns.to_string();
        ns.validate_protocol()?;
        Ok(ns)
    }

    /// A named server at a fixed address (`domain (address)`).
    pub fn from_domain_and_addr(
        domain: &str,
        addr: SocketAddr,
        protocol: Protocol,
    ) -> Result<Self, AddressError> {
        let mut ns = Self::blank(protocol);
        ns.domain = Some(DomainEndpoint {
            host: domain.trim_end_matches('.').to_string(),
            port: addr.port(),
        });
        ns.ip = Some(addr);
        ns.original = ns.to_string();
        ns.validate_protocol()?;
        Ok(ns)
    }

    fn internal_parse(&mut self, address: &str) -> Result<(), AddressError> {
        self.original = address.to_string();
        let err = || AddressError(address.to_string());
        let mut domain_name: Option<String> = None;
        let mut domain_port: u16 = 0;
        let mut ipv6_host = false;
        let mut rest = address;

        if let Some(open) = address.find('(') {
            let close = address[open + 1..]
                .find(')')
                .map(|c| c + open + 1)
                .ok_or_else(err)?;
            let domain_part = address[..open].trim();
            match split_scheme(domain_part) {
                Some((scheme, _)) if is_doh_scheme(&scheme) => {
                    self.doh = Some(parse_doh(domain_part, address)?);
                }
                Some((scheme, r)) if matches!(scheme.as_str(), "udp" | "tcp" | "tls" | "quic") => {
                    let (h, p) = parse_authority(r, address)?;
                    let default = if matches!(scheme.as_str(), "udp" | "tcp") {
                        53
                    } else {
                        853
                    };
                    domain_name = Some(h);
                    domain_port = p.unwrap_or(default);
                }
                Some(_) => return Err(err()),
                None => {
                    let mut parts = domain_part.split(':');
                    domain_name =
                        Some(parts.next().unwrap_or("").trim_end_matches('.').to_string());
                    if let Some(p) = parts.next() {
                        domain_port = p.parse().map_err(|_| err())?;
                    }
                }
            }
            rest = address[open + 1..close].trim();
        }

        let mut host: Option<String> = None;
        let mut port: u16 = 0;
        match split_scheme(rest) {
            Some((scheme, _)) if is_doh_scheme(&scheme) => {
                self.doh = Some(parse_doh(rest, address)?)
            }
            Some((scheme, r)) if matches!(scheme.as_str(), "udp" | "tcp" | "tls" | "quic") => {
                let (h, p) = parse_authority(r, address)?;
                let default = if matches!(scheme.as_str(), "udp" | "tcp") {
                    53
                } else {
                    853
                };
                host = Some(h);
                port = p.unwrap_or(default);
            }
            Some(_) => return Err(err()),
            None if rest.starts_with('[') => {
                let (h, p) = parse_authority(rest, address)?;
                host = Some(h);
                port = p.unwrap_or(0);
                ipv6_host = true;
            }
            None => {
                let parts: Vec<&str> = rest.split(':').collect();
                if parts.len() == 2 {
                    host = Some(parts[0].trim().to_string());
                    port = parts[1].parse().map_err(|_| err())?;
                } else {
                    host = Some(rest.trim_end_matches('.').to_string());
                }
            }
        }

        match &self.doh {
            None => {
                let host = host.ok_or_else(err)?;
                if domain_port == 0 && port == 0 {
                    domain_port = self.protocol.default_port();
                    port = domain_port;
                } else if domain_port == 0 {
                    domain_port = port;
                } else if port == 0 {
                    port = domain_port;
                } else if domain_port != port {
                    return Err(err());
                }
                if let Some(d) = domain_name {
                    if d.is_empty() {
                        return Err(err());
                    }
                    self.domain = Some(DomainEndpoint {
                        host: d,
                        port: domain_port,
                    });
                }
                if let Ok(ip) = host.parse::<IpAddr>() {
                    self.ip = Some(SocketAddr::new(ip, port));
                } else if self.domain.is_some() || ipv6_host || host.is_empty() {
                    return Err(err());
                } else {
                    self.domain = Some(DomainEndpoint { host, port });
                }
            }
            Some(url) => {
                if let Some(h) = host {
                    let doh_port = doh_port(url);
                    if port == 0 {
                        port = doh_port;
                    } else if port != doh_port {
                        return Err(err());
                    }
                    let ip = h.parse::<IpAddr>().map_err(|_| err())?;
                    self.ip = Some(SocketAddr::new(ip, port));
                } else if let Ok(ip) = doh_host(url).parse::<IpAddr>() {
                    self.ip = Some(SocketAddr::new(ip, doh_port(url)));
                }
            }
        }
        Ok(())
    }

    fn guess_protocol(&mut self) {
        let lower = self.original.to_ascii_lowercase();
        self.protocol = if self.doh.is_some() {
            Protocol::Https
        } else if lower.starts_with("udp://") {
            Protocol::Udp
        } else if lower.starts_with("tcp://") {
            Protocol::Tcp
        } else if lower.starts_with("tls://") {
            Protocol::Tls
        } else if lower.starts_with("quic://") {
            Protocol::Quic
        } else if self.port() == 853 {
            Protocol::Tls
        } else {
            Protocol::Udp
        };
    }

    fn validate_protocol(&self) -> Result<(), AddressError> {
        let bad = match self.protocol {
            Protocol::Udp | Protocol::Tcp => self.doh.is_some() || self.port() == 853,
            Protocol::Tls | Protocol::Quic => self.doh.is_some() || self.port() == 53,
            Protocol::Https => self.doh.is_none() || matches!(self.port(), 53 | 853),
        };
        if bad {
            return Err(AddressError(format!(
                "{}: {} is not valid for this address",
                self.original, self.protocol
            )));
        }
        Ok(())
    }

    /// The same server over another transport.
    pub fn with_protocol(&self, protocol: Protocol) -> Result<Self, AddressError> {
        if self.protocol == protocol {
            return Ok(self.clone());
        }
        let plain = matches!(self.protocol, Protocol::Udp | Protocol::Tcp);
        let port = match protocol {
            Protocol::Udp | Protocol::Tcp => {
                if plain {
                    self.port()
                } else {
                    53
                }
            }
            Protocol::Tls | Protocol::Quic => {
                if plain && self.port() != 53 {
                    self.port()
                } else {
                    853
                }
            }
            Protocol::Https => {
                if plain && self.port() != 53 {
                    self.port()
                } else {
                    443
                }
            }
        };
        let doh_ip = self
            .doh
            .as_ref()
            .and_then(|u| doh_host(u).parse::<IpAddr>().ok());
        let doh_name = self
            .doh
            .as_ref()
            .map(doh_host)
            .filter(|h| h.parse::<IpAddr>().is_err());
        let mut ns = Self::blank(protocol);
        ns.metadata = self.metadata.clone();
        let ip = doh_ip.or(self.ip.map(|a| a.ip()));
        if protocol == Protocol::Https {
            ns.doh = match (&self.doh, &self.domain, self.ip) {
                (Some(u), _, _) => Some(u.clone()),
                (None, Some(d), _) => Some(
                    Url::parse(&format!(
                        "https://{}{}/dns-query",
                        d.host,
                        if port == 443 {
                            String::new()
                        } else {
                            format!(":{port}")
                        }
                    ))
                    .map_err(|_| AddressError(self.original.clone()))?,
                ),
                (None, None, Some(a)) => Some(
                    Url::parse(&format!(
                        "https://{}{}/dns-query",
                        format_ip(a.ip()),
                        if port == 443 {
                            String::new()
                        } else {
                            format!(":{port}")
                        }
                    ))
                    .map_err(|_| AddressError(self.original.clone()))?,
                ),
                (None, None, None) => None,
            };
        } else {
            let name = doh_name.or(self.domain.as_ref().map(|d| d.host.clone()));
            ns.domain = name.map(|host| DomainEndpoint { host, port });
        }
        ns.ip = ip.map(|ip| SocketAddr::new(ip, port));
        if ns.ip.is_none()
            && let Ok(guard) = self.resolved.lock()
            && let Some(r) = *guard
        {
            ns.resolved = Arc::new(Mutex::new(Some(Resolved {
                addr: SocketAddr::new(r.addr.ip(), port),
                expires: r.expires,
            })));
        }
        ns.original = ns.to_string();
        ns.validate_protocol()?;
        Ok(ns)
    }

    pub fn protocol(&self) -> Protocol {
        self.protocol
    }

    pub fn original(&self) -> &str {
        &self.original
    }

    pub fn doh_url(&self) -> Option<&Url> {
        self.doh.as_ref()
    }

    pub fn domain_endpoint(&self) -> Option<&DomainEndpoint> {
        self.domain.as_ref()
    }

    pub fn metadata(&self) -> &NameServerMetadata {
        &self.metadata
    }

    /// The shared metadata handle, for keeping statistics across separately built addresses.
    pub fn metadata_handle(&self) -> Arc<NameServerMetadata> {
        self.metadata.clone()
    }

    /// Uses `metadata` for this server.
    pub fn with_metadata(mut self, metadata: Arc<NameServerMetadata>) -> Self {
        self.metadata = metadata;
        self
    }

    /// The same server at another address, sharing metadata.
    pub fn with_ip(&self, ip: IpAddr) -> Self {
        let mut ns = self.clone();
        ns.ip = Some(SocketAddr::new(ip, self.port()));
        ns.resolved = Arc::new(Mutex::new(None));
        ns.original = ns.to_string();
        ns
    }

    /// Host name for TLS (SNI and certificate checks): the DoH host, the configured name, or the
    /// address.
    pub fn host(&self) -> String {
        if let Some(u) = &self.doh {
            return doh_host(u);
        }
        if let Some(d) = &self.domain {
            return d.host.clone();
        }
        self.ip.map(|a| a.ip().to_string()).unwrap_or_default()
    }

    pub fn port(&self) -> u16 {
        if let Some(u) = &self.doh {
            return doh_port(u);
        }
        if let Some(d) = &self.domain {
            return d.port;
        }
        self.ip.map_or(0, |a| a.port())
    }

    /// The address to connect to: configured, or looked up and not yet expired.
    pub fn ip_endpoint(&self) -> Option<SocketAddr> {
        if self.ip.is_some() {
            return self.ip;
        }
        let guard = self.resolved.lock().ok()?;
        guard.map(|r| r.addr)
    }

    /// True when the address must be (re)looked up before connecting directly.
    pub fn is_ip_endpoint_stale(&self) -> bool {
        if self.ip.is_some() {
            return false;
        }
        match self.resolved.lock().ok().and_then(|g| *g) {
            None => true,
            Some(Resolved {
                expires: Some(e), ..
            }) => Instant::now() > e,
            Some(_) => false,
        }
    }

    /// Records a looked-up address, valid for at least [`IP_ENDPOINT_DEFAULT_TTL`] seconds.
    pub fn set_resolved(&self, ip: IpAddr, ttl: u32) {
        let ttl = ttl.max(IP_ENDPOINT_DEFAULT_TTL);
        if let Ok(mut g) = self.resolved.lock() {
            *g = Some(Resolved {
                addr: SocketAddr::new(ip, self.port()),
                expires: Some(Instant::now() + Duration::from_secs(u64::from(ttl))),
            });
        }
    }

    /// The name to look up for this server, if its address is not fixed.
    pub fn lookup_name(&self) -> Option<String> {
        if self.ip.is_some() {
            return None;
        }
        let host = self.host();
        (!host.is_empty() && host.parse::<IpAddr>().is_err()).then_some(host)
    }

    /// The address when known, otherwise the name.
    pub fn endpoint(&self) -> Option<Endpoint> {
        if let Some(a) = self.ip_endpoint() {
            return Some(Endpoint::Ip(a));
        }
        if let Some(u) = &self.doh {
            let host = doh_host(u);
            return Some(match host.parse::<IpAddr>() {
                Ok(ip) => Endpoint::Ip(SocketAddr::new(ip, doh_port(u))),
                Err(_) => Endpoint::Domain(DomainEndpoint {
                    host,
                    port: doh_port(u),
                }),
            });
        }
        self.domain.clone().map(Endpoint::Domain)
    }

    /// True when the address is a loopback address.
    pub fn is_loopback(&self) -> bool {
        self.ip_endpoint().is_some_and(|a| a.ip().is_loopback())
    }
}

impl fmt::Display for NameServerAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = if let Some(u) = &self.doh {
            u.as_str().to_string()
        } else if let Some(d) = &self.domain {
            if d.port == 53 {
                d.host.clone()
            } else {
                d.to_string()
            }
        } else if let Some(a) = self.ip {
            return if a.port() == 53 {
                f.write_str(&format_ip(a.ip()))
            } else {
                write!(f, "{a}")
            };
        } else {
            return f.write_str(&self.original);
        };
        f.write_str(&value)?;
        if !self.is_ip_endpoint_stale()
            && let Some(a) = self.ip_endpoint()
        {
            let addr = format_ip(a.ip());
            let same_as_doh_host = self.doh.as_ref().is_some_and(|u| {
                u.host_str() == Some(addr.as_str())
                    || u.host_str() == Some(addr.trim_matches(['[', ']']))
            });
            if !same_as_doh_host {
                write!(f, " ({addr})")?;
            }
        }
        Ok(())
    }
}

impl FromStr for NameServerAddress {
    type Err = AddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> NameServerAddress {
        NameServerAddress::parse(s).unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    #[test]
    fn plain_addresses() {
        let ns = p("1.1.1.1");
        assert_eq!((ns.protocol(), ns.port()), (Protocol::Udp, 53));
        assert_eq!(ns.ip_endpoint(), Some("1.1.1.1:53".parse().unwrap()));
        assert_eq!(ns.to_string(), "1.1.1.1");

        let ns = p("1.1.1.1:853");
        assert_eq!(ns.protocol(), Protocol::Tls, "port 853 means TLS");
        assert_eq!(ns.to_string(), "1.1.1.1:853");

        let ns = p("[2606:4700::1111]:5353");
        assert_eq!(
            ns.ip_endpoint(),
            Some("[2606:4700::1111]:5353".parse().unwrap())
        );
        assert_eq!(ns.to_string(), "[2606:4700::1111]:5353");
        assert_eq!(p("[2606:4700::1111]").to_string(), "[2606:4700::1111]");
        assert_eq!(p("2606:4700::1111").port(), 53, "bare IPv6");

        let ns = p("dns.example.");
        assert_eq!(
            ns.domain_endpoint().map(|d| d.host.as_str()),
            Some("dns.example")
        );
        assert!(ns.is_ip_endpoint_stale());
        assert_eq!(ns.lookup_name().as_deref(), Some("dns.example"));
        assert_eq!(p("dns.example:5353").port(), 5353);
    }

    #[test]
    fn schemes() {
        let ns = p("tls://dns.google");
        assert_eq!(
            (ns.protocol(), ns.port(), ns.host().as_str()),
            (Protocol::Tls, 853, "dns.google")
        );
        assert_eq!(ns.to_string(), "dns.google:853");
        let ns = p("quic://dns.adguard-dns.com:8853");
        assert_eq!((ns.protocol(), ns.port()), (Protocol::Quic, 8853));
        let ns = p("tcp://9.9.9.9");
        assert_eq!((ns.protocol(), ns.port()), (Protocol::Tcp, 53));
        let ns = p("udp://[2620:fe::fe]:5353");
        assert_eq!(
            ns.ip_endpoint(),
            Some("[2620:fe::fe]:5353".parse().unwrap())
        );

        let ns = p("https://cloudflare-dns.com/dns-query");
        assert_eq!((ns.protocol(), ns.port()), (Protocol::Https, 443));
        assert_eq!(ns.host(), "cloudflare-dns.com");
        assert_eq!(ns.to_string(), "https://cloudflare-dns.com/dns-query");
        let ns = p("https://1.1.1.1/dns-query");
        assert_eq!(ns.ip_endpoint(), Some("1.1.1.1:443".parse().unwrap()));
        assert_eq!(ns.to_string(), "https://1.1.1.1/dns-query");
        assert_eq!(p("h3://dns.example/dns-query").port(), 443);
        assert_eq!(p("h3://dns.example/dns-query").protocol(), Protocol::Https);
        assert_eq!(p("http://127.0.0.1:8053/dns-query").port(), 8053);
    }

    #[test]
    fn domain_with_address() {
        let ns = p("dns.google (8.8.8.8)");
        assert_eq!(ns.protocol(), Protocol::Udp);
        assert_eq!(ns.host(), "dns.google");
        assert_eq!(ns.ip_endpoint(), Some("8.8.8.8:53".parse().unwrap()));
        assert!(!ns.is_ip_endpoint_stale());
        assert_eq!(ns.to_string(), "dns.google (8.8.8.8)");

        let ns = p("tls://dns.google (8.8.4.4)");
        assert_eq!((ns.protocol(), ns.port()), (Protocol::Tls, 853));
        assert_eq!(ns.to_string(), "dns.google:853 (8.8.4.4)");

        let ns = p("https://dns.google/dns-query (2001:4860:4860::8888)");
        assert_eq!(
            ns.ip_endpoint(),
            Some("[2001:4860:4860::8888]:443".parse().unwrap())
        );
        assert_eq!(
            ns.to_string(),
            "https://dns.google/dns-query ([2001:4860:4860::8888])"
        );

        let ns = p("dns.example:5353 (192.0.2.1)");
        assert_eq!(ns.ip_endpoint(), Some("192.0.2.1:5353".parse().unwrap()));
    }

    #[test]
    fn invalid() {
        for bad in [
            "",
            "dns.example (192.0.2.1",
            "dns.example (not-an-ip)",
            "dns.example:53 (192.0.2.1:54)",
            "https://dns.example/dns-query (192.0.2.1:444)",
            "[::1",
            "host:notaport",
            "ftp://x",
            "https://",
        ] {
            assert!(NameServerAddress::parse(bad).is_err(), "{bad:?}");
        }
        assert!(NameServerAddress::parse_with_protocol("1.1.1.1:853", Protocol::Udp).is_err());
        assert!(NameServerAddress::parse_with_protocol("1.1.1.1:53", Protocol::Tls).is_err());
        let tls = NameServerAddress::parse_with_protocol("1.1.1.1", Protocol::Tls).unwrap();
        assert_eq!(
            tls.port(),
            853,
            "default port follows the explicit protocol"
        );
        assert!(NameServerAddress::parse_with_protocol("1.1.1.1", Protocol::Https).is_err());
        assert!(NameServerAddress::parse_with_protocol("1.1.1.1:853", Protocol::Quic).is_ok());
    }

    #[test]
    fn protocol_switch() {
        let udp = p("dns.google (8.8.8.8)");
        let tcp = udp.with_protocol(Protocol::Tcp).unwrap();
        assert_eq!((tcp.protocol(), tcp.port()), (Protocol::Tcp, 53));
        assert_eq!(tcp.ip_endpoint(), udp.ip_endpoint());
        let tls = udp.with_protocol(Protocol::Tls).unwrap();
        assert_eq!((tls.port(), tls.host().as_str()), (853, "dns.google"));
        let doh = udp.with_protocol(Protocol::Https).unwrap();
        assert_eq!(
            doh.doh_url().map(Url::as_str),
            Some("https://dns.google/dns-query")
        );
        assert_eq!(doh.ip_endpoint(), Some("8.8.8.8:443".parse().unwrap()));
        let back = p("https://1.1.1.1/dns-query")
            .with_protocol(Protocol::Tcp)
            .unwrap();
        assert_eq!(back.ip_endpoint(), Some("1.1.1.1:53".parse().unwrap()));
        let custom = p("192.0.2.1:5353").with_protocol(Protocol::Tcp).unwrap();
        assert_eq!(custom.port(), 5353);
        // Metadata is shared, so failures over TCP count for the same server.
        tcp.metadata().update_failure(100.0);
        assert_eq!(udp.metadata().total_queries(), 1);
    }

    #[test]
    fn equality_ignores_lookups() {
        let a = p("dns.example");
        let b = p("dns.example");
        assert_eq!(a, b);
        a.set_resolved("192.0.2.9".parse().unwrap(), 10);
        assert_eq!(a, b);
        assert!(!a.is_ip_endpoint_stale());
        assert_eq!(a.ip_endpoint(), Some("192.0.2.9:53".parse().unwrap()));
        assert_eq!(a.to_string(), "dns.example (192.0.2.9)");
        assert_ne!(p("1.1.1.1"), p("tcp://1.1.1.1"));
    }
}
