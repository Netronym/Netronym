//! Root hints (RFC 9609), embedded from the InterNIC `named.root` file (root zone version
//! 2026052101).
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient.cs` (loading the root hints
//! from `named.root`) (GPL-3.0).

use std::net::IpAddr;
use std::sync::LazyLock;

use netronym_client::{NameServerAddress, Protocol};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

const NAMED_ROOT: &str = include_str!("named.root");

/// One root server: its name and addresses.
#[derive(Debug, Clone)]
pub struct RootHint {
    pub name: Name,
    pub v4: Option<IpAddr>,
    pub v6: Option<IpAddr>,
}

static HINTS: LazyLock<Vec<RootHint>> = LazyLock::new(|| parse(NAMED_ROOT));

/// Parses a `named.root`-style file (records on single lines, `;` comments).
pub fn parse(text: &str) -> Vec<RootHint> {
    let records: Vec<ResourceRecord> = text
        .lines()
        .map(|l| l.split(';').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .filter_map(|l| ResourceRecord::parse(l, &Name::root(), 0).ok())
        .collect();
    records
        .iter()
        .filter(|r| r.rtype == Rtype::NS && r.name.is_root())
        .filter_map(|r| match &r.rdata {
            Rdata::Ns(n) => Some(n.to_lowercase()),
            _ => None,
        })
        .map(|name| {
            let find = |t: Rtype| {
                records
                    .iter()
                    .find(|r| r.rtype == t && r.name == name)
                    .and_then(|r| match &r.rdata {
                        Rdata::A(a) => Some(IpAddr::V4(*a)),
                        Rdata::Aaaa(a) => Some(IpAddr::V6(*a)),
                        _ => None,
                    })
            };
            RootHint {
                v4: find(Rtype::A),
                v6: find(Rtype::AAAA),
                name,
            }
        })
        .collect()
}

pub fn root_hints() -> &'static [RootHint] {
    &HINTS
}

fn address(h: &RootHint, ip: IpAddr) -> Option<NameServerAddress> {
    let host = h.name.to_string();
    NameServerAddress::from_domain_and_addr(
        host.trim_end_matches('.'),
        std::net::SocketAddr::new(ip, 53),
        Protocol::Udp,
    )
    .ok()
}

pub fn ipv4_root_servers() -> Vec<NameServerAddress> {
    HINTS
        .iter()
        .filter_map(|h| h.v4.and_then(|ip| address(h, ip)))
        .collect()
}

pub fn ipv6_root_servers() -> Vec<NameServerAddress> {
    HINTS
        .iter()
        .filter_map(|h| h.v6.and_then(|ip| address(h, ip)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_hints() {
        let h = root_hints();
        assert_eq!(h.len(), 13);
        assert!(h.iter().all(|x| x.v4.is_some() && x.v6.is_some()));
        assert_eq!(h[0].name.to_string(), "a.root-servers.net.");
        assert_eq!(h[0].v4.unwrap().to_string(), "198.41.0.4");
        assert_eq!(ipv4_root_servers().len(), 13);
        assert_eq!(
            ipv6_root_servers()[0].to_string(),
            "a.root-servers.net ([2001:503:ba3e::2:30])"
        );
    }
}
