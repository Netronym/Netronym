//! Addresses of a zone's name servers, for zone transfer and query access checks and NOTIFY.
//!
//! Derived from Technitium DNS Server `Zones/ApexZone.cs` `ResolveNameServerAddressesAsync`: glue
//! stored with the NS record wins; otherwise the host is looked up as a query from the server
//! itself (hosted zones first, then recursion, regardless of the recursion ACL).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use netronym_client::Ipv6Mode;
use netronym_proto::{Message, Name, Question, Rcode, Rdata, Rtype};
use netronym_resolver::ResolverContext;
use netronym_zone::auth::{AuthZones, ZoneNameServer};

use crate::recursion::{Recursor, Route};

/// Source address used for the server's own lookups.
pub const SELF_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Looks up name server addresses.
#[derive(Debug, Clone)]
pub struct NsResolver {
    zones: Arc<RwLock<AuthZones>>,
    recursor: Arc<Recursor>,
}

fn addresses_in(m: &Message, qtype: Rtype) -> Vec<IpAddr> {
    m.answers
        .iter()
        .filter_map(|r| match (&r.rdata, qtype) {
            (Rdata::A(a), Rtype::A) => Some(IpAddr::V4(*a)),
            (Rdata::Aaaa(a), Rtype::AAAA) => Some(IpAddr::V6(*a)),
            _ => None,
        })
        .collect()
}

impl NsResolver {
    pub fn new(zones: Arc<RwLock<AuthZones>>, recursor: Arc<Recursor>) -> Self {
        NsResolver { zones, recursor }
    }

    fn ipv6(&self) -> bool {
        self.recursor.settings().resolver.ipv6_mode != Ipv6Mode::Disabled
    }

    /// Addresses of one zone name server: its glue, else a lookup of its host name.
    pub async fn addresses(&self, ns: &ZoneNameServer) -> Vec<IpAddr> {
        if !ns.glue.is_empty() {
            let ipv6 = self.ipv6();
            return ns
                .glue
                .iter()
                .filter_map(|g| match &g.rdata {
                    Rdata::A(a) => Some(IpAddr::V4(*a)),
                    Rdata::Aaaa(a) if ipv6 => Some(IpAddr::V6(*a)),
                    _ => None,
                })
                .collect();
        }
        self.lookup(&ns.host).await
    }

    /// The A (and, with IPv6 enabled, AAAA) addresses of `host`.
    pub async fn lookup(&self, host: &Name) -> Vec<IpAddr> {
        let mut out = Vec::new();
        let mut types = vec![Rtype::A];
        if self.ipv6() {
            types.push(Rtype::AAAA);
        }
        for qtype in types {
            out.extend(self.query(host, qtype).await);
        }
        out
    }

    async fn query(&self, host: &Name, qtype: Rtype) -> Vec<IpAddr> {
        let mut request = Message::query(0, Question::new(host.clone(), qtype));
        request.header.rd = true;
        let auth = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .query(&request, true);
        let route = match &auth {
            Some(r) if r.header.aa || r.rcode != Rcode::NOERROR || !r.answers.is_empty() => {
                return addresses_in(r, qtype);
            }
            // Delegated from a hosted zone.
            Some(_) => Route::Forced,
            None => Route::Default,
        };
        match self
            .recursor
            .recursive_resolve(
                &request,
                SELF_ADDR.ip(),
                route,
                Arc::new(ResolverContext::default()),
            )
            .await
        {
            Some(r) => addresses_in(&r, qtype),
            None => Vec::new(),
        }
    }

    /// True when `remote` is an address of one of `servers`.
    pub async fn is_name_server(&self, servers: &[ZoneNameServer], remote: IpAddr) -> Option<Name> {
        let remote = netronym_proto::net::canonical_ip(remote);
        for ns in servers {
            if self.addresses(ns).await.contains(&remote) {
                return Some(ns.host.clone());
            }
        }
        None
    }
}
