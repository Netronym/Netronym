//! Built-in features.
//!
//! Derived from Technitium DNS Server `Apps/Dns64App/App.cs`, `Apps/FilterAaaaApp/App.cs`,
//! `Apps/NxDomainOverrideApp/App.cs`, `Apps/DropRequestsApp/App.cs` and
//! `Apps/DefaultRecordsApp/App.cs` (GPL-3.0), translated to Rust and modified.
//!
//! - Request dropping: before rate limiting.
//! - DNS64: AAAA answers made from A records, and PTR queries for
//!   synthesized addresses answered with a CNAME to the IPv4 reverse name.
//! - AAAA filtering: an empty AAAA answer when A records exist. Off for
//!   clients with DNS64, which need the AAAA records.
//! - NXDOMAIN override.
//! - Default records for hosted zones.
//! - Rebinding protection is applied where resolved
//!   answers come back, in `filter.rs`.
//!
//! The per-client features follow the client's policy (`netronym_filter::features`); they run
//! after the query is answered and before the app post-processors. The server's own lookups
//! (and those made here) are left alone.

use std::net::IpAddr;
use std::time::Duration;

use netronym_filter::features::{Dns64, FilterAaaa, NxdomainOverride, Rebinding};
use netronym_filter::{ClientInfo, Effective};
use netronym_proto::rdata::Soa;

use super::*;
use crate::features::DefaultRecords;

/// How long DNS64 and AAAA filtering wait for the A records.
const A_QUERY_TIMEOUT: Duration = Duration::from_secs(2);

fn client_info<'a>(
    ctx: &'a RequestContext,
    mac: Option<&'a crate::clients::Mac>,
    name: Option<&'a str>,
) -> ClientInfo<'a> {
    ClientInfo {
        ip: Some(netronym_proto::net::canonical_ip(ctx.remote.ip())),
        client_id: ctx.client_id.as_ref().map(ClientId::as_str),
        mac: mac.map(crate::clients::Mac::as_slice),
        name,
    }
}

/// Requests the server makes itself ([`Pipeline::direct_query`]).
fn own_lookup(ctx: &RequestContext) -> bool {
    ctx.remote.ip().is_unspecified() && ctx.remote.port() == 0
}

/// The name the answer ends at: the last CNAME target, else `qname`.
fn final_name(answers: &[ResourceRecord], qname: &Name) -> Name {
    answers
        .iter()
        .rev()
        .find_map(|r| match &r.rdata {
            Rdata::Cname(t) => Some(t.clone()),
            _ => None,
        })
        .unwrap_or_else(|| qname.clone())
}

/// The full 32-nibble `ip6.arpa` name's address.
fn parse_ip6_arpa(name: &Name) -> Option<std::net::Ipv6Addr> {
    let s = name.to_string().to_ascii_lowercase();
    let nibbles: Vec<&str> = s.strip_suffix(".ip6.arpa.")?.split('.').collect();
    if nibbles.len() != 32 {
        return None;
    }
    let mut b = [0u8; 16];
    for (i, n) in nibbles.iter().rev().enumerate() {
        if n.len() != 1 {
            return None;
        }
        let v = u8::from_str_radix(n, 16).ok()?;
        b[i / 2] |= if i % 2 == 0 { v << 4 } else { v };
    }
    Some(b.into())
}

fn in_addr_arpa(a: std::net::Ipv4Addr) -> Option<Name> {
    let o = a.octets();
    Name::parse(&format!(
        "{}.{}.{}.{}.in-addr.arpa.",
        o[3], o[2], o[1], o[0]
    ))
    .ok()
}

impl Pipeline {
    /// [`Pipeline::direct_query`] behind a boxed future: the built-in features run inside
    /// `process_request`, which this calls again.
    fn lookup(&self, name: Name, qtype: Rtype) -> super::filter::HookFuture<'_, Option<Message>> {
        Box::pin(async move {
            self.direct_query(Question::new(name, qtype), false, A_QUERY_TIMEOUT)
                .await
        })
    }

    /// Whether `[access]` drops the request (`parsed` is `None` when it does not parse).
    pub(super) fn access_drops(&self, ctx: &RequestContext, parsed: Option<&Message>) -> bool {
        let access = self.live().access.clone();
        if access.is_empty() || own_lookup(ctx) {
            return false;
        }
        match parsed {
            None => access.drop_malformed,
            Some(m) => access.drops(
                netronym_proto::net::canonical_ip(ctx.remote.ip()),
                ctx.client_id.as_ref().map(ClientId::as_str),
                m,
            ),
        }
    }

    /// DNS64's PTR answer for a synthesized address: a CNAME to the IPv4 reverse name, which
    /// is resolved too.
    pub(super) async fn dns64_ptr(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
    ) -> Option<Message> {
        let q = request.question()?;
        if q.qtype != Rtype::PTR || request.dnssec_ok() || own_lookup(ctx) {
            return None;
        }
        let v6 = parse_ip6_arpa(&q.name)?;
        let filtering = self.filters.get()?.current();
        let (mac, name) = self.client_extras(ctx.remote.ip(), &filtering);
        let eff = filtering.identify(&client_info(ctx, mac.as_ref(), name.as_deref()));
        let target = in_addr_arpa(eff.dns64.as_ref()?.extract(v6)?)?;
        let mut r = self.error(request, Opcode::QUERY, Rcode::NOERROR, ra, None);
        r.header.aa = true;
        r.answers = vec![ResourceRecord::new(
            q.name.clone(),
            600,
            Rdata::Cname(target.clone()),
        )];
        if let Some(t) = self.lookup(target, Rtype::PTR).await {
            r.rcode = t.rcode;
            r.answers.extend(t.answers);
            r.authority = t.authority;
        }
        Some(r)
    }

    /// The built-in response features, in order: default records, NXDOMAIN override, DNS64
    /// or else AAAA filtering.
    pub(super) async fn builtin_post(
        &self,
        ctx: &RequestContext,
        request: &Message,
        mut response: Message,
    ) -> Message {
        if own_lookup(ctx) {
            return response;
        }
        let Some(q) = request.question().cloned() else {
            return response;
        };
        let defaults = self.live().default_records.clone();
        if !defaults.is_empty() {
            response = self.default_records(&defaults, &q, response);
        }
        let Some(filters) = self.filters.get() else {
            return response;
        };
        let filtering = filters.current();
        let (mac, name) = self.client_extras(ctx.remote.ip(), &filtering);
        let eff: &Effective = filtering.identify(&client_info(ctx, mac.as_ref(), name.as_deref()));
        if let Some(nx) = &eff.nxdomain_override {
            response = nxdomain_override(nx, request, &q, response);
        }
        if let Some(d) = &eff.dns64 {
            response = self.dns64(d, request, &q, response).await;
        } else if let Some(f) = &eff.filter_aaaa {
            response = self.filter_aaaa(f, request, &q, response).await;
        }
        response
    }

    /// Default records, for hosted zones' answers that have no
    /// record of the question's type.
    fn default_records(
        &self,
        defaults: &DefaultRecords,
        q: &Question,
        mut response: Message,
    ) -> Message {
        if !response.header.aa
            || response.header.opcode != Opcode::QUERY
            || !matches!(response.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
            || response.answers.iter().any(|r| r.rtype == q.qtype)
        {
            return response;
        }
        let Some((zone, sets)) = defaults.lookup(&q.name) else {
            return response;
        };
        let zone = match zone {
            Some(z) => z,
            None => {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                match zones.find_apex_zone(&q.name) {
                    Some(a) => a.name().clone(),
                    None => return response,
                }
            }
        };
        let mut qname = final_name(&response.answers, &q.name);
        let mut added = Vec::new();
        for r in defaults.records(&sets, &zone) {
            if r.class != Rclass::IN
                || (r.rtype != q.qtype && r.rtype != Rtype::CNAME)
                || r.name != qname
            {
                continue;
            }
            if let Rdata::Cname(t) = &r.rdata {
                qname = t.clone();
            }
            added.push(r);
        }
        if added.is_empty() {
            return response;
        }
        response.answers.extend(added);
        response.rcode = Rcode::NOERROR;
        response.authority.clear();
        response.additional.clear();
        response
    }

    /// DNS64 (RFC 6147 5.1): AAAA records the answer lacks are synthesized from A records.
    async fn dns64(
        &self,
        d: &Dns64,
        request: &Message,
        q: &Question,
        response: Message,
    ) -> Message {
        if q.qtype != Rtype::AAAA || request.dnssec_ok() || response.rcode == Rcode::NXDOMAIN {
            return response;
        }
        let kept: Vec<ResourceRecord> = response
            .answers
            .iter()
            .filter(|r| !matches!(&r.rdata, Rdata::Aaaa(a) if d.excluded(*a)))
            .cloned()
            .collect();
        if kept.iter().any(|r| r.rtype == Rtype::AAAA) {
            let mut response = response;
            response.answers = kept;
            return response;
        }
        let Some(a) = self.lookup(q.name.clone(), Rtype::A).await else {
            return response;
        };
        let soa_ttl = response
            .authority
            .first()
            .filter(|r| r.rtype == Rtype::SOA)
            .map_or(600, |r| r.ttl);
        let mut out = response;
        out.answers = kept;
        for r in &a.answers {
            if let Rdata::A(v4) = r.rdata
                && let Some(v6) = d.synthesize(v4)
            {
                out.answers.push(ResourceRecord::new(
                    r.name.clone(),
                    r.ttl.min(soa_ttl),
                    Rdata::Aaaa(v6),
                ));
            }
        }
        out.rcode = a.rcode;
        out.authority = a.authority;
        out.additional = a.additional;
        out.header.ad = false;
        out
    }

    /// AAAA filtering.
    async fn filter_aaaa(
        &self,
        f: &FilterAaaa,
        request: &Message,
        q: &Question,
        response: Message,
    ) -> Message {
        if q.qtype != Rtype::AAAA
            || response.rcode != Rcode::NOERROR
            || (f.bypass_local_zones && response.header.aa)
            || !response.answers.iter().any(|r| r.rtype == Rtype::AAAA)
            || (request.dnssec_ok() && response.answers.iter().any(|r| r.rtype == Rtype::RRSIG))
            || !f.applies(&q.name.to_string())
        {
            return response;
        }
        let Some(a) = self.lookup(q.name.clone(), Rtype::A).await else {
            return response;
        };
        if a.rcode != Rcode::NOERROR || !a.answers.iter().any(|r| r.rtype == Rtype::A) {
            return response;
        }
        let mut out = response;
        out.answers.retain(|r| r.rtype == Rtype::CNAME);
        let owner = final_name(&out.answers, &q.name);
        let server = super::filter::filters_server_domain(self);
        let rname = Name::parse(&format!("hostmaster.{server}")).unwrap_or_else(|_| server.clone());
        out.authority = vec![ResourceRecord::new(
            owner,
            f.ttl,
            Rdata::Soa(Soa {
                mname: server,
                rname,
                serial: 1,
                refresh: 3600,
                retry: 900,
                expire: 86400,
                minimum: f.ttl,
            }),
        )];
        out.additional.clear();
        out.header.aa = false;
        out.header.ad = false;
        out
    }

    /// Rebinding protection for a resolved answer on the default route (conditional forwarders
    /// are trusted).
    pub(super) fn rebinding_protection(
        &self,
        eff: &Effective,
        route_default: bool,
        mut response: Message,
    ) -> Message {
        let Some(r) = &eff.rebinding else {
            return response;
        };
        if !route_default || response.header.aa {
            return response;
        }
        let before = response.answers.len();
        response.answers.retain(|rr| !refused(r, rr));
        if response.answers.len() != before {
            tracing::debug!(name = ?response.question().map(|q| q.name.to_string()), removed = before - response.answers.len(), "rebinding protection removed private addresses");
        }
        response
    }
}

fn refused(r: &Rebinding, rr: &ResourceRecord) -> bool {
    let ip = match rr.rdata {
        Rdata::A(a) => IpAddr::V4(a),
        Rdata::Aaaa(a) => IpAddr::V6(a),
        _ => return false,
    };
    r.refuses(&rr.name.to_string(), ip)
}

/// NXDOMAIN override, for names with a rule only.
fn nxdomain_override(
    nx: &NxdomainOverride,
    request: &Message,
    q: &Question,
    mut response: Message,
) -> Message {
    if request.dnssec_ok() || response.rcode != Rcode::NXDOMAIN {
        return response;
    }
    let name = final_name(&response.answers, &q.name);
    let Some(addresses) = nx.addresses(&name.to_string()) else {
        return response;
    };
    response.rcode = Rcode::NOERROR;
    if matches!(q.qtype, Rtype::A | Rtype::AAAA) {
        for ip in addresses {
            let rdata = match (*ip, q.qtype) {
                (IpAddr::V4(a), Rtype::A) => Rdata::A(a),
                (IpAddr::V6(a), Rtype::AAAA) => Rdata::Aaaa(a),
                _ => continue,
            };
            response
                .answers
                .push(ResourceRecord::new(name.clone(), nx.ttl, rdata));
        }
        response.authority.clear();
        response.additional.clear();
    }
    response
}
