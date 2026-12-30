//! Locally served special-use zones.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/ZoneManagers/SpecialZoneManager.cs`
//! (GPL-3.0), translated to Rust and modified.
//!
//! Answered for recursive queries (RD set, recursion allowed) when `locally_served_zones` is on,
//! instead of asking the Internet about names that only mean something locally:
//!
//! - RFC 6303/7793 reverse zones for private, loopback, link-local, documentation and CGNAT
//!   space, `localhost` (RFC 6761), `home.arpa` (RFC 8375), `resolver.arpa` (RFC 9462) and
//!   `service.arpa` (RFC 9665): empty zones (NXDOMAIN or NODATA with an SOA), plus loopback
//!   PTR records and `localhost` A/AAAA.
//! - `test`, `invalid` (RFC 6761), `local` (RFC 6762) and `onion` (RFC 7686): NXDOMAIN, except
//!   for DS queries, which go to the parent as usual.
//!
//! Every name under `localhost` answers with the loopback addresses (RFC 6761
//! section 6.3), and `ipv4only.arpa` answers 192.0.0.170 and 192.0.0.171 (RFC 8880 section 7.2).
//!
//! A zone hosted on the server for one of these names wins over the special zone (a hosted root
//! zone doesn't count). The filter's rewrites, hosts files and blocks come first.

use netronym_proto::rdata::Soa;
use netronym_proto::{Header, Message, Name, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};

/// Default SOA and record TTLs.
const SOA_TTL: u32 = 900;
const RECORD_TTL: u32 = 3600;

const LOCALLY_SERVED: &[&str] = &[
    // RFC 6303: RFC 1918 zones.
    "10.in-addr.arpa",
    "16.172.in-addr.arpa",
    "17.172.in-addr.arpa",
    "18.172.in-addr.arpa",
    "19.172.in-addr.arpa",
    "20.172.in-addr.arpa",
    "21.172.in-addr.arpa",
    "22.172.in-addr.arpa",
    "23.172.in-addr.arpa",
    "24.172.in-addr.arpa",
    "25.172.in-addr.arpa",
    "26.172.in-addr.arpa",
    "27.172.in-addr.arpa",
    "28.172.in-addr.arpa",
    "29.172.in-addr.arpa",
    "30.172.in-addr.arpa",
    "31.172.in-addr.arpa",
    "168.192.in-addr.arpa",
    // RFC 5735 and RFC 5737 zones.
    "0.in-addr.arpa",
    "127.in-addr.arpa",
    "254.169.in-addr.arpa",
    "2.0.192.in-addr.arpa",
    "100.51.198.in-addr.arpa",
    "113.0.203.in-addr.arpa",
    "255.255.255.255.in-addr.arpa",
    // Unspecified and loopback IPv6 addresses.
    "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    // Unique local, link-local and documentation IPv6 space.
    "d.f.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
    "8.b.d.0.1.0.0.2.ip6.arpa",
    // RFC 6761.
    "localhost",
    // RFC 8375, RFC 9462, RFC 9665.
    "home.arpa",
    "resolver.arpa",
    "service.arpa",
    // RFC 8880 (Netronym).
    "ipv4only.arpa",
];

const NON_EXISTENT: &[&str] = &["test", "invalid", "local", "onion"];

/// The special zones.
#[derive(Debug)]
pub struct SpecialZones {
    zones: AuthZones,
    non_existent: Vec<Name>,
    rname: Name,
}

fn zone_text(zone: &str, rname: &Name, ddr: &[String]) -> String {
    let mut text = format!(
        "{zone}. {SOA_TTL} IN SOA {zone}. {rname} 1 3600 1200 604800 {SOA_TTL}\n{zone}. {RECORD_TTL} IN NS {zone}.\n"
    );
    let extra: &[&str] = match zone {
        "localhost" => &[
            "localhost. A 127.0.0.1",
            "localhost. AAAA ::1",
            "*.localhost. A 127.0.0.1",
            "*.localhost. AAAA ::1",
        ],
        "127.in-addr.arpa" => &["1.0.0.127.in-addr.arpa. PTR localhost."],
        z if z.starts_with("1.0.0.0") => &["@ PTR localhost."],
        "ipv4only.arpa" => &[
            "ipv4only.arpa. A 192.0.0.170",
            "ipv4only.arpa. A 192.0.0.171",
        ],
        _ => &[],
    };
    for line in extra {
        let line = line.replace('@', &format!("{zone}."));
        let (owner, rest) = line.split_once(' ').unwrap_or((&line, ""));
        text.push_str(&format!("{owner} {RECORD_TTL} IN {rest}\n"));
    }
    if zone == "resolver.arpa" {
        for svcb in ddr {
            text.push_str(&format!("_dns.resolver.arpa. 300 IN SVCB {svcb}\n"));
        }
    }
    text
}

/// The SVCB data of DDR records (RFC 9462) for this server's encrypted listeners, named
/// `server_name` (which its certificate covers): `1 dns.example. alpn=dot port=853`, ...
pub fn ddr_records(
    server_name: &str,
    dot: &[std::net::SocketAddr],
    doh: &[std::net::SocketAddr],
    doq: &[std::net::SocketAddr],
    doh3: &[std::net::SocketAddr],
) -> Vec<String> {
    let name = server_name.trim_end_matches('.');
    let ports = |l: &[std::net::SocketAddr]| {
        let mut p: Vec<u16> = l.iter().map(|a| a.port()).collect();
        p.sort_unstable();
        p.dedup();
        p
    };
    let mut out = Vec::new();
    let mut add = |params: String| out.push(format!("{} {name}. {params}", out.len() + 1));
    for p in ports(doh) {
        let alpn = if doh3.iter().any(|a| a.port() == p) {
            "h2,h3"
        } else {
            "h2"
        };
        add(format!("alpn={alpn} port={p} dohpath=/dns-query{{?dns}}"));
    }
    for p in ports(doh3)
        .into_iter()
        .filter(|p| !doh.iter().any(|a| a.port() == *p))
    {
        add(format!("alpn=h3 port={p} dohpath=/dns-query{{?dns}}"));
    }
    for p in ports(dot) {
        add(format!("alpn=dot port={p}"));
    }
    for p in ports(doq) {
        add(format!("alpn=doq port={p}"));
    }
    out
}

impl Default for SpecialZones {
    fn default() -> Self {
        Self::new()
    }
}

/// Every locally served zone: [`LOCALLY_SERVED`] and RFC 7793's 64–127.100.in-addr.arpa
/// (100.64.0.0/10, shared address space).
fn locally_served() -> Vec<String> {
    let mut all: Vec<String> = LOCALLY_SERVED.iter().map(|z| z.to_string()).collect();
    all.extend((64..=127).map(|o| format!("{o}.100.in-addr.arpa")));
    all
}

impl SpecialZones {
    pub fn new() -> SpecialZones {
        Self::with_ddr(&[])
    }

    /// The special zones, with DDR records (see [`ddr_records`]) at `_dns.resolver.arpa`.
    pub fn with_ddr(ddr: &[String]) -> SpecialZones {
        let rname = Name::parse("nobody.invalid").unwrap_or_else(|_| Name::root());
        let mut zones = AuthZones::new();
        for zone in &locally_served() {
            let zone = zone.as_str();
            let Ok(origin) = Name::parse(zone) else {
                continue;
            };
            let opts = ParseOptions {
                origin: Some(origin.clone()),
                default_ttl: RECORD_TTL,
            };
            match parse_str(&zone_text(zone, &rname, ddr), &opts)
                .map_err(|e| e.to_string())
                .and_then(|entries| {
                    zones
                        .load_primary(&origin, entries)
                        .map_err(|e| e.to_string())
                }) {
                Ok(()) => {}
                Err(e) => tracing::error!(zone, error = %e, "special zone not loaded"),
            }
        }
        let non_existent = NON_EXISTENT
            .iter()
            .filter_map(|z| Name::parse(z).ok())
            .collect();
        SpecialZones {
            zones,
            non_existent,
            rname,
        }
    }

    /// Whether `name` lies in a special zone.
    pub fn covers(&self, name: &Name) -> bool {
        self.zones.find_apex_zone(name).is_some()
            || self.non_existent.iter().any(|z| name.is_subdomain_of(z))
    }

    /// The special answer for `request`, if its question lies in a special zone.
    pub fn query(&self, request: &Message) -> Option<Message> {
        if let Some(r) = self.zones.query(request, true) {
            return Some(r);
        }
        let q = request.question()?;
        if q.qtype == Rtype::DS || !self.non_existent.iter().any(|z| q.name.is_subdomain_of(z)) {
            return None;
        }
        let soa = Soa {
            mname: Name::root(),
            rname: self.rname.clone(),
            serial: 1,
            refresh: 3600,
            retry: 1200,
            expire: 604_800,
            minimum: SOA_TTL,
        };
        Some(Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode: request.header.opcode,
                aa: true,
                rd: request.header.rd,
                ra: true,
                cd: request.header.cd,
                ..Header::default()
            },
            rcode: Rcode::NXDOMAIN,
            questions: request.questions.clone(),
            authority: vec![ResourceRecord::new(Name::root(), SOA_TTL, Rdata::Soa(soa))],
            ..Message::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use netronym_proto::Question;

    use super::*;

    fn ask(z: &SpecialZones, name: &str, qtype: Rtype) -> Option<Message> {
        z.query(&Message::query(
            1,
            Question::new(Name::parse(name).unwrap(), qtype),
        ))
    }

    fn answers(m: &Message) -> Vec<String> {
        m.answers.iter().map(|r| r.rdata.to_string()).collect()
    }

    #[test]
    fn zones() {
        let z = SpecialZones::new();
        assert_eq!(z.zones.zone_names().count(), LOCALLY_SERVED.len() + 64);
        let r = ask(&z, "localhost", Rtype::A).unwrap();
        assert_eq!(
            (r.rcode, r.header.aa, answers(&r)),
            (Rcode::NOERROR, true, vec!["127.0.0.1".to_string()])
        );
        assert_eq!(
            answers(&ask(&z, "app.dev.localhost", Rtype::AAAA).unwrap()),
            ["::1"]
        );
        assert_eq!(
            answers(&ask(&z, "1.0.0.127.in-addr.arpa", Rtype::PTR).unwrap()),
            ["localhost."]
        );
        let v6 = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa";
        assert_eq!(answers(&ask(&z, v6, Rtype::PTR).unwrap()), ["localhost."]);
        let r = ask(&z, "5.1.168.192.in-addr.arpa", Rtype::PTR).unwrap();
        assert_eq!(
            (r.rcode, r.authority[0].rtype),
            (Rcode::NXDOMAIN, Rtype::SOA)
        );
        assert_eq!(
            r.authority[0].rdata.to_string(),
            "168.192.in-addr.arpa. nobody.invalid. 1 3600 1200 604800 900"
        );
        assert_eq!(
            ask(&z, "nas.home.arpa", Rtype::A).unwrap().rcode,
            Rcode::NXDOMAIN
        );
        assert_eq!(
            ask(&z, "1.64.100.in-addr.arpa", Rtype::PTR).unwrap().rcode,
            Rcode::NXDOMAIN
        );
        assert!(ask(&z, "1.128.100.in-addr.arpa", Rtype::PTR).is_none());
        assert!(ask(&z, "8.8.8.8.in-addr.arpa", Rtype::PTR).is_none());
        let mut a = answers(&ask(&z, "ipv4only.arpa", Rtype::A).unwrap());
        a.sort();
        assert_eq!(a, ["192.0.0.170", "192.0.0.171"]);
        let r = ask(&z, "ipv4only.arpa", Rtype::AAAA).unwrap();
        assert!(r.rcode == Rcode::NOERROR && r.answers.is_empty());
        let r = ask(&z, "printer.local", Rtype::A).unwrap();
        assert_eq!(
            (r.rcode, r.authority[0].name.clone()),
            (Rcode::NXDOMAIN, Name::root())
        );
        assert!(ask(&z, "test", Rtype::DS).is_none());
        assert_eq!(
            ask(&z, "foo.onion", Rtype::AAAA).unwrap().rcode,
            Rcode::NXDOMAIN
        );
        assert!(ask(&z, "example.com", Rtype::A).is_none());
        assert!(ask(&z, "testing", Rtype::A).is_none());
        assert!(
            z.covers(&Name::parse("x.home.arpa").unwrap())
                && z.covers(&Name::parse("a.test").unwrap())
        );
        assert!(!z.covers(&Name::parse("arpa").unwrap()));
    }

    #[test]
    fn ddr_answers() {
        let a = |s: &str| s.parse::<std::net::SocketAddr>().unwrap();
        let recs = ddr_records(
            "dns.example.",
            &[a("0.0.0.0:853"), a("[::]:853")],
            &[a("0.0.0.0:443")],
            &[a("0.0.0.0:853")],
            &[a("0.0.0.0:443")],
        );
        assert_eq!(
            recs,
            [
                "1 dns.example. alpn=h2,h3 port=443 dohpath=/dns-query{?dns}",
                "2 dns.example. alpn=dot port=853",
                "3 dns.example. alpn=doq port=853",
            ]
        );
        let z = SpecialZones::with_ddr(&recs);
        let q = Message::query(
            1,
            netronym_proto::Question::new(Name::parse("_dns.resolver.arpa.").unwrap(), Rtype::SVCB),
        );
        let r = z.query(&q).unwrap();
        assert_eq!(r.rcode, Rcode::NOERROR);
        assert_eq!(r.answers.len(), 3);
        assert!(
            r.answers[0].to_string().contains("dohpath"),
            "{}",
            r.answers[0]
        );
        let none = SpecialZones::new().query(&q).unwrap();
        assert!(none.answers.is_empty());
    }
}
