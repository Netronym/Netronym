//! Response features set per policy (global, group, client): DNS64 (`Dns64`), rebinding
//! protection (`DnsRebindingProtection`), AAAA filtering (`FilterAaaa`) and NXDOMAIN override
//! (`NxDomainOverride`).
//!
//! Derived from Technitium DNS Server `Apps/Dns64App/App.cs`,
//! `Apps/DnsRebindingProtectionApp/App.cs`, `Apps/FilterAaaaApp/App.cs` and
//! `Apps/NxDomainOverrideApp/App.cs` (GPL-3.0), translated to Rust and modified.
//!
//! Adapted from TelltaleDNS `crates/telltale-policy/src/clients.rs` (`embedded_v4`,
//! `is_private`, `under_nat64`) (Apache-2.0 OR MIT, used under MIT, see NOTICE): which IPv6
//! forms carry an IPv4 address, and judging an address under the policy's DNS64 prefix.
//!
//! Each is one value in [`crate::Policy`], inherited as a whole like safe search: the most
//! specific level that sets it decides. The pipeline applies them (`netronym-server`); this
//! module holds their settings, checked when the filtering configuration loads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::clients::parse_net;
use crate::rule::contains;

fn yes() -> bool {
    true
}

/// DNS64 (RFC 6147): AAAA answers made from A records for IPv6-only clients behind NAT64.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Dns64Config {
    /// Default yes.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// The NAT64 prefix, /32, /40, /48, /56, /64 or /96 (RFC 6052). Default the well-known
    /// prefix `64:ff9b::/96`, which is never used for private IPv4 addresses (RFC 6052 3.1).
    #[serde(default = "wkp")]
    pub prefix: String,
    /// IPv4 addresses and networks never mapped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_ipv4: Vec<String>,
    /// AAAA answers in these networks count as missing, so they are replaced by mapped ones.
    /// Default `::ffff:0:0/96` (IPv4-mapped addresses, RFC 6147 5.1.4).
    #[serde(default = "default_exclude_ipv6")]
    pub exclude_ipv6: Vec<String>,
}

fn wkp() -> String {
    "64:ff9b::/96".into()
}

fn default_exclude_ipv6() -> Vec<String> {
    vec!["::ffff:0:0/96".into()]
}

impl Default for Dns64Config {
    fn default() -> Dns64Config {
        Dns64Config {
            enabled: true,
            prefix: wkp(),
            exclude_ipv4: Vec::new(),
            exclude_ipv6: default_exclude_ipv6(),
        }
    }
}

/// DNS rebinding protection: private addresses are removed from the answers of names resolved
/// on the internet, so a web page cannot reach the local network through its own domain.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct RebindingConfig {
    /// Default yes.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Addresses not accepted from the internet. Default: loopback, private, link-local,
    /// shared (CGNAT) and "this network" ranges of both families, and the deprecated
    /// site-local range `fec0::/10`. An IPv6 address that carries an IPv4 one (mapped,
    /// compatible, translated, `64:ff9b::/96`, 6to4, or under the policy's DNS64 prefix) is
    /// also refused when the IPv4 address is in the list. `64:ff9b::/96` itself is not in the
    /// default: NAT64 answers carry public IPv4 addresses, and listing the prefix would strip
    /// every DNS64 answer.
    #[serde(default = "default_private_networks")]
    pub private_networks: Vec<String>,
    /// Domains (with their subdomains) that may resolve to private addresses. Default
    /// `home.arpa` and `internal`. Answers from conditional forwarders are never changed.
    #[serde(default = "default_private_domains")]
    pub private_domains: Vec<String>,
}

fn default_private_networks() -> Vec<String> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
    ]
    .map(String::from)
    .into()
}

fn default_private_domains() -> Vec<String> {
    vec!["home.arpa".into(), "internal".into()]
}

impl Default for RebindingConfig {
    fn default() -> RebindingConfig {
        RebindingConfig {
            enabled: true,
            private_networks: default_private_networks(),
            private_domains: default_private_domains(),
        }
    }
}

/// AAAA filtering: an AAAA query for a name that also has A records gets an empty answer, so
/// clients with poor IPv6 connectivity use IPv4.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct FilterAaaaConfig {
    /// Default yes.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// TTL of the empty answer (and its SOA minimum), seconds. Default 30.
    #[serde(default = "default_aaaa_ttl")]
    pub ttl: u32,
    /// Leave answers from zones hosted here alone. Default no.
    #[serde(default)]
    pub bypass_local_zones: bool,
    /// Domains (with subdomains) never filtered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bypass_domains: Vec<String>,
    /// When not empty, only these domains (with subdomains) are filtered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub filter_domains: Vec<String>,
}

fn default_aaaa_ttl() -> u32 {
    30
}

impl Default for FilterAaaaConfig {
    fn default() -> FilterAaaaConfig {
        FilterAaaaConfig {
            enabled: true,
            ttl: default_aaaa_ttl(),
            bypass_local_zones: false,
            bypass_domains: Vec::new(),
            filter_domains: Vec::new(),
        }
    }
}

/// NXDOMAIN override: A and AAAA queries for names that do not exist get these addresses.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NxdomainOverrideConfig {
    /// Default yes.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// TTL of the addresses given, seconds. Default 300.
    #[serde(default = "default_nx_ttl")]
    pub ttl: u32,
    /// Which names get which addresses.
    #[serde(default)]
    pub rules: Vec<NxdomainRule>,
}

fn default_nx_ttl() -> u32 {
    300
}

/// One NXDOMAIN override rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct NxdomainRule {
    /// `example.com` (that name), `*.example.com` (its subdomains) or `*` (every name). The
    /// most specific rule matching a name applies.
    pub domain: String,
    /// IPv4 and IPv6 addresses.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub addresses: Vec<IpAddr>,
}

/// An IP network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}

impl Net {
    /// `192.168.0.0/16`, `fe80::/10` or one address.
    pub fn parse(s: &str) -> Result<Net, String> {
        let s = s.trim();
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Net {
                addr: ip,
                len: if ip.is_ipv4() { 32 } else { 128 },
            });
        }
        parse_net(s)
            .map(|(addr, len)| Net { addr, len })
            .ok_or_else(|| format!("{s:?} is not an IP address or network"))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        contains(self.addr, self.len, ip)
    }
}

fn nets(list: &[String]) -> Result<Vec<Net>, String> {
    list.iter().map(|s| Net::parse(s)).collect()
}

/// `name` without its trailing dot, in lower case.
fn plain(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn domains(list: &[String]) -> Vec<String> {
    list.iter()
        .map(|d| plain(d))
        .filter(|d| !d.is_empty())
        .collect()
}

/// Whether `name` (plain) is `domain` or under it.
fn under(name: &str, domain: &str) -> bool {
    name == domain
        || (name.len() > domain.len()
            && name.ends_with(domain)
            && name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

/// The IPv4 address an IPv6 address carries: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible
/// (`::/96`, but not `::` and `::1`, which are addresses of their own), IPv4-translated
/// (`::ffff:0:0:0/96`, RFC 2765), NAT64's well-known prefix (`64:ff9b::/96`, RFC 6052) and
/// 6to4 (`2002::/16`, RFC 3056). Teredo (`2001::/32`, whose IPv4 address is obfuscated) is
/// left out.
pub fn carried_ipv4(a: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = a.octets();
    let last_four = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match a.segments() {
        [0, 0, 0, 0, 0, 0, 0, 0 | 1] => None,
        [0, 0, 0, 0, 0, 0 | 0xffff, ..]
        | [0, 0, 0, 0, 0xffff, 0, ..]
        | [0x64, 0xff9b, 0, 0, 0, 0, ..] => Some(last_four),
        [0x2002, ..] => Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        _ => None,
    }
}

/// `ip` and the IPv4 addresses it carries, each to be judged on its own.
fn candidates(ip: IpAddr, dns64: Option<&Dns64>) -> impl Iterator<Item = IpAddr> {
    let v6 = match ip {
        IpAddr::V6(a) => Some(a),
        IpAddr::V4(_) => None,
    };
    [
        Some(ip),
        v6.and_then(carried_ipv4).map(IpAddr::V4),
        v6.zip(dns64)
            .and_then(|(a, d)| d.extract(a))
            .map(IpAddr::V4),
    ]
    .into_iter()
    .flatten()
}

/// Loaded DNS64 settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Dns64 {
    prefix: [u8; 16],
    len: u8,
    well_known: bool,
    exclude_ipv4: Vec<Net>,
    exclude_ipv6: Vec<Net>,
}

impl Dns64 {
    pub fn new(c: &Dns64Config) -> Result<Dns64, String> {
        let net = Net::parse(&c.prefix).map_err(|e| format!("DNS64 prefix: {e}"))?;
        let IpAddr::V6(addr) = net.addr else {
            return Err(format!("DNS64 prefix {:?} is not IPv6", c.prefix));
        };
        if ![32, 40, 48, 56, 64, 96].contains(&net.len) {
            return Err(format!(
                "DNS64 prefix {:?} must be /32, /40, /48, /56, /64 or /96",
                c.prefix
            ));
        }
        let prefix = addr.octets();
        if prefix[8] != 0 {
            return Err(format!(
                "DNS64 prefix {:?}: bits 64 to 71 must be zero (RFC 6052)",
                c.prefix
            ));
        }
        let exclude_ipv4 = nets(&c.exclude_ipv4).map_err(|e| format!("DNS64: {e}"))?;
        if exclude_ipv4.iter().any(|n| n.addr.is_ipv6()) {
            return Err("DNS64: exclude_ipv4 holds an IPv6 network".into());
        }
        let exclude_ipv6 = nets(&c.exclude_ipv6).map_err(|e| format!("DNS64: {e}"))?;
        if exclude_ipv6.iter().any(|n| n.addr.is_ipv4()) {
            return Err("DNS64: exclude_ipv6 holds an IPv4 network".into());
        }
        Ok(Dns64 {
            well_known: net.len == 96 && addr == Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
            prefix,
            len: net.len,
            exclude_ipv4,
            exclude_ipv6,
        })
    }

    /// The byte positions of the IPv4 address in a synthesized address (RFC 6052 2.2): after
    /// the prefix, skipping byte 8.
    fn positions(&self) -> [usize; 4] {
        let mut out = [0; 4];
        let mut p = self.len as usize / 8;
        for slot in &mut out {
            if p == 8 {
                p += 1;
            }
            *slot = p;
            p += 1;
        }
        out
    }

    /// The AAAA address for `v4`, unless it is excluded.
    pub fn synthesize(&self, v4: Ipv4Addr) -> Option<Ipv6Addr> {
        let ip = IpAddr::V4(v4);
        if self.exclude_ipv4.iter().any(|n| n.contains(ip)) {
            return None;
        }
        if self.well_known && !global_ipv4(v4) {
            return None;
        }
        let mut b = [0u8; 16];
        b[..self.len as usize / 8].copy_from_slice(&self.prefix[..self.len as usize / 8]);
        for (p, o) in self.positions().into_iter().zip(v4.octets()) {
            b[p] = o;
        }
        Some(Ipv6Addr::from(b))
    }

    /// The IPv4 address inside `v6`, when `v6` is in the prefix (and, for a prefix shorter than
    /// /96, its reserved octet 8 is zero: RFC 6052 2.2).
    pub fn extract(&self, v6: Ipv6Addr) -> Option<Ipv4Addr> {
        let b = v6.octets();
        let n = self.len as usize / 8;
        if b[..n] != self.prefix[..n] || (self.len < 96 && b[8] != 0) {
            return None;
        }
        let p = self.positions();
        Some(Ipv4Addr::new(b[p[0]], b[p[1]], b[p[2]], b[p[3]]))
    }

    /// Whether an AAAA answer with `v6` counts as missing.
    pub fn excluded(&self, v6: Ipv6Addr) -> bool {
        self.exclude_ipv6.iter().any(|n| n.contains(IpAddr::V6(v6)))
    }
}

/// Whether `a` may be represented with the well-known prefix (RFC 6052 3.1: not private use).
fn global_ipv4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private()
        || a.is_loopback()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64))
}

/// Loaded rebinding protection settings.
#[derive(Debug, Clone, PartialEq)]
pub struct Rebinding {
    networks: Vec<Net>,
    domains: Vec<String>,
}

impl Rebinding {
    pub fn new(c: &RebindingConfig) -> Result<Rebinding, String> {
        Ok(Rebinding {
            networks: nets(&c.private_networks)
                .map_err(|e| format!("rebinding protection: {e}"))?,
            domains: domains(&c.private_domains),
        })
    }

    /// Whether an answer `ip` for the asked name `qname`, from the internet, is refused: `ip`, or
    /// an IPv4 address it carries (also under the policy's own DNS64 prefix), is in the
    /// private networks and `qname` is not exempt.
    pub fn refuses(&self, qname: &str, ip: IpAddr, dns64: Option<&Dns64>) -> bool {
        candidates(ip, dns64).any(|c| self.networks.iter().any(|n| n.contains(c)))
            && !self.exempt(qname)
    }

    /// Whether the asked name may resolve to private addresses (`private_domains`).
    pub fn exempt(&self, qname: &str) -> bool {
        let name = plain(qname);
        self.domains.iter().any(|d| under(&name, d))
    }
}

/// Loaded AAAA filtering settings.
#[derive(Debug, Clone, PartialEq)]
pub struct FilterAaaa {
    pub ttl: u32,
    pub bypass_local_zones: bool,
    bypass: Vec<String>,
    only: Vec<String>,
}

impl FilterAaaa {
    pub fn new(c: &FilterAaaaConfig) -> FilterAaaa {
        FilterAaaa {
            ttl: c.ttl,
            bypass_local_zones: c.bypass_local_zones,
            bypass: domains(&c.bypass_domains),
            only: domains(&c.filter_domains),
        }
    }

    /// Whether AAAA answers for `name` are filtered.
    pub fn applies(&self, name: &str) -> bool {
        let name = plain(name);
        if self.bypass.iter().any(|d| under(&name, d)) {
            return false;
        }
        self.only.is_empty() || self.only.iter().any(|d| under(&name, d))
    }
}

/// Loaded NXDOMAIN override settings.
#[derive(Debug, Clone, PartialEq)]
pub struct NxdomainOverride {
    pub ttl: u32,
    /// Plain domain (`*`, `*.example.com`, `example.com`) → addresses.
    rules: Vec<(String, Vec<IpAddr>)>,
}

impl NxdomainOverride {
    pub fn new(c: &NxdomainOverrideConfig) -> Result<NxdomainOverride, String> {
        let mut rules: Vec<(String, Vec<IpAddr>)> = Vec::new();
        for r in &c.rules {
            let d = plain(&r.domain);
            let check = d.strip_prefix("*.").unwrap_or(&d);
            if d.is_empty() || (d != "*" && check.contains('*')) {
                return Err(format!("NXDOMAIN override: bad domain {:?}", r.domain));
            }
            match rules.iter_mut().find(|(k, _)| *k == d) {
                Some((_, a)) => a.extend(&r.addresses),
                None => rules.push((d, r.addresses.clone())),
            }
        }
        Ok(NxdomainOverride { ttl: c.ttl, rules })
    }

    fn get(&self, key: &str) -> Option<&[IpAddr]> {
        self.rules
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, a)| a.as_slice())
    }

    /// The addresses for `name`: the name's own rule, else the nearest `*.parent`, else `*`.
    pub fn addresses(&self, name: &str) -> Option<&[IpAddr]> {
        let name = plain(name);
        if let Some(a) = self.get(&name) {
            return Some(a);
        }
        let mut rest = name.as_str();
        while let Some((_, parent)) = rest.split_once('.') {
            if let Some(a) = self.get(&format!("*.{parent}")) {
                return Some(a);
            }
            rest = parent;
        }
        self.get("*")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dns64(prefix: &str) -> Dns64 {
        Dns64::new(&Dns64Config {
            prefix: prefix.into(),
            ..Dns64Config::default()
        })
        .unwrap()
    }

    #[test]
    fn rfc6052_examples() {
        // RFC 6052 2.4: 192.0.2.33 under each prefix length.
        let v4 = Ipv4Addr::new(192, 0, 2, 33);
        for (prefix, want) in [
            ("2001:db8::/32", "2001:db8:c000:221::"),
            ("2001:db8:100::/40", "2001:db8:1c0:2:21::"),
            ("2001:db8:122::/48", "2001:db8:122:c000:2:2100::"),
            ("2001:db8:122:300::/56", "2001:db8:122:3c0:0:221::"),
            ("2001:db8:122:344::/64", "2001:db8:122:344:c0:2:2100:0"),
            ("2001:db8:122:344::/96", "2001:db8:122:344::c000:221"),
        ] {
            let d = dns64(prefix);
            let got = d.synthesize(v4).unwrap();
            assert_eq!(got, want.parse::<Ipv6Addr>().unwrap(), "{prefix}");
            assert_eq!(d.extract(got), Some(v4), "{prefix}");
        }
        let wkp = dns64("64:ff9b::/96");
        assert_eq!(
            wkp.synthesize(Ipv4Addr::new(192, 0, 2, 33)),
            Some("64:ff9b::c000:221".parse().unwrap())
        );
        // The well-known prefix is not used for private addresses; other prefixes are.
        assert_eq!(wkp.synthesize(Ipv4Addr::new(10, 1, 2, 3)), None);
        assert_eq!(wkp.synthesize(Ipv4Addr::new(100, 64, 0, 1)), None);
        assert!(
            dns64("2001:db8::/96")
                .synthesize(Ipv4Addr::new(10, 1, 2, 3))
                .is_some()
        );
        assert_eq!(wkp.extract("2001:db8::1".parse().unwrap()), None);
        // Octet 8 is reserved (RFC 6052 2.2): an address that sets it holds no IPv4 address.
        let d = dns64("2001:db8:122:344::/64");
        assert_eq!(
            d.extract("2001:db8:122:344:100:c0:2:2100".parse().unwrap()),
            None
        );
        assert_eq!(
            d.extract("2001:db8:122:344:c0:2:2100:0".parse().unwrap()),
            Some(Ipv4Addr::new(192, 0, 2, 33))
        );
        assert!(wkp.excluded("::ffff:1.2.3.4".parse().unwrap()));
        assert!(!wkp.excluded("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn dns64_config_errors() {
        for bad in [
            "64:ff9b::/95",
            "10.0.0.0/8",
            "2001:db8:0:0:ff00::/96",
            "nope",
        ] {
            assert!(
                Dns64::new(&Dns64Config {
                    prefix: bad.into(),
                    ..Dns64Config::default()
                })
                .is_err(),
                "{bad}"
            );
        }
        let d = Dns64::new(&Dns64Config {
            exclude_ipv4: vec!["192.0.2.0/24".into()],
            ..Dns64Config::default()
        })
        .unwrap();
        assert_eq!(d.synthesize(Ipv4Addr::new(192, 0, 2, 1)), None);
    }

    #[test]
    fn rebinding() {
        let r = Rebinding::new(&RebindingConfig::default()).unwrap();
        let refuses = |name: &str, ip: &str| r.refuses(name, ip.parse().unwrap(), None);
        assert!(refuses("evil.example.", "192.168.1.1"));
        assert!(refuses("evil.example", "0.0.0.0"));
        assert!(refuses("evil.example", "::ffff:127.0.0.1"));
        assert!(refuses("evil.example", "fe80::1"));
        assert!(!refuses("evil.example", "93.184.216.34"));
        assert!(!refuses("nas.home.arpa.", "192.168.1.1"));
        assert!(!refuses("Router.Internal", "10.0.0.1"));
        assert!(refuses("notinternal", "10.0.0.1"));
        assert!(r.exempt("nas.home.arpa.") && !r.exempt("notinternal"));
    }

    #[test]
    fn rebinding_judges_the_ipv4_an_ipv6_address_carries() {
        let r = Rebinding::new(&RebindingConfig::default()).unwrap();
        let refuses = |ip: &str| r.refuses("evil.example", ip.parse().unwrap(), None);
        for private in [
            "::ffff:10.0.0.1",
            "::10.0.0.1",
            "::ffff:0:10.0.0.1",
            "64:ff9b::a00:1",
            "2002:c0a8:0101::1",
            "fec0::1",
            "::",
            "::1",
        ] {
            assert!(refuses(private), "{private}");
        }
        for public in [
            "2002:0808:0808::1",
            "64:ff9b::808:808",
            "::ffff:8.8.8.8",
            "2606:4700::1111",
        ] {
            assert!(!refuses(public), "{public}");
        }
        // A DNS64 prefix of the policy's own: refused only with that prefix at hand.
        let dns64 = Dns64::new(&Dns64Config {
            prefix: "2001:db8:64::/64".into(),
            ..Dns64Config::default()
        })
        .unwrap();
        let ip: IpAddr = "2001:db8:64:0:c0:a801:100:0".parse().unwrap();
        assert!(!r.refuses("evil.example", ip, None));
        assert!(r.refuses("evil.example", ip, Some(&dns64)));
        assert!(!r.refuses("nas.home.arpa", ip, Some(&dns64)));
    }

    #[test]
    fn carried_ipv4_forms() {
        let carried = |s: &str| carried_ipv4(s.parse().unwrap());
        let v4 = |s: &str| Some(s.parse::<Ipv4Addr>().unwrap());
        assert_eq!(carried("::ffff:1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(carried("::1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(carried("::ffff:0:1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(carried("64:ff9b::1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(carried("2002:0102:0304::9"), v4("1.2.3.4"));
        for none in [
            "::",
            "::1",
            "2001:db8::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b:1::1.2.3.4",
        ] {
            assert_eq!(carried(none), None, "{none}");
        }
    }

    #[test]
    fn filter_aaaa_domains() {
        let f = FilterAaaa::new(&FilterAaaaConfig {
            bypass_domains: vec!["ok.example".into()],
            ..FilterAaaaConfig::default()
        });
        assert!(f.applies("www.example.com."));
        assert!(!f.applies("a.ok.example."));
        let only = FilterAaaa::new(&FilterAaaaConfig {
            filter_domains: vec!["slow.example".into()],
            ..FilterAaaaConfig::default()
        });
        assert!(only.applies("cdn.slow.example"));
        assert!(!only.applies("fast.example"));
    }

    #[test]
    fn nxdomain_rules() {
        let a: IpAddr = "192.0.2.1".parse().unwrap();
        let b: IpAddr = "192.0.2.2".parse().unwrap();
        let c: IpAddr = "2001:db8::3".parse().unwrap();
        let nx = NxdomainOverride::new(&NxdomainOverrideConfig {
            enabled: true,
            ttl: 300,
            rules: vec![
                NxdomainRule {
                    domain: "*".into(),
                    addresses: vec![a],
                },
                NxdomainRule {
                    domain: "*.example.com".into(),
                    addresses: vec![b],
                },
                NxdomainRule {
                    domain: "Example.com.".into(),
                    addresses: vec![c],
                },
                NxdomainRule {
                    domain: "example.com".into(),
                    addresses: vec![a],
                },
            ],
        })
        .unwrap();
        assert_eq!(nx.addresses("example.com"), Some(&[c, a][..]));
        assert_eq!(nx.addresses("x.y.example.com."), Some(&[b][..]));
        assert_eq!(nx.addresses("other.test"), Some(&[a][..]));
        assert!(
            NxdomainOverride::new(&NxdomainOverrideConfig {
                enabled: true,
                ttl: 1,
                rules: vec![NxdomainRule {
                    domain: "a.*.b".into(),
                    addresses: vec![]
                }],
            })
            .is_err()
        );
    }
}
