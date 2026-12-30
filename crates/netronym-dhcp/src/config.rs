//! Scope settings.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/Scope.cs` (the scope settings) (GPL-3.0),
//! translated to Rust and modified.
//!
//! ```toml
//! [[dhcp.scope]]
//! name = "lan"
//! range = ["192.168.1.100", "192.168.1.199"]
//! subnet_mask = "255.255.255.0"
//! lease_hours = 24
//! router = "192.168.1.1"
//! # dns_servers = ["192.168.1.1"]   # default: this server (the address the request came in on)
//! domain_name = "home.arpa"         # clients get <host>.home.arpa, registered in DNS
//! domain_search = ["home.arpa"]
//! exclusions = [["192.168.1.150", "192.168.1.159"]]
//! reservations = [{ mac = "aa:bb:cc:dd:ee:ff", address = "192.168.1.10", host_name = "nas" }]
//! static_routes = [{ destination = "10.0.0.0/8", router = "192.168.1.254" }]
//! options = [{ code = 252, hex = "687474703a2f2f..." }]   # any other option, by code
//! notify = "new_lease"              # off | new_lease | new_device: send a notification
//! notify_channels = ["Email"]       # [notifications] channels; empty: every enabled one
//! ```

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

use crate::DhcpError;
use crate::options::{DhcpOption, Route};

fn yes() -> bool {
    true
}

fn default_lease_hours() -> u32 {
    24
}

fn default_dns_ttl() -> u32 {
    900
}

fn default_ping_timeout() -> u32 {
    1000
}

fn default_ping_retries() -> u32 {
    2
}

fn is_true(b: &bool) -> bool {
    *b
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

fn is_lease_default(v: &u32) -> bool {
    *v == default_lease_hours()
}

fn is_dns_ttl_default(v: &u32) -> bool {
    *v == default_dns_ttl()
}

fn is_ping_timeout_default(v: &u32) -> bool {
    *v == default_ping_timeout()
}

fn is_ping_retries_default(v: &u32) -> bool {
    *v == default_ping_retries()
}

/// Which leases send a notification (through `[notifications]` channels).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LeaseNotify {
    #[default]
    Off,
    /// Every new dynamic lease (not renewals, not reservations).
    NewLease,
    /// Only a MAC address this server never leased an address to in the scope.
    NewDevice,
}

impl LeaseNotify {
    fn is_off(&self) -> bool {
        *self == LeaseNotify::Off
    }
}

/// One scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ScopeConfig {
    /// Unique; names the scope in the API and the lease file.
    pub name: String,
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// First and last address handed out.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub range: [Ipv4Addr; 2],
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub subnet_mask: Ipv4Addr,
    /// Lease time in hours (fractions allowed through `lease_minutes`).
    #[serde(
        default = "default_lease_hours",
        skip_serializing_if = "is_lease_default"
    )]
    pub lease_hours: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub lease_minutes: u32,
    /// Milliseconds to wait before offering (lets another server answer first).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub offer_delay_ms: u32,
    /// Ping an address before offering it (needs unprivileged ICMP or CAP_NET_RAW).
    #[serde(default, skip_serializing_if = "is_false")]
    pub ping_check: bool,
    #[serde(
        default = "default_ping_timeout",
        skip_serializing_if = "is_ping_timeout_default"
    )]
    pub ping_timeout_ms: u32,
    #[serde(
        default = "default_ping_retries",
        skip_serializing_if = "is_ping_retries_default"
    )]
    pub ping_retries: u32,
    /// Clients are named `<host>.<domain_name>` and, with `dns_updates`, registered in DNS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_search: Vec<String>,
    /// Add A and PTR records for leases to zones hosted here. Default yes.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub dns_updates: bool,
    /// A dynamic lease may take over a name another client registered. Default no.
    #[serde(default, skip_serializing_if = "is_false")]
    pub dns_overwrite: bool,
    #[serde(
        default = "default_dns_ttl",
        skip_serializing_if = "is_dns_ttl_default"
    )]
    pub dns_ttl: u32,
    /// `siaddr`, the next server for booting (default: this server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub next_server: Option<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_host_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub router: Option<Ipv4Addr>,
    /// None: this server's address. `[]`: no DNS servers option.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<Vec<String>>))]
    pub dns_servers: Option<Vec<Ipv4Addr>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub wins_servers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub ntp_servers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub static_routes: Vec<StaticRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub capwap_controllers: Vec<Ipv4Addr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub tftp_servers: Vec<Ipv4Addr>,
    /// Vendor-specific information (option 43) by vendor class (option 60): the exact class,
    /// `""` for any, or `substring(vendor-class-identifier,START,LEN)=="VALUE"`. Values in hex.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub vendor_info: BTreeMap<String, String>,
    /// Other options, sent when the client asks for their code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<GenericOption>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<Vec<String>>))]
    pub exclusions: Vec<[Ipv4Addr; 2]>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reservations: Vec<Reservation>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_only_reserved: bool,
    /// Refuse MAC addresses with the locally administered bit (randomized MACs).
    #[serde(default, skip_serializing_if = "is_false")]
    pub block_locally_administered: bool,
    /// Identify clients by MAC only, not by option 61.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ignore_client_id: bool,
    /// Answer a DISCOVER with Rapid Commit (option 80) at once with an ACK (RFC 4039), saving
    /// a round trip.
    #[serde(default, skip_serializing_if = "is_false")]
    pub rapid_commit: bool,
    /// Send a notification for new leases or new devices.
    #[serde(default, skip_serializing_if = "LeaseNotify::is_off")]
    pub notify: LeaseNotify,
    /// The `[notifications]` channels to send them to; empty: every enabled channel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notify_channels: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct StaticRoute {
    /// `10.0.0.0/8`.
    pub destination: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub router: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GenericOption {
    pub code: u8,
    /// The value in hex (`:` or spaces allowed between bytes).
    pub hex: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    /// `aa:bb:cc:dd:ee:ff` or `aa-bb-cc-dd-ee-ff`.
    pub mac: String,
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub address: Ipv4Addr,
    /// Overrides the client's own name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comments: Option<String>,
    /// This client's lease time instead of the scope's, hours (Pi-hole's per-host lease time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lease_hours: Option<u32>,
}

pub(crate) fn u(a: Ipv4Addr) -> u32 {
    u32::from(a)
}

pub fn parse_mac(s: &str) -> Option<Vec<u8>> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    let b: Option<Vec<u8>> = parts
        .iter()
        .map(|p| {
            (p.len() == 2)
                .then(|| u8::from_str_radix(p, 16).ok())
                .flatten()
        })
        .collect();
    b.filter(|b| (1..=16).contains(&b.len()))
}

pub fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '-'))
        .collect();
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

fn parse_route(r: &StaticRoute) -> Result<Route, DhcpError> {
    let bad = || DhcpError::Invalid(format!("static route destination {:?}", r.destination));
    let (a, p) = r.destination.split_once('/').ok_or_else(bad)?;
    let destination: Ipv4Addr = a.trim().parse().map_err(|_| bad())?;
    let prefix: u8 = p.trim().parse().map_err(|_| bad())?;
    if prefix > 32 {
        return Err(bad());
    }
    Ok(Route {
        destination,
        prefix,
        router: r.router,
    })
}

/// A checked scope.
#[derive(Debug, Clone, PartialEq)]
pub struct ScopeSettings {
    pub config: ScopeConfig,
    pub start: u32,
    pub end: u32,
    pub mask: u32,
    pub network: u32,
    pub broadcast: u32,
    pub lease_secs: u32,
    /// Lower case, no trailing dot.
    pub domain: Option<String>,
    pub routes: Vec<Route>,
    /// (MAC, reservation).
    pub reserved: Vec<(Vec<u8>, Reservation)>,
    pub generic: Vec<(u8, Vec<u8>)>,
    pub vendor: Vec<(String, Vec<u8>)>,
}

impl ScopeSettings {
    pub fn new(c: &ScopeConfig) -> Result<ScopeSettings, DhcpError> {
        let e = |m: String| DhcpError::Invalid(format!("scope {:?}: {m}", c.name));
        if c.name.trim().is_empty() || c.name.len() > 64 {
            return Err(e("a scope name has 1 to 64 characters".into()));
        }
        let mask = u(c.subnet_mask);
        if mask.leading_ones() + mask.trailing_zeros() != 32 || mask.leading_ones() > 30 {
            return Err(e(format!("subnet mask {} is not usable", c.subnet_mask)));
        }
        let (start, end) = (u(c.range[0]), u(c.range[1]));
        if start > end {
            return Err(e("the range starts after it ends".into()));
        }
        let network = start & mask;
        let broadcast = network | !mask;
        if end & mask != network {
            return Err(e("the range is not inside one subnet".into()));
        }
        if start == network || end == broadcast {
            return Err(e(
                "the range includes the network or broadcast address".into()
            ));
        }
        let lease_secs = c
            .lease_hours
            .saturating_mul(3600)
            .saturating_add(c.lease_minutes.saturating_mul(60));
        if lease_secs < 60 {
            return Err(e("the lease time is under a minute".into()));
        }
        let in_net = |a: Ipv4Addr| u(a) & mask == network;
        for x in &c.exclusions {
            if u(x[0]) > u(x[1]) {
                return Err(e(format!("exclusion {}-{} is reversed", x[0], x[1])));
            }
        }
        let mut reserved = Vec::new();
        for r in &c.reservations {
            let mac = parse_mac(&r.mac).ok_or_else(|| e(format!("bad MAC address {:?}", r.mac)))?;
            if !in_net(r.address) || u(r.address) == network || u(r.address) == broadcast {
                return Err(e(format!(
                    "reserved address {} is not in the subnet",
                    r.address
                )));
            }
            if reserved
                .iter()
                .any(|(m, _): &(Vec<u8>, Reservation)| *m == mac)
            {
                return Err(e(format!("MAC {} is reserved twice", r.mac)));
            }
            if reserved
                .iter()
                .any(|(_, o): &(Vec<u8>, Reservation)| o.address == r.address)
            {
                return Err(e(format!("address {} is reserved twice", r.address)));
            }
            reserved.push((mac, r.clone()));
        }
        let routes = c
            .static_routes
            .iter()
            .map(parse_route)
            .collect::<Result<Vec<_>, _>>()?;
        let mut generic = Vec::new();
        for o in &c.options {
            if matches!(o.code, 0 | 255 | 50..=59 | 61) {
                return Err(e(format!("option {} cannot be set", o.code)));
            }
            generic.push((
                o.code,
                parse_hex(&o.hex).ok_or_else(|| e(format!("option {}: bad hex", o.code)))?,
            ));
        }
        let mut vendor = Vec::new();
        for (k, v) in &c.vendor_info {
            vendor.push((
                k.clone(),
                parse_hex(v).ok_or_else(|| e(format!("vendor info {k:?}: bad hex")))?,
            ));
        }
        let domain = c
            .domain_name
            .as_ref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty());
        if let Some(d) = &domain {
            DhcpOption::DomainSearch(vec![d.clone()])
                .encode()
                .map_err(|_| e(format!("bad domain name {d:?}")))?;
        }
        DhcpOption::DomainSearch(c.domain_search.clone())
            .encode()
            .map_err(|x| e(x.to_string()))?;
        Ok(ScopeSettings {
            config: c.clone(),
            start,
            end,
            mask,
            network,
            broadcast,
            lease_secs,
            domain,
            routes,
            reserved,
            generic,
            vendor,
        })
    }

    pub fn in_range(&self, a: Ipv4Addr) -> bool {
        (self.start..=self.end).contains(&u(a))
    }

    pub fn in_network(&self, a: Ipv4Addr) -> bool {
        u(a) & self.mask == self.network
    }

    pub fn excluded(&self, a: Ipv4Addr) -> bool {
        let a = u(a);
        self.config
            .exclusions
            .iter()
            .any(|x| (u(x[0])..=u(x[1])).contains(&a))
    }

    /// The end of the exclusion holding `a`, to skip past it.
    pub(crate) fn exclusion_end(&self, a: u32) -> Option<u32> {
        self.config
            .exclusions
            .iter()
            .find(|x| (u(x[0])..=u(x[1])).contains(&a))
            .map(|x| u(x[1]))
    }

    pub fn reservation_for(&self, mac: &[u8]) -> Option<&Reservation> {
        self.reserved.iter().find(|(m, _)| m == mac).map(|(_, r)| r)
    }

    pub fn reserved_address(&self, a: Ipv4Addr) -> bool {
        self.reserved.iter().any(|(_, r)| r.address == a)
    }

    /// Addresses of servers named in the options, never leased.
    pub(crate) fn infrastructure(&self, a: Ipv4Addr) -> bool {
        let c = &self.config;
        c.router == Some(a)
            || c.dns_servers.as_ref().is_some_and(|d| d.contains(&a))
            || c.wins_servers.contains(&a)
            || c.ntp_servers.contains(&a)
    }
}

/// `substring(vendor-class-identifier,START,LEN)=="VALUE"`.
pub(crate) fn vendor_match(key: &str, class: &str) -> Option<String> {
    const P: &str = "substring(vendor-class-identifier,";
    let rest = key.strip_prefix(P)?;
    let (args, tail) = rest.split_once(')')?;
    let (start, len) = args.split_once(',')?;
    let (start, len): (usize, usize) = (start.trim().parse().ok()?, len.trim().parse().ok()?);
    let value = tail.trim().strip_prefix("==")?.trim().trim_matches('"');
    (class.get(start..start + len)? == value).then(|| value.to_string())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn lan() -> ScopeConfig {
        toml::from_str(
            r#"name = "lan"
               range = ["192.168.1.100", "192.168.1.110"]
               subnet_mask = "255.255.255.0"
               router = "192.168.1.1"
               domain_name = "Home.Arpa."
               exclusions = [["192.168.1.103", "192.168.1.104"]]
               reservations = [{ mac = "aa:bb:cc:dd:ee:01", address = "192.168.1.50", host_name = "nas" }]
               static_routes = [{ destination = "10.0.0.0/8", router = "192.168.1.254" }]
               options = [{ code = 252, hex = "68:74:74:70" }]
               vendor_info = { "PXEClient" = "0102" }"#,
        )
        .unwrap()
    }

    #[test]
    fn checks() {
        let s = ScopeSettings::new(&lan()).unwrap();
        assert_eq!(s.domain.as_deref(), Some("home.arpa"));
        assert_eq!(s.lease_secs, 86400);
        assert_eq!(s.broadcast, u("192.168.1.255".parse().unwrap()));
        assert!(s.excluded("192.168.1.104".parse().unwrap()));
        assert_eq!(s.generic, [(252, b"http".to_vec())]);
        assert!(
            s.reservation_for(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 1])
                .is_some()
        );
        for (field, value) in [
            ("subnet_mask", "\"255.0.255.0\""),
            ("range", "[\"192.168.1.200\", \"192.168.1.100\"]"),
            ("range", "[\"192.168.1.0\", \"192.168.1.10\"]"),
            ("range", "[\"192.168.1.10\", \"192.168.2.10\"]"),
            ("lease_hours", "0"),
            (
                "reservations",
                "[{ mac = \"zz\", address = \"192.168.1.5\" }]",
            ),
            (
                "reservations",
                "[{ mac = \"aa:bb:cc:dd:ee:01\", address = \"10.0.0.5\" }]",
            ),
            ("options", "[{ code = 53, hex = \"01\" }]"),
            ("options", "[{ code = 200, hex = \"0\" }]"),
            (
                "static_routes",
                "[{ destination = \"10.0.0.0/33\", router = \"192.168.1.1\" }]",
            ),
        ] {
            let mut t: toml::Table = toml::to_string(&lan()).unwrap().parse().unwrap();
            t.insert(
                field.into(),
                toml::from_str::<toml::Table>(&format!("v = {value}")).unwrap()["v"].clone(),
            );
            let c: ScopeConfig = t.try_into().unwrap();
            assert!(ScopeSettings::new(&c).is_err(), "{field} = {value}");
        }
    }

    #[test]
    fn vendor_substring() {
        let k = r#"substring(vendor-class-identifier,0,9)=="PXEClient""#;
        assert_eq!(
            vendor_match(k, "PXEClient:Arch:00000").as_deref(),
            Some("PXEClient")
        );
        assert_eq!(vendor_match(k, "MSFT 5.0"), None);
        assert_eq!(vendor_match("PXEClient", "PXEClient"), None);
    }
}
