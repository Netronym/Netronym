//! Clients and groups (AdGuard Home `internal/client/{persistent,index,runtimeindex}.go` and
//! `internal/dnsforward/clientid.go`).
//!
//! Derived from AdGuard Home `internal/client/persistent.go`, `internal/client/index.go`,
//! `internal/client/runtimeindex.go` and `internal/dnsforward/clientid.go` (GPL-3.0), translated to
//! Rust and modified.
//!
//! A persistent client is identified by any of its IP addresses, networks, MAC addresses or
//! ClientIDs (the `<id>` of `<id>.dns.example.com` in DoT/DoQ, or of `/dns-query/<id>` in DoH).
//! A group is a named policy that clients belong to, either by naming it or, for clients not
//! configured at all, by their address falling in one of the group's networks (Netronym's
//! addition; AdGuard Home only has per-client settings).
//!
//! Lookup order, as AdGuard Home: ClientID, exact IP, the most specific network, MAC (when the
//! server knows the address's MAC from DHCP or the neighbour table); then the group whose
//! network is most specific; then the defaults.

use std::collections::HashMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::policy::Policy;
use crate::rule::{contains, mask};

/// What kind of device something is (the guess of device recognition, or a client's `kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    Phone,
    Tablet,
    Laptop,
    Desktop,
    Tv,
    Streaming,
    Speaker,
    Console,
    Camera,
    Doorbell,
    Plug,
    Bulb,
    Thermostat,
    Hub,
    Vacuum,
    Printer,
    Nas,
    Network,
    Appliance,
    Wearable,
    Car,
    Other,
    /// Only valid as a client's `kind`: don't guess.
    Unknown,
}

impl DeviceClass {
    pub const ALL: [DeviceClass; 23] = [
        DeviceClass::Phone,
        DeviceClass::Tablet,
        DeviceClass::Laptop,
        DeviceClass::Desktop,
        DeviceClass::Tv,
        DeviceClass::Streaming,
        DeviceClass::Speaker,
        DeviceClass::Console,
        DeviceClass::Camera,
        DeviceClass::Doorbell,
        DeviceClass::Plug,
        DeviceClass::Bulb,
        DeviceClass::Thermostat,
        DeviceClass::Hub,
        DeviceClass::Vacuum,
        DeviceClass::Printer,
        DeviceClass::Nas,
        DeviceClass::Network,
        DeviceClass::Appliance,
        DeviceClass::Wearable,
        DeviceClass::Car,
        DeviceClass::Other,
        DeviceClass::Unknown,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DeviceClass::Phone => "phone",
            DeviceClass::Tablet => "tablet",
            DeviceClass::Laptop => "laptop",
            DeviceClass::Desktop => "desktop",
            DeviceClass::Tv => "tv",
            DeviceClass::Streaming => "streaming",
            DeviceClass::Speaker => "speaker",
            DeviceClass::Console => "console",
            DeviceClass::Camera => "camera",
            DeviceClass::Doorbell => "doorbell",
            DeviceClass::Plug => "plug",
            DeviceClass::Bulb => "bulb",
            DeviceClass::Thermostat => "thermostat",
            DeviceClass::Hub => "hub",
            DeviceClass::Vacuum => "vacuum",
            DeviceClass::Printer => "printer",
            DeviceClass::Nas => "nas",
            DeviceClass::Network => "network",
            DeviceClass::Appliance => "appliance",
            DeviceClass::Wearable => "wearable",
            DeviceClass::Car => "car",
            DeviceClass::Other => "other",
            DeviceClass::Unknown => "unknown",
        }
    }
}

/// A persistent client as configured.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Unique name; also what `$client` rules can name.
    pub name: String,
    /// IP addresses, networks (`192.168.1.0/24`), MAC addresses (`aa:bb:cc:dd:ee:ff`) and
    /// ClientIDs (`kids-tablet`).
    pub ids: Vec<String>,
    /// The group whose policy the client inherits; none: the group matching its address, or
    /// the defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Tags for `$ctag` rules (besides the group's).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// A disabled client is ignored: its devices get their network's group or the defaults.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// What the device is, overriding the guess; `unknown`: don't guess.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<DeviceClass>,
    /// A note for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// While paused: when the pause ends (RFC 3339, UTC). Read-only: filled in API answers from
    /// the pause table, ignored when read (API bodies, netronym.toml). Not part of the ETag.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_only"
    )]
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = Option<String>, format = DateTime, read_only)
    )]
    pub paused_until: Option<jiff::Timestamp>,
    /// The client's own settings, over its group's.
    #[serde(flatten)]
    pub policy: Policy,
}

/// Accepts any value and keeps nothing (read-only fields sent back by clients).
fn read_only<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<jiff::Timestamp>, D::Error> {
    serde::de::IgnoredAny::deserialize(d)?;
    Ok(None)
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

/// A group as configured.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GroupConfig {
    /// Unique name.
    pub name: String,
    /// Networks whose unconfigured clients belong to the group.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<String>,
    /// Tags for `$ctag` rules, given to every member.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// A disabled group is ignored: its networks and members get the defaults.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Device kinds this group is suggested for (a suggestion only; nothing is moved).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub device_classes: Vec<DeviceClass>,
    /// A note for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// While paused: when the pause ends (RFC 3339, UTC). Read-only: filled in API answers from
    /// the pause table, ignored when read (API bodies, netronym.toml). Not part of the ETag.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "read_only"
    )]
    #[cfg_attr(
        feature = "openapi",
        schema(value_type = Option<String>, format = DateTime, read_only)
    )]
    pub paused_until: Option<jiff::Timestamp>,
    /// The group's settings, over the global ones.
    #[serde(flatten)]
    pub policy: Policy,
}

/// What the server knows about a request's client.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientInfo<'a> {
    /// The source address (after PROXY protocol or a trusted `X-Real-IP`).
    pub ip: Option<IpAddr>,
    /// The ClientID from the TLS server name or DoH path.
    pub client_id: Option<&'a str>,
    /// The address's MAC, when known.
    pub mac: Option<&'a [u8]>,
    /// The address's runtime name (hosts files, DHCP, routers, reverse DNS; not mDNS, which any
    /// device can claim), when known; for `host:` identifiers.
    pub name: Option<&'a str>,
}

/// One identifier of a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ClientIdent {
    Ip(IpAddr),
    Net(IpAddr, u8),
    Mac(Vec<u8>),
    ClientId(String),
    /// `host:<name>`: the runtime name, case-insensitive, without the final dot.
    Host(String),
}

impl ClientIdent {
    pub(crate) fn parse(s: &str) -> Result<ClientIdent, String> {
        let s = s.trim();
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(ClientIdent::Ip(ip));
        }
        if let Some((ip, len)) = parse_net(s) {
            return Ok(ClientIdent::Net(ip, len));
        }
        if let Some(mac) = parse_mac(s) {
            return Ok(ClientIdent::Mac(mac));
        }
        if let Some(h) = s.strip_prefix("host:") {
            let h = h.trim_end_matches('.').to_ascii_lowercase();
            let ok = !h.is_empty()
                && h.len() <= 253
                && h.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && l.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });
            if !ok {
                return Err(format!("invalid host name {s:?}"));
            }
            return Ok(ClientIdent::Host(h));
        }
        validate_client_id(s)?;
        Ok(ClientIdent::ClientId(s.to_ascii_lowercase()))
    }
}

pub(crate) fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (a, l) = s.split_once('/')?;
    let ip: IpAddr = a.parse().ok()?;
    let len: u8 = l
        .parse()
        .ok()
        .filter(|&l| l <= if ip.is_ipv4() { 32 } else { 128 })?;
    Some((mask(ip, len), len))
}

/// `aa:bb:cc:dd:ee:ff` or `aa-bb-...`, 6 or 8 bytes (EUI-48, EUI-64).
pub fn parse_mac(s: &str) -> Option<Vec<u8>> {
    let sep = if s.contains(':') { ':' } else { '-' };
    let bytes: Option<Vec<u8>> = s
        .split(sep)
        .map(|p| {
            if p.len() == 2 {
                u8::from_str_radix(p, 16).ok()
            } else {
                None
            }
        })
        .collect();
    bytes.filter(|b| b.len() == 6 || b.len() == 8)
}

/// A ClientID is a host name label: 1–63 letters, digits and hyphens, no hyphen at either end.
pub fn validate_client_id(id: &str) -> Result<(), String> {
    let ok = !id.is_empty()
        && id.len() <= 63
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !id.starts_with('-')
        && !id.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err(format!("invalid ClientID {id:?}"))
    }
}

/// The ClientID in a TLS server name: `client_name` is `<id>.<server_name>`. `None` when the
/// client used the server name itself or an unrelated one.
pub fn client_id_from_server_name(
    server_name: &str,
    client_name: &str,
) -> Result<Option<String>, String> {
    let (server, client) = (
        server_name.trim_end_matches('.'),
        client_name.trim_end_matches('.'),
    );
    if client.eq_ignore_ascii_case(server) || client.len() <= server.len() + 1 {
        return Ok(None);
    }
    let (id, rest) = client.split_at(client.len() - server.len() - 1);
    if !rest[1..].eq_ignore_ascii_case(server) || !rest.starts_with('.') || id.contains('.') {
        return Ok(None);
    }
    validate_client_id(id)?;
    Ok(Some(id.to_ascii_lowercase()))
}

/// The ClientID in a DoH path: `/dns-query/<id>`.
pub fn client_id_from_doh_path(path: &str) -> Result<Option<String>, String> {
    let path = path.split('?').next().unwrap_or_default();
    match path.trim_end_matches('/').strip_prefix("/dns-query/") {
        Some(id) => {
            validate_client_id(id)?;
            Ok(Some(id.to_ascii_lowercase()))
        }
        None => Ok(None),
    }
}

/// Validates a `$ctag` tag (lowercase letters, digits and `_`).
pub(crate) fn validate_tag(tag: &str) -> Result<(), String> {
    if !tag.is_empty()
        && tag
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        Ok(())
    } else {
        Err(format!(
            "invalid tag {tag:?}: use lowercase letters, digits and _"
        ))
    }
}

/// The lookup index over persistent clients and group networks. Values are indexes into the
/// configured client and group lists.
#[derive(Debug, Default)]
pub(crate) struct ClientIndex {
    by_client_id: HashMap<String, usize>,
    by_ip: HashMap<IpAddr, usize>,
    /// Most specific first.
    nets: Vec<(IpAddr, u8, usize)>,
    by_mac: HashMap<Vec<u8>, usize>,
    by_host: HashMap<String, usize>,
    /// Group networks, most specific first.
    group_nets: Vec<(IpAddr, u8, usize)>,
}

impl ClientIndex {
    pub(crate) fn new(
        clients: &[ClientConfig],
        groups: &[GroupConfig],
    ) -> Result<ClientIndex, String> {
        let mut ix = ClientIndex::default();
        let mut owners: HashMap<String, &str> = HashMap::new();
        for (i, c) in clients.iter().enumerate() {
            if c.ids.is_empty() {
                return Err(format!("client {:?} has no identifiers", c.name));
            }
            for raw in &c.ids {
                let id =
                    ClientIdent::parse(raw).map_err(|e| format!("client {:?}: {e}", c.name))?;
                let key = format!("{id:?}");
                if let Some(other) = owners.insert(key, &c.name) {
                    return Err(format!(
                        "clients {other:?} and {:?} both use {raw:?}",
                        c.name
                    ));
                }
                match id {
                    ClientIdent::Ip(ip) => {
                        ix.by_ip.insert(ip, i);
                    }
                    ClientIdent::Net(ip, len) => ix.nets.push((ip, len, i)),
                    ClientIdent::Mac(m) => {
                        ix.by_mac.insert(m, i);
                    }
                    ClientIdent::ClientId(id) => {
                        ix.by_client_id.insert(id, i);
                    }
                    ClientIdent::Host(h) => {
                        ix.by_host.insert(h, i);
                    }
                }
            }
        }
        for (i, g) in groups.iter().enumerate() {
            for n in &g.networks {
                let (ip, len) = parse_net(n)
                    .ok_or_else(|| format!("group {:?}: invalid network {n:?}", g.name))?;
                if let Some(&(_, _, other)) =
                    ix.group_nets.iter().find(|&&(a, l, _)| (a, l) == (ip, len))
                {
                    return Err(format!(
                        "groups {:?} and {:?} both use {n:?}",
                        groups[other].name, g.name
                    ));
                }
                ix.group_nets.push((ip, len, i));
            }
        }
        ix.nets
            .sort_by_key(|&(ip, len, _)| (std::cmp::Reverse(len), ip));
        ix.group_nets
            .sort_by_key(|&(ip, len, _)| (std::cmp::Reverse(len), ip));
        Ok(ix)
    }

    /// The persistent client for `info`.
    pub(crate) fn client(&self, info: &ClientInfo<'_>) -> Option<usize> {
        if let Some(i) = info
            .client_id
            .and_then(|id| self.by_client_id.get(&id.to_ascii_lowercase()))
        {
            return Some(*i);
        }
        if let Some(ip) = info.ip.map(canonical) {
            if let Some(&i) = self.by_ip.get(&ip) {
                return Some(i);
            }
            if let Some(&(_, _, i)) = self.nets.iter().find(|&&(n, l, _)| contains(n, l, ip)) {
                return Some(i);
            }
        }
        if let Some(&i) = info.mac.and_then(|m| self.by_mac.get(m)) {
            return Some(i);
        }
        let name = info.name?.trim_end_matches('.');
        self.by_host.get(&name.to_ascii_lowercase()).copied()
    }

    /// Whether any client is identified by MAC address.
    pub(crate) fn uses_mac(&self) -> bool {
        !self.by_mac.is_empty()
    }

    /// Whether any client is identified by host name.
    pub(crate) fn uses_host_names(&self) -> bool {
        !self.by_host.is_empty()
    }

    /// The group whose network holds `ip`.
    pub(crate) fn group_by_ip(&self, ip: IpAddr) -> Option<usize> {
        let ip = canonical(ip);
        self.group_nets
            .iter()
            .find(|&&(n, l, _)| contains(n, l, ip))
            .map(|&(_, _, i)| i)
    }
}

/// IPv4-mapped IPv6 addresses count as IPv4.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// Where a runtime client's name came from, lowest priority first (AdGuard Home `Source`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSource {
    Whois,
    Arp,
    Rdns,
    /// A name the device announced over mDNS.
    Mdns,
    /// A router, another DHCP server or a lease file (`[[runtime_clients.source]]`).
    Router,
    Dhcp,
    HostsFile,
}

/// Names learned for addresses that are not persistent clients (AdGuard Home `runtimeindex`).
/// They only name the client in the query log; settings come from groups and defaults.
#[derive(Debug, Default)]
pub struct RuntimeClients {
    by_ip: HashMap<IpAddr, HashMap<RuntimeSource, String>>,
}

impl RuntimeClients {
    /// Records `name` for `ip` from `source`.
    pub fn set(&mut self, ip: IpAddr, source: RuntimeSource, name: &str) {
        self.by_ip
            .entry(canonical(ip))
            .or_default()
            .insert(source, name.to_string());
    }

    /// Forgets every name from `source` (before reloading that source).
    pub fn clear_source(&mut self, source: RuntimeSource) {
        self.by_ip.retain(|_, names| {
            names.remove(&source);
            !names.is_empty()
        });
    }

    /// The name from the highest-priority source.
    pub fn name(&self, ip: IpAddr) -> Option<(&str, RuntimeSource)> {
        let names = self.by_ip.get(&canonical(ip))?;
        names
            .iter()
            .max_by_key(|(s, _)| **s)
            .map(|(s, n)| (n.as_str(), *s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(name: &str, ids: &[&str]) -> ClientConfig {
        ClientConfig {
            name: name.into(),
            ids: ids.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn identifiers() {
        assert_eq!(
            ClientIdent::parse("10.0.0.1"),
            Ok(ClientIdent::Ip("10.0.0.1".parse().unwrap()))
        );
        assert_eq!(
            ClientIdent::parse("10.0.0.7/24"),
            Ok(ClientIdent::Net("10.0.0.0".parse().unwrap(), 24))
        );
        assert_eq!(
            ClientIdent::parse("AA-bb-cc-dd-ee-ff"),
            Ok(ClientIdent::Mac(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]))
        );
        assert_eq!(
            ClientIdent::parse("Kids-Tablet"),
            Ok(ClientIdent::ClientId("kids-tablet".into()))
        );
        assert!(
            ClientIdent::parse("bad id").is_err()
                && ClientIdent::parse("-x").is_err()
                && ClientIdent::parse("10.0.0.0/33").is_err()
        );
        assert!(parse_mac("aa:bb:cc").is_none());
    }

    #[test]
    fn client_ids_from_transport() {
        let s = "dns.example.com";
        assert_eq!(
            client_id_from_server_name(s, "Kid1.DNS.example.com."),
            Ok(Some("kid1".into()))
        );
        assert_eq!(client_id_from_server_name(s, "dns.example.com"), Ok(None));
        assert_eq!(client_id_from_server_name(s, "other.example.com"), Ok(None));
        assert_eq!(
            client_id_from_server_name(s, "a.b.dns.example.com"),
            Ok(None)
        );
        assert_eq!(client_id_from_server_name(s, "xdns.example.com"), Ok(None));
        assert!(client_id_from_server_name(s, "bad_id.dns.example.com").is_err());
        assert_eq!(
            client_id_from_doh_path("/dns-query/Phone?dns=AAAB"),
            Ok(Some("phone".into()))
        );
        assert_eq!(client_id_from_doh_path("/dns-query"), Ok(None));
        assert!(client_id_from_doh_path("/dns-query/a.b").is_err());
    }

    #[test]
    fn lookup_order() {
        let clients = vec![
            client("by-net", &["192.168.1.0/24"]),
            client("by-small-net", &["192.168.1.128/25"]),
            client("by-ip", &["192.168.1.200"]),
            client("by-mac", &["aa:bb:cc:dd:ee:ff"]),
            client("by-id", &["phone"]),
            client("by-host", &["host:Laptop.Home.Arpa."]),
        ];
        let groups = vec![
            GroupConfig {
                name: "lan".into(),
                networks: vec!["10.0.0.0/8".into()],
                ..Default::default()
            },
            GroupConfig {
                name: "iot".into(),
                networks: vec!["10.20.0.0/16".into()],
                ..Default::default()
            },
        ];
        let ix = ClientIndex::new(&clients, &groups).unwrap();
        let find = |ip: &str, id: Option<&str>, mac: Option<&[u8]>| {
            ix.client(&ClientInfo {
                ip: Some(ip.parse().unwrap()),
                client_id: id,
                mac,
                name: None,
            })
            .map(|i| clients[i].name.as_str())
        };
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        assert_eq!(find("192.168.1.200", Some("PHONE"), None), Some("by-id"));
        assert_eq!(find("192.168.1.200", None, None), Some("by-ip"));
        assert_eq!(find("::ffff:192.168.1.200", None, None), Some("by-ip"));
        assert_eq!(find("192.168.1.130", None, None), Some("by-small-net"));
        assert_eq!(find("192.168.1.2", None, Some(&mac)), Some("by-net"));
        assert_eq!(find("172.16.0.1", None, Some(&mac)), Some("by-mac"));
        assert_eq!(find("172.16.0.1", Some("unknown"), None), None);
        let by_name = |ip: &str, mac: Option<&[u8]>, name: &str| {
            ix.client(&ClientInfo {
                ip: Some(ip.parse().unwrap()),
                client_id: None,
                mac,
                name: Some(name),
            })
            .map(|i| clients[i].name.as_str())
        };
        assert_eq!(
            by_name("172.16.0.1", None, "laptop.home.arpa."),
            Some("by-host")
        );
        assert_eq!(
            by_name("172.16.0.1", Some(&mac), "laptop.home.arpa"),
            Some("by-mac")
        );
        assert_eq!(by_name("172.16.0.1", None, "other.home.arpa"), None);
        assert!(ix.uses_mac() && ix.uses_host_names());
        assert!(ClientIdent::parse("host:").is_err());
        assert!(ClientIdent::parse("host:a..b").is_err());
        assert_eq!(
            ix.group_by_ip("10.20.3.4".parse().unwrap())
                .map(|i| groups[i].name.as_str()),
            Some("iot")
        );
        assert_eq!(
            ix.group_by_ip("10.21.3.4".parse().unwrap())
                .map(|i| groups[i].name.as_str()),
            Some("lan")
        );
        assert_eq!(ix.group_by_ip("11.0.0.1".parse().unwrap()), None);
        assert!(
            ClientIndex::new(&[client("a", &["1.2.3.4"]), client("b", &["1.2.3.4"])], &[]).is_err()
        );
        assert!(ClientIndex::new(&[client("a", &[])], &[]).is_err());
        assert!(
            ClientIndex::new(
                &[],
                &[
                    groups[0].clone(),
                    GroupConfig {
                        name: "x".into(),
                        ..groups[0].clone()
                    }
                ]
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_names() {
        let mut r = RuntimeClients::default();
        let ip: IpAddr = "192.168.1.5".parse().unwrap();
        r.set(ip, RuntimeSource::Rdns, "host.lan");
        r.set(ip, RuntimeSource::Arp, "arp-name");
        assert_eq!(r.name(ip), Some(("host.lan", RuntimeSource::Rdns)));
        r.set(ip, RuntimeSource::HostsFile, "from-hosts");
        assert_eq!(r.name(ip), Some(("from-hosts", RuntimeSource::HostsFile)));
        r.clear_source(RuntimeSource::HostsFile);
        assert_eq!(r.name(ip).map(|n| n.0), Some("host.lan"));
    }

    #[test]
    fn paused_until_is_read_and_ignored() {
        for v in [r#""2026-12-30T00:00:00Z""#, "null"] {
            let c: ClientConfig =
                serde_json::from_str(&format!(r#"{{"name":"a","ids":[],"paused_until":{v}}}"#))
                    .unwrap();
            assert_eq!(c.paused_until, None);
            let g: GroupConfig =
                serde_json::from_str(&format!(r#"{{"name":"a","paused_until":{v}}}"#)).unwrap();
            assert_eq!(g.paused_until, None);
        }
        assert!(
            serde_json::from_str::<ClientConfig>(r#"{"name":"a","ids":[],"bogus":1}"#).is_err()
        );
        let c: ClientConfig =
            toml::from_str("name = \"a\"\nids = []\npaused_until = \"x\"\n").unwrap();
        assert!(!toml::to_string(&c).unwrap().contains("paused_until"));
    }
}
