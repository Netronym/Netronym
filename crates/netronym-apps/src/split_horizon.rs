//! Split Horizon.
//!
//! - `SplitHorizon.SimpleAddress`: APP records answer A/AAAA with the addresses listed for the
//!   client's network: a named network from the configuration (first match in record order), a
//!   network written in the record (longest prefix), else `private` or `public`.
//! - `SplitHorizon.SimpleCNAME`: the same selection for a CNAME (an ANAME at the zone apex).
//! - `SplitHorizon.AddressTranslation`: 1:1 address translation (NAT) of A/AAAA answers for
//!   clients in mapped networks or for mapped domains, and PTR answers for internal addresses.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};

use netronym_proto::net::{Subnet, is_private_ip};
use netronym_proto::{Message, Name, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, AuthoritativeHandler, ClassHooks, HookFuture,
    PostProcessor, RequestContext,
};
use serde_json::Value;

use crate::util::{self, answer, name_matches, parse_subnet};

const DEFAULT_CONFIG: &str = r#"{
    "appPreference": 40,
    "networks": {
        "custom-networks": [
            "172.16.1.0/24",
            "172.16.10.0/24",
            "172.16.2.1"
        ]
    },
    "enableAddressTranslation": false,
    "domainGroupMap": {
        "example.com": "local1"
    },
    "networkGroupMap": {
        "10.0.0.0/8": "local1",
        "172.16.0.0/12": "local2",
        "192.168.0.0/16": "local3"
    },
    "groups": [
        {
            "name": "local1",
            "enabled": true,
            "translateReverseLookups": true,
            "externalToInternalTranslation": {
               "1.2.3.0/24": "10.0.0.0/24",
               "5.6.7.8": "10.0.0.5"
            }
        },
        {
            "name": "local2",
            "enabled": true,
            "translateReverseLookups": true,
            "externalToInternalTranslation": {
               "1.2.3.4": "172.16.0.4",
               "5.6.7.8": "172.16.0.5"
            }
        },
        {
            "name": "local3",
            "enabled": true,
            "translateReverseLookups": true,
            "externalToInternalTranslation": {
               "1.2.3.4": "192.168.0.4",
               "5.6.7.8": "192.168.0.5"
            }
        }
    ]
}
"#;

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Split Horizon",
    version: "11.0",
    description: "Allows creating APP records in primary and forwarder zones that can return different set of A or AAAA records, or CNAME record for clients querying over public, private, or other specified networks. Also supports 1:1 address translation of A/AAAA answers and the matching reverse (PTR) lookups.",
    default_config: Some(DEFAULT_CONFIG),
    retired: true,
    classes: || {
        vec![
            Arc::new(SimpleAddress::default()),
            Arc::new(SimpleCname::default()),
            Arc::new(AddressTranslation::default()),
        ]
    },
};

type Networks = HashMap<String, Vec<Subnet>>;

fn parse_networks(config: &Value) -> Result<Networks, String> {
    let mut out = Networks::new();
    if let Some(obj) = config.get("networks").and_then(Value::as_object) {
        for (name, list) in obj {
            let Some(list) = list.as_array() else {
                continue;
            };
            let nets = list
                .iter()
                .map(|v| parse_subnet(v.as_str().unwrap_or_default()))
                .collect::<Result<Vec<_>, _>>()?;
            out.entry(name.clone()).or_insert(nets);
        }
    }
    Ok(out)
}

/// The record data member for the client: a named network (first in record order), else the
/// longest-prefix network written as a key, else `private` or `public`.
fn select(networks: &Networks, data: &str, client: IpAddr) -> Option<Value> {
    let members = util::ordered_members(data).ok()?;
    let mut selected: Option<(u8, &Value)> = None;
    for (name, value) in &members {
        if name == "public" || name == "private" {
            continue;
        }
        if let Some(nets) = networks.get(name) {
            if nets.iter().any(|n| n.contains(client)) {
                return Some(value.clone());
            }
        } else if let Ok(net) = name.parse::<Subnet>()
            && net.contains(client)
            && selected.is_none_or(|(p, _)| net.prefix() > p)
        {
            selected = Some((net.prefix(), value));
        }
    }
    if let Some((_, v)) = selected {
        return Some(v.clone());
    }
    let key = if is_private_ip(client) {
        "private"
    } else {
        "public"
    };
    members.into_iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn client_ip(ctx: &RequestContext) -> IpAddr {
    netronym_proto::net::canonical_ip(ctx.remote.ip())
}

#[derive(Default)]
pub struct SimpleAddress {
    networks: RwLock<Networks>,
}

impl AppClass for SimpleAddress {
    fn class_path(&self) -> &'static str {
        "SplitHorizon.SimpleAddress"
    }

    fn init<'a>(
        &'a self,
        _host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let v = util::parse_json(util::config_or_default(config, DEFAULT_CONFIG))?;
            *self.networks.write().unwrap_or_else(|e| e.into_inner()) = parse_networks(&v)?;
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for SimpleAddress {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) || !matches!(q.qtype, Rtype::A | Rtype::AAAA) {
                return None;
            }
            let chosen = {
                let nets = self.networks.read().unwrap_or_else(|e| e.into_inner());
                select(&nets, record.data, client_ip(ctx))?
            };
            let mut answers: Vec<ResourceRecord> = chosen
                .as_array()?
                .iter()
                .filter_map(|v| v.as_str()?.trim().parse::<IpAddr>().ok())
                .filter_map(|ip| match (q.qtype, ip) {
                    (Rtype::A, IpAddr::V4(a)) => Some(Rdata::A(a)),
                    (Rtype::AAAA, IpAddr::V6(a)) => Some(Rdata::Aaaa(a)),
                    _ => None,
                })
                .map(|rd| ResourceRecord::new(q.name.clone(), record.ttl, rd))
                .collect();
            if answers.is_empty() {
                return None;
            }
            util::shuffle(&mut answers);
            Some(answer(request, ra, answers))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "public": [
    "1.1.1.1",
    "2.2.2.2"
  ],
  "private": [
    "192.168.1.1",
    "::1"
  ],
  "custom-networks": [
    "172.16.1.1"
  ],
  "10.0.0.0/8": [
    "10.1.1.1"
  ]
}"#,
        )
    }
}

#[derive(Default)]
pub struct SimpleCname {
    networks: RwLock<Networks>,
}

impl AppClass for SimpleCname {
    fn class_path(&self) -> &'static str {
        "SplitHorizon.SimpleCNAME"
    }

    fn init<'a>(
        &'a self,
        _host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let v = util::parse_json(util::config_or_default(config, DEFAULT_CONFIG))?;
            *self.networks.write().unwrap_or_else(|e| e.into_inner()) = parse_networks(&v)?;
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for SimpleCname {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            let chosen = {
                let nets = self.networks.read().unwrap_or_else(|e| e.into_inner());
                select(&nets, record.data, client_ip(ctx))?
            };
            let target = util::domain(chosen.as_str()?)?;
            let rdata = if q.name == *record.zone {
                Rdata::Aname(target)
            } else {
                Rdata::Cname(target)
            };
            Some(answer(
                request,
                ra,
                vec![ResourceRecord::new(q.name.clone(), record.ttl, rdata)],
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "public": "api.example.com",
  "private": "api.example.corp",
  "custom-networks": "api.example.net",
  "10.0.0.0/8": "api.example.org"
}"#,
        )
    }
}

/// One translation group.
struct Group {
    enabled: bool,
    translate_reverse: bool,
    ext_to_int: HashMap<IpAddr, IpAddr>,
    int_to_ext: HashMap<IpAddr, IpAddr>,
    networks: Vec<(Subnet, Subnet)>,
}

/// Replaces the network part of `ip` (in `from`) with `to`'s, keeping the host part.
fn translate(ip: IpAddr, from: &Subnet, to: &Subnet) -> IpAddr {
    let prefix = u32::from(from.prefix());
    match (ip, to.address()) {
        (IpAddr::V4(a), IpAddr::V4(t)) => {
            let host_mask = if prefix == 0 {
                u32::MAX
            } else {
                (!0u32).checked_shr(prefix).unwrap_or(0)
            };
            IpAddr::V4(Ipv4Addr::from((u32::from(a) & host_mask) | u32::from(t)))
        }
        (IpAddr::V6(a), IpAddr::V6(t)) => {
            let host_mask = if prefix == 0 {
                u128::MAX
            } else {
                (!0u128).checked_shr(prefix).unwrap_or(0)
            };
            IpAddr::V6(Ipv6Addr::from((u128::from(a) & host_mask) | u128::from(t)))
        }
        _ => ip,
    }
}

impl Group {
    fn parse(v: &Value) -> Result<(String, Group), String> {
        let name = v["name"].as_str().ok_or("a group has no name")?.to_string();
        let enabled = v["enabled"].as_bool().ok_or("a group needs \"enabled\"")?;
        let translate_reverse = v["translateReverseLookups"]
            .as_bool()
            .ok_or("a group needs \"translateReverseLookups\"")?;
        let mut g = Group {
            enabled,
            translate_reverse,
            ext_to_int: HashMap::new(),
            int_to_ext: HashMap::new(),
            networks: Vec::new(),
        };
        let map = v["externalToInternalTranslation"]
            .as_object()
            .ok_or("a group needs \"externalToInternalTranslation\"")?;
        for (ext, int) in map {
            let int_s = int.as_str().unwrap_or_default();
            let e = parse_subnet(ext)?;
            let i = parse_subnet(int_s)?;
            if e.address().is_ipv4() != i.address().is_ipv4() {
                return Err(format!(
                    "External to internal translation entries must have same address family: {ext} - {int_s}"
                ));
            }
            if e.prefix() != i.prefix() {
                return Err(format!(
                    "External to internal translation entries must have same prefix length: {ext} - {int_s}"
                ));
            }
            if e.is_host() {
                g.ext_to_int.entry(e.address()).or_insert(i.address());
                if translate_reverse {
                    g.int_to_ext.entry(i.address()).or_insert(e.address());
                }
            } else {
                g.networks.push((e, i));
            }
        }
        Ok((name, g))
    }

    fn external_to_internal(&self, ip: IpAddr) -> Option<IpAddr> {
        if let Some(i) = self.ext_to_int.get(&ip) {
            return Some(*i);
        }
        self.networks
            .iter()
            .find(|(e, _)| e.contains(ip))
            .map(|(e, i)| translate(ip, e, i))
    }

    fn internal_to_external(&self, ip: IpAddr) -> Option<IpAddr> {
        if let Some(e) = self.int_to_ext.get(&ip) {
            return Some(*e);
        }
        self.networks
            .iter()
            .find(|(_, i)| i.contains(ip))
            .map(|(e, i)| translate(ip, i, e))
    }
}

#[derive(Default)]
struct TranslationConfig {
    enabled: bool,
    domain_groups: Vec<(Name, String)>,
    network_groups: Vec<(Subnet, String)>,
    groups: HashMap<String, Group>,
}

impl TranslationConfig {
    fn group_for_network(&self, ip: IpAddr) -> Option<&Group> {
        let name = self
            .network_groups
            .iter()
            .filter(|(n, _)| n.contains(ip))
            .max_by_key(|(n, _)| n.prefix())
            .map(|(_, g)| g)?;
        self.groups.get(name).filter(|g| g.enabled)
    }
}

pub struct AddressTranslation {
    preference: std::sync::atomic::AtomicU8,
    config: RwLock<TranslationConfig>,
}

impl Default for AddressTranslation {
    fn default() -> Self {
        AddressTranslation {
            preference: std::sync::atomic::AtomicU8::new(40),
            config: RwLock::new(TranslationConfig::default()),
        }
    }
}

impl AppClass for AddressTranslation {
    fn class_path(&self) -> &'static str {
        "SplitHorizon.AddressTranslation"
    }

    fn preference(&self) -> u8 {
        self.preference.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn init<'a>(
        &'a self,
        _host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let v = util::parse_json(util::config_or_default(config, DEFAULT_CONFIG))?;
            let pref = v
                .get("appPreference")
                .and_then(Value::as_u64)
                .map_or(Ok(40), u8::try_from)
                .map_err(|_| "appPreference is 0 to 255")?;
            let mut c = TranslationConfig {
                enabled: v
                    .get("enableAddressTranslation")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                ..TranslationConfig::default()
            };
            if let Some(m) = v.get("domainGroupMap").and_then(Value::as_object) {
                for (d, g) in m {
                    let name = util::domain(d).ok_or_else(|| format!("invalid domain: {d}"))?;
                    c.domain_groups
                        .push((name, g.as_str().unwrap_or_default().to_string()));
                }
            }
            if let Some(m) = v.get("networkGroupMap").and_then(Value::as_object) {
                for (n, g) in m {
                    let net = n.parse::<Subnet>().map_err(|_| {
                        format!("Network group map contains an invalid network address: {n}")
                    })?;
                    c.network_groups
                        .push((net, g.as_str().unwrap_or_default().to_string()));
                }
            }
            if let Some(list) = v.get("groups").and_then(Value::as_array) {
                for g in list {
                    let (name, group) = Group::parse(g)?;
                    c.groups.entry(name).or_insert(group);
                }
            }
            self.preference
                .store(pref, std::sync::atomic::Ordering::Relaxed);
            *self.config.write().unwrap_or_else(|e| e.into_inner()) = c;
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            post: Some(self.clone()),
            authoritative: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl PostProcessor for AddressTranslation {
    fn post_process<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        mut response: Message,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let c = self.config.read().unwrap_or_else(|e| e.into_inner());
            let Some(q) = request.question() else {
                return Some(response);
            };
            if !c.enabled
                || response.rcode != Rcode::NOERROR
                || !matches!(q.qtype, Rtype::A | Rtype::AAAA)
                || response.answers.is_empty()
            {
                return Some(response);
            }
            let by_domain = c
                .domain_groups
                .iter()
                .filter(|(d, _)| q.name == *d || q.name.is_subdomain_of(d))
                .max_by_key(|(d, _)| d.wire_len())
                .and_then(|(_, g)| c.groups.get(g).filter(|g| g.enabled));
            let group = match by_domain {
                Some(g) => g,
                None => match c.group_for_network(client_ip(ctx)) {
                    Some(g) => g,
                    None => return Some(response),
                },
            };
            for rr in &mut response.answers {
                let ip = match &rr.rdata {
                    Rdata::A(a) => IpAddr::V4(*a),
                    Rdata::Aaaa(a) => IpAddr::V6(*a),
                    _ => continue,
                };
                match group.external_to_internal(ip) {
                    Some(IpAddr::V4(a)) if ip.is_ipv4() => rr.rdata = Rdata::A(a),
                    Some(IpAddr::V6(a)) if ip.is_ipv6() => rr.rdata = Rdata::Aaaa(a),
                    _ => {}
                }
            }
            Some(response)
        })
    }
}

impl AuthoritativeHandler for AddressTranslation {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if q.qtype != Rtype::PTR {
                return None;
            }
            let external = {
                let c = self.config.read().unwrap_or_else(|e| e.into_inner());
                if !c.enabled {
                    return None;
                }
                let g = c.group_for_network(client_ip(ctx))?;
                if !g.translate_reverse {
                    return None;
                }
                g.internal_to_external(util::parse_reverse_name(&q.name)?)?
            };
            Some(answer(
                request,
                ra,
                vec![ResourceRecord::new(
                    q.name.clone(),
                    600,
                    Rdata::Cname(util::reverse_name(external)),
                )],
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    }

    #[test]
    fn selection_and_translation() {
        let mut nets = Networks::new();
        nets.insert(
            "custom".into(),
            vec![parse_subnet("172.16.1.0/24").unwrap_or_else(|_| Subnet::host(ip("0.0.0.0")))],
        );
        let data = r#"{"public": ["1.1.1.1"], "private": ["192.168.1.1"], "10.0.0.0/8": ["10.1.1.1"], "10.1.0.0/16": ["10.2.2.2"], "custom": ["172.16.1.5"]}"#;
        let s = |c: &str| select(&nets, data, ip(c)).map(|v| v.to_string());
        assert_eq!(s("8.8.8.8").as_deref(), Some("[\"1.1.1.1\"]"));
        assert_eq!(s("192.168.0.9").as_deref(), Some("[\"192.168.1.1\"]"));
        assert_eq!(s("10.9.0.1").as_deref(), Some("[\"10.1.1.1\"]"));
        assert_eq!(
            s("10.1.0.1").as_deref(),
            Some("[\"10.2.2.2\"]"),
            "longest prefix"
        );
        assert_eq!(
            s("172.16.1.9").as_deref(),
            Some("[\"172.16.1.5\"]"),
            "named network"
        );

        let (_, g) = Group::parse(&serde_json::json!({
            "name": "g", "enabled": true, "translateReverseLookups": true,
            "externalToInternalTranslation": {"1.2.3.0/24": "10.0.0.0/24", "5.6.7.8": "10.0.0.5", "2001:db8::/64": "fd00::/64"}
        }))
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            g.external_to_internal(ip("1.2.3.77")),
            Some(ip("10.0.0.77"))
        );
        assert_eq!(g.external_to_internal(ip("5.6.7.8")), Some(ip("10.0.0.5")));
        assert_eq!(
            g.internal_to_external(ip("10.0.0.77")),
            Some(ip("1.2.3.77"))
        );
        assert_eq!(g.internal_to_external(ip("10.0.0.5")), Some(ip("5.6.7.8")));
        assert_eq!(
            g.external_to_internal(ip("2001:db8::abcd")),
            Some(ip("fd00::abcd"))
        );
        assert_eq!(g.external_to_internal(ip("9.9.9.9")), None);
        assert!(
            Group::parse(&serde_json::json!({
                "name": "g", "enabled": true, "translateReverseLookups": true,
                "externalToInternalTranslation": {"1.2.3.0/24": "10.0.0.0/16"}
            }))
            .is_err()
        );
    }
}
