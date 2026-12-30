//! Catalog zones (RFC 9432).
//!
//! Derived from Technitium DNS Server `Zones/CatalogZone.cs` (member entries and custom
//! properties), `Zones/SecondaryCatalogZone.cs` (provisioning member zones from a transferred
//! catalog), `Zones/ApexZone.cs` (`CatalogZone` and `SecondaryCatalogZone` membership, the option ACLs
//! written as APL properties) and the catalog parts of `ZoneManagers/AuthZoneManager.cs`.
//!
//! The catalog's records are derived from its members' options by [`AuthZones::sync_catalog`]
//! and the difference is committed as one change (member labels are kept once assigned).

use std::collections::{BTreeMap, BTreeSet};

use std::net::IpAddr;

use netronym_proto::net::{AccessControl, Subnet};
use netronym_proto::rdata::{Apl, AplItem, Soa, Txt};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::{ApexZone, AuthNode, AuthZones, Changes, RecordSet, ZoneData, ZoneError};
use crate::options::{QueryAccess, TransferAccess, ZoneKind, ZoneOptions};
use crate::record::{RecordInfo, now_secs};

/// The marker entry for "zone name servers" in a property ACL (Technitium DNS Server's format).
fn zone_ns_marker() -> AccessControl {
    acl_entry(
        "224.0.0.0".parse().unwrap_or(IpAddr::from([224, 0, 0, 0])),
        32,
        false,
    )
}

fn acl_entry(address: IpAddr, prefix: u8, deny: bool) -> AccessControl {
    AccessControl {
        network: Subnet::new(address, prefix),
        deny,
    }
}

fn any_v4() -> IpAddr {
    IpAddr::from([0u8; 4])
}

fn any_v6() -> IpAddr {
    IpAddr::from([0u16; 8])
}

fn allow_acl() -> Vec<AccessControl> {
    vec![acl_entry(any_v4(), 0, false), acl_entry(any_v6(), 0, false)]
}

/// The "allow only private networks" query access as an ACL.
fn private_networks_acl() -> Vec<AccessControl> {
    let v4 = |a: [u8; 4], p| acl_entry(IpAddr::from(a), p, false);
    vec![
        v4([127, 0, 0, 0], 8),
        v4([10, 0, 0, 0], 8),
        v4([100, 64, 0, 0], 10),
        v4([169, 254, 0, 0], 16),
        v4([172, 16, 0, 0], 12),
        v4([192, 168, 0, 0], 16),
        acl_entry(IpAddr::from([0x2000, 0, 0, 0, 0, 0, 0, 0]), 3, true),
        acl_entry(any_v6(), 0, false),
    ]
}

/// The ACL a Technitium DNS Server secondary catalog reads as "deny".
fn deny_acl() -> Vec<AccessControl> {
    vec![
        acl_entry(IpAddr::from([127, 0, 0, 0]), 8, false),
        acl_entry(IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]), 128, false),
    ]
}

/// The ACL Technitium writes for a zone transfer setting of "deny".
fn transfer_deny_acl() -> Vec<AccessControl> {
    vec![acl_entry(any_v4(), 0, true), acl_entry(any_v6(), 0, true)]
}

fn with_marker(acl: &[AccessControl]) -> Vec<AccessControl> {
    let mut v = vec![zone_ns_marker()];
    v.extend(acl.iter().copied());
    v
}

pub fn query_access_acl(o: &ZoneOptions) -> Vec<AccessControl> {
    match o.query_access {
        QueryAccess::Allow => allow_acl(),
        QueryAccess::AllowOnlyPrivateNetworks => private_networks_acl(),
        QueryAccess::AllowOnlyZoneNameServers => vec![zone_ns_marker()],
        QueryAccess::UseSpecifiedNetworkAcl => o.query_access_acl.clone(),
        QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl => {
            with_marker(&o.query_access_acl)
        }
        QueryAccess::Deny => deny_acl(),
    }
}

pub fn transfer_acl(o: &ZoneOptions) -> Vec<AccessControl> {
    match o.zone_transfer {
        TransferAccess::Allow => allow_acl(),
        TransferAccess::AllowOnlyZoneNameServers => vec![zone_ns_marker()],
        TransferAccess::UseSpecifiedNetworkAcl => o.zone_transfer_acl.clone(),
        TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl => {
            with_marker(&o.zone_transfer_acl)
        }
        TransferAccess::Deny => transfer_deny_acl(),
    }
}

fn same_items(a: &[AccessControl], b: &[AccessControl]) -> bool {
    let key = |acl: &[AccessControl]| -> BTreeSet<String> {
        acl.iter().map(ToString::to_string).collect()
    };
    a.len() == b.len() && key(a) == key(b)
}

fn without_marker(acl: &[AccessControl]) -> Vec<AccessControl> {
    let marker = zone_ns_marker();
    acl.iter().filter(|a| **a != marker).copied().collect()
}

/// The query access an ACL stands for, with the ACL that goes with it.
pub fn query_access_from_acl(acl: &[AccessControl]) -> (QueryAccess, Vec<AccessControl>) {
    let marker = zone_ns_marker();
    if same_items(acl, &allow_acl()) {
        (QueryAccess::Allow, Vec::new())
    } else if same_items(acl, &private_networks_acl()) {
        (QueryAccess::AllowOnlyPrivateNetworks, Vec::new())
    } else if same_items(acl, std::slice::from_ref(&marker)) {
        (QueryAccess::AllowOnlyZoneNameServers, Vec::new())
    } else if acl.len() > 1 && acl.contains(&marker) {
        (
            QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl,
            without_marker(acl),
        )
    } else if same_items(acl, &deny_acl()) {
        (QueryAccess::Deny, Vec::new())
    } else {
        (QueryAccess::UseSpecifiedNetworkAcl, acl.to_vec())
    }
}

/// The zone transfer access an ACL stands for, with the ACL that goes with it.
pub fn transfer_from_acl(acl: &[AccessControl]) -> (TransferAccess, Vec<AccessControl>) {
    let marker = zone_ns_marker();
    if same_items(acl, &allow_acl()) {
        (TransferAccess::Allow, Vec::new())
    } else if same_items(acl, std::slice::from_ref(&marker)) {
        (TransferAccess::AllowOnlyZoneNameServers, Vec::new())
    } else if acl.len() > 1 && acl.contains(&marker) {
        (
            TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl,
            without_marker(acl),
        )
    } else if same_items(acl, &deny_acl()) {
        (TransferAccess::Deny, Vec::new())
    } else {
        (TransferAccess::UseSpecifiedNetworkAcl, acl.to_vec())
    }
}

pub fn acl_to_apl(acl: &[AccessControl]) -> Apl {
    let items = acl
        .iter()
        .map(|a| {
            let (family, mut afd) = match a.network.address() {
                IpAddr::V4(v4) => (1, v4.octets().to_vec()),
                IpAddr::V6(v6) => (2, v6.octets().to_vec()),
            };
            // RFC 3123 section 4: no trailing zero octets.
            while afd.last() == Some(&0) {
                afd.pop();
            }
            AplItem {
                family,
                prefix: a.network.prefix(),
                negation: a.deny,
                afd,
            }
        })
        .collect();
    Apl { items }
}

/// An APL record as an ACL (unknown families are skipped).
pub fn apl_to_acl(apl: &Apl) -> Vec<AccessControl> {
    apl.items
        .iter()
        .filter_map(|i| {
            let address = match i.family {
                1 => {
                    let mut o = [0u8; 4];
                    o.get_mut(..i.afd.len())?.copy_from_slice(&i.afd);
                    IpAddr::from(o)
                }
                2 => {
                    let mut o = [0u8; 16];
                    o.get_mut(..i.afd.len())?.copy_from_slice(&i.afd);
                    IpAddr::from(o)
                }
                _ => return None,
            };
            Some(acl_entry(address, i.prefix, i.negation))
        })
        .collect()
}

/// The zone type's name in the `zone-type` property (Technitium DNS Server's names).
fn zone_type_property(kind: ZoneKind) -> &'static str {
    match kind {
        ZoneKind::Secondary => "secondary",
        ZoneKind::Stub => "stub",
        ZoneKind::Forwarder => "forwarder",
        _ => "primary",
    }
}

/// `DnsTransportProtocol` names used in the `primary-transfer-protocol` property.
fn protocol_property(protocol: &str) -> &'static str {
    match protocol {
        "tls" => "Tls",
        "quic" => "Quic",
        _ => "Tcp",
    }
}

fn label(prefix: &str, base: &Name) -> Name {
    Name::parse_relative(prefix, base).unwrap_or_else(|_| base.clone())
}

fn rr(name: Name, rdata: Rdata) -> ResourceRecord {
    ResourceRecord::new(name, 0, rdata)
}

/// What provisioning a secondary catalog changed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CatalogChanges {
    /// Member zones created (to be refreshed).
    pub added: Vec<Name>,
    /// Member zones deleted.
    pub removed: Vec<Name>,
    /// Member zones whose options changed.
    pub updated: Vec<Name>,
}

/// A primary server of a member zone from the `primaries` property: address and TSIG key name.
type Primary = (IpAddr, Option<String>);

impl AuthZones {
    /// Placeholder SOA and NS, catalog version 2, query access
    /// allowed and zone transfer denied.
    pub fn create_catalog(&mut self, zone: &Name) -> Result<(), ZoneError> {
        if !zone.is_valid_domain_name() || zone.is_root() {
            return Err(ZoneError::InvalidName(zone.clone()));
        }
        if self.apex(zone).is_some() {
            return Err(ZoneError::Exists(zone.clone()));
        }
        let invalid = Name::parse("invalid.").map_err(|e| ZoneError::invalid(e.to_string()))?;
        let soa = Soa {
            mname: invalid.clone(),
            rname: invalid.clone(),
            serial: 1,
            refresh: 300,
            retry: 60,
            expire: 604_800,
            minimum: 900,
        };
        let mut data = ZoneData::new(zone.clone());
        data.import_record(rr(zone.clone(), Rdata::Soa(soa)), RecordInfo::new())?;
        data.import_record(rr(zone.clone(), Rdata::Ns(invalid)), RecordInfo::new())?;
        let mut apex = ApexZone::new(data, ZoneKind::Catalog);
        apex.options.query_access = QueryAccess::Allow;
        apex.options.zone_transfer = TransferAccess::Deny;
        self.check_nested_glue(zone)?;
        self.absorb_nested_glue(zone);
        self.tree.get_or_insert_with(zone, AuthNode::default).apex = Some(apex);
        self.sync_catalog(zone)?;
        Ok(())
    }

    /// Member zone name → member entry domain (`<label>.zones.<catalog>`), from the catalog's
    /// PTR records.
    pub fn catalog_member_index(&self, catalog: &Name) -> BTreeMap<Name, Name> {
        let zones = label("zones", catalog);
        let mut out = BTreeMap::new();
        for name in self.zone_owner_names(catalog) {
            if name.parent().as_ref() != Some(&zones) {
                continue;
            }
            let Some(d) = self.data(catalog, &name) else {
                continue;
            };
            if let Some(Rdata::Ptr(member)) = d.get_records(Rtype::PTR).first().map(|r| &r.rdata) {
                out.entry(member.to_lowercase()).or_insert(name);
            }
        }
        out
    }

    /// Zones that are members of `catalog` and listed in it (enabled primary, secondary, stub
    /// and forwarder zones).
    pub fn catalog_members(&self, catalog: &Name) -> Vec<(Name, ZoneKind)> {
        self.tree
            .iter()
            .filter_map(|(name, node)| {
                let a = node.apex.as_ref()?;
                (a.options.catalog.as_ref() == Some(catalog)
                    && !a.data.disabled()
                    && matches!(
                        a.kind,
                        ZoneKind::Primary
                            | ZoneKind::Secondary
                            | ZoneKind::Stub
                            | ZoneKind::Forwarder
                    ))
                .then_some((name, a.kind))
            })
            .collect()
    }

    fn unique_member_domain(&self, catalog: &Name, taken: &BTreeSet<Name>) -> Name {
        let zones = label("zones", catalog);
        loop {
            let bytes: [u8; 8] = std::array::from_fn(|_| fastrand::u8(..));
            let l = netronym_proto::text::encode_base32hex(&bytes).to_ascii_lowercase();
            let domain = label(&l, &zones);
            if !taken.contains(&domain) && self.data(catalog, &domain).is_none() {
                return domain;
            }
        }
    }

    /// The records `catalog` should hold besides its SOA and apex NS.
    fn desired_catalog_records(&self, catalog: &Name) -> Vec<ResourceRecord> {
        let Some(cat) = self.apex(catalog) else {
            return Vec::new();
        };
        let mut out = vec![rr(
            label("version", catalog),
            Rdata::Txt(Txt::from_text("2")),
        )];
        let props =
            |base: &Name, o: &ZoneOptions, transfer: bool, out: &mut Vec<ResourceRecord>| {
                let ext = label("ext", base);
                out.push(rr(
                    label("allow-query", &ext),
                    Rdata::Apl(acl_to_apl(&query_access_acl(o))),
                ));
                if transfer {
                    out.push(rr(
                        label("allow-transfer", &ext),
                        Rdata::Apl(acl_to_apl(&transfer_acl(o))),
                    ));
                    for k in &o.zone_transfer_tsig_key_names {
                        if let Ok(n) = Name::from_api_str(k) {
                            out.push(rr(label("transfer-tsig-key-names", &ext), Rdata::Ptr(n)));
                        }
                    }
                }
            };
        props(catalog, &cat.options, true, &mut out);
        let existing = self.catalog_member_index(catalog);
        let mut taken: BTreeSet<Name> = existing.values().cloned().collect();
        for (member, kind) in self.catalog_members(catalog) {
            let Some(m) = self.apex(&member) else {
                continue;
            };
            let o = &m.options;
            let domain = match existing.get(&member.to_lowercase()) {
                Some(d) => d.clone(),
                None => {
                    let d = self.unique_member_domain(catalog, &taken);
                    taken.insert(d.clone());
                    d
                }
            };
            let ext = label("ext", &domain);
            out.push(rr(domain.clone(), Rdata::Ptr(member.clone())));
            out.push(rr(
                label("zone-type", &ext),
                Rdata::Txt(Txt::from_text(zone_type_property(kind))),
            ));
            if o.override_catalog_query_access {
                out.push(rr(
                    label("allow-query", &ext),
                    Rdata::Apl(acl_to_apl(&query_access_acl(o))),
                ));
            }
            let transferable = matches!(kind, ZoneKind::Primary | ZoneKind::Secondary);
            if transferable && o.override_catalog_zone_transfer {
                out.push(rr(
                    label("allow-transfer", &ext),
                    Rdata::Apl(acl_to_apl(&transfer_acl(o))),
                ));
                for k in &o.zone_transfer_tsig_key_names {
                    if let Ok(n) = Name::from_api_str(k) {
                        out.push(rr(label("transfer-tsig-key-names", &ext), Rdata::Ptr(n)));
                    }
                }
            }
            if matches!(kind, ZoneKind::Secondary | ZoneKind::Stub)
                && !o.primary_name_servers.is_empty()
            {
                let strings = o
                    .primary_name_servers
                    .iter()
                    .map(|s| s.as_bytes().to_vec())
                    .collect();
                out.push(rr(
                    label("primary-addresses", &ext),
                    Rdata::Txt(Txt { strings }),
                ));
            }
            if kind == ZoneKind::Secondary {
                let protocol = protocol_property(&o.primary_zone_transfer_protocol);
                if protocol != "Tcp" {
                    out.push(rr(
                        label("primary-transfer-protocol", &ext),
                        Rdata::Txt(Txt::from_text(protocol)),
                    ));
                }
                if let Some(k) = o
                    .primary_zone_transfer_tsig_key_name
                    .as_deref()
                    .and_then(|k| Name::from_api_str(k).ok())
                {
                    out.push(rr(
                        label("primary-transfer-tsig-key-name", &ext),
                        Rdata::Ptr(k),
                    ));
                }
                if o.validate_zone {
                    out.push(rr(
                        label("zonemd-validation", &ext),
                        Rdata::Txt(Txt::from_text("True")),
                    ));
                }
            }
        }
        out
    }

    /// Rewrites `catalog`'s records from its members' options, committing the difference as one
    /// change. Returns whether the catalog changed.
    pub fn sync_catalog(&mut self, catalog: &Name) -> Result<bool, ZoneError> {
        match self.apex(catalog).map(|a| a.kind) {
            Some(ZoneKind::Catalog) => {}
            Some(k) => return Err(ZoneError::invalid(format!("{catalog} is a {k} zone"))),
            None => return Err(ZoneError::NoSuchZone(catalog.clone())),
        }
        let desired = self.desired_catalog_records(catalog);
        let key = |r: &ResourceRecord| {
            (
                r.name.to_lowercase(),
                r.rtype.0,
                r.rdata.to_canonical_wire().unwrap_or_default(),
            )
        };
        let desired_keys: BTreeSet<_> = desired.iter().map(key).collect();
        let current: Vec<ResourceRecord> = self
            .zone_records(catalog)
            .into_iter()
            .map(|(r, _)| r)
            .filter(|r| !(r.name == *catalog && matches!(r.rtype, Rtype::SOA | Rtype::NS)))
            .collect();
        let current_keys: BTreeSet<_> = current.iter().map(key).collect();
        let mut deleted: Changes = Vec::new();
        let mut added: Changes = Vec::new();
        let mut touched: BTreeSet<Name> = BTreeSet::new();
        for r in current.iter().filter(|r| !desired_keys.contains(&key(r))) {
            if let Some(d) = self.data_mut(catalog, &r.name)
                && let Some(removed) = d.remove_record(r.rtype, &r.rdata)
            {
                deleted.push(removed);
                touched.insert(r.name.clone());
            }
        }
        let mut seen = BTreeSet::new();
        for r in desired.into_iter() {
            let k = key(&r);
            if current_keys.contains(&k) || !seen.insert(k) {
                continue;
            }
            let info = RecordInfo::new();
            let d = self.data_or_add(catalog, &r.name)?;
            match d.rrset_mut(r.rtype) {
                Some(set) => set.push(r.clone(), info.clone()),
                None => {
                    d.set_rrset(r.rtype, RecordSet::new(vec![r.clone()], vec![info.clone()]))?;
                }
            }
            touched.insert(r.name.clone());
            added.push((r, info));
        }
        for name in &touched {
            self.tidy(catalog, name);
        }
        if deleted.is_empty() && added.is_empty() {
            return Ok(false);
        }
        self.commit(catalog, deleted, added)?;
        Ok(true)
    }

    /// Syncs every catalog zone; returns the catalogs that changed.
    pub fn sync_all_catalogs(&mut self) -> Vec<Name> {
        let catalogs: Vec<Name> = self
            .tree
            .iter()
            .filter(|(_, n)| n.apex.as_ref().is_some_and(|a| a.kind == ZoneKind::Catalog))
            .map(|(k, _)| k)
            .collect();
        catalogs
            .into_iter()
            .filter(|c| self.sync_catalog(c).unwrap_or(false))
            .collect()
    }

    /// The options a zone works with: query access, zone transfer and NOTIFY from its catalog
    /// unless overridden, and for members of a secondary catalog, the catalog's primaries.
    /// The query access [`Self::effective_options`] would give, without copying the options
    /// (checked for every query).
    pub fn effective_query_access(&self, apex: &ApexZone) -> crate::options::QueryAccess {
        let o = &apex.options;
        let Some(cat) = o.catalog.as_ref().and_then(|c| self.apex(c)) else {
            return o.query_access;
        };
        let via_catalog = cat.kind == ZoneKind::Catalog
            && matches!(
                apex.kind,
                ZoneKind::Primary | ZoneKind::Forwarder | ZoneKind::Secondary | ZoneKind::Stub
            );
        let via_secondary = cat.kind == ZoneKind::SecondaryCatalog
            && matches!(
                apex.kind,
                ZoneKind::Secondary | ZoneKind::SecondaryForwarder | ZoneKind::Stub
            );
        if (via_catalog || via_secondary) && !o.override_catalog_query_access {
            cat.options.query_access
        } else {
            o.query_access
        }
    }

    pub fn effective_options(&self, zone: &Name) -> Option<ZoneOptions> {
        let apex = self.apex(zone)?;
        let mut o = apex.options.clone();
        let Some(cat) = o.catalog.as_ref().and_then(|c| self.apex(c)) else {
            return Some(o);
        };
        let kind = apex.kind;
        let via_catalog = cat.kind == ZoneKind::Catalog
            && matches!(
                kind,
                ZoneKind::Primary | ZoneKind::Forwarder | ZoneKind::Secondary | ZoneKind::Stub
            );
        let via_secondary = cat.kind == ZoneKind::SecondaryCatalog
            && matches!(
                kind,
                ZoneKind::Secondary | ZoneKind::SecondaryForwarder | ZoneKind::Stub
            );
        let c = &cat.options;
        if via_catalog || via_secondary {
            if !o.override_catalog_query_access {
                o.query_access = c.query_access;
                o.query_access_acl = c.query_access_acl.clone();
            }
            if !o.override_catalog_zone_transfer {
                o.zone_transfer = c.zone_transfer;
                o.zone_transfer_acl = c.zone_transfer_acl.clone();
                o.zone_transfer_tsig_key_names = c.zone_transfer_tsig_key_names.clone();
            }
        }
        if via_catalog && !o.override_catalog_notify {
            o.notify = c.notify;
            o.notify_name_servers = c.notify_name_servers.clone();
        }
        if via_secondary
            && matches!(kind, ZoneKind::Secondary | ZoneKind::SecondaryForwarder)
            && !o.override_catalog_primary_name_servers
        {
            o.primary_name_servers = c.primary_name_servers.clone();
            o.primary_zone_transfer_protocol = c.primary_zone_transfer_protocol.clone();
            o.primary_zone_transfer_tsig_key_name = c.primary_zone_transfer_tsig_key_name.clone();
        }
        Some(o)
    }

    fn catalog_records(&self, catalog: &Name, name: &Name, rtype: Rtype) -> &[ResourceRecord] {
        self.data(catalog, name)
            .map_or(&[], |d| d.get_records(rtype))
    }

    /// A member's `zone-type` property (lower case), "primary" when absent (RFC 9432 member
    /// properties as Technitium writes them).
    pub(super) fn member_zone_type(&self, catalog: &Name, domain: &Name) -> String {
        self.catalog_txt(catalog, &label("zone-type", &label("ext", domain)))
            .map(|t| t.to_ascii_lowercase())
            .unwrap_or_else(|| "primary".into())
    }

    fn catalog_txt(&self, catalog: &Name, name: &Name) -> Option<String> {
        match &self
            .catalog_records(catalog, name, Rtype::TXT)
            .first()?
            .rdata
        {
            Rdata::Txt(t) => Some(t.text()),
            _ => None,
        }
    }

    fn catalog_ptr(&self, catalog: &Name, name: &Name) -> Option<Name> {
        match &self
            .catalog_records(catalog, name, Rtype::PTR)
            .first()?
            .rdata
        {
            Rdata::Ptr(p) => Some(p.clone()),
            _ => None,
        }
    }

    fn catalog_apl(&self, catalog: &Name, name: &Name) -> Vec<AccessControl> {
        match self
            .catalog_records(catalog, name, Rtype::APL)
            .first()
            .map(|r| &r.rdata)
        {
            Some(Rdata::Apl(a)) => apl_to_acl(a),
            _ => Vec::new(),
        }
    }

    fn catalog_key_names(&self, catalog: &Name, name: &Name) -> BTreeSet<String> {
        self.catalog_records(catalog, name, Rtype::PTR)
            .iter()
            .filter_map(|r| match &r.rdata {
                Rdata::Ptr(p) => Some(p.to_string().trim_end_matches('.').to_ascii_lowercase()),
                _ => None,
            })
            .collect()
    }

    /// Addresses at `primaries.ext.<base>` (no key) and at
    /// its labelled children (key name from their TXT record).
    fn catalog_primaries(&self, catalog: &Name, base: &Name) -> Vec<Primary> {
        let primaries = label("primaries", &label("ext", base));
        let addrs = |d: &ZoneData| -> Vec<IpAddr> {
            d.get_records(Rtype::A)
                .iter()
                .chain(d.get_records(Rtype::AAAA))
                .filter_map(|r| match &r.rdata {
                    Rdata::A(a) => Some(IpAddr::V4(*a)),
                    Rdata::Aaaa(a) => Some(IpAddr::V6(*a)),
                    _ => None,
                })
                .collect()
        };
        let mut out: Vec<Primary> = Vec::new();
        if let Some(d) = self.data(catalog, &primaries) {
            out.extend(addrs(d).into_iter().map(|ip| (ip, None)));
        }
        for name in self.zone_owner_names(catalog) {
            if name.parent().as_ref() != Some(&primaries) {
                continue;
            }
            let Some(d) = self.data(catalog, &name) else {
                continue;
            };
            let key = match d.get_records(Rtype::TXT).first().map(|r| &r.rdata) {
                Some(Rdata::Txt(t)) => Some(t.text()),
                _ => None,
            };
            out.extend(addrs(d).into_iter().map(|ip| (ip, key.clone())));
        }
        out
    }

    /// Primaries for a member of type "primary" (the member's `primaries` property,
    /// else the catalog's; addresses sharing the first one's key, over TCP).
    fn member_primaries(
        &self,
        catalog: &Name,
        domain: &Name,
    ) -> Option<(Vec<String>, Option<String>)> {
        let mut primaries = self.catalog_primaries(catalog, domain);
        if primaries.is_empty() {
            primaries = self.catalog_primaries(catalog, catalog);
        }
        let key = primaries.first()?.1.clone();
        let addrs = primaries
            .iter()
            .filter(|(_, k)| *k == key)
            .map(|(ip, _)| match ip {
                IpAddr::V6(v6) => format!("[{v6}]"),
                IpAddr::V4(v4) => v4.to_string(),
            })
            .collect();
        Some((addrs, key))
    }

    fn primary_addresses_property(&self, catalog: &Name, domain: &Name) -> Vec<String> {
        let name = label("primary-addresses", &label("ext", domain));
        match self
            .catalog_records(catalog, &name, Rtype::TXT)
            .first()
            .map(|r| &r.rdata)
        {
            Some(Rdata::Txt(t)) => t
                .strings
                .iter()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
            _ => Vec::new(),
        }
    }

    /// Provisioning after a secondary catalog's transfer was applied: `previous` is the
    /// member index before the transfer. Member zones are created (with a placeholder SOA, to be
    /// refreshed), deleted or updated from the catalog's properties.
    pub fn provision_secondary_catalog(
        &mut self,
        catalog: &Name,
        previous: &BTreeMap<Name, Name>,
    ) -> Result<CatalogChanges, ZoneError> {
        match self.apex(catalog).map(|a| a.kind) {
            Some(ZoneKind::SecondaryCatalog) => {}
            _ => {
                return Err(ZoneError::invalid(format!(
                    "{catalog} is not a secondary catalog"
                )));
            }
        }
        if self
            .catalog_txt(catalog, &label("version", catalog))
            .as_deref()
            != Some("2")
        {
            return Err(ZoneError::invalid("catalog version not supported"));
        }
        let index = self.catalog_member_index(catalog);
        let mut changes = CatalogChanges::default();

        // Global properties become the secondary catalog's own options.
        let ext = label("ext", catalog);
        {
            let query = self.catalog_apl(catalog, &label("allow-query", &ext));
            let transfer = self.catalog_apl(catalog, &label("allow-transfer", &ext));
            let keys = self.catalog_key_names(catalog, &label("transfer-tsig-key-names", &ext));
            let o = &mut self
                .apex_zone_mut(catalog)
                .ok_or_else(|| ZoneError::NoSuchZone(catalog.clone()))?
                .options;
            (o.query_access, o.query_access_acl) = if query.is_empty() {
                (QueryAccess::Allow, Vec::new())
            } else {
                query_access_from_acl(&query)
            };
            if transfer.is_empty() {
                (o.zone_transfer, o.zone_transfer_acl) = (TransferAccess::Deny, Vec::new());
                o.zone_transfer_tsig_key_names = BTreeSet::new();
            } else {
                (o.zone_transfer, o.zone_transfer_acl) = transfer_from_acl(&transfer);
                o.zone_transfer_tsig_key_names = keys;
            }
        }

        let ours = |z: &AuthZones, name: &Name| {
            z.apex(name)
                .is_some_and(|a| a.options.catalog.as_ref() == Some(catalog))
        };
        // Removed members, and members whose label changed (re-provisioned).
        let mut to_add: BTreeMap<Name, Name> = BTreeMap::new();
        for (member, domain) in previous {
            match index.get(member) {
                None => {
                    if ours(self, member) && self.remove_zone(member) {
                        changes.removed.push(member.clone());
                    }
                }
                Some(new_domain) if new_domain != domain => {
                    if ours(self, member) && self.remove_zone(member) {
                        changes.removed.push(member.clone());
                    }
                    to_add.insert(member.clone(), new_domain.clone());
                }
                Some(_) => {}
            }
        }
        for (member, domain) in &index {
            if self.apex(member).is_none() {
                to_add.insert(member.clone(), domain.clone());
            }
        }
        let cat_options = self
            .apex(catalog)
            .map(|a| a.options.clone())
            .unwrap_or_default_options();
        for (member, domain) in &to_add {
            if self.apex(member).is_some() {
                continue;
            }
            let ext = label("ext", domain);
            let zone_type = self
                .catalog_txt(catalog, &label("zone-type", &ext))
                .map(|t| t.to_ascii_lowercase())
                .unwrap_or_else(|| "primary".into());
            let (kind, mut o) = match zone_type.as_str() {
                "secondary" => (
                    ZoneKind::Secondary,
                    ZoneOptions::defaults_for(ZoneKind::Secondary),
                ),
                "stub" => (ZoneKind::Stub, ZoneOptions::defaults_for(ZoneKind::Stub)),
                "forwarder" => (
                    ZoneKind::SecondaryForwarder,
                    ZoneOptions::defaults_for(ZoneKind::SecondaryForwarder),
                ),
                _ => (
                    ZoneKind::Secondary,
                    ZoneOptions::defaults_for(ZoneKind::Secondary),
                ),
            };
            o.catalog = Some(catalog.clone());
            match zone_type.as_str() {
                "secondary" => {
                    o.primary_name_servers = self.primary_addresses_property(catalog, domain);
                    o.primary_zone_transfer_protocol = self
                        .catalog_txt(catalog, &label("primary-transfer-protocol", &ext))
                        .map_or_else(|| "tcp".into(), |p| p.to_ascii_lowercase());
                    o.primary_zone_transfer_tsig_key_name = self
                        .catalog_ptr(catalog, &label("primary-transfer-tsig-key-name", &ext))
                        .map(|k| k.to_string().trim_end_matches('.').to_ascii_lowercase());
                    o.validate_zone = self
                        .catalog_txt(catalog, &label("zonemd-validation", &ext))
                        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    o.override_catalog_primary_name_servers = true;
                }
                "stub" => {
                    o.primary_name_servers = self.primary_addresses_property(catalog, domain);
                }
                "forwarder" => {
                    o.primary_name_servers = cat_options.primary_name_servers.clone();
                    o.primary_zone_transfer_protocol =
                        cat_options.primary_zone_transfer_protocol.clone();
                    o.primary_zone_transfer_tsig_key_name =
                        cat_options.primary_zone_transfer_tsig_key_name.clone();
                }
                _ => match self.member_primaries(catalog, domain) {
                    Some((addrs, key)) => {
                        o.primary_name_servers = addrs;
                        o.primary_zone_transfer_protocol = "tcp".into();
                        o.primary_zone_transfer_tsig_key_name = key;
                        o.override_catalog_primary_name_servers = true;
                    }
                    None => {
                        o.primary_name_servers = cat_options.primary_name_servers.clone();
                        o.primary_zone_transfer_protocol =
                            cat_options.primary_zone_transfer_protocol.clone();
                        o.primary_zone_transfer_tsig_key_name =
                            cat_options.primary_zone_transfer_tsig_key_name.clone();
                    }
                },
            }
            let soa = rr(
                member.clone(),
                Rdata::Soa(Soa {
                    mname: Name::parse("invalid.")
                        .map_err(|e| ZoneError::invalid(e.to_string()))?,
                    rname: Name::parse("invalid.")
                        .map_err(|e| ZoneError::invalid(e.to_string()))?,
                    serial: 0,
                    refresh: 300,
                    retry: 60,
                    expire: 604_800,
                    minimum: 900,
                }),
            );
            match self.create_refreshed_zone(member, kind, soa, o) {
                Ok(()) => changes.added.push(member.clone()),
                Err(e) => return Err(e),
            }
        }

        // Member properties.
        for (member, domain) in &index {
            if !ours(self, member) {
                continue;
            }
            let ext = label("ext", domain);
            if let Some(new_catalog) = self.catalog_ptr(catalog, &label("coo", domain)) {
                if self
                    .apex(&new_catalog)
                    .is_some_and(|a| a.kind == ZoneKind::SecondaryCatalog)
                {
                    if let Some(a) = self.apex_zone_mut(member) {
                        a.options.catalog = Some(new_catalog);
                    }
                    changes.updated.push(member.clone());
                } else if self.remove_zone(member) {
                    changes.removed.push(member.clone());
                }
                continue;
            }
            let Some(before) = self.apex(member).map(|a| (a.kind, a.options.clone())) else {
                continue;
            };
            let (kind, mut o) = before.clone();
            let query = self.catalog_apl(catalog, &label("allow-query", &ext));
            if query.is_empty() {
                o.override_catalog_query_access = false;
                o.query_access = QueryAccess::Allow;
                o.query_access_acl = Vec::new();
            } else {
                (o.query_access, o.query_access_acl) = query_access_from_acl(&query);
                o.override_catalog_query_access = true;
            }
            match kind {
                ZoneKind::Stub => {
                    o.primary_name_servers = self.primary_addresses_property(catalog, domain);
                }
                ZoneKind::Secondary => {
                    let zone_type = self
                        .catalog_txt(catalog, &label("zone-type", &ext))
                        .map(|t| t.to_ascii_lowercase());
                    if zone_type.as_deref() == Some("secondary") {
                        o.primary_name_servers = self.primary_addresses_property(catalog, domain);
                        o.primary_zone_transfer_protocol = self
                            .catalog_txt(catalog, &label("primary-transfer-protocol", &ext))
                            .map_or_else(|| "tcp".into(), |p| p.to_ascii_lowercase());
                        o.primary_zone_transfer_tsig_key_name = self
                            .catalog_ptr(catalog, &label("primary-transfer-tsig-key-name", &ext))
                            .map(|k| k.to_string().trim_end_matches('.').to_ascii_lowercase());
                        o.validate_zone = self
                            .catalog_txt(catalog, &label("zonemd-validation", &ext))
                            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
                    } else if let Some((addrs, key)) = self.member_primaries(catalog, domain) {
                        o.primary_name_servers = addrs;
                        o.primary_zone_transfer_protocol = "tcp".into();
                        o.primary_zone_transfer_tsig_key_name = key;
                        o.override_catalog_primary_name_servers = true;
                    } else {
                        o.override_catalog_primary_name_servers = false;
                        o.primary_name_servers = Vec::new();
                        o.primary_zone_transfer_protocol = "tcp".into();
                        o.primary_zone_transfer_tsig_key_name = None;
                    }
                    let transfer = self.catalog_apl(catalog, &label("allow-transfer", &ext));
                    if transfer.is_empty() {
                        o.override_catalog_zone_transfer = false;
                        o.zone_transfer = TransferAccess::Deny;
                        o.zone_transfer_acl = Vec::new();
                        o.zone_transfer_tsig_key_names = BTreeSet::new();
                    } else {
                        (o.zone_transfer, o.zone_transfer_acl) = transfer_from_acl(&transfer);
                        o.zone_transfer_tsig_key_names = self
                            .catalog_key_names(catalog, &label("transfer-tsig-key-names", &ext));
                        o.override_catalog_zone_transfer = true;
                    }
                }
                _ => {}
            }
            if o != before.1 {
                if let Some(a) = self.apex_zone_mut(member) {
                    a.options = o;
                    a.last_modified = now_secs();
                }
                if !changes.added.contains(member) {
                    changes.updated.push(member.clone());
                }
            }
        }
        Ok(changes)
    }

    /// Deletion of a catalog or secondary catalog, before the zone itself is
    /// removed: members of a catalog leave it; members of a secondary catalog are deleted.
    /// Returns `(released, deleted)` member zones.
    pub fn release_catalog_members(&mut self, catalog: &Name) -> (Vec<Name>, Vec<Name>) {
        let secondary = self
            .apex(catalog)
            .is_some_and(|a| a.kind == ZoneKind::SecondaryCatalog);
        let members: Vec<Name> = self
            .tree
            .iter()
            .filter(|(_, n)| {
                n.apex
                    .as_ref()
                    .is_some_and(|a| a.options.catalog.as_ref() == Some(catalog))
            })
            .map(|(k, _)| k)
            .collect();
        if secondary {
            let deleted = members
                .into_iter()
                .filter(|m| self.remove_zone(m))
                .collect();
            return (Vec::new(), deleted);
        }
        for m in &members {
            if let Some(a) = self.apex_zone_mut(m) {
                a.options.catalog = None;
            }
        }
        (members, Vec::new())
    }
}

trait DefaultOptions {
    fn unwrap_or_default_options(self) -> ZoneOptions;
}

impl DefaultOptions for Option<ZoneOptions> {
    fn unwrap_or_default_options(self) -> ZoneOptions {
        self.unwrap_or_else(|| ZoneOptions::defaults_for(ZoneKind::SecondaryCatalog))
    }
}

#[cfg(test)]
mod tests;
