//! The cluster zone (`<domain>`: NS, A and AAAA records naming the nodes) and the cluster
//! catalog zone (`cluster-catalog.<domain>`) on the primary.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Cluster/ClusterManager.cs` (GPL-3.0),
//! translated to Rust and modified.
//!
//! Every primary and forwarder zone joins the cluster catalog, keeping its own query access,
//! zone transfer and NOTIFY settings (the catalog's are not inherited); the server lets the
//! cluster's secondaries transfer the members with the cluster TSIG key and notifies them
//! besides the zone's own secondaries.

use std::collections::BTreeSet;

use netronym_proto::rdata::Soa;
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};
use netronym_zone::auth::{AuthZones, PrimaryZoneDefaults};
use netronym_zone::options::ZoneKind;
use netronym_zone::record::RecordInfo;

use crate::state::{Node, NodeKind};

/// Comment on the records the cluster manages.
pub const MANAGED: &str = "Cluster managed record. Do not update or delete.";
/// TTL of the node records.
const NODE_TTL: u32 = 3600;

fn name(s: &str) -> Result<Name, String> {
    let n = Name::parse(&format!("{}.", s.trim_end_matches('.')))
        .map_err(|e| format!("invalid domain name {s:?}: {e}"))?
        .to_lowercase();
    if n.is_root() || !n.is_valid_domain_name() {
        return Err(format!("invalid domain name {s:?}"));
    }
    Ok(n)
}

/// The cluster domain, checked (`cluster.example`).
pub fn domain_name(domain: &str) -> Result<Name, String> {
    name(domain)
}

/// `cluster-catalog.<domain>`.
pub fn catalog_zone(domain: &Name) -> Result<Name, String> {
    Name::parse_relative("cluster-catalog", domain).map_err(|e| e.to_string())
}

/// The zones that join the cluster catalog: enabled-or-not primary and forwarder zones in no
/// catalog.
fn joinable(zones: &AuthZones, zone: &Name) -> bool {
    zones.apex(zone).is_some_and(|a| {
        matches!(a.kind, ZoneKind::Primary | ZoneKind::Forwarder) && a.options.catalog.is_none()
    })
}

/// Makes `zone` a member of `catalog` that keeps its own query access, zone transfer and
/// NOTIFY settings. Returns false when it cannot join (another kind, or in a catalog already).
pub fn join_zone(zones: &mut AuthZones, zone: &Name, catalog: &Name) -> Result<bool, String> {
    if !joinable(zones, zone) {
        return Ok(false);
    }
    let Some(apex) = zones.apex(zone) else {
        return Ok(false);
    };
    let mut o = apex.options.clone();
    o.catalog = Some(catalog.clone());
    o.override_catalog_query_access = true;
    o.override_catalog_zone_transfer = true;
    o.override_catalog_notify = true;
    zones.set_zone_options(zone, o).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Creates the cluster zone (unless it exists as a primary zone) and the catalog zone (unless
/// it exists as a catalog zone), joins every primary and forwarder zone except those `keep_out`
/// names, and writes the node records. Nothing changes when it fails. Returns the zones that
/// changed.
pub fn init_zones(
    zones: &mut AuthZones,
    domain: &Name,
    nodes: &[Node],
    defaults: &PrimaryZoneDefaults,
    keep_out: &dyn Fn(&Name) -> bool,
) -> Result<Vec<Name>, String> {
    let catalog = catalog_zone(domain)?;
    match zones.apex(domain).map(|a| a.kind) {
        None | Some(ZoneKind::Primary) => {}
        Some(k) => {
            return Err(format!(
                "the zone {domain} exists and is a {k} zone: delete it or use another cluster domain"
            ));
        }
    }
    match zones.apex(&catalog).map(|a| a.kind) {
        None | Some(ZoneKind::Catalog) => {}
        Some(k) => {
            return Err(format!(
                "the zone {catalog} exists and is a {k} zone: delete it or use another cluster domain"
            ));
        }
    }
    if keep_out(domain) {
        return Err(format!(
            "the zone {domain} is loaded from a zone file: use another cluster domain"
        ));
    }
    let mut created = Vec::new();
    if zones.apex(domain).is_none() {
        zones
            .create_primary(domain, defaults)
            .map_err(|e| e.to_string())?;
        created.push(domain.clone());
    }
    if zones.apex(&catalog).is_none() {
        if let Err(e) = zones.create_catalog(&catalog) {
            for z in &created {
                zones.remove_zone(z);
            }
            return Err(e.to_string());
        }
        created.push(catalog.clone());
    }
    let result = (|| {
        let mut changed: BTreeSet<Name> = created.iter().cloned().collect();
        let names: Vec<Name> = zones.zone_names().cloned().collect();
        for z in names {
            if !keep_out(&z) && join_zone(zones, &z, &catalog)? {
                changed.insert(z);
            }
        }
        if sync_node_records(zones, domain, nodes)? {
            changed.insert(domain.clone());
        }
        changed.extend(zones.sync_all_catalogs());
        Ok::<_, String>(changed.into_iter().collect())
    })();
    if result.is_err() {
        for z in &created {
            zones.remove_zone(z);
        }
    }
    result
}

fn node_name(node: &Node, domain: &Name) -> Result<Name, String> {
    let n = name(&node.name)?;
    if !n.is_subdomain_of(domain) || n == *domain {
        return Err(format!("node name {} is not under {domain}", node.name));
    }
    Ok(n)
}

fn managed(r: &ResourceRecord) -> (ResourceRecord, RecordInfo) {
    (r.clone(), RecordInfo::with_comments(MANAGED))
}

/// Replaces the RRset at `owner` with `set` (deleting it when empty) unless it already holds
/// the same records with the same TTL. Returns whether it changed.
fn put_rrset(
    zones: &mut AuthZones,
    zone: &Name,
    owner: &Name,
    rtype: Rtype,
    set: Vec<(ResourceRecord, RecordInfo)>,
) -> Result<bool, String> {
    let key = |r: &ResourceRecord| (r.ttl, r.rdata.to_canonical_wire().unwrap_or_default());
    let current: BTreeSet<_> = zones
        .get_rrset(zone, owner, rtype)
        .map(|s| s.records().iter().map(key).collect())
        .unwrap_or_default();
    let wanted: BTreeSet<_> = set.iter().map(|(r, _)| key(r)).collect();
    if current == wanted {
        return Ok(false);
    }
    let err = |e: netronym_zone::auth::ZoneError| e.to_string();
    if set.is_empty() {
        zones.delete_records(zone, owner, rtype).map_err(err)?;
    } else {
        zones.set_records(zone, set).map_err(err)?;
    }
    Ok(true)
}

/// Rewrites the cluster zone's node records: the SOA MNAME names the primary, one apex NS per
/// node, and A/AAAA records at each node name (managed records of nodes that left are
/// deleted). Returns whether anything changed.
pub fn sync_node_records(
    zones: &mut AuthZones,
    domain: &Name,
    nodes: &[Node],
) -> Result<bool, String> {
    let names: Vec<(Name, &Node)> = nodes
        .iter()
        .map(|n| Ok((node_name(n, domain)?, n)))
        .collect::<Result<_, String>>()?;
    let mut changed = false;
    if let Some((primary, _)) = names.iter().find(|(_, n)| n.kind == NodeKind::Primary)
        && let Some(soa_rr) = zones
            .get_rrset(domain, domain, Rtype::SOA)
            .and_then(|s| s.records().first().cloned())
        && let Rdata::Soa(soa) = &soa_rr.rdata
        && soa.mname != *primary
    {
        let new = Soa {
            mname: primary.clone(),
            ..soa.clone()
        };
        let r = ResourceRecord::new(domain.clone(), soa_rr.ttl, Rdata::Soa(new));
        zones
            .set_records(domain, vec![(r, RecordInfo::new())])
            .map_err(|e| e.to_string())?;
        changed = true;
    }
    let ns: Vec<_> = names
        .iter()
        .map(|(n, _)| {
            managed(&ResourceRecord::new(
                domain.clone(),
                NODE_TTL,
                Rdata::Ns(n.clone()),
            ))
        })
        .collect();
    if !ns.is_empty() {
        changed |= put_rrset(zones, domain, domain, Rtype::NS, ns)?;
    }
    let wanted: BTreeSet<Name> = names.iter().map(|(n, _)| n.clone()).collect();
    for (n, node) in &names {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for a in &node.addresses {
            match a {
                std::net::IpAddr::V4(a) => {
                    v4.push(managed(&ResourceRecord::new(
                        n.clone(),
                        NODE_TTL,
                        Rdata::A(*a),
                    )));
                }
                std::net::IpAddr::V6(a) => {
                    v6.push(managed(&ResourceRecord::new(
                        n.clone(),
                        NODE_TTL,
                        Rdata::Aaaa(*a),
                    )));
                }
            }
        }
        changed |= put_rrset(zones, domain, n, Rtype::A, v4)?;
        changed |= put_rrset(zones, domain, n, Rtype::AAAA, v6)?;
    }
    // Managed address records of nodes that are gone.
    let stale: BTreeSet<(Name, Rtype)> = zones
        .zone_records(domain)
        .into_iter()
        .filter(|(r, i)| {
            matches!(r.rtype, Rtype::A | Rtype::AAAA)
                && i.comments == MANAGED
                && !wanted.contains(&r.name.to_lowercase())
        })
        .map(|(r, _)| (r.name, r.rtype))
        .collect();
    for (n, rtype) in stale {
        changed |= put_rrset(zones, domain, &n, rtype, Vec::new())?;
    }
    Ok(changed)
}

/// Deletes the cluster catalog zone; its members leave it (the cluster zone stays). Returns the
/// zones that changed.
pub fn remove_catalog(zones: &mut AuthZones, domain: &Name) -> Result<Vec<Name>, String> {
    let catalog = catalog_zone(domain)?;
    if zones.apex(&catalog).map(|a| a.kind) != Some(ZoneKind::Catalog) {
        return Ok(Vec::new());
    }
    let (released, deleted) = zones.release_catalog_members(&catalog);
    zones.remove_zone(&catalog);
    for m in &released {
        if let Some(a) = zones.apex(m) {
            let mut o = a.options.clone();
            o.override_catalog_query_access = false;
            o.override_catalog_zone_transfer = false;
            o.override_catalog_notify = false;
            zones.set_zone_options(m, o).map_err(|e| e.to_string())?;
        }
    }
    let mut changed: BTreeSet<Name> = released.into_iter().collect();
    changed.extend(deleted);
    changed.insert(catalog);
    changed.extend(zones.sync_all_catalogs());
    Ok(changed.into_iter().collect())
}

/// What promoting this node's copies of the cluster's zones did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Promoted {
    /// Zones changed (to be saved and announced).
    pub changed: Vec<Name>,
    /// Zones that were DNSSEC-signed on the old primary and are now unsigned here.
    pub unsigned: Vec<Name>,
    /// Signed zones that go on being signed here with the shared keys.
    pub kept_signed: Vec<Name>,
}

fn is_dnssec_type(t: Rtype) -> bool {
    matches!(
        t,
        Rtype::DNSKEY
            | Rtype::RRSIG
            | Rtype::NSEC
            | Rtype::NSEC3
            | Rtype::NSEC3PARAM
            | Rtype::CDS
            | Rtype::CDNSKEY
    )
}

/// The cluster's zones copied here that were signed on the primary and whose private keys
/// this node does not hold (in `keys`, as shared by the primary): promotion leaves them
/// unsigned.
pub fn signed_members(
    zones: &AuthZones,
    catalog: &Name,
    keys: &crate::keys::SharedKeys,
) -> Vec<Name> {
    zones
        .zone_names()
        .filter(|z| {
            zones.apex(z).is_some_and(|a| {
                a.options.catalog.as_ref() == Some(catalog)
                    && a.kind == ZoneKind::Secondary
                    && !a.data.get_records(Rtype::DNSKEY).is_empty()
            }) && crate::keys::matching(zones, z, keys).is_none()
        })
        .cloned()
        .collect()
}

fn reload_as(
    zones: &mut AuthZones,
    zone: &Name,
    kind: ZoneKind,
    options: netronym_zone::options::ZoneOptions,
    keys: Option<Vec<netronym_zone::auth::signing::ZoneKey>>,
) -> Result<(), String> {
    let Some(apex) = zones.apex(zone) else {
        return Ok(());
    };
    let disabled = apex.data.disabled();
    let records: Vec<(ResourceRecord, RecordInfo)> = zones
        .zone_records(zone)
        .into_iter()
        .filter(|(r, _)| kind == ZoneKind::Catalog || keys.is_some() || !is_dnssec_type(r.rtype))
        .map(|(r, i)| {
            if r.rtype == Rtype::SOA {
                (r, RecordInfo::with_comments(i.comments))
            } else {
                (r, i)
            }
        })
        .collect();
    zones.remove_zone(zone);
    zones
        .load_zone(
            zone,
            kind,
            disabled,
            options,
            records,
            Vec::new(),
            crate::state::now_secs(),
        )
        .map_err(|e| e.to_string())?;
    if let (Some(keys), Some(a)) = (keys, zones.apex_zone_mut(zone)) {
        a.dnssec_keys = keys;
    }
    Ok(())
}

/// The zone work of promoting this node to primary: the secondary cluster catalog becomes the
/// cluster catalog, and its secondary (and secondary forwarder) members become primary (and
/// forwarder) zones keeping their records, query access and zone transfer settings. Signed
/// zones whose private keys are in `keys` stay signed with them; the others lose their DNSSEC
/// records. Then the node records are rewritten for `nodes`.
pub fn promote_zones(
    zones: &mut AuthZones,
    domain: &Name,
    nodes: &[Node],
    keys: &crate::keys::SharedKeys,
) -> Result<Promoted, String> {
    let catalog = catalog_zone(domain)?;
    match zones.apex(&catalog).map(|a| a.kind) {
        Some(ZoneKind::SecondaryCatalog) | Some(ZoneKind::Catalog) => {}
        _ => return Err(format!("the cluster catalog zone {catalog} is missing")),
    }
    let mut out = Promoted {
        unsigned: signed_members(zones, &catalog, keys),
        ..Promoted::default()
    };
    let members: Vec<(Name, ZoneKind)> = zones
        .zone_names()
        .filter_map(|z| {
            let a = zones.apex(z)?;
            (a.options.catalog.as_ref() == Some(&catalog)).then(|| (z.clone(), a.kind))
        })
        .collect();
    for (zone, kind) in members {
        let new_kind = match kind {
            ZoneKind::Secondary => ZoneKind::Primary,
            ZoneKind::SecondaryForwarder => ZoneKind::Forwarder,
            _ => continue,
        };
        let Some(old) = zones.apex(&zone).map(|a| a.options.clone()) else {
            continue;
        };
        let mut o = netronym_zone::options::ZoneOptions::defaults_for(new_kind);
        o.query_access = old.query_access;
        o.query_access_acl = old.query_access_acl;
        o.zone_transfer = old.zone_transfer;
        o.zone_transfer_acl = old.zone_transfer_acl;
        o.zone_transfer_tsig_key_names = old.zone_transfer_tsig_key_names;
        o.catalog = Some(catalog.clone());
        o.override_catalog_query_access = true;
        o.override_catalog_zone_transfer = true;
        o.override_catalog_notify = true;
        let zone_keys = (new_kind == ZoneKind::Primary)
            .then(|| crate::keys::matching(zones, &zone, keys))
            .flatten();
        if zone_keys.is_some() {
            out.kept_signed.push(zone.clone());
        }
        reload_as(zones, &zone, new_kind, o, zone_keys)?;
        out.changed.push(zone);
    }
    if zones.apex(&catalog).map(|a| a.kind) == Some(ZoneKind::SecondaryCatalog) {
        let mut o = netronym_zone::options::ZoneOptions::defaults_for(ZoneKind::Catalog);
        o.query_access = netronym_zone::options::QueryAccess::Allow;
        o.zone_transfer = netronym_zone::options::TransferAccess::Deny;
        reload_as(zones, &catalog, ZoneKind::Catalog, o, None)?;
        out.changed.push(catalog.clone());
    }
    if zones.apex(domain).map(|a| a.kind) == Some(ZoneKind::Primary)
        && sync_node_records(zones, domain, nodes)?
    {
        out.changed.push(domain.clone());
    }
    out.changed.extend(zones.sync_all_catalogs());
    out.changed.sort();
    out.changed.dedup();
    Ok(out)
}

#[cfg(test)]
mod tests;
