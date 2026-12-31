//! Zone and record management.
//!
//! Derived from Technitium DNS Server `ZoneManagers/AuthZoneManager.cs` (`CreatePrimaryZone`,
//! `GetOrAddSubDomainZone`, `SetRecords`, `AddRecord`, `UpdateRecord`, `DeleteRecord(s)`,
//! `DeleteAllRecords`, `ImportRecords`, `LoadAndInitZone`), `Zones/PrimaryZone.cs` and
//! `PrimarySubDomainZone.cs` (per-type validation), and `Zones/ApexZone.cs`
//! (`CommitAndIncrementSerial`, `SetSoaSerial`, `CleanupHistory`, record expiry). In zones signed
//! here, every change is committed together with its new RRSIGs and NSEC/NSEC3 updates (the
//! `signing` module).

use netronym_proto::rdata::Soa;
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::{
    ApexZone, AuthNode, AuthZones, Changes, DnssecStatus, RecordSet, SubDomainZone, ZoneData,
    ZoneError,
};
use crate::options::{ZoneKind, ZoneOptions};
use crate::record::{HistoryRecord, RecordInfo, next_serial, now_secs};

/// Values for a new primary zone's SOA and NS.
#[derive(Debug, Clone)]
pub struct PrimaryZoneDefaults {
    /// SOA MNAME and the single NS record.
    pub server_domain: Name,
    /// SOA RNAME; `None` uses `hostadmin.<zone>`.
    pub responsible_person: Option<Name>,
    pub soa_ttl: u32,
    pub ns_ttl: u32,
    pub serial_date_scheme: bool,
}

impl Default for PrimaryZoneDefaults {
    fn default() -> Self {
        PrimaryZoneDefaults {
            server_domain: Name::root(),
            responsible_person: None,
            soa_ttl: 900,
            ns_ttl: 14_400,
            serial_date_scheme: false,
        }
    }
}

/// The SOA forwarder and secondary forwarder zones keep without being authoritative.
pub fn placeholder_soa(
    zone: &Name,
    server_domain: &Name,
    serial: u32,
) -> Result<ResourceRecord, ZoneError> {
    let soa = Soa {
        mname: server_domain.clone(),
        rname: Name::parse("invalid.").map_err(|e| ZoneError::invalid(e.to_string()))?,
        serial,
        refresh: 900,
        retry: 300,
        expire: 604_800,
        minimum: 900,
    };
    Ok(ResourceRecord::new(zone.clone(), 0, Rdata::Soa(soa)))
}

/// A new primary zone's apex SOA and NS records.
pub(super) fn primary_soa_ns(
    zone: &Name,
    defaults: &PrimaryZoneDefaults,
) -> Result<[(ResourceRecord, RecordInfo); 2], ZoneError> {
    let rname = match &defaults.responsible_person {
        Some(r) => r.clone(),
        None => Name::parse_relative("hostadmin", zone)
            .map_err(|e| ZoneError::invalid(e.to_string()))?,
    };
    let soa = Soa {
        mname: defaults.server_domain.clone(),
        rname,
        serial: next_serial(0, 0, defaults.serial_date_scheme, now_secs()),
        refresh: 900,
        retry: 300,
        expire: 604_800,
        minimum: defaults.soa_ttl,
    };
    let soa_info = RecordInfo {
        soa_serial_date_scheme: defaults.serial_date_scheme,
        ..RecordInfo::new()
    };
    Ok([
        (
            ResourceRecord::new(zone.clone(), defaults.soa_ttl, Rdata::Soa(soa)),
            soa_info,
        ),
        (
            ResourceRecord::new(
                zone.clone(),
                defaults.ns_ttl,
                Rdata::Ns(defaults.server_domain.clone()),
            ),
            RecordInfo::new(),
        ),
    ])
}

pub(super) fn is_dnssec_type(t: Rtype) -> bool {
    matches!(
        t,
        Rtype::DNSKEY | Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3PARAM | Rtype::NSEC3
    )
}

impl AuthZones {
    /// Records the server maintains, which cannot be edited: DNSSEC records anywhere,
    /// CDS/CDNSKEY at the apex of a zone signed here (RFC 7344, published for its keys), and the
    /// apex ZONEMD of a zone that publishes one.
    pub(super) fn signer_managed(&self, zone: &Name, domain: &Name, t: Rtype) -> bool {
        is_dnssec_type(t)
            || (domain == zone && matches!(t, Rtype::CDS | Rtype::CDNSKEY) && self.signs(zone))
            || (domain == zone && t == Rtype::ZONEMD && self.publishes_zonemd(zone))
    }

    pub(super) fn publishes_zonemd(&self, zone: &Name) -> bool {
        self.apex(zone)
            .is_some_and(|a| a.kind == ZoneKind::Primary && a.options.publish_zonemd)
    }
}

/// A record added and removed again within one change is no change.
fn net_changes(deleted: &mut Changes, added: &mut Changes) {
    let mut i = 0;
    while i < deleted.len() {
        if let Some(j) = added.iter().position(|(r, _)| *r == deleted[i].0) {
            added.remove(j);
            deleted.remove(i);
        } else {
            i += 1;
        }
    }
}

pub(super) fn soa_of(r: &ResourceRecord) -> Option<&Soa> {
    match &r.rdata {
        Rdata::Soa(s) => Some(s),
        _ => None,
    }
}

impl AuthZones {
    fn apex_mut(&mut self, zone: &Name) -> Result<&mut ApexZone, ZoneError> {
        self.tree
            .get_mut(zone)
            .and_then(|n| n.apex.as_mut())
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))
    }

    fn apex_ref(&self, zone: &Name) -> Result<&ApexZone, ZoneError> {
        self.apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))
    }

    pub(super) fn check_belongs(zone: &Name, domain: &Name) -> Result<(), ZoneError> {
        if domain.is_subdomain_of(zone) {
            Ok(())
        } else {
            Err(ZoneError::OutOfZone(domain.clone(), zone.clone()))
        }
    }

    /// The records at `domain` in `zone`, if any.
    pub(super) fn data(&self, zone: &Name, domain: &Name) -> Option<&ZoneData> {
        let node = self.tree.get(domain)?;
        if domain == zone {
            return node.apex.as_ref().map(|a| &a.data);
        }
        node.parent_side
            .as_ref()
            .filter(|s| s.zone == *zone)
            .map(|s| &s.data)
    }

    pub(super) fn data_mut(&mut self, zone: &Name, domain: &Name) -> Option<&mut ZoneData> {
        let node = self.tree.get_mut(domain)?;
        if domain == zone {
            return node.apex.as_mut().map(|a| &mut a.data);
        }
        node.parent_side
            .as_mut()
            .filter(|s| s.zone == *zone)
            .map(|s| &mut s.data)
    }

    /// The names of a zone stop at child zones, except for the
    /// parent side of a child zone's apex (where its delegation lives).
    pub(super) fn data_or_add(
        &mut self,
        zone: &Name,
        domain: &Name,
    ) -> Result<&mut ZoneData, ZoneError> {
        Self::check_belongs(zone, domain)?;
        self.apex_ref(zone)?;
        if domain != zone {
            let found = self.find_zone(domain).authority.map(|a| a.name().clone());
            if let Some(apex) = found
                && apex != *zone
                && apex != *domain
            {
                return Err(ZoneError::OutOfZone(domain.clone(), zone.clone()));
            }
            let node = self.tree.get_or_insert_with(domain, AuthNode::default);
            match &node.parent_side {
                Some(s) if s.zone != *zone => {
                    return Err(ZoneError::OutOfZone(domain.clone(), zone.clone()));
                }
                Some(_) => {}
                None => {
                    node.parent_side = Some(SubDomainZone {
                        data: ZoneData::new(domain.clone()),
                        zone: zone.clone(),
                    });
                }
            }
        }
        self.data_mut(zone, domain)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))
    }

    /// The hosted zone below `zone` that `domain` lies inside (at or below its apex, except the
    /// apex itself, where `zone`'s delegation lives). `zone` cannot own such names.
    pub(super) fn nested_zone(&self, zone: &Name, domain: &Name) -> Option<Name> {
        let a = self.find_zone(domain).authority?.name().clone();
        (a != *zone && a != *domain && a.is_subdomain_of(zone)).then_some(a)
    }

    /// The delegation NS records of `zone` naming `target`, as (owner, index) pairs: delegations
    /// on the way from `target` up to (not including) the apex.
    fn delegations_naming(&self, zone: &Name, target: &Name) -> Vec<(Name, usize)> {
        let mut out = Vec::new();
        let mut name = Some(target.clone());
        while let Some(n) = name.filter(|n| n != zone && n.is_subdomain_of(zone)) {
            if let Some(set) = self.data(zone, &n).and_then(|d| d.rrset(Rtype::NS)) {
                out.extend(
                    set.records()
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| matches!(&r.rdata, Rdata::Ns(t) if t == target))
                        .map(|(i, _)| (n.clone(), i)),
                );
            }
            name = n.parent();
        }
        out
    }

    /// Address records of `zone` that lie inside a nested hosted zone become glue of the
    /// delegation NS records naming them. Anything else there is refused.
    pub(super) fn attach_nested_glue(
        &mut self,
        zone: &Name,
        records: &[ResourceRecord],
    ) -> Result<(), ZoneError> {
        for r in records {
            let targets = if matches!(r.rtype, Rtype::A | Rtype::AAAA) {
                self.delegations_naming(zone, &r.name)
            } else {
                Vec::new()
            };
            if targets.is_empty() {
                return Err(ZoneError::invalid(format!(
                    "{} lies inside the hosted zone {} and is not glue of a delegation in {zone}",
                    r.name,
                    self.nested_zone(zone, &r.name)
                        .map_or_else(String::new, |n| n.to_string()),
                )));
            }
            for (owner, i) in targets {
                if let Some(set) = self
                    .data_mut(zone, &owner)
                    .and_then(|d| d.rrset_mut(Rtype::NS))
                {
                    let glue = &mut set.info_mut()[i].glue;
                    if !glue.contains(r) {
                        glue.push(r.clone());
                    }
                }
            }
        }
        Ok(())
    }

    /// Names below a new apex `apex` that enclosing zones own: (owner zone, name) pairs.
    fn nested_owned(&self, apex: &Name) -> Vec<(Name, Name)> {
        self.tree
            .iter_subtree(apex)
            .filter(|(n, _)| n != apex)
            .filter_map(|(n, node)| {
                let s = node.parent_side.as_ref()?;
                (s.zone != *apex && apex.is_subdomain_of(&s.zone)).then(|| (s.zone.clone(), n))
            })
            .collect()
    }

    /// Before hosting `apex`: the names enclosing zones own below it must all be glue.
    pub(super) fn check_nested_glue(&self, apex: &Name) -> Result<(), ZoneError> {
        for (owner, name) in self.nested_owned(apex) {
            let data = self
                .data(&owner, &name)
                .ok_or_else(|| ZoneError::NoSuchZone(owner.clone()))?;
            for (rtype, _) in data.rrsets() {
                if !matches!(rtype, Rtype::A | Rtype::AAAA)
                    || self.delegations_naming(&owner, &name).is_empty()
                {
                    return Err(ZoneError::invalid(format!(
                        "zone {owner} holds {rtype} records at {name}, inside the new zone {apex}"
                    )));
                }
            }
        }
        Ok(())
    }

    /// Hosting `apex`: the enclosing zones' address records below it turn into glue of their
    /// delegations (checked by `check_nested_glue`), and the names pass to `apex`.
    pub(super) fn absorb_nested_glue(&mut self, apex: &Name) {
        for (owner, name) in self.nested_owned(apex) {
            let Some(node) = self.tree.get_mut(&name) else {
                continue;
            };
            let Some(sub) = node.parent_side.take() else {
                continue;
            };
            if node.apex.is_none() {
                self.tree.remove(&name);
            }
            let records: Vec<ResourceRecord> = sub
                .data
                .rrsets()
                .flat_map(|(_, s)| s.records().to_vec())
                .collect();
            let _ = self.attach_nested_glue(&owner, &records);
        }
    }

    /// After a change at a sub domain: drop it when empty, else refresh its disabled state.
    pub(super) fn tidy(&mut self, zone: &Name, domain: &Name) {
        if domain == zone {
            return;
        }
        let Some(node) = self.tree.get_mut(domain) else {
            return;
        };
        let Some(sub) = node.parent_side.as_mut().filter(|s| s.zone == *zone) else {
            return;
        };
        if sub.data.is_empty() {
            node.parent_side = None;
            if node.apex.is_none() {
                self.tree.remove(domain);
            }
        } else {
            sub.data.auto_update_state();
        }
    }

    /// Owner names holding records of `zone` (apex first, then sub domains in canonical order).
    pub fn zone_owner_names(&self, zone: &Name) -> Vec<Name> {
        if self.apex(zone).is_none() {
            return Vec::new();
        }
        let mut out = vec![zone.clone()];
        out.extend(
            self.tree
                .iter_subtree(zone)
                .filter(|(_, n)| n.parent_side.as_ref().is_some_and(|s| s.zone == *zone))
                .map(|(k, _)| k),
        );
        out
    }

    /// Every record of `zone` with its metadata.
    pub fn zone_records(&self, zone: &Name) -> Changes {
        let mut out = Vec::new();
        for name in self.zone_owner_names(zone) {
            if let Some(d) = self.data(zone, &name) {
                for (_, set) in d.rrsets() {
                    out.extend(set.iter().map(|(r, i)| (r.clone(), i.clone())));
                }
            }
        }
        out
    }

    /// The RRset of `rtype` at `domain` in `zone`.
    pub fn get_rrset(&self, zone: &Name, domain: &Name, rtype: Rtype) -> Option<&RecordSet> {
        self.data(zone, domain)?.rrset(rtype)
    }

    pub fn apex_zone_mut(&mut self, zone: &Name) -> Option<&mut ApexZone> {
        self.apex_mut(zone).ok()
    }

    pub fn create_primary(
        &mut self,
        zone: &Name,
        defaults: &PrimaryZoneDefaults,
    ) -> Result<(), ZoneError> {
        if !zone.is_valid_domain_name() {
            return Err(ZoneError::InvalidName(zone.clone()));
        }
        if self.apex(zone).is_some() {
            return Err(ZoneError::Exists(zone.clone()));
        }
        let mut data = ZoneData::new(zone.clone());
        for (r, info) in primary_soa_ns(zone, defaults)? {
            data.import_record(r, info)?;
        }
        self.check_nested_glue(zone)?;
        self.absorb_nested_glue(zone);
        self.tree.get_or_insert_with(zone, AuthNode::default).apex =
            Some(ApexZone::new(data, ZoneKind::Primary));
        Ok(())
    }

    /// A conditional forwarder zone with a placeholder SOA
    /// (`<server domain> invalid. 1 900 300 604800 900`, TTL 0) and optionally an apex FWD record.
    pub fn create_forwarder(
        &mut self,
        zone: &Name,
        server_domain: &Name,
        fwd: Option<(Rdata, RecordInfo)>,
    ) -> Result<(), ZoneError> {
        if !zone.is_valid_domain_name() {
            return Err(ZoneError::InvalidName(zone.clone()));
        }
        if self.apex(zone).is_some() {
            return Err(ZoneError::Exists(zone.clone()));
        }
        let mut data = ZoneData::new(zone.clone());
        data.import_record(placeholder_soa(zone, server_domain, 1)?, RecordInfo::new())?;
        if let Some((rdata, info)) = fwd {
            if !matches!(rdata, Rdata::Fwd(_)) {
                return Err(ZoneError::invalid("not a FWD record"));
            }
            data.import_record(ResourceRecord::new(zone.clone(), 0, rdata), info)?;
        }
        self.check_nested_glue(zone)?;
        self.absorb_nested_glue(zone);
        self.tree.get_or_insert_with(zone, AuthNode::default).apex =
            Some(ApexZone::new(data, ZoneKind::Forwarder));
        Ok(())
    }

    /// Loads a stored zone as-is: no serial
    /// change, no history entry.
    #[allow(clippy::too_many_arguments)]
    pub fn load_zone(
        &mut self,
        zone: &Name,
        kind: ZoneKind,
        disabled: bool,
        options: ZoneOptions,
        records: Changes,
        history: Vec<HistoryRecord>,
        last_modified: u64,
    ) -> Result<(), ZoneError> {
        if self.apex(zone).is_some() {
            return Err(ZoneError::Exists(zone.clone()));
        }
        if !zone.is_valid_domain_name() {
            return Err(ZoneError::InvalidName(zone.clone()));
        }
        // Validate everything before touching the tree.
        for (r, _) in &records {
            Self::check_belongs(zone, &r.name)?;
            if r.rtype == Rtype::SOA && r.name != *zone {
                return Err(ZoneError::MisplacedSoa(r.name.clone()));
            }
        }
        self.check_nested_glue(zone)?;
        let mut apex = ZoneData::new(zone.clone());
        apex.set_disabled(disabled);
        self.absorb_nested_glue(zone);
        self.tree.get_or_insert_with(zone, AuthNode::default).apex =
            Some(ApexZone::new(apex, kind));
        let result = (|| {
            let mut nested = Vec::new();
            for (r, info) in records {
                let name = r.name.clone();
                if self.nested_zone(zone, &name).is_some() {
                    nested.push(r);
                    continue;
                }
                let data = self.data_or_add(zone, &name)?;
                match data.rrset_mut(r.rtype) {
                    Some(set) if !set.records().iter().any(|x| x.rdata == r.rdata) => {
                        set.push(r, info)
                    }
                    Some(_) => {}
                    None => {
                        data.check_cname(r.rtype)?;
                        data.set_rrset(r.rtype, RecordSet::new(vec![r], vec![info]))?;
                    }
                }
            }
            self.attach_nested_glue(zone, &nested)
        })();
        if let Err(e) = result {
            self.remove_zone(zone);
            return Err(e);
        }
        for name in self.zone_owner_names(zone) {
            self.tidy(zone, &name);
        }
        let now = now_secs();
        let due = self.compute_expiry_due(zone, now);
        let a = self.apex_mut(zone)?;
        a.options = options;
        a.history = history;
        a.last_modified = last_modified;
        a.expiry_due = due;
        a.update_dnssec_status();
        Ok(())
    }

    pub fn set_zone_disabled(&mut self, zone: &Name, disabled: bool) -> Result<(), ZoneError> {
        let a = self.apex_mut(zone)?;
        a.data.set_disabled(disabled);
        a.last_modified = now_secs();
        Ok(())
    }

    pub fn set_zone_options(&mut self, zone: &Name, options: ZoneOptions) -> Result<(), ZoneError> {
        let before = self.publishes_zonemd(zone);
        let a = self.apex_mut(zone)?;
        a.options = options;
        a.last_modified = now_secs();
        let after = self.publishes_zonemd(zone);
        if before != after {
            self.toggle_zonemd(zone, after)?;
        }
        Ok(())
    }

    /// Starts or stops publishing the ZONEMD record: a change of its own (so the NSEC/NSEC3
    /// bitmap and signatures follow), after which `commit_raw` keeps the digest current.
    fn toggle_zonemd(&mut self, zone: &Name, on: bool) -> Result<(), ZoneError> {
        let a = self.apex_mut(zone)?;
        let (old, old_i) = a
            .data
            .remove_rrset(Rtype::ZONEMD)
            .map(RecordSet::into_parts)
            .unwrap_or_default();
        let deleted: Changes = old.into_iter().zip(old_i).collect();
        let mut added: Changes = Vec::new();
        if on {
            // A placeholder: `commit_raw` puts in the digest of the zone as committed.
            let placeholder = self.zonemd_record(zone, vec![0; 48])?;
            self.apex_mut(zone)?.data.set_rrset(
                Rtype::ZONEMD,
                RecordSet::new(vec![placeholder.clone()], vec![RecordInfo::new()]),
            )?;
            added.push((placeholder, RecordInfo::new()));
        }
        self.commit(zone, deleted, added)
    }

    fn zonemd_record(&self, zone: &Name, digest: Vec<u8>) -> Result<ResourceRecord, ZoneError> {
        let soa = self
            .apex_ref(zone)?
            .soa()
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?;
        let serial = soa_of(soa).map_or(0, |s| s.serial);
        Ok(ResourceRecord::new(
            zone.clone(),
            soa.ttl,
            Rdata::Zonemd(netronym_proto::rdata::Zonemd {
                serial,
                scheme: super::zonemd::ZONEMD_SCHEME_SIMPLE,
                hash_algorithm: super::zonemd::ZONEMD_SHA384,
                digest,
            }),
        ))
    }

    /// Replaces the apex ZONEMD with the digest of the zone as it is now (RFC 8976 section
    /// 3), signed in zones signed here; the RRset and its RRSIGs are left out of the digest.
    fn refresh_zonemd(&mut self, zone: &Name) -> Result<(Changes, Changes), ZoneError> {
        let (mut deleted, mut added): (Changes, Changes) = (Vec::new(), Vec::new());
        let a = self.apex_mut(zone)?;
        if let Some(set) = a.data.remove_rrset(Rtype::ZONEMD) {
            let (r, i) = set.into_parts();
            deleted.extend(r.into_iter().zip(i));
        }
        let digest = self
            .zone_digest(zone, super::zonemd::ZONEMD_SHA384)
            .ok_or_else(|| ZoneError::invalid("cannot compute the zone digest"))?;
        let record = self.zonemd_record(zone, digest)?;
        self.apex_mut(zone)?.data.set_rrset(
            Rtype::ZONEMD,
            RecordSet::new(vec![record.clone()], vec![RecordInfo::new()]),
        )?;
        added.push((record, RecordInfo::new()));
        if self.signs(zone) {
            let (d, a) = self.resign_zonemd(zone)?;
            deleted.extend(d);
            added.extend(a);
        }
        Ok((deleted, added))
    }

    /// The zone must be one whose records are edited here.
    fn editable(&self, zone: &Name) -> Result<&ApexZone, ZoneError> {
        let a = self.apex_ref(zone)?;
        if !matches!(a.kind, ZoneKind::Primary | ZoneKind::Forwarder) {
            return Err(ZoneError::invalid(format!(
                "records of {} zones cannot be edited",
                a.kind
            )));
        }
        Ok(a)
    }

    /// Checks shared by the primary zone record operations.
    pub(super) fn check_record(
        &self,
        zone: &Name,
        record: &ResourceRecord,
        info: &RecordInfo,
        op: &str,
    ) -> Result<(), ZoneError> {
        let apex = self.editable(zone)?;
        let t = record.rtype;
        if apex.dnssec_status != DnssecStatus::Unsigned {
            if matches!(t, Rtype::ANAME | Rtype::APP) {
                return Err(ZoneError::invalid(
                    "the record type is not supported by DNSSEC signed primary zones",
                ));
            }
            if info.disabled {
                return Err(ZoneError::invalid(format!(
                    "cannot {op}: disabling records in a signed zone is not supported"
                )));
            }
        }
        if self.signer_managed(zone, &record.name, t) {
            return Err(ZoneError::invalid(format!(
                "cannot {op}: {t} records are maintained by the signer"
            )));
        }
        let forwarder = apex.kind == ZoneKind::Forwarder;
        if t == Rtype::FWD && !forwarder {
            return Err(ZoneError::invalid(
                "FWD records are not supported by primary zones",
            ));
        }
        if t == Rtype::DS && forwarder {
            return Err(ZoneError::invalid(format!("cannot {op} DNSSEC records")));
        }
        if record.name == *zone && matches!(t, Rtype::CNAME | Rtype::DS) {
            return Err(ZoneError::invalid(format!(
                "cannot {op}: {t} is not allowed at the zone apex"
            )));
        }
        if t == Rtype::SOA && record.name != *zone {
            return Err(ZoneError::MisplacedSoa(record.name.clone()));
        }
        if t != Rtype::SOA
            && let Some(expire) = apex.soa_data().map(|s| s.expire)
            && record.ttl > expire
        {
            return Err(ZoneError::invalid(format!(
                "cannot {op}: TTL cannot be greater than SOA EXPIRE"
            )));
        }
        Ok(())
    }

    /// Adds what a change does to the zone to the capture: the records as master file lines,
    /// leaving out the DNSSEC records the server maintains.
    fn capture_changes(&mut self, zone: &Name, deleted: &Changes, added: &Changes) {
        let (mut deleted, mut added) = (deleted.clone(), added.clone());
        net_changes(&mut deleted, &mut added);
        let lines = |changes: Changes| -> Vec<String> {
            changes
                .into_iter()
                .filter(|(r, _)| {
                    !matches!(
                        r.rtype,
                        Rtype::RRSIG
                            | Rtype::NSEC
                            | Rtype::NSEC3
                            | Rtype::NSEC3PARAM
                            | Rtype::ZONEMD
                    )
                })
                .map(|(r, i)| {
                    if i.disabled {
                        format!("{r} ; disabled")
                    } else {
                        r.to_string()
                    }
                })
                .collect()
        };
        let (added, removed) = (lines(added), lines(deleted));
        if added.is_empty() && removed.is_empty() {
            return;
        }
        let Some(capture) = self.capture.as_mut() else {
            return;
        };
        match capture.iter_mut().find(|c| c.zone == *zone) {
            Some(c) => {
                c.added.extend(added);
                c.removed.extend(removed);
            }
            None => capture.push(super::Captured {
                zone: zone.clone(),
                added,
                removed,
            }),
        }
    }

    /// Commits a change and increments the serial, preceded in zones signed here by an update of
    /// the DNSSEC records for everything the change touched.
    pub(super) fn commit(
        &mut self,
        zone: &Name,
        mut deleted: Changes,
        mut added: Changes,
    ) -> Result<(), ZoneError> {
        if self.capture.is_some() {
            self.capture_changes(zone, &deleted, &added);
        }
        if self.signs(zone) {
            let mut touched: Vec<(Name, Rtype)> = Vec::new();
            for (r, _) in deleted.iter().chain(&added) {
                let key = (r.name.clone(), r.rtype);
                if !touched.contains(&key) {
                    touched.push(key);
                }
            }
            let soa_minimum = added.iter().find_map(|(r, _)| soa_of(r).map(|s| s.minimum));
            let (d, a) = self.maintain_dnssec(zone, &touched, soa_minimum)?;
            deleted.extend(d);
            added.extend(a);
        }
        self.commit_raw(zone, deleted, added)
    }

    /// Bumps the SOA serial and appends a
    /// difference sequence to the zone history. An added SOA replaces the current one. In zones
    /// signed here the new SOA is signed too.
    pub(super) fn commit_raw(
        &mut self,
        zone: &Name,
        mut deleted: Changes,
        mut added: Changes,
    ) -> Result<(), ZoneError> {
        net_changes(&mut deleted, &mut added);
        let now = now_secs();
        let a = self.apex_mut(zone)?;
        a.last_modified = now;
        let due = added
            .iter()
            .filter(|(_, i)| i.expiry_ttl > 0)
            .map(|(_, i)| now + u64::from(i.pending_expiry(now)))
            .min();
        if let Some(due) = due {
            a.expiry_due = Some(a.expiry_due.map_or(due, |d| d.min(due)));
        }
        let set = a
            .data
            .rrset(Rtype::SOA)
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?;
        let (old_soa, old_info) = set
            .iter()
            .next()
            .map(|(r, i)| (r.clone(), i.clone()))
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?;
        let old = soa_of(&old_soa)
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?
            .clone();
        let given_soa = added
            .iter()
            .position(|(r, _)| r.rtype == Rtype::SOA)
            .map(|i| added.remove(i));
        let (new_soa, new_info, added) = match given_soa {
            Some((r, i)) => {
                let mut new = soa_of(&r)
                    .ok_or_else(|| ZoneError::Soa(zone.clone()))?
                    .clone();
                new.serial = next_serial(old.serial, new.serial, i.soa_serial_date_scheme, now);
                (
                    ResourceRecord::new(zone.clone(), r.ttl, Rdata::Soa(new)),
                    i,
                    added,
                )
            }
            None => {
                let mut new = old.clone();
                new.serial = next_serial(old.serial, 0, old_info.soa_serial_date_scheme, now);
                (
                    ResourceRecord::new(zone.clone(), old_soa.ttl, Rdata::Soa(new)),
                    old_info,
                    added,
                )
            }
        };
        a.data.set_rrset(
            Rtype::SOA,
            RecordSet::new(vec![new_soa.clone()], vec![new_info]),
        )?;
        let (mut deleted, mut added) = (deleted, added);
        if self.signs(zone) {
            let (d, ad) = self.resign_soa(zone, &new_soa)?;
            deleted.extend(d);
            added.extend(ad);
        }
        if self.publishes_zonemd(zone) {
            let (d, ad) = self.refresh_zonemd(zone)?;
            deleted.extend(d);
            added.extend(ad);
            net_changes(&mut deleted, &mut added);
        }
        let a = self.apex_mut(zone)?;
        let entry = |record: ResourceRecord| HistoryRecord {
            record,
            deleted_on: now,
        };
        let push_all = |history: &mut Vec<HistoryRecord>, records: Changes| {
            for (r, i) in records {
                if i.disabled {
                    continue;
                }
                history.push(entry(r));
                history.extend(i.glue.into_iter().map(entry));
            }
        };
        a.history.push(entry(old_soa));
        push_all(&mut a.history, deleted);
        a.history.push(entry(new_soa));
        push_all(&mut a.history, added);
        cleanup_history(a, now);
        Ok(())
    }

    /// Sets the serial without a history entry, clearing the history.
    pub fn set_soa_serial(&mut self, zone: &Name, serial: u32) -> Result<(), ZoneError> {
        let a = self.apex_mut(zone)?;
        let set = a
            .data
            .rrset_mut(Rtype::SOA)
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?;
        let (records, info) = set.clone().into_parts();
        let mut records = records;
        if let Some(Rdata::Soa(s)) = records.first_mut().map(|r| &mut r.rdata) {
            s.serial = serial;
        }
        *set = RecordSet::new(records, info);
        a.history.clear();
        Ok(())
    }

    /// Replaces the RRset at the records' owner. All records must share owner, type and class.
    pub fn set_records(&mut self, zone: &Name, records: Changes) -> Result<(), ZoneError> {
        let Some((first, _)) = records.first() else {
            return Err(ZoneError::invalid("no records to set"));
        };
        let (domain, rtype, class) = (first.name.clone(), first.rtype, first.class);
        if records
            .iter()
            .any(|(r, _)| r.name != domain || r.rtype != rtype || r.class != class)
        {
            return Err(ZoneError::invalid(
                "records must share owner name, type and class",
            ));
        }
        Self::check_belongs(zone, &domain)?;
        for (r, i) in &records {
            self.check_record(zone, r, i, "set records")?;
        }
        if rtype == Rtype::SOA {
            let [(r, i)] = records.as_slice() else {
                return Err(ZoneError::invalid("invalid SOA record"));
            };
            let soa = soa_of(r).ok_or_else(|| ZoneError::invalid("invalid SOA record"))?;
            if r.ttl > soa.expire {
                return Err(ZoneError::invalid(
                    "cannot set record: TTL cannot be greater than SOA EXPIRE",
                ));
            }
            if soa.retry > soa.refresh {
                return Err(ZoneError::invalid(
                    "cannot set record: SOA RETRY cannot be greater than SOA REFRESH",
                ));
            }
            if soa.refresh > soa.expire {
                return Err(ZoneError::invalid(
                    "cannot set record: SOA REFRESH cannot be greater than SOA EXPIRE",
                ));
            }
            let mut r = r.clone();
            if self.apex_ref(zone)?.kind == ZoneKind::Forwarder {
                // Upstream resets the placeholder values a forwarder zone's SOA keeps.
                let mut soa = soa.clone();
                soa.rname =
                    Name::parse("invalid.").map_err(|e| ZoneError::invalid(e.to_string()))?;
                r = ResourceRecord::new(zone.clone(), 0, Rdata::Soa(soa));
            }
            // Only the serial scheme and comments are kept from the given metadata.
            let info = RecordInfo {
                soa_serial_date_scheme: i.soa_serial_date_scheme,
                comments: i.comments.clone(),
                ..RecordInfo::new()
            };
            return self.commit(zone, Vec::new(), vec![(r, info)]);
        }
        let (rrs, infos): (Vec<_>, Vec<_>) = records.iter().cloned().unzip();
        let data = self.data_or_add(zone, &domain)?;
        let old = match data.set_rrset(rtype, RecordSet::new(rrs, infos)) {
            Ok(old) => old,
            Err(e) => {
                self.tidy(zone, &domain);
                return Err(e);
            }
        };
        let (old_r, old_i) = old.into_parts();
        self.commit(zone, old_r.into_iter().zip(old_i).collect(), records)?;
        self.tidy(zone, &domain);
        Ok(())
    }

    /// Adds a record. Returns false when the identical record already exists.
    pub fn add_record(
        &mut self,
        zone: &Name,
        record: ResourceRecord,
        info: RecordInfo,
    ) -> Result<bool, ZoneError> {
        Self::check_belongs(zone, &record.name)?;
        self.check_record(zone, &record, &info, "add record")?;
        if record.rtype == Rtype::APP {
            return Err(ZoneError::invalid("use set_records for APP records"));
        }
        let domain = record.name.clone();
        let result = self
            .data_or_add(zone, &domain)
            .and_then(|d| d.add_record(record, info));
        let (added, deleted) = match result {
            Ok(v) => v,
            Err(e) => {
                self.tidy(zone, &domain);
                return Err(e);
            }
        };
        if added.is_empty() {
            self.tidy(zone, &domain);
            return Ok(false);
        }
        self.commit(zone, deleted, added)?;
        self.tidy(zone, &domain);
        Ok(true)
    }

    /// Replaces `old` with `new` (same type; the owner may change).
    pub fn update_record(
        &mut self,
        zone: &Name,
        old: &ResourceRecord,
        new: ResourceRecord,
        info: RecordInfo,
    ) -> Result<(), ZoneError> {
        Self::check_belongs(zone, &old.name)?;
        Self::check_belongs(zone, &new.name)?;
        if old.rtype != new.rtype {
            return Err(ZoneError::invalid(
                "cannot update record: new record must be of the same type",
            ));
        }
        if old.rtype == Rtype::SOA {
            return Err(ZoneError::invalid(
                "cannot update record: use set_records for the SOA record",
            ));
        }
        self.check_record(zone, &new, &info, "update record")?;
        if self.data(zone, &old.name).is_none() {
            return Err(ZoneError::invalid(format!(
                "cannot update record: {} does not exist",
                old.name
            )));
        }
        if matches!(old.rtype, Rtype::CNAME | Rtype::DNAME | Rtype::APP) {
            if old.name != new.name {
                self.delete_records(zone, &old.name, old.rtype)?;
            }
            return self.set_records(zone, vec![(new, info)]);
        }
        if old.name != new.name {
            if !self.delete_record(zone, &old.name, old.rtype, &old.rdata)? {
                return Err(ZoneError::invalid(
                    "cannot update record: the old record does not exist",
                ));
            }
            self.add_record(zone, new, info)?;
            return Ok(());
        }
        let domain = old.name.clone();
        let data = self
            .data_mut(zone, &domain)
            .ok_or_else(|| ZoneError::invalid("cannot update record: the record does not exist"))?;
        let removed = data
            .remove_record(old.rtype, &old.rdata)
            .ok_or_else(|| ZoneError::invalid("cannot update record: the record does not exist"))?;
        let (added, mut deleted) = match data.add_record(new, info) {
            Ok(v) => v,
            Err(e) => {
                // Put the old record back.
                let _ = data.import_record(removed.0, removed.1);
                return Err(e);
            }
        };
        deleted.insert(0, removed);
        self.commit(zone, deleted, added)?;
        self.tidy(zone, &domain);
        Ok(())
    }

    fn check_delete(&self, zone: &Name, domain: &Name, rtype: Rtype) -> Result<(), ZoneError> {
        self.editable(zone)?;
        if rtype == Rtype::SOA {
            return Err(ZoneError::invalid("cannot delete the SOA record"));
        }
        if self.signer_managed(zone, domain, rtype) {
            return Err(ZoneError::invalid(format!(
                "cannot delete {rtype} records: they are maintained by the signer"
            )));
        }
        Ok(())
    }

    /// Removes one record by RDATA.
    pub fn delete_record(
        &mut self,
        zone: &Name,
        domain: &Name,
        rtype: Rtype,
        rdata: &Rdata,
    ) -> Result<bool, ZoneError> {
        Self::check_belongs(zone, domain)?;
        self.check_delete(zone, domain, rtype)?;
        let Some(removed) = self
            .data_mut(zone, domain)
            .and_then(|d| d.remove_record(rtype, rdata))
        else {
            return Ok(false);
        };
        self.commit(zone, vec![removed], Vec::new())?;
        self.tidy(zone, domain);
        Ok(true)
    }

    /// Removes the whole RRset.
    pub fn delete_records(
        &mut self,
        zone: &Name,
        domain: &Name,
        rtype: Rtype,
    ) -> Result<bool, ZoneError> {
        Self::check_belongs(zone, domain)?;
        self.check_delete(zone, domain, rtype)?;
        let Some(removed) = self
            .data_mut(zone, domain)
            .and_then(|d| d.remove_rrset(rtype))
        else {
            return Ok(false);
        };
        let (r, i) = removed.into_parts();
        self.commit(zone, r.into_iter().zip(i).collect(), Vec::new())?;
        self.tidy(zone, domain);
        Ok(true)
    }

    /// Everything except the SOA and DNSSEC records.
    pub fn delete_all_records(&mut self, zone: &Name) -> Result<(), ZoneError> {
        self.editable(zone)?;
        for name in self.zone_owner_names(zone) {
            let types: Vec<Rtype> = self
                .data(zone, &name)
                .map(|d| d.rrsets().map(|(t, _)| t).collect())
                .unwrap_or_default();
            for t in types {
                if t != Rtype::SOA && !is_dnssec_type(t) {
                    self.delete_records(zone, &name, t)?;
                }
            }
        }
        Ok(())
    }

    /// Adds (or with `overwrite_records`, replaces the RRsets of) the
    /// given records; `overwrite_zone` first deletes everything else. An imported SOA replaces
    /// the current one, and with `overwrite_soa_serial` its serial is kept as-is.
    pub fn import_records(
        &mut self,
        zone: &Name,
        records: Changes,
        mut overwrite_records: bool,
        overwrite_zone: bool,
        overwrite_soa_serial: bool,
    ) -> Result<(), ZoneError> {
        self.editable(zone)?;
        for (r, _) in &records {
            Self::check_belongs(zone, &r.name)?;
        }
        if overwrite_zone {
            self.delete_all_records(zone)?;
            overwrite_records = true;
        }
        // Group by owner and type, keeping first-seen order.
        let mut groups: Vec<((Name, Rtype), Changes)> = Vec::new();
        for (r, i) in records {
            let key = (r.name.clone(), r.rtype);
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, g)) => g.push((r, i)),
                None => groups.push((key, vec![(r, i)])),
            }
        }
        let mut soa_serial = None;
        for ((_, rtype), mut rrset) in groups {
            match rtype {
                Rtype::SOA => {
                    if !overwrite_soa_serial {
                        let scheme = self
                            .apex_ref(zone)?
                            .data
                            .rrset(Rtype::SOA)
                            .and_then(|s| s.info().first())
                            .is_some_and(|i| i.soa_serial_date_scheme);
                        for (_, i) in &mut rrset {
                            i.soa_serial_date_scheme = scheme;
                        }
                    }
                    soa_serial = rrset.first().and_then(|(r, _)| soa_of(r)).map(|s| s.serial);
                    rrset.truncate(1);
                    self.set_records(zone, rrset)?;
                }
                Rtype::CNAME | Rtype::DNAME => self.set_records(zone, rrset)?,
                _ if overwrite_records => self.set_records(zone, rrset)?,
                _ => {
                    for (r, i) in rrset {
                        self.add_record(zone, r, i)?;
                    }
                }
            }
        }
        if overwrite_soa_serial && let Some(serial) = soa_serial {
            self.set_soa_serial(zone, serial)?;
        }
        Ok(())
    }

    fn compute_expiry_due(&self, zone: &Name, now: u64) -> Option<u64> {
        let mut due: Option<u64> = None;
        for name in self.zone_owner_names(zone) {
            let Some(d) = self.data(zone, &name) else {
                continue;
            };
            for (_, set) in d.rrsets() {
                for i in set.info().iter().filter(|i| i.expiry_ttl > 0) {
                    // An overdue record gets a short grace period.
                    let t = now + u64::from(i.pending_expiry(now)).max(10);
                    due = Some(due.map_or(t, |d| d.min(t)));
                }
            }
        }
        due
    }

    /// Seconds until the next record expiry check is due in any zone.
    pub fn next_record_expiry(&self, now: u64) -> Option<u64> {
        self.tree
            .iter()
            .filter_map(|(_, n)| n.apex.as_ref()?.expiry_due)
            .min()
            .map(|due| due.saturating_sub(now))
    }

    /// Deletes records whose expiry TTL has passed and
    /// returns the zones that changed.
    pub fn expire_records(&mut self, now: u64) -> Vec<Name> {
        let due: Vec<Name> = self
            .tree
            .iter()
            .filter(|(_, n)| {
                n.apex
                    .as_ref()
                    .and_then(|a| a.expiry_due)
                    .is_some_and(|d| d <= now)
            })
            .map(|(k, _)| k)
            .collect();
        let mut changed = Vec::new();
        for zone in due {
            let mut expired: Vec<ResourceRecord> = Vec::new();
            for name in self.zone_owner_names(&zone) {
                let Some(d) = self.data(&zone, &name) else {
                    continue;
                };
                for (_, set) in d.rrsets() {
                    expired.extend(
                        set.iter()
                            .filter(|(_, i)| i.expiry_ttl > 0 && i.pending_expiry(now) == 0)
                            .map(|(r, _)| r.clone()),
                    );
                }
            }
            let mut any = false;
            for r in expired {
                // A failure means the zone can no longer be edited; nothing to delete then.
                any |= matches!(
                    self.delete_record(&zone, &r.name, r.rtype, &r.rdata),
                    Ok(true)
                );
            }
            let next = self.compute_expiry_due(&zone, now);
            if let Ok(a) = self.apex_mut(&zone) {
                a.expiry_due = next;
            }
            if any {
                changed.push(zone);
            }
        }
        changed
    }
}

/// Drops difference sequences older than the SOA refresh + retry
/// (plus 300 s of TSIG fudge), since secondaries will have refreshed by then.
pub(super) fn cleanup_history(a: &mut ApexZone, now: u64) {
    let Some(soa) = a.soa_data() else { return };
    let keep_after = now.saturating_sub(u64::from(soa.refresh) + u64::from(soa.retry) + 300);
    let h = &a.history;
    let mut index = 0;
    while index < h.len() {
        if h[index].deleted_on > keep_after {
            break;
        }
        // Skip to the next sequence: it starts at the third SOA from here.
        index += 1;
        let mut soa_count = 1;
        while index < h.len() {
            if h[index].record.rtype == Rtype::SOA {
                soa_count += 1;
                if soa_count == 3 {
                    break;
                }
            }
            index += 1;
        }
    }
    a.history.drain(..index.min(a.history.len()));
}

#[cfg(test)]
mod tests;
