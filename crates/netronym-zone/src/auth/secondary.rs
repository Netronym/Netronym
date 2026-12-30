//! Secondary and stub zones: creating them and applying what the primary sends.
//!
//! Derived from Technitium DNS Server `ZoneManagers/AuthZoneManager.cs` (`SyncZoneTransferRecords`,
//! `SyncIncrementalZoneTransferRecords`), `Zones/AuthZone.cs` (`SyncRecords`, `SyncGlueRecords`),
//! `Zones/SecondaryZone.cs` (`FinalizeZoneTransferAsync`, `FinalizeIncrementalZoneTransferAsync`)
//! and `Zones/StubZone.cs` (`RefreshZoneAsync` record sync). The refresh timers and network side
//! live in the server.

use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::{
    ApexZone, AuthNode, AuthZones, RecordSet, SubDomainZone, ZoneData, ZoneError, condense,
};
use crate::options::{ZoneKind, ZoneOptions};
use crate::record::{HistoryRecord, RecordInfo, now_secs};
use crate::tree::DomainTree;

fn is_addr(r: &ResourceRecord) -> bool {
    matches!(r.rtype, Rtype::A | Rtype::AAAA)
}

fn serial(r: &ResourceRecord) -> Option<u32> {
    match &r.rdata {
        Rdata::Soa(s) => Some(s.serial),
        _ => None,
    }
}

/// The glue among `glue` for the NS record `ns`.
pub(super) fn glue_for(ns: &ResourceRecord, glue: &[ResourceRecord]) -> Vec<ResourceRecord> {
    match &ns.rdata {
        Rdata::Ns(host) => glue
            .iter()
            .filter(|g| is_addr(g) && g.name == *host)
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

impl AuthZones {
    /// Creates a secondary or stub zone holding only `soa` (serial 0 so the first refresh
    /// transfers).
    /// The zone is inactive (expired) until it is refreshed.
    pub fn create_refreshed_zone(
        &mut self,
        zone: &Name,
        kind: ZoneKind,
        soa: ResourceRecord,
        options: ZoneOptions,
    ) -> Result<(), ZoneError> {
        if !kind.is_refreshed() {
            return Err(ZoneError::invalid(format!(
                "{kind} zones are not refreshed from a primary"
            )));
        }
        let mut soa = soa;
        soa.name = zone.clone();
        if let Rdata::Soa(s) = &mut soa.rdata {
            s.serial = 0;
        } else {
            return Err(ZoneError::Soa(zone.clone()));
        }
        self.load_zone(
            zone,
            kind,
            false,
            options,
            vec![(soa, RecordInfo::new())],
            Vec::new(),
            now_secs(),
        )
    }

    pub fn set_zone_expiry(&mut self, zone: &Name, expiry: Option<u64>) -> Result<(), ZoneError> {
        self.apex_zone_mut(zone)
            .map(|a| a.expiry = expiry)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))
    }

    fn refreshed_apex(&self, zone: &Name) -> Result<&ApexZone, ZoneError> {
        let a = self
            .apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        if !a.kind.is_refreshed() {
            return Err(ZoneError::invalid(format!(
                "{zone} is a {} zone, not a secondary",
                a.kind
            )));
        }
        Ok(a)
    }

    /// Replaces all records of `zone` (keeping its options and state). Records outside the zone
    /// or inside a different hosted zone are skipped. The current SOA's metadata carries over.
    fn replace_zone_records(
        &mut self,
        zone: &Name,
        records: Vec<(ResourceRecord, RecordInfo)>,
    ) -> Result<(), ZoneError> {
        let old_soa_info = self
            .apex(zone)
            .and_then(|a| a.data.rrset(Rtype::SOA))
            .and_then(|s| s.info().first().cloned())
            .unwrap_or_default();
        let disabled = self.apex(zone).is_some_and(|a| a.data.disabled());
        let mut apex = ZoneData::new(zone.clone());
        apex.set_disabled(disabled);
        let mut subs: DomainTree<ZoneData> = DomainTree::new();
        for (r, mut info) in records {
            if !r.name.is_subdomain_of(zone) {
                continue;
            }
            if r.name != *zone {
                let owner = self.find_zone(&r.name).authority.map(|a| a.name().clone());
                if owner.as_ref().is_some_and(|o| o != zone && *o != r.name) {
                    continue;
                }
            }
            if r.rtype == Rtype::SOA {
                if r.name != *zone {
                    continue;
                }
                info = old_soa_info.clone();
            }
            if r.name == *zone {
                apex.import_record(r, info)?;
            } else {
                let name = r.name.clone();
                subs.get_or_insert_with(&name, || ZoneData::new(name.clone()))
                    .import_record(r, info)?;
            }
        }
        if apex.rrset(Rtype::SOA).is_none() {
            return Err(ZoneError::Soa(zone.clone()));
        }
        // Swap in the new data.
        for name in self.zone_owner_names(zone).into_iter().skip(1) {
            if let Some(node) = self.tree.get_mut(&name) {
                node.parent_side = None;
                if node.apex.is_none() {
                    self.tree.remove(&name);
                }
            }
        }
        let a = self
            .apex_zone_mut(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        a.data = apex;
        a.update_dnssec_status();
        let subs: Vec<ZoneData> = subs.iter().map(|(_, d)| d.clone()).collect();
        for mut data in subs {
            data.auto_update_state();
            let name = data.name().clone();
            self.tree
                .get_or_insert_with(&name, AuthNode::default)
                .parent_side = Some(SubDomainZone {
                data,
                zone: zone.clone(),
            });
        }
        Ok(())
    }

    /// Replaces the zone with
    /// an AXFR answer (SOA ... SOA) and clears its history. Records outside the zone are glue:
    /// address records attach to the NS records naming them (for the root zone every address
    /// record is glue).
    pub fn sync_zone_transfer(
        &mut self,
        zone: &Name,
        xfr: &[ResourceRecord],
    ) -> Result<(), ZoneError> {
        self.refreshed_apex(zone)?;
        let invalid = || ZoneError::invalid("invalid AXFR response");
        let (first, last) = (
            xfr.first().ok_or_else(invalid)?,
            xfr.last().ok_or_else(invalid)?,
        );
        if xfr.len() < 2 || first.rtype != Rtype::SOA || first.name != *zone || last != first {
            return Err(invalid());
        }
        let mut latest: Vec<ResourceRecord> = Vec::with_capacity(xfr.len());
        let mut glue: Vec<ResourceRecord> = Vec::new();
        for r in &xfr[1..] {
            let in_zone = r.name.is_subdomain_of(zone) && !(zone.is_root() && is_addr(r));
            let list = if in_zone { &mut latest } else { &mut glue };
            if !list.contains(r) {
                list.push(r.clone());
            }
        }
        let records = latest
            .into_iter()
            .map(|r| {
                let info = RecordInfo {
                    glue: if r.rtype == Rtype::NS {
                        glue_for(&r, &glue)
                    } else {
                        Vec::new()
                    },
                    ..RecordInfo::new()
                };
                (r, info)
            })
            .collect();
        self.replace_zone_records(zone, records)?;
        let a = self
            .apex_zone_mut(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        a.history.clear();
        a.last_modified = now_secs();
        Ok(())
    }

    /// Applies an IXFR answer.
    /// Returns `false` when the answer was in AXFR form (and was applied as one). An answer that
    /// does not chain from the zone's current serial is an error; the caller retries with AXFR.
    pub fn sync_incremental_transfer(
        &mut self,
        zone: &Name,
        xfr: &[ResourceRecord],
    ) -> Result<bool, ZoneError> {
        let apex = self.refreshed_apex(zone)?;
        let invalid = |m: &str| ZoneError::invalid(format!("invalid IXFR response: {m}"));
        let (first, last) = (
            xfr.first().ok_or_else(|| invalid("empty"))?,
            xfr.last().ok_or_else(|| invalid("empty"))?,
        );
        if xfr.len() < 2 || first.rtype != Rtype::SOA || first.name != *zone || last != first {
            return Err(invalid("not framed by the new SOA"));
        }
        if xfr.len() < 4 || xfr[1].rtype != Rtype::SOA {
            self.sync_zone_transfer(zone, xfr)?;
            return Ok(false);
        }
        let current = apex
            .soa()
            .and_then(serial)
            .ok_or_else(|| ZoneError::Soa(zone.clone()))?;
        let condensed = condense(zone, current, xfr)
            .ok_or_else(|| invalid("difference sequences do not chain from the current serial"))?;
        // [new SOA, old SOA, deletions..., new SOA, additions..., new SOA]
        let added_soa_at = condensed
            .iter()
            .enumerate()
            .skip(2)
            .find(|(_, r)| r.rtype == Rtype::SOA)
            .map(|(i, _)| i)
            .ok_or_else(|| invalid("missing added SOA"))?;
        let deletions = &condensed[2..added_soa_at];
        let additions = &condensed[added_soa_at + 1..condensed.len() - 1];
        let added_soa = condensed[added_soa_at].clone();
        let in_zone =
            |r: &ResourceRecord| r.name.is_subdomain_of(zone) && !(zone.is_root() && is_addr(r));
        let deleted_glue: Vec<ResourceRecord> = deletions
            .iter()
            .filter(|r| !in_zone(r) && is_addr(r))
            .cloned()
            .collect();
        let added_glue: Vec<ResourceRecord> = additions
            .iter()
            .filter(|r| !in_zone(r) && is_addr(r))
            .cloned()
            .collect();
        for r in deletions.iter().filter(|r| in_zone(r)) {
            if let Some(d) = self.data_mut(zone, &r.name) {
                d.remove_record(r.rtype, &r.rdata);
            }
            self.tidy(zone, &r.name);
        }
        for r in additions.iter().filter(|r| in_zone(r)) {
            let d = self.data_or_add(zone, &r.name)?;
            match d.rrset_mut(r.rtype) {
                Some(set) if set.records().iter().any(|x| x.rdata == r.rdata) => {}
                Some(set) => set.push(r.clone(), RecordInfo::new()),
                None => {
                    d.set_rrset(
                        r.rtype,
                        RecordSet::new(vec![r.clone()], vec![RecordInfo::new()]),
                    )?;
                }
            }
            self.tidy(zone, &r.name);
        }
        if !deleted_glue.is_empty() || !added_glue.is_empty() {
            for name in self.zone_owner_names(zone) {
                let Some(d) = self.data_mut(zone, &name) else {
                    continue;
                };
                let Some(set) = d.rrset_mut(Rtype::NS) else {
                    continue;
                };
                let (records, mut infos) = set.clone().into_parts();
                for (r, i) in records.iter().zip(infos.iter_mut()) {
                    i.glue.retain(|g| !deleted_glue.contains(g));
                    for g in glue_for(r, &added_glue) {
                        if !i.glue.contains(&g) {
                            i.glue.push(g);
                        }
                    }
                }
                *set = RecordSet::new(records, infos);
            }
        }
        let now = now_secs();
        let a = self
            .apex_zone_mut(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        let soa_info = a
            .data
            .rrset(Rtype::SOA)
            .and_then(|s| s.info().first().cloned())
            .unwrap_or_default();
        a.data
            .set_rrset(Rtype::SOA, RecordSet::new(vec![added_soa], vec![soa_info]))?;
        a.update_dnssec_status();
        a.last_modified = now;
        // Secondary forwarder zones keep no history.
        if matches!(
            a.kind,
            ZoneKind::SecondaryForwarder | ZoneKind::SecondaryCatalog
        ) {
            return Ok(true);
        }
        a.history
            .extend(xfr[1..xfr.len() - 1].iter().map(|r| HistoryRecord {
                record: r.clone(),
                deleted_on: now,
            }));
        super::manage::cleanup_history(a, now);
        Ok(true)
    }

    /// Stub zone record sync: the stub zone's SOA and NS records, NS
    /// glue taken from `additional`.
    pub fn sync_stub(
        &mut self,
        zone: &Name,
        soa: ResourceRecord,
        ns: &[ResourceRecord],
        additional: &[ResourceRecord],
    ) -> Result<(), ZoneError> {
        let a = self.refreshed_apex(zone)?;
        if a.kind != ZoneKind::Stub {
            return Err(ZoneError::invalid(format!("{zone} is not a stub zone")));
        }
        if soa.rtype != Rtype::SOA || soa.name != *zone {
            return Err(ZoneError::Soa(zone.clone()));
        }
        let soa_info = a
            .data
            .rrset(Rtype::SOA)
            .and_then(|s| s.info().first().cloned())
            .unwrap_or_default();
        let (nss, infos): (Vec<_>, Vec<_>) = ns
            .iter()
            .filter(|r| r.rtype == Rtype::NS && r.name == *zone)
            .map(|r| {
                (
                    r.clone(),
                    RecordInfo {
                        glue: glue_for(r, additional),
                        ..RecordInfo::new()
                    },
                )
            })
            .unzip();
        if nss.is_empty() {
            return Err(ZoneError::invalid(
                "stub zone refresh returned no NS records",
            ));
        }
        let a = self
            .apex_zone_mut(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        a.data.set_rrset(Rtype::NS, RecordSet::new(nss, infos))?;
        a.data
            .set_rrset(Rtype::SOA, RecordSet::new(vec![soa], vec![soa_info]))?;
        a.last_modified = now_secs();
        Ok(())
    }
}

#[cfg(test)]
mod tests;
