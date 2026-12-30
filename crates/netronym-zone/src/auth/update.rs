//! Dynamic updates (RFC 2136) of primary zones.
//!
//! Derived from Technitium DNS Server `DnsServer.cs` `ProcessUpdateQueryAsync` (prerequisite
//! section, update prescan and update section). Access control and forwarding from secondary zones
//! live in the server.
//!
//! The whole UPDATE is one change: the RRsets are edited in place, then the difference to the
//! originals is committed once, or the originals are restored when an RR fails, so no partial
//! update is ever visible.

use netronym_proto::serial::Serial;
use netronym_proto::{Name, Rclass, Rcode, Rdata, ResourceRecord, Rtype};

use super::manage::soa_of;
use super::secondary::glue_for;
use super::{AuthZones, Changes, RecordSet, ZoneError};
use crate::record::RecordInfo;

/// RDLENGTH 0: the decoder keeps empty RDATA of any type as an empty unknown RDATA.
fn rdata_empty(r: &ResourceRecord) -> bool {
    matches!(&r.rdata, Rdata::Unknown(d) if d.is_empty())
}

fn is_meta_update_type(t: Rtype) -> bool {
    matches!(t, Rtype::AXFR | Rtype::IXFR | Rtype::MAILA | Rtype::MAILB)
}

/// The RRsets an update touched, as they were before it.
#[derive(Default)]
struct Transaction {
    originals: Vec<(Name, Rtype, Option<RecordSet>)>,
    new_soa: Option<(ResourceRecord, RecordInfo)>,
}

impl AuthZones {
    /// Whether `name` belongs to `zone`.
    fn in_update_zone(&self, zone: &Name, name: &Name) -> bool {
        self.find_apex_zone(name).is_some_and(|a| a.name() == zone)
    }

    fn name_in_use(&self, zone: &Name, name: &Name) -> bool {
        self.data(zone, name).is_some_and(|d| !d.is_empty())
    }

    fn update_rrset(&self, zone: &Name, name: &Name, rtype: Rtype) -> &[ResourceRecord] {
        self.data(zone, name).map_or(&[], |d| d.get_records(rtype))
    }

    /// Checks the prerequisite section (RFC 2136 section 3.2).
    pub fn check_update_prerequisites(
        &self,
        zone: &Name,
        prerequisites: &[ResourceRecord],
    ) -> Result<(), Rcode> {
        let mut value_dependent: Vec<((Name, Rtype), Vec<&ResourceRecord>)> = Vec::new();
        for pr in prerequisites {
            if pr.ttl != 0 {
                return Err(Rcode::FORMERR);
            }
            if !self.in_update_zone(zone, &pr.name) {
                return Err(Rcode::NOTZONE);
            }
            match pr.class {
                Rclass::ANY | Rclass::NONE if !rdata_empty(pr) => return Err(Rcode::FORMERR),
                Rclass::ANY if pr.rtype == Rtype::ANY => {
                    if !self.name_in_use(zone, &pr.name) {
                        return Err(Rcode::NXDOMAIN);
                    }
                }
                Rclass::ANY => {
                    if self.update_rrset(zone, &pr.name, pr.rtype).is_empty() {
                        return Err(Rcode::NXRRSET);
                    }
                }
                Rclass::NONE if pr.rtype == Rtype::ANY => {
                    if self.name_in_use(zone, &pr.name) {
                        return Err(Rcode::YXDOMAIN);
                    }
                }
                Rclass::NONE => {
                    if !self.update_rrset(zone, &pr.name, pr.rtype).is_empty() {
                        return Err(Rcode::YXRRSET);
                    }
                }
                Rclass::IN => {
                    let key = (pr.name.clone(), pr.rtype);
                    match value_dependent.iter_mut().find(|(k, _)| *k == key) {
                        Some((_, list)) => list.push(pr),
                        None => value_dependent.push((key, vec![pr])),
                    }
                }
                _ => return Err(Rcode::FORMERR),
            }
        }
        for ((name, rtype), expected) in value_dependent {
            let rrset = self.update_rrset(zone, &name, rtype);
            if expected.len() != rrset.len()
                || !expected
                    .iter()
                    .all(|pr| rrset.iter().any(|r| r.rdata == pr.rdata))
            {
                return Err(Rcode::NXRRSET);
            }
        }
        Ok(())
    }

    /// Prescans the update section (RFC 2136 section 3.4.1).
    pub fn prescan_update(&self, zone: &Name, updates: &[ResourceRecord]) -> Result<(), Rcode> {
        for u in updates {
            if !self.in_update_zone(zone, &u.name) {
                return Err(Rcode::NOTZONE);
            }
            let bad = match u.class {
                Rclass::IN => {
                    rdata_empty(u) || u.rtype == Rtype::ANY || is_meta_update_type(u.rtype)
                }
                Rclass::ANY => u.ttl != 0 || !rdata_empty(u) || is_meta_update_type(u.rtype),
                Rclass::NONE => {
                    u.ttl != 0
                        || rdata_empty(u)
                        || u.rtype == Rtype::ANY
                        || is_meta_update_type(u.rtype)
                }
                _ => true,
            };
            if bad {
                return Err(Rcode::FORMERR);
            }
        }
        Ok(())
    }

    /// Applies a prescanned update section to a primary zone (RFC 2136 section 3.4.2). NS glue
    /// comes from `additional`; added records get `comment`. Returns whether the zone changed.
    /// On error nothing is changed.
    pub fn apply_update(
        &mut self,
        zone: &Name,
        updates: &[ResourceRecord],
        additional: &[ResourceRecord],
        comment: &str,
    ) -> Result<bool, ZoneError> {
        let mut tx = Transaction::default();
        let result = updates
            .iter()
            .try_for_each(|u| self.apply_update_rr(zone, u, additional, comment, &mut tx));
        let result = result.and_then(|()| self.commit_update(zone, &mut tx));
        if result.is_err() {
            self.rollback_update(zone, &tx);
        }
        result
    }

    fn touch(&self, zone: &Name, name: &Name, rtype: Rtype, tx: &mut Transaction) {
        if tx
            .originals
            .iter()
            .any(|(n, t, _)| n == name && *t == rtype)
        {
            return;
        }
        let original = self.data(zone, name).and_then(|d| d.rrset(rtype)).cloned();
        tx.originals.push((name.clone(), rtype, original));
    }

    fn apply_update_rr(
        &mut self,
        zone: &Name,
        u: &ResourceRecord,
        additional: &[ResourceRecord],
        comment: &str,
        tx: &mut Transaction,
    ) -> Result<(), ZoneError> {
        let at_apex = u.name == *zone;
        match u.class {
            Rclass::ANY if u.rtype == Rtype::ANY => {
                // Delete all RRsets from a name; never the apex SOA/NS, never DNSSEC records.
                let types: Vec<Rtype> = self
                    .data(zone, &u.name)
                    .map(|d| d.rrsets().map(|(t, _)| t).collect())
                    .unwrap_or_default();
                for t in types {
                    if self.signer_managed(zone, &u.name, t)
                        || (at_apex && matches!(t, Rtype::SOA | Rtype::NS))
                    {
                        continue;
                    }
                    self.touch(zone, &u.name, t, tx);
                    if let Some(d) = self.data_mut(zone, &u.name) {
                        d.remove_rrset(t);
                    }
                }
            }
            Rclass::ANY => {
                // Delete an RRset.
                let managed = self.signer_managed(zone, &u.name, u.rtype);
                if at_apex && (matches!(u.rtype, Rtype::SOA | Rtype::NS) || managed) {
                    return Ok(());
                }
                if managed {
                    return Err(ZoneError::invalid("cannot delete DNSSEC records"));
                }
                self.touch(zone, &u.name, u.rtype, tx);
                if let Some(d) = self.data_mut(zone, &u.name) {
                    d.remove_rrset(u.rtype);
                }
            }
            Rclass::NONE => {
                // Delete an RR from an RRset; never the SOA or the last apex NS.
                if u.rtype == Rtype::SOA || self.signer_managed(zone, &u.name, u.rtype) {
                    return Ok(());
                }
                if at_apex
                    && u.rtype == Rtype::NS
                    && self.update_rrset(zone, &u.name, Rtype::NS).len() == 1
                {
                    return Ok(());
                }
                self.touch(zone, &u.name, u.rtype, tx);
                if let Some(d) = self.data_mut(zone, &u.name) {
                    d.remove_record(u.rtype, &u.rdata);
                }
            }
            _ => self.add_update_rr(zone, u, additional, comment, tx)?,
        }
        Ok(())
    }

    /// Adds to an RRset (class IN). A CNAME where other data exists, or other data where a
    /// CNAME exists, is ignored; a CNAME or DNAME replaces the existing one; an SOA replaces the
    /// current one only when its serial is newer (RFC 2136 section 3.4.2.2).
    fn add_update_rr(
        &mut self,
        zone: &Name,
        u: &ResourceRecord,
        additional: &[ResourceRecord],
        comment: &str,
        tx: &mut Transaction,
    ) -> Result<(), ZoneError> {
        let mut info = RecordInfo::with_comments(comment);
        match u.rtype {
            Rtype::SOA => {
                if u.name != *zone {
                    return Ok(());
                }
                let current = match &tx.new_soa {
                    Some((r, _)) => soa_of(r).cloned(),
                    None => self.apex(zone).and_then(|a| a.soa_data()).cloned(),
                };
                let (Some(current), Some(new)) = (current, soa_of(u)) else {
                    return Ok(());
                };
                if Serial(new.serial).partial_cmp(&Serial(current.serial))
                    != Some(std::cmp::Ordering::Greater)
                {
                    return Ok(());
                }
                if u.ttl > new.expire {
                    return Err(ZoneError::invalid(
                        "cannot set record: TTL cannot be greater than SOA EXPIRE",
                    ));
                }
                if new.retry > new.refresh {
                    return Err(ZoneError::invalid(
                        "cannot set record: SOA RETRY cannot be greater than SOA REFRESH",
                    ));
                }
                if new.refresh > new.expire {
                    return Err(ZoneError::invalid(
                        "cannot set record: SOA REFRESH cannot be greater than SOA EXPIRE",
                    ));
                }
                self.check_record(zone, u, &info, "set records")?;
                info.soa_serial_date_scheme = self
                    .apex(zone)
                    .and_then(|a| a.data.rrset(Rtype::SOA))
                    .and_then(|s| s.info().first())
                    .is_some_and(|i| i.soa_serial_date_scheme);
                tx.new_soa = Some((u.clone(), info));
            }
            Rtype::CNAME | Rtype::DNAME => {
                if u.rtype == Rtype::CNAME
                    && self.name_in_use(zone, &u.name)
                    && self.update_rrset(zone, &u.name, Rtype::CNAME).is_empty()
                {
                    return Ok(());
                }
                // The same record again is a duplicate: no change (its comment and time stay).
                if let [old] = self.update_rrset(zone, &u.name, u.rtype)
                    && old.ttl == u.ttl
                    && old.rdata == u.rdata
                {
                    return Ok(());
                }
                self.check_record(zone, u, &info, "set records")?;
                self.touch(zone, &u.name, u.rtype, tx);
                self.data_or_add(zone, &u.name)?
                    .set_rrset(u.rtype, RecordSet::new(vec![u.clone()], vec![info]))?;
            }
            _ => {
                if !self.update_rrset(zone, &u.name, Rtype::CNAME).is_empty() {
                    return Ok(());
                }
                if u.rtype == Rtype::APP {
                    return Err(ZoneError::invalid(
                        "APP records cannot be added by dynamic updates",
                    ));
                }
                if u.rtype == Rtype::NS {
                    info.glue = glue_for(u, additional);
                }
                self.check_record(zone, u, &info, "add record")?;
                self.touch(zone, &u.name, u.rtype, tx);
                self.data_or_add(zone, &u.name)?
                    .add_record(u.clone(), info)?;
            }
        }
        Ok(())
    }

    /// Commits the difference between the touched RRsets and their originals as one change.
    fn commit_update(&mut self, zone: &Name, tx: &mut Transaction) -> Result<bool, ZoneError> {
        let mut names: Vec<&Name> = tx.originals.iter().map(|(n, _, _)| n).collect();
        names.dedup();
        for name in names {
            self.tidy(zone, name);
        }
        let same = |a: &ResourceRecord, b: &ResourceRecord| a.rdata == b.rdata && a.ttl == b.ttl;
        let (mut deleted, mut added): (Changes, Changes) = (Vec::new(), Vec::new());
        for (name, rtype, original) in &tx.originals {
            let original = original.clone().unwrap_or_default();
            let current = self
                .data(zone, name)
                .and_then(|d| d.rrset(*rtype))
                .cloned()
                .unwrap_or_default();
            for (r, i) in original.iter() {
                if !current.records().iter().any(|c| same(c, r)) {
                    deleted.push((r.clone(), i.clone()));
                }
            }
            for (r, i) in current.iter() {
                if !original.records().iter().any(|o| same(o, r)) {
                    added.push((r.clone(), i.clone()));
                }
            }
        }
        if let Some(soa) = tx.new_soa.take() {
            added.push(soa);
        }
        if deleted.is_empty() && added.is_empty() {
            return Ok(false);
        }
        self.commit(zone, deleted, added)?;
        Ok(true)
    }

    fn rollback_update(&mut self, zone: &Name, tx: &Transaction) {
        // Remove first, then restore, so a restored CNAME never meets data added beside it.
        for (name, rtype, _) in &tx.originals {
            if let Some(d) = self.data_mut(zone, name) {
                d.remove_rrset(*rtype);
            }
        }
        for (name, rtype, original) in &tx.originals {
            if let Some(set) = original
                && let Ok(d) = self.data_or_add(zone, name)
            {
                d.entries.push((*rtype, set.clone()));
            }
        }
        for (name, _, _) in &tx.originals {
            self.tidy(zone, name);
        }
    }
}

#[cfg(test)]
mod tests;
