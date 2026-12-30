//! Zone transfer record lists and zone name servers.
//!
//! Derived from Technitium DNS Server `ZoneManagers/AuthZoneManager.cs`
//! (`QueryZoneTransferRecords`, `QueryIncrementalZoneTransferRecords`,
//! `CondenseIncrementalZoneTransferRecords`) and the name server listing of `Zones/ApexZone.cs`
//! (`GetResolvedSecondaryNameServerAddressesAsync`, `GetAllResolvedNameServerAddressesAsync`,
//! without the address lookups, which need the server).

use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::AuthZones;
use crate::options::ZoneKind;

/// A zone name server: its host name and the glue stored with its NS record (empty when the
/// address must be looked up).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneNameServer {
    pub host: Name,
    pub glue: Vec<ResourceRecord>,
}

fn soa_serial(r: &ResourceRecord) -> Option<u32> {
    match &r.rdata {
        Rdata::Soa(s) => Some(s.serial),
        _ => None,
    }
}

impl AuthZones {
    /// Zone types that can be transferred from this server (primary, secondary,
    /// forwarder and catalog).
    pub fn is_transferable(kind: ZoneKind) -> bool {
        matches!(
            kind,
            ZoneKind::Primary | ZoneKind::Secondary | ZoneKind::Forwarder | ZoneKind::Catalog
        )
    }

    /// The enabled NS records at the apex of `zone`; `secondaries_only` skips the SOA MNAME
    /// host (the primary).
    pub fn zone_name_servers(&self, zone: &Name, secondaries_only: bool) -> Vec<ZoneNameServer> {
        let Some(apex) = self.apex(zone) else {
            return Vec::new();
        };
        let primary = apex.soa_data().map(|s| s.mname.clone());
        let Some(set) = apex.data.rrset(Rtype::NS) else {
            return Vec::new();
        };
        set.iter()
            .filter(|(_, i)| !i.disabled)
            .filter_map(|(r, i)| match &r.rdata {
                Rdata::Ns(host) => Some(ZoneNameServer {
                    host: host.clone(),
                    glue: i.glue.clone(),
                }),
                _ => None,
            })
            .filter(|ns| !(secondaries_only && primary.as_ref() == Some(&ns.host)))
            .collect()
    }

    /// SOA, every enabled record (NS records followed by
    /// their glue), SOA. `None` when the zone does not exist or has no SOA.
    pub fn zone_transfer_records(&self, zone: &Name) -> Option<Vec<ResourceRecord>> {
        let soa = self.apex(zone)?.soa()?.clone();
        let mut out = vec![soa.clone()];
        for (r, info) in self.zone_records(zone) {
            if info.disabled || r.rtype == Rtype::SOA {
                continue;
            }
            out.push(r);
            out.extend(info.glue);
        }
        out.push(soa);
        Some(out)
    }

    /// A single SOA when the client is current,
    /// the condensed history since the client's serial (RFC 1995), or a full transfer when the
    /// history does not reach back that far.
    pub fn incremental_transfer_records(
        &self,
        zone: &Name,
        client_soa: &ResourceRecord,
    ) -> Option<Vec<ResourceRecord>> {
        let apex = self.apex(zone)?;
        let current = apex.soa()?.clone();
        let client_serial = soa_serial(client_soa)?;
        if Some(client_serial) == soa_serial(&current) {
            return Some(vec![current]);
        }
        let history = &apex.history;
        let mut index = 0;
        while index < history.len() {
            if soa_serial(&history[index].record) == Some(client_serial) {
                break;
            }
            // Skip to the next difference sequence, which starts at the third SOA from here.
            index += 1;
            let mut soa_count = 1;
            while index < history.len() {
                if history[index].record.rtype == Rtype::SOA {
                    soa_count += 1;
                    if soa_count == 3 {
                        break;
                    }
                }
                index += 1;
            }
        }
        if index >= history.len() {
            return self.zone_transfer_records(zone);
        }
        let mut xfr = Vec::with_capacity(history.len() - index + 2);
        xfr.push(current.clone());
        xfr.extend(history[index..].iter().map(|h| h.record.clone()));
        xfr.push(current);
        // A history that does not chain up falls back to a full transfer.
        condense(zone, client_serial, &xfr).or_else(|| self.zone_transfer_records(zone))
    }
}

/// Merges consecutive difference sequences
/// into one, so a record added and later removed does not appear at all. Out-of-zone address
/// records (glue for out-of-zone names) are kept in separate lists. `None`
/// when the sequences do not chain: the first deleted SOA must carry `current_serial` and each
/// later one the previous added serial.
pub fn condense(
    zone: &Name,
    current_serial: u32,
    xfr: &[ResourceRecord],
) -> Option<Vec<ResourceRecord>> {
    let first = xfr.first()?.clone();
    let last = xfr.last()?.clone();
    if xfr.len() < 2 {
        return None;
    }
    let mut first_deleted_soa: Option<ResourceRecord> = None;
    let mut last_added_soa: Option<ResourceRecord> = None;
    let (mut deleted, mut deleted_glue, mut added, mut added_glue): (
        Vec<ResourceRecord>,
        Vec<ResourceRecord>,
        Vec<ResourceRecord>,
        Vec<ResourceRecord>,
    ) = Default::default();
    let in_zone = |r: &ResourceRecord| zone.is_root() || r.name.is_subdomain_of(zone);
    let is_addr = |r: &ResourceRecord| matches!(r.rtype, Rtype::A | Rtype::AAAA);
    // `toward` gains `r` unless `from` held it (then the two cancel out).
    fn apply(r: &ResourceRecord, from: &mut Vec<ResourceRecord>, toward: &mut Vec<ResourceRecord>) {
        if let Some(i) = from.iter().position(|x| x == r) {
            from.remove(i);
        } else if !toward.contains(r) {
            toward.push(r.clone());
        }
    }
    let count = xfr.len() - 1;
    let mut index = 1;
    let mut expect = current_serial;
    while index < count {
        let deleted_soa = &xfr[index];
        if deleted_soa.rtype != Rtype::SOA
            || deleted_soa.name != *zone
            || soa_serial(deleted_soa) != Some(expect)
        {
            return None;
        }
        first_deleted_soa.get_or_insert_with(|| deleted_soa.clone());
        index += 1;
        while index < count && xfr[index].rtype != Rtype::SOA {
            let r = &xfr[index];
            if in_zone(r) && !(zone.is_root() && is_addr(r)) {
                apply(r, &mut added, &mut deleted);
            } else if is_addr(r) {
                apply(r, &mut added_glue, &mut deleted_glue);
            }
            index += 1;
        }
        let added_soa = xfr.get(index)?;
        if added_soa.rtype != Rtype::SOA || added_soa.name != *zone {
            return None;
        }
        last_added_soa = Some(added_soa.clone());
        expect = soa_serial(added_soa)?;
        index += 1;
        while index < count && xfr[index].rtype != Rtype::SOA {
            let r = &xfr[index];
            if in_zone(r) && !(zone.is_root() && is_addr(r)) {
                apply(r, &mut deleted, &mut added);
            } else if is_addr(r) {
                apply(r, &mut deleted_glue, &mut added_glue);
            }
            index += 1;
        }
    }
    let mut out =
        Vec::with_capacity(4 + deleted.len() + deleted_glue.len() + added.len() + added_glue.len());
    out.push(first);
    out.push(first_deleted_soa?);
    out.extend(deleted);
    out.extend(deleted_glue);
    out.push(last_added_soa?);
    out.extend(added);
    out.extend(added_glue);
    out.push(last);
    Some(out)
}

#[cfg(test)]
mod tests;
