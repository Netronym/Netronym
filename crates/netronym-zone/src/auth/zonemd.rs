//! Zone digest verification (ZONEMD, RFC 8976).
//!
//! Derived from Technitium DNS Server `Zones/SecondaryZone.cs` `ValidateZoneAsync` and
//! `SerializeZoneTo`: the SIMPLE scheme with SHA384 or SHA512 over the zone's records in canonical
//! form and order, NS glue included, the apex ZONEMD RRset and RRSIGs covering it left out.
//! Duplicate RRs are digested once (RFC 8976 section 3.3.1.1).
//!
//! Signed zones (RFC 8976 section 4): the ZONEMD and SOA RRsets must verify under the apex
//! DNSKEY RRset, which must verify with its own keys and, when the parent's DS RRset is known
//! securely, with a key that DS covers.

use netronym_dnssec::digest::dnskey_matches_ds;
use netronym_dnssec::rrsig::{CryptoBudget, verify_rrset};
use netronym_proto::rdata::{Ds, Zonemd};
use netronym_proto::wire::Writer;
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};
use sha2::{Digest, Sha384, Sha512};

use super::AuthZones;
use super::manage::soa_of;

/// ZONEMD scheme SIMPLE.
pub const ZONEMD_SCHEME_SIMPLE: u8 = 1;
pub const ZONEMD_SHA384: u8 = 1;
pub const ZONEMD_SHA512: u8 = 2;

/// What is known about the zone's DS RRset at the parent, for the signature checks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ParentDs {
    /// Not known (no lookup, or no validated answer): the zone's keys are checked against
    /// themselves only.
    #[default]
    Unknown,
    /// The parent proves there is no DS: the zone is insecure, its own keys are all there is.
    None,
    /// The validated DS RRset: the DNSKEY RRset must be signed by a key it covers.
    Secure(Vec<Ds>),
}

/// The outcome of checking a zone against its ZONEMD records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZonemdOutcome {
    /// The zone has no apex ZONEMD RRset; nothing to verify.
    Absent,
    Valid,
    Invalid(String),
}

impl ZonemdOutcome {
    pub fn failed(&self) -> bool {
        matches!(self, ZonemdOutcome::Invalid(_))
    }
}

/// One record in canonical form: owner, then the canonical RDATA for ordering.
struct Canon {
    owner: Name,
    rtype: Rtype,
    rdata: Vec<u8>,
    wire: Vec<u8>,
}

fn canonical(r: &ResourceRecord) -> Option<Canon> {
    let rdata = r.rdata.to_canonical_wire().ok()?;
    let owner = r.name.to_lowercase();
    let mut w = Writer::new();
    w.bytes(owner.as_wire());
    w.u16(r.rtype.0);
    w.u16(r.class.0);
    w.u32(r.ttl);
    w.u16(u16::try_from(rdata.len()).ok()?);
    w.bytes(&rdata);
    Some(Canon {
        owner,
        rtype: r.rtype,
        rdata,
        wire: w.into_bytes(),
    })
}

impl AuthZones {
    /// The records digested by the SIMPLE scheme, in canonical order without duplicates.
    fn zonemd_records(&self, zone: &Name) -> Vec<Canon> {
        let mut records: Vec<ResourceRecord> = Vec::new();
        for (r, info) in self.zone_records(zone) {
            let apex = r.name == *zone;
            match &r.rdata {
                Rdata::Zonemd(_) if apex => continue,
                Rdata::Rrsig(s) if apex && s.type_covered == Rtype::ZONEMD => continue,
                _ => {}
            }
            if r.rtype == Rtype::NS {
                records.extend(info.glue.iter().cloned());
            }
            records.push(r);
        }
        let mut canon: Vec<Canon> = records.iter().filter_map(canonical).collect();
        canon.sort_by(|a, b| {
            a.owner
                .canonical_cmp(&b.owner)
                .then(a.rtype.0.cmp(&b.rtype.0))
                .then_with(|| a.rdata.cmp(&b.rdata))
        });
        canon.dedup_by(|a, b| a.wire == b.wire);
        canon
    }

    /// The SIMPLE-scheme digest of `zone` with `hash_algorithm` (1 SHA384, 2 SHA512).
    pub fn zone_digest(&self, zone: &Name, hash_algorithm: u8) -> Option<Vec<u8>> {
        self.apex(zone)?;
        let records = self.zonemd_records(zone);
        match hash_algorithm {
            ZONEMD_SHA384 => {
                let mut h = Sha384::new();
                records.iter().for_each(|c| h.update(&c.wire));
                Some(h.finalize().to_vec())
            }
            ZONEMD_SHA512 => {
                let mut h = Sha512::new();
                records.iter().for_each(|c| h.update(&c.wire));
                Some(h.finalize().to_vec())
            }
            _ => None,
        }
    }

    /// Verifies the zone and records the result in its `validation_failed` state.
    pub fn verify_and_mark(&mut self, zone: &Name, parent: &ParentDs) -> ZonemdOutcome {
        let outcome = self.validate_zonemd_with(zone, parent);
        if let Some(a) = self.apex_zone_mut(zone) {
            a.validation_failed = outcome.failed();
        }
        outcome
    }

    /// Clears a zone's ZONEMD failure (validation switched off).
    pub fn clear_validation_failure(&mut self, zone: &Name) {
        if let Some(a) = self.apex_zone_mut(zone) {
            a.validation_failed = false;
        }
    }

    /// A ZONEMD record whose serial matches the SOA, with the
    /// SIMPLE scheme and a supported hash of the right length, must match the computed digest.
    /// The ZONEMD and SOA are read from the zone, with the signature checks of
    /// `check_zonemd_signatures`.
    pub fn validate_zonemd(&self, zone: &Name) -> ZonemdOutcome {
        self.validate_zonemd_with(zone, &ParentDs::Unknown)
    }

    /// The RFC 8976 section 4 signature checks of a signed zone (one with an apex DNSKEY RRset
    /// or a signed ZONEMD).
    fn check_zonemd_signatures(&self, zone: &Name, parent: &ParentDs) -> Result<(), String> {
        let Some(apex) = self.apex(zone) else {
            return Err("zone not found".into());
        };
        let rrsigs = |t: Rtype| -> Vec<ResourceRecord> {
            apex.data
                .get_records(Rtype::RRSIG)
                .iter()
                .filter(|r| matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == t))
                .cloned()
                .collect()
        };
        let dnskeys = apex.data.get_records(Rtype::DNSKEY);
        let signed = !dnskeys.is_empty() || !rrsigs(Rtype::ZONEMD).is_empty();
        if !signed {
            if let ParentDs::Secure(_) = parent {
                return Err("the parent has a DS RRset but the zone is not signed".into());
            }
            return Ok(());
        }
        if dnskeys.is_empty() {
            return Err("the ZONEMD RRset is signed but the zone has no DNSKEY RRset".into());
        }
        let now = crate::record::now_secs();
        let mut budget = CryptoBudget::default();
        let trusted: Vec<ResourceRecord> = match parent {
            ParentDs::Secure(ds) => dnskeys
                .iter()
                .filter(|r| match &r.rdata {
                    Rdata::Dnskey(k) => ds.iter().any(|d| {
                        d.key_tag == k.key_tag()
                            && d.algorithm == k.algorithm
                            && dnskey_matches_ds(zone, k, d)
                    }),
                    _ => false,
                })
                .cloned()
                .collect(),
            _ => dnskeys.to_vec(),
        };
        if trusted.is_empty() {
            return Err("no DNSKEY matches the parent's DS RRset".into());
        }
        verify_rrset(dnskeys, &rrsigs(Rtype::DNSKEY), &trusted, now, &mut budget)
            .map_err(|e| format!("the DNSKEY RRset does not verify: {e}"))?;
        for t in [Rtype::SOA, Rtype::ZONEMD] {
            verify_rrset(
                apex.data.get_records(t),
                &rrsigs(t),
                dnskeys,
                now,
                &mut budget,
            )
            .map_err(|e| format!("the {t} RRset does not verify: {e}"))?;
        }
        Ok(())
    }

    /// `validate_zonemd` with what is known about the parent's DS RRset.
    pub fn validate_zonemd_with(&self, zone: &Name, parent: &ParentDs) -> ZonemdOutcome {
        let Some(apex) = self.apex(zone) else {
            return ZonemdOutcome::Invalid("zone not found".into());
        };
        let zonemds: Vec<&Zonemd> = apex
            .data
            .get_records(Rtype::ZONEMD)
            .iter()
            .filter_map(|r| match &r.rdata {
                Rdata::Zonemd(z) => Some(z),
                _ => None,
            })
            .collect();
        if zonemds.is_empty() {
            return ZonemdOutcome::Absent;
        }
        for (i, a) in zonemds.iter().enumerate() {
            if zonemds[i + 1..]
                .iter()
                .any(|b| a.scheme == b.scheme && a.hash_algorithm == b.hash_algorithm)
            {
                return ZonemdOutcome::Invalid(
                    "the ZONEMD RRset has more than one record with the same scheme and hash \
                     algorithm"
                        .into(),
                );
            }
        }
        if let Err(why) = self.check_zonemd_signatures(zone, parent) {
            return ZonemdOutcome::Invalid(why);
        }
        let Some(serial) = apex.soa().and_then(soa_of).map(|s| s.serial) else {
            return ZonemdOutcome::Invalid("the zone has no SOA record".into());
        };
        let mut computed: [Option<Vec<u8>>; 2] = [None, None];
        for z in zonemds {
            if z.serial != serial || z.scheme != ZONEMD_SCHEME_SIMPLE {
                continue;
            }
            let (slot, len) = match z.hash_algorithm {
                ZONEMD_SHA384 => (0, 48),
                ZONEMD_SHA512 => (1, 64),
                _ => continue,
            };
            if z.digest.len() != len {
                continue;
            }
            if computed[slot].is_none() {
                computed[slot] = self.zone_digest(zone, z.hash_algorithm);
            }
            if computed[slot].as_deref() == Some(z.digest.as_slice()) {
                return ZonemdOutcome::Valid;
            }
        }
        ZonemdOutcome::Invalid("none of the ZONEMD records validate the zone".into())
    }
}

#[cfg(test)]
mod tests;
