//! NSEC/NSEC3 proofs of non-existence in authoritative answers.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/Trees/AuthZoneTree.cs`
//! (`FindNSecProofOfNonExistenceNxDomain`, `FindNSecProofOfNonExistenceNoData`,
//! `FindNSec3ProofOfNonExistenceNxDomain`, `FindNSec3ProofOfNonExistenceNoData`) (GPL-3.0),
//! translated to Rust and modified.
//!
//! The NSEC/NSEC3 records come from the zone data (signed zones loaded from files or received by
//! zone transfer). Proofs are found by scanning the zone's NSEC/NSEC3 records for the one
//! covering a name instead of walking the tree for the previous name; for a
//! correct chain both give the same record.

use netronym_dnssec::denial::{is_covered, nsec_wildcard_for};
use netronym_dnssec::nsec3::hashed_owner_label;
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::{ApexZone, AuthZoneRef, AuthZones};

fn push_unique(out: &mut Vec<ResourceRecord>, records: Vec<ResourceRecord>) {
    for r in records {
        if !out.contains(&r) {
            out.push(r);
        }
    }
}

impl AuthZones {
    /// The `rtype` records (with their RRSIGs) of every name in the zone `apex`, by owner.
    fn zone_rrsets(&self, apex: &ApexZone, rtype: Rtype) -> Vec<Vec<ResourceRecord>> {
        let origin = apex.name();
        self.tree
            .iter_subtree(origin)
            .filter_map(|(name, node)| {
                if name == *origin {
                    return Some(apex.data.query_records(rtype, true));
                }
                node.parent_side
                    .as_ref()
                    .filter(|s| s.zone == *origin)
                    .map(|s| s.data.query_records(rtype, true))
            })
            .filter(|r| r.first().is_some_and(|f| f.rtype == rtype))
            .collect()
    }

    /// The `rtype` records at `name` in the zone `apex` (with RRSIGs).
    fn rrset_at(&self, apex: &ApexZone, name: &Name, rtype: Rtype) -> Vec<ResourceRecord> {
        if name == apex.name() {
            return apex.data.query_records(rtype, true);
        }
        self.tree
            .get(name)
            .and_then(|n| n.parent_side.as_ref())
            .filter(|s| s.zone == *apex.name())
            .map(|s| s.data.query_records(rtype, true))
            .unwrap_or_default()
    }

    /// The NSEC covering `name`.
    fn nsec_cover(&self, apex: &ApexZone, name: &Name) -> Option<Vec<ResourceRecord>> {
        self.zone_rrsets(apex, Rtype::NSEC).into_iter().find(|set| {
            set.iter().any(|r| match &r.rdata {
                Rdata::Nsec(n) => is_covered(&r.name, &n.next_domain, name),
                _ => false,
            })
        })
    }

    /// The NSEC3 owner name for `name` in the zone `apex`, using its NSEC3PARAM.
    fn nsec3_owner(&self, apex: &ApexZone, name: &Name) -> Option<Name> {
        let param = apex.data.get_records(Rtype::NSEC3PARAM).first().cloned()?;
        let Rdata::Nsec3Param(p) = &param.rdata else {
            return None;
        };
        let label = hashed_owner_label(name, p.hash_algorithm, p.iterations, &p.salt)?;
        apex.name().prepend(label.as_bytes()).ok()
    }

    /// The NSEC3 covering the hashed owner name `hashed`.
    fn nsec3_cover(&self, apex: &ApexZone, hashed: &Name) -> Option<Vec<ResourceRecord>> {
        self.zone_rrsets(apex, Rtype::NSEC3)
            .into_iter()
            .find(|set| {
                set.iter().any(|r| match &r.rdata {
                    Rdata::Nsec3(n) => {
                        let next = data_encoding_label(&n.next_hashed_owner);
                        apex.name()
                            .prepend(next.as_bytes())
                            .is_ok_and(|next| is_covered(&r.name, &next, hashed))
                    }
                    _ => false,
                })
            })
    }

    /// Whether `name` exists in the zone `apex` with records other than NSEC3 (RFC 5155 section
    /// 7.2.8).
    fn exists_in_zone(&self, apex: &ApexZone, name: &Name) -> bool {
        if name == apex.name() {
            return true;
        }
        self.tree
            .get(name)
            .and_then(|n| n.parent_side.as_ref())
            .is_some_and(|s| {
                s.zone == *apex.name()
                    && s.data
                        .entries()
                        .any(|(t, _)| !matches!(t, Rtype::NSEC3 | Rtype::RRSIG))
            })
    }

    /// NSEC/NSEC3 proof that `qname` does not exist. `wildcard` is set for a wildcard answer (and
    /// for an empty non-terminal), where only the cover of the name itself is needed.
    pub(super) fn nxdomain_proof(
        &self,
        qname: &Name,
        apex: &ApexZone,
        wildcard: bool,
    ) -> Vec<ResourceRecord> {
        if apex.data.get_records(Rtype::NSEC3PARAM).is_empty() {
            self.nsec_nxdomain(qname, apex, wildcard)
        } else {
            self.nsec3_nxdomain(qname, apex, wildcard)
        }
    }

    fn nsec_nxdomain(&self, qname: &Name, apex: &ApexZone, wildcard: bool) -> Vec<ResourceRecord> {
        let mut out = Vec::new();
        let Some(cover) = self.nsec_cover(apex, qname) else {
            return out;
        };
        let first = cover.iter().find(|r| r.rtype == Rtype::NSEC).cloned();
        push_unique(&mut out, cover);
        if wildcard {
            return out;
        }
        if let Some(r) = first
            && let Rdata::Nsec(n) = &r.rdata
        {
            let w = nsec_wildcard_for(&r.name, &n.next_domain, qname);
            if !is_covered(&r.name, &n.next_domain, &w)
                && let Some(c) = self.nsec_cover(apex, &w)
            {
                push_unique(&mut out, c);
            }
        }
        out
    }

    fn nsec3_nxdomain(&self, qname: &Name, apex: &ApexZone, wildcard: bool) -> Vec<ResourceRecord> {
        let mut out = Vec::new();
        let origin = apex.name();
        // The closest existing ancestor (a wildcard answer's closest encloser is the wildcard's
        // parent, which is an ancestor of the name too).
        let mut encloser = qname.parent();
        while let Some(e) = &encloser {
            if !e.is_subdomain_of(origin) {
                return out;
            }
            if self.exists_in_zone(apex, e) {
                break;
            }
            encloser = e.parent();
        }
        let Some(mut encloser) = encloser else {
            return out;
        };
        // Move down through empty non-terminals, which have NSEC3 records.
        let hashed_next_closer = loop {
            let next_closer = qname.trim_to(encloser.label_count() + 1);
            let Some(hashed) = self.nsec3_owner(apex, &next_closer) else {
                return out;
            };
            let at = self.rrset_at(apex, &hashed, Rtype::NSEC3);
            if at.is_empty() {
                break hashed;
            }
            encloser = next_closer;
            if encloser == *qname {
                return at;
            }
        };
        if wildcard {
            if let Some(c) = self.nsec3_cover(apex, &hashed_next_closer) {
                push_unique(&mut out, c);
            }
            return out;
        }
        let Some(hashed_encloser) = self.nsec3_owner(apex, &encloser) else {
            return out;
        };
        let encloser_proof = self.rrset_at(apex, &hashed_encloser, Rtype::NSEC3);
        let Some(proof) = encloser_proof
            .iter()
            .find(|r| r.rtype == Rtype::NSEC3)
            .cloned()
        else {
            return out;
        };
        push_unique(&mut out, encloser_proof);
        let covers = |h: &Name| match &proof.rdata {
            Rdata::Nsec3(n) => origin
                .prepend(data_encoding_label(&n.next_hashed_owner).as_bytes())
                .is_ok_and(|next| is_covered(&proof.name, &next, h)),
            _ => false,
        };
        if !covers(&hashed_next_closer)
            && let Some(c) = self.nsec3_cover(apex, &hashed_next_closer)
        {
            push_unique(&mut out, c);
        }
        if let Ok(w) = encloser.prepend(b"*")
            && let Some(hashed_w) = self.nsec3_owner(apex, &w)
            && !covers(&hashed_w)
            && let Some(c) = self.nsec3_cover(apex, &hashed_w)
        {
            push_unique(&mut out, c);
        }
        out
    }

    /// NSEC/NSEC3 NODATA proof for `qname` found at `zone`.
    pub(super) fn nodata_proof(
        &self,
        qname: &Name,
        zone: AuthZoneRef<'_>,
        apex: &ApexZone,
    ) -> Vec<ResourceRecord> {
        let zone_name = zone.name();
        let mut out = Vec::new();
        if apex.data.get_records(Rtype::NSEC3PARAM).is_empty() {
            if zone_name.is_wildcard()
                && let Some(c) = self.nsec_cover(apex, qname)
            {
                // The validator cannot match the name to the wildcard's NSEC by itself.
                push_unique(&mut out, c);
            }
            push_unique(&mut out, zone.data().query_records(Rtype::NSEC, true));
            return out;
        }
        if zone_name.is_wildcard() {
            let encloser = zone_name.parent().unwrap_or_else(Name::root);
            if let Some(h) = self.nsec3_owner(apex, &encloser) {
                let at = self.rrset_at(apex, &h, Rtype::NSEC3);
                if !at.is_empty() {
                    push_unique(&mut out, at);
                    if let Some(hq) = self.nsec3_owner(apex, qname)
                        && let Some(c) = self.nsec3_cover(apex, &hq)
                    {
                        push_unique(&mut out, c);
                    }
                }
            }
        }
        let Some(h) = self.nsec3_owner(apex, zone_name) else {
            return out;
        };
        let at = self.rrset_at(apex, &h, Rtype::NSEC3);
        if at.is_empty() {
            // Probably a query for an NSEC3 owner name itself.
            return self.nsec3_nxdomain(zone_name, apex, false);
        }
        push_unique(&mut out, at);
        out
    }
}

fn data_encoding_label(hash: &[u8]) -> String {
    netronym_dnssec::nsec3::base32hex(hash)
}
