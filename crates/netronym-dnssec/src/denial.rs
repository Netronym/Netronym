//! Authenticated denial of existence: NSEC (RFC 4035 section 5.4, RFC 7129) and NSEC3
//! (RFC 5155 section 8) proofs.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/ResourceRecords/DnsNSECRecordData.cs`
//! (`GetValidatedProofOfNonExistence`) and
//! `TechnitiumLibrary.Net/Dns/ResourceRecords/DnsNSEC3RecordData.cs`
//! (`GetValidatedProofOfNonExistenceAsync`) (GPL-3.0). The records passed in must already have
//! validated signatures; these functions only check what the records prove.

use netronym_proto::rdata::{Nsec3, TypeBitmap};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use crate::nsec3::hashed_owner_label;

/// Highest NSEC3 iteration count accepted (RFC 9276 section 3.2).
pub const MAX_NSEC3_ITERATIONS: u16 = 100;

/// Closest encloser hashes allowed per resolution (CVE-2023-50868 mitigation).
pub const MAX_NSEC3_HASHES: u32 = 8 * 16;

/// What the NSEC/NSEC3 records of a response prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    NoProof,
    NxDomain,
    NoData,
    RecordSetExists,
    OptOut,
    InsecureDelegation,
    UnsupportedNsec3Iterations,
    TooManyNsec3Hashes,
}

/// Limits closest encloser hashing over a resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nsec3Budget {
    pub remaining_hashes: u32,
}

impl Default for Nsec3Budget {
    fn default() -> Self {
        Nsec3Budget {
            remaining_hashes: MAX_NSEC3_HASHES,
        }
    }
}

fn types_proof(types: &TypeBitmap, check: Rtype) -> Proof {
    if check == Rtype::DS && is_insecure_delegation(types) {
        return Proof::InsecureDelegation;
    }
    if types.contains(check) || types.contains(Rtype::CNAME) {
        Proof::RecordSetExists
    } else {
        Proof::NoData
    }
}

/// A delegation without DS.
fn is_insecure_delegation(types: &TypeBitmap) -> bool {
    types.contains(Rtype::NS) && !types.contains(Rtype::DS) && !types.contains(Rtype::SOA)
}

/// An NSEC/NSEC3 from the parent side of a zone cut, which
/// cannot prove anything below the cut but DS.
fn is_ancestor_delegation(types: &TypeBitmap) -> bool {
    types.contains(Rtype::NS) && !types.contains(Rtype::SOA)
}

/// `name` lies strictly between `owner` and `next` in canonical order
/// (the last NSEC of a chain wraps around).
pub fn is_covered(owner: &Name, next: &Name, name: &Name) -> bool {
    use std::cmp::Ordering::{Greater, Less};
    let x = owner.canonical_cmp(name);
    let y = next.canonical_cmp(name);
    if owner.canonical_cmp(next) == Less {
        x == Less && y == Greater
    } else {
        (x == Less && y == Less) || (x == Greater && y == Greater)
    }
}

/// `*.` plus the labels `a` and `b` share on the right.
fn wildcard_of_common_suffix(a: &Name, b: &Name) -> Name {
    let la: Vec<&[u8]> = a.labels().collect();
    let lb: Vec<&[u8]> = b.labels().collect();
    let common = la
        .iter()
        .rev()
        .zip(lb.iter().rev())
        .take_while(|(x, y)| x.eq_ignore_ascii_case(y))
        .count();
    a.trim_to(common)
        .prepend(b"*")
        .unwrap_or_else(|_| Name::root())
}

/// The source of synthesis a covering NSEC
/// implies for `nxdomain`, from whichever end of the NSEC shares more labels with it.
pub fn nsec_wildcard_for(owner: &Name, next: &Name, nxdomain: &Name) -> Name {
    let w1 = wildcard_of_common_suffix(owner, nxdomain);
    let w2 = wildcard_of_common_suffix(next, nxdomain);
    if w1.label_count() > w2.label_count() {
        w1
    } else {
        w2
    }
}

fn nsecs(
    records: &[ResourceRecord],
) -> impl Iterator<Item = (&Name, &netronym_proto::rdata::Nsec)> {
    records.iter().filter_map(|r| match &r.rdata {
        Rdata::Nsec(n) if r.rtype == Rtype::NSEC => Some((&r.name, n)),
        _ => None,
    })
}

/// Checks an NSEC proof of non-existence. `wildcard_answer` is set when
/// proving that a wildcard expansion was allowed (the queried name must not exist).
pub fn nsec_proof(
    records: &[ResourceRecord],
    domain: &Name,
    qtype: Rtype,
    wildcard_answer: bool,
) -> Proof {
    let mut wildcard = None;
    for (owner, nsec) in nsecs(records) {
        if owner == domain {
            if qtype != Rtype::DS && is_ancestor_delegation(&nsec.types) {
                continue;
            }
            return types_proof(&nsec.types, qtype);
        }
        if is_covered(owner, &nsec.next_domain, domain) {
            if nsec.next_domain != *domain && nsec.next_domain.is_subdomain_of(domain) {
                // `domain` is an empty non-terminal.
                return Proof::NoData;
            }
            if wildcard_answer {
                return Proof::NxDomain;
            }
            wildcard = Some(nsec_wildcard_for(owner, &nsec.next_domain, domain));
            break;
        }
    }
    let Some(wildcard) = wildcard else {
        return Proof::NoProof;
    };
    for (owner, nsec) in nsecs(records) {
        if *owner == wildcard {
            if qtype != Rtype::DS && is_ancestor_delegation(&nsec.types) {
                continue;
            }
            return types_proof(&nsec.types, qtype);
        }
        if is_covered(owner, &nsec.next_domain, &wildcard) {
            if nsec.next_domain != wildcard && nsec.next_domain.is_subdomain_of(&wildcard) {
                return Proof::NoData;
            }
            return Proof::NxDomain;
        }
    }
    Proof::NoProof
}

fn nsec3s(records: &[ResourceRecord]) -> impl Iterator<Item = (&Name, &Nsec3)> {
    records.iter().filter_map(|r| match &r.rdata {
        Rdata::Nsec3(n) if r.rtype == Rtype::NSEC3 => Some((&r.name, n)),
        _ => None,
    })
}

/// The zone of an NSEC3 owner name (everything after the hashed label).
fn nsec3_zone(owner: &Name) -> Name {
    owner.parent().unwrap_or_else(Name::root)
}

/// `label.zone` as a name; `None` for a label that does not fit.
fn hashed_name(label: &str, zone: &Name) -> Option<Name> {
    zone.prepend(label.as_bytes()).ok()
}

fn hash_with(nsec3: &Nsec3, name: &Name) -> Option<String> {
    hashed_owner_label(name, nsec3.hash_algorithm, nsec3.iterations, &nsec3.salt)
}

fn next_hashed_name(nsec3: &Nsec3, zone: &Name) -> Option<Name> {
    hashed_name(&crate::nsec3::base32hex(&nsec3.next_hashed_owner), zone)
}

/// Checks an NSEC3 proof of non-existence. For a wildcard answer,
/// `wildcard` holds the next closer name and the zone that signed the expansion.
pub fn nsec3_proof(
    records: &[ResourceRecord],
    domain: &Name,
    qtype: Rtype,
    wildcard: Option<(&Name, &Name)>,
    budget: &mut Nsec3Budget,
) -> Proof {
    let (mut closest_encloser, mut next_closer, mut encloser_zone, mut found) = match wildcard {
        // RFC 5155 section 7.2.6: the expansion itself proves the closest encloser.
        Some((next, zone)) => (
            next.parent().unwrap_or_else(Name::root),
            Some(next.clone()),
            Some(zone.clone()),
            true,
        ),
        None => (domain.clone(), None, None, false),
    };

    while !found {
        let mut hashed: Option<String> = None;
        for (owner, nsec3) in nsec3s(records) {
            if nsec3.iterations > MAX_NSEC3_ITERATIONS {
                return Proof::UnsupportedNsec3Iterations;
            }
            let zone = nsec3_zone(owner);
            if hashed.is_none() {
                if budget.remaining_hashes == 0 {
                    return Proof::TooManyNsec3Hashes;
                }
                budget.remaining_hashes -= 1;
                hashed = hash_with(nsec3, &closest_encloser);
            }
            let Some(label) = &hashed else { continue };
            if hashed_name(label, &zone).is_some_and(|h| h == *owner) {
                if closest_encloser == *domain {
                    if qtype != Rtype::DS && is_ancestor_delegation(&nsec3.types) {
                        continue;
                    }
                    return types_proof(&nsec3.types, qtype);
                }
                encloser_zone = Some(zone);
                found = true;
                break;
            }
        }
        if found {
            break;
        }
        next_closer = Some(closest_encloser.clone());
        match closest_encloser.parent() {
            Some(p) => closest_encloser = p,
            None => return Proof::NoProof,
        }
    }

    let (Some(next_closer), Some(encloser_zone)) = (next_closer, encloser_zone) else {
        return Proof::NoProof;
    };

    // The next closer name must be covered.
    let mut hashed_next_closer: Option<Name> = None;
    let mut covered = false;
    for (owner, nsec3) in nsec3s(records) {
        let Some(next) = next_hashed_name(nsec3, &nsec3_zone(owner)) else {
            continue;
        };
        if hashed_next_closer.is_none() {
            hashed_next_closer =
                hash_with(nsec3, &next_closer).and_then(|l| hashed_name(&l, &encloser_zone));
        }
        let Some(h) = &hashed_next_closer else {
            continue;
        };
        if is_covered(owner, &next, h) {
            if nsec3.flags & Nsec3::FLAG_OPT_OUT != 0 {
                return Proof::OptOut;
            }
            if wildcard.is_some() {
                return Proof::NxDomain;
            }
            covered = true;
            break;
        }
    }
    if !covered {
        return Proof::NoProof;
    }

    // No wildcard at the closest encloser may exist either.
    let Ok(wildcard_name) = closest_encloser.prepend(b"*") else {
        return Proof::NoProof;
    };
    let mut hashed_wildcard: Option<Name> = None;
    for (owner, nsec3) in nsec3s(records) {
        let Some(next) = next_hashed_name(nsec3, &nsec3_zone(owner)) else {
            continue;
        };
        if hashed_wildcard.is_none() {
            hashed_wildcard =
                hash_with(nsec3, &wildcard_name).and_then(|l| hashed_name(&l, &encloser_zone));
        }
        let Some(h) = &hashed_wildcard else {
            continue;
        };
        if owner == h {
            if qtype != Rtype::DS && is_ancestor_delegation(&nsec3.types) {
                continue;
            }
            return types_proof(&nsec3.types, qtype);
        }
        if is_covered(owner, &next, h) {
            // With opt-out a wildcard may still exist.
            if nsec3.flags & Nsec3::FLAG_OPT_OUT != 0 {
                return Proof::NoProof;
            }
            return Proof::NxDomain;
        }
    }
    Proof::NoProof
}

#[cfg(test)]
mod tests;
