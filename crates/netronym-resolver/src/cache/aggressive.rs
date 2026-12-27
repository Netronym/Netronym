//! Aggressive use of the DNSSEC-validated cache (RFC 8198): NXDOMAIN and NODATA answered from
//! cached, validated NSEC/NSEC3 records instead of asking the authoritative servers again.
//!
//! Validated negative answers feed a per-zone index of their NSEC records (canonical order) or
//! NSEC3 records (hash order; base32hex keeps the order of the hashes) and the zone's SOA. On a
//! cache miss the records relevant to the question are picked from the index and checked with
//! the validator's own proof code, so a synthesized answer proves exactly what a received one
//! would have to. Not used: records past their TTL (even with serve-stale), NSEC3 with opt-out
//! or more than 100 iterations (the proof functions refuse them), and anything below a
//! delegation or a DNAME seen in the chain.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap};
use std::time::Instant;

use netronym_dnssec::denial::{
    Nsec3Budget, Proof, is_covered, nsec_proof, nsec_wildcard_for, nsec3_proof,
};
use netronym_dnssec::nsec3::hashed_owner_label;
use netronym_proto::rdata::TypeBitmap;
use netronym_proto::{DnssecStatus, Name, Rcode, Rdata, ResourceRecord, Rtype};

use super::{CacheSettings, CachedRecord, lower};

/// At most this many NSEC/NSEC3 records are indexed per zone, and this many zones.
const MAX_RECORDS_PER_ZONE: usize = 10_000;
const MAX_ZONES: usize = 10_000;

/// A name ordered canonically (RFC 4034 section 6.1).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Canon(Name);

impl Ord for Canon {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.canonical_cmp(&other.0)
    }
}

impl PartialOrd for Canon {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The validated denial records known for one zone.
#[derive(Debug, Clone, Default)]
pub(super) struct ZoneDenial {
    nsec: BTreeMap<Canon, CachedRecord>,
    /// Keyed by the hashed owner label.
    nsec3: BTreeMap<Vec<u8>, CachedRecord>,
    soa: Option<CachedRecord>,
}

impl ZoneDenial {
    fn len(&self) -> usize {
        self.nsec.len() + self.nsec3.len()
    }

    fn remove_stale(&mut self, now: Instant) {
        self.nsec.retain(|_, c| !c.exp.is_stale(now));
        self.nsec3.retain(|_, c| !c.exp.is_stale(now));
        if self.soa.as_ref().is_some_and(|c| c.exp.is_stale(now)) {
            self.soa = None;
        }
    }
}

/// The index over all zones.
#[derive(Debug, Clone, Default)]
pub(super) struct DenialIndex {
    zones: HashMap<Name, ZoneDenial>,
}

/// A synthesized negative answer: the rcode and the authority records (SOA first), each with
/// its RRSIGs.
pub(super) struct Synthesized {
    pub rcode: Rcode,
    pub records: Vec<CachedRecord>,
}

fn types_of(r: &ResourceRecord) -> Option<&TypeBitmap> {
    match &r.rdata {
        Rdata::Nsec(n) => Some(&n.types),
        Rdata::Nsec3(n) => Some(&n.types),
        _ => None,
    }
}

/// Names below this record's owner belong to another zone, or are redirected.
fn blocks_below(r: &ResourceRecord) -> bool {
    types_of(r).is_some_and(|t| {
        t.contains(Rtype::DNAME) || (t.contains(Rtype::NS) && !t.contains(Rtype::SOA))
    })
}

fn signer_of(rrsigs: &[CachedRecord]) -> Option<Name> {
    rrsigs.iter().find_map(|c| match &c.rr.rdata {
        Rdata::Rrsig(s) => Some(lower(&s.signer_name)),
        _ => None,
    })
}

fn with_rrsigs(
    r: &ResourceRecord,
    section: &[ResourceRecord],
    s: &CacheSettings,
    now: Instant,
) -> CachedRecord {
    let mut c = CachedRecord::new(r, s, now);
    c.rrsigs = section
        .iter()
        .filter(|x| {
            x.name == r.name && matches!(&x.rdata, Rdata::Rrsig(sig) if sig.type_covered == r.rtype)
        })
        .map(|x| CachedRecord::new(x, s, now))
        .collect();
    c
}

impl DenialIndex {
    pub fn clear(&mut self) {
        self.zones.clear();
    }

    /// Forgets the zones at and below `name`.
    pub fn delete_zone(&mut self, name: &Name) {
        self.zones.retain(|k, _| !k.is_subdomain_of(name));
    }

    pub fn remove_stale(&mut self, now: Instant) {
        for z in self.zones.values_mut() {
            z.remove_stale(now);
        }
        self.zones.retain(|_, z| z.len() > 0 || z.soa.is_some());
    }

    /// Indexes the authority section of a negative answer whose DNSSEC records all validated.
    pub fn add_negative(&mut self, authority: &[ResourceRecord], s: &CacheSettings, now: Instant) {
        let relevant =
            |r: &&ResourceRecord| matches!(r.rtype, Rtype::SOA | Rtype::NSEC | Rtype::NSEC3);
        if !authority
            .iter()
            .filter(relevant)
            .all(|r| r.dnssec == DnssecStatus::Secure)
            || !authority
                .iter()
                .any(|r| matches!(r.rtype, Rtype::NSEC | Rtype::NSEC3))
        {
            return;
        }
        for r in authority.iter().filter(relevant) {
            let c = with_rrsigs(r, authority, s, now);
            if c.rrsigs.is_empty() {
                continue;
            }
            let zone = match r.rtype {
                Rtype::SOA => lower(&r.name),
                _ => match signer_of(&c.rrsigs) {
                    Some(z) => z,
                    None => continue,
                },
            };
            if !self.zones.contains_key(&zone) && self.zones.len() >= MAX_ZONES {
                self.remove_stale(now);
                if self.zones.len() >= MAX_ZONES {
                    return;
                }
            }
            let zd = self.zones.entry(zone).or_default();
            if r.rtype != Rtype::SOA && zd.len() >= MAX_RECORDS_PER_ZONE {
                zd.remove_stale(now);
                if zd.len() >= MAX_RECORDS_PER_ZONE {
                    continue;
                }
            }
            match r.rtype {
                Rtype::SOA => zd.soa = Some(c),
                Rtype::NSEC => {
                    zd.nsec.insert(Canon(lower(&r.name)), c);
                }
                _ => {
                    if let Some(label) = r.name.labels().next() {
                        zd.nsec3.insert(label.to_ascii_lowercase(), c);
                    }
                }
            }
        }
    }

    /// RFC 8198 section 5: a negative answer for `qname`/`qtype` proven by indexed records.
    pub fn synthesize(&self, qname: &Name, qtype: Rtype, now: Instant) -> Option<Synthesized> {
        let qname = lower(qname);
        // The deepest zone with an index entry that `qname` lies in.
        let mut cur = Some(qname.clone());
        let (zone, zd) = loop {
            let n = cur?;
            if let Some(zd) = self.zones.get(&n) {
                break (n, zd);
            }
            cur = n.parent();
        };
        let soa = zd.soa.as_ref().filter(|c| !c.exp.is_stale(now))?;
        let (records, proof) = if !zd.nsec3.is_empty() {
            Self::nsec3_candidates(zd, &zone, &qname, qtype, now)?
        } else {
            Self::nsec_candidates(zd, &qname, qtype, now)?
        };
        let rcode = match proof {
            Proof::NxDomain => Rcode::NXDOMAIN,
            Proof::NoData => Rcode::NOERROR,
            Proof::InsecureDelegation if qtype == Rtype::DS => Rcode::NOERROR,
            _ => return None,
        };
        let mut out = vec![soa.clone()];
        out.extend(records);
        Some(Synthesized {
            rcode,
            records: out,
        })
    }

    fn nsec_candidates(
        zd: &ZoneDenial,
        qname: &Name,
        qtype: Rtype,
        now: Instant,
    ) -> Option<(Vec<CachedRecord>, Proof)> {
        let alive = |c: &&CachedRecord| !c.exp.is_stale(now);
        let next_of = |c: &CachedRecord| match &c.rr.rdata {
            Rdata::Nsec(n) => Some(n.next_domain.clone()),
            _ => None,
        };
        let exact = |name: &Name| zd.nsec.get(&Canon(name.clone())).filter(alive);
        let covering = |name: &Name| -> Option<&CachedRecord> {
            let key = Canon(name.clone());
            zd.nsec
                .range(..key)
                .next_back()
                .or_else(|| zd.nsec.iter().next_back())
                .map(|(_, c)| c)
                .filter(alive)
                .filter(|c| next_of(c).is_some_and(|next| is_covered(&c.rr.name, &next, name)))
        };
        let mut picked: Vec<CachedRecord> = Vec::new();
        if let Some(c) = exact(qname) {
            picked.push(c.clone());
        } else {
            let c = covering(qname)?;
            if qname.is_subdomain_of(&c.rr.name) && blocks_below(&c.rr) {
                return None;
            }
            let wildcard = nsec_wildcard_for(&c.rr.name, &next_of(c)?, qname);
            picked.push(c.clone());
            if let Some(w) = exact(&wildcard).or_else(|| covering(&wildcard))
                && w.rr.name != c.rr.name
            {
                picked.push(w.clone());
            }
        }
        let rrs: Vec<ResourceRecord> = picked.iter().map(|c| c.rr.clone()).collect();
        Some((picked, nsec_proof(&rrs, qname, qtype, false)))
    }

    fn nsec3_candidates(
        zd: &ZoneDenial,
        zone: &Name,
        qname: &Name,
        qtype: Rtype,
        now: Instant,
    ) -> Option<(Vec<CachedRecord>, Proof)> {
        let alive = |c: &&CachedRecord| !c.exp.is_stale(now);
        let params = zd.nsec3.values().find_map(|c| match &c.rr.rdata {
            Rdata::Nsec3(n) => Some((n.hash_algorithm, n.iterations, n.salt.clone())),
            _ => None,
        })?;
        if params.1 > netronym_dnssec::denial::MAX_NSEC3_ITERATIONS {
            return None;
        }
        let hash =
            |n: &Name| hashed_owner_label(n, params.0, params.1, &params.2).map(String::into_bytes);
        let exact = |label: &[u8]| zd.nsec3.get(label).filter(alive);
        let covering = |label: &[u8]| -> Option<&CachedRecord> {
            zd.nsec3
                .range(..label.to_vec())
                .next_back()
                .or_else(|| zd.nsec3.iter().next_back())
                .map(|(_, c)| c)
                .filter(alive)
        };
        let mut picked: Vec<CachedRecord> = Vec::new();
        let mut push = |c: &CachedRecord| {
            if !picked.iter().any(|p| p.rr.name == c.rr.name) {
                picked.push(c.clone());
            }
        };
        // The question and every ancestor down to the zone (closest encloser candidates),
        // with the wildcard below each.
        let mut cur = Some(qname.clone());
        let mut encloser_checked = false;
        while let Some(n) = cur.filter(|n| n.is_subdomain_of(zone)) {
            let label = hash(&n)?;
            match exact(&label) {
                Some(c) => {
                    if !encloser_checked && n != *qname && blocks_below(&c.rr) {
                        return None;
                    }
                    if n != *qname {
                        encloser_checked = true;
                    }
                    push(c);
                }
                None => {
                    if let Some(c) = covering(&label) {
                        push(c);
                    }
                }
            }
            if let Ok(w) = n.prepend(b"*")
                && let Some(wl) = hash(&w)
                && let Some(c) = exact(&wl).or_else(|| covering(&wl))
            {
                push(c);
            }
            if n == *zone {
                break;
            }
            cur = n.parent();
        }
        let rrs: Vec<ResourceRecord> = picked.iter().map(|c| c.rr.clone()).collect();
        let proof = nsec3_proof(&rrs, qname, qtype, None, &mut Nsec3Budget::default());
        Some((picked, proof))
    }
}
