//! Offline signing of a whole zone with one combined signing key: adds the DNSKEY, an NSEC or
//! NSEC3 chain and RRSIGs for every authoritative RRset (what `dnssec-signzone` does).
//!
//! Tests use it to build signed hierarchies and as the reference for the online signer
//! (`netronym_zone::auth::signing`).

use std::collections::BTreeSet;

use netronym_proto::rdata::{Dnskey, Nsec, Nsec3, Nsec3Param, TypeBitmap};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use crate::nsec3::{NSEC3_SHA1, base32hex, hash_owner_name};
use crate::sign::{SignError, SigningKey, sign_rrset};

/// How non-existence is proven.
#[derive(Debug, Clone)]
pub enum Denial {
    Nsec,
    Nsec3 {
        iterations: u16,
        salt: Vec<u8>,
        opt_out: bool,
    },
}

/// Signing parameters.
#[derive(Debug, Clone)]
pub struct ZoneSigning {
    pub denial: Denial,
    pub inception: u32,
    pub expiration: u32,
    /// TTL of the DNSKEY, NSEC/NSEC3 and NSEC3PARAM records.
    pub ttl: u32,
}

fn group(records: &[ResourceRecord]) -> Vec<Vec<ResourceRecord>> {
    let mut out: Vec<Vec<ResourceRecord>> = Vec::new();
    for r in records {
        match out
            .iter_mut()
            .find(|g| g[0].name == r.name && g[0].rtype == r.rtype && g[0].class == r.class)
        {
            Some(g) => {
                if !g.contains(r) {
                    g.push(r.clone());
                }
            }
            None => out.push(vec![r.clone()]),
        }
    }
    out
}

/// Signs the records of zone `origin` with `key` (used as a combined KSK/ZSK). Existing DNSSEC
/// records are dropped first. Returns the signed zone's records.
pub fn sign_zone(
    origin: &Name,
    records: &[ResourceRecord],
    key: &SigningKey,
    params: &ZoneSigning,
) -> Result<Vec<ResourceRecord>, SignError> {
    let mut zone: Vec<ResourceRecord> = records
        .iter()
        .filter(|r| {
            !matches!(
                r.rtype,
                Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3 | Rtype::NSEC3PARAM | Rtype::DNSKEY
            )
        })
        .cloned()
        .collect();
    let dnskey_rdata = key.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP);
    let key_tag = dnskey_rdata.key_tag();
    zone.push(ResourceRecord::new(
        origin.clone(),
        params.ttl,
        Rdata::Dnskey(dnskey_rdata),
    ));
    if let Denial::Nsec3 {
        iterations, salt, ..
    } = &params.denial
    {
        zone.push(ResourceRecord::new(
            origin.clone(),
            0,
            Rdata::Nsec3Param(Nsec3Param {
                hash_algorithm: NSEC3_SHA1,
                flags: 0,
                iterations: *iterations,
                salt: salt.clone(),
            }),
        ));
    }

    let cuts: Vec<Name> = zone
        .iter()
        .filter(|r| r.rtype == Rtype::NS && r.name != *origin)
        .map(|r| r.name.clone())
        .collect();
    let occluded = |n: &Name| cuts.iter().any(|c| n != c && n.is_subdomain_of(c));
    let is_cut = |n: &Name| cuts.contains(n);

    // Owner names in the chain with the types at each.
    let mut names: Vec<Name> = zone
        .iter()
        .filter(|r| !occluded(&r.name))
        .map(|r| r.name.to_lowercase())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    names.sort_by(|a, b| a.canonical_cmp(b));
    let types_at = |n: &Name| -> Vec<Rtype> {
        let mut t: Vec<Rtype> = zone
            .iter()
            .filter(|r| r.name == *n)
            .filter(|r| !is_cut(n) || matches!(r.rtype, Rtype::NS | Rtype::DS))
            .map(|r| r.rtype)
            .collect();
        t.sort();
        t.dedup();
        t
    };
    let signed_at = |n: &Name| !is_cut(n) || types_at(n).contains(&Rtype::DS);

    let mut chain = Vec::new();
    match &params.denial {
        Denial::Nsec => {
            for (i, n) in names.iter().enumerate() {
                let next = names[(i + 1) % names.len()].clone();
                let mut t = types_at(n);
                t.extend([Rtype::NSEC, Rtype::RRSIG]);
                chain.push(ResourceRecord::new(
                    n.clone(),
                    params.ttl,
                    Rdata::Nsec(Nsec {
                        next_domain: next,
                        types: TypeBitmap::new(t),
                    }),
                ));
            }
        }
        Denial::Nsec3 {
            iterations,
            salt,
            opt_out,
        } => {
            // Empty non-terminals get NSEC3 records too.
            let mut all: BTreeSet<Name> = BTreeSet::new();
            for n in &names {
                if *opt_out && is_cut(n) && !signed_at(n) {
                    continue;
                }
                let mut cur = Some(n.clone());
                while let Some(c) = cur {
                    if !c.is_subdomain_of(origin) {
                        break;
                    }
                    all.insert(c.clone());
                    cur = c.parent();
                }
            }
            let mut hashed: Vec<(Vec<u8>, Name)> = all
                .into_iter()
                .filter_map(|n| hash_owner_name(&n, NSEC3_SHA1, *iterations, salt).map(|h| (h, n)))
                .collect();
            hashed.sort();
            for (i, (h, n)) in hashed.iter().enumerate() {
                let next = hashed[(i + 1) % hashed.len()].0.clone();
                let mut t = types_at(n);
                if !t.is_empty() && signed_at(n) {
                    t.push(Rtype::RRSIG);
                }
                let owner = origin
                    .prepend(base32hex(h).as_bytes())
                    .map_err(|_| SignError::RRset)?;
                chain.push(ResourceRecord::new(
                    owner,
                    params.ttl,
                    Rdata::Nsec3(Nsec3 {
                        hash_algorithm: NSEC3_SHA1,
                        flags: u8::from(*opt_out),
                        iterations: *iterations,
                        salt: salt.clone(),
                        next_hashed_owner: next,
                        types: TypeBitmap::new(t),
                    }),
                ));
            }
        }
    }
    zone.extend(chain);

    let mut out = zone.clone();
    for rrset in group(&zone) {
        let owner = &rrset[0].name;
        let t = rrset[0].rtype;
        if occluded(owner) || (is_cut(owner) && !matches!(t, Rtype::DS | Rtype::NSEC)) {
            continue;
        }
        out.push(sign_rrset(
            &rrset,
            key,
            key_tag,
            origin,
            params.inception,
            params.expiration,
        )?);
    }
    Ok(out)
}
