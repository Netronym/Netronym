//! RRSIG verification (RFC 4034 section 3.1.8.1, RFC 4035 section 5.3).
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/ResourceRecords/DnsRRSIGRecordData.cs`
//! (`IsSignatureValid`, `TryGetRRSetHash`) (GPL-3.0).

use netronym_proto::rdata::{Dnskey, Rrsig};
use netronym_proto::serial::Serial;
use netronym_proto::wire::{Canonical, Compression, Writer};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use crate::algorithm::Algorithm;
use crate::ede;
use crate::key::verify_signature;

/// Failed signature checks allowed per resolution.
pub const MAX_CRYPTO_FAILURES: u32 = 4;

/// Limits failed signature verifications over a resolution (KeyTrap mitigation, CVE-2023-50387;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoBudget {
    pub remaining_failures: u32,
}

impl Default for CryptoBudget {
    fn default() -> Self {
        CryptoBudget {
            remaining_failures: MAX_CRYPTO_FAILURES,
        }
    }
}

/// Why an RRSIG did not validate its RRset; each maps to an Extended DNS Error code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RrsigError {
    #[error("signature inception is after its expiration")]
    ExpiredBeforeValid,
    #[error("signature expired")]
    Expired,
    #[error("signature not yet valid")]
    NotYetValid,
    /// The RRSIG's label count does not fit the owner name.
    #[error("RRSIG label count does not match the owner name")]
    LabelMismatch,
    #[error("unsupported DNSKEY algorithm")]
    UnsupportedAlgorithm,
    #[error("no DNSKEY matches the RRSIG")]
    DnskeyMissing,
    #[error("matching DNSKEY does not have the zone key bit set")]
    NoZoneKeyBit,
    #[error("signature does not verify")]
    Bogus,
    #[error("too many failed signature verifications")]
    TooManyFailures,
    #[error("no RRSIG covers the RRset")]
    Missing,
}

impl RrsigError {
    /// The Extended DNS Error code reported for this failure.
    pub fn ede(self) -> u16 {
        match self {
            RrsigError::ExpiredBeforeValid => ede::SIGNATURE_EXPIRED_BEFORE_VALID,
            RrsigError::Expired => ede::SIGNATURE_EXPIRED,
            RrsigError::NotYetValid => ede::SIGNATURE_NOT_YET_VALID,
            RrsigError::LabelMismatch | RrsigError::Missing => ede::RRSIGS_MISSING,
            RrsigError::UnsupportedAlgorithm => ede::UNSUPPORTED_DNSKEY_ALGORITHM,
            RrsigError::DnskeyMissing => ede::DNSKEY_MISSING,
            RrsigError::NoZoneKeyBit => ede::NO_ZONE_KEY_BIT_SET,
            RrsigError::Bogus => ede::DNSSEC_BOGUS,
            RrsigError::TooManyFailures => ede::TOO_MANY_CRYPTO_VALIDATIONS,
        }
    }
}

/// Labels of the owner name, not counting a leading `*`.
pub fn label_count(name: &Name) -> u8 {
    let n = name.label_count();
    let n = if name.is_wildcard() { n - 1 } else { n };
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// The owner name used in the signature: the name itself, or for a wildcard expansion `*.`
/// plus its rightmost `labels` labels (RFC 4035 section 5.3.2).
pub fn signed_owner(owner: &Name, labels: u8) -> Option<Name> {
    let count = label_count(owner);
    if labels == count {
        return Some(owner.to_lowercase());
    }
    if labels > count {
        return None;
    }
    owner
        .trim_to(usize::from(labels))
        .prepend(b"*")
        .ok()
        .map(|n| n.to_lowercase())
}

/// For an RRSIG owned by
/// a wildcard expansion, the next closer name (the owner trimmed to `labels + 1` labels).
pub fn wildcard_next_closer(owner: &Name, rrsig: &Rrsig) -> Option<Name> {
    (label_count(owner) > rrsig.labels).then(|| owner.trim_to(usize::from(rrsig.labels) + 1))
}

/// The data an RRSIG signs: its RDATA without the signature, then the RRset in canonical form
/// and order with the RRSIG's original TTL (duplicates removed, RFC 4034 section 6.3). `None`
/// when the RRSIG's label count does not fit the owner name.
pub fn signed_data(rrsig: &Rrsig, rrset: &[ResourceRecord]) -> Option<Vec<u8>> {
    let first = rrset.first()?;
    let owner = signed_owner(&first.name, rrsig.labels)?;
    let mut w = Writer::new();
    rrsig.write_without_signature(&mut w);
    let mut rdatas: Vec<Vec<u8>> = rrset
        .iter()
        .filter_map(|r| r.rdata.to_canonical_wire().ok())
        .collect();
    rdatas.sort();
    rdatas.dedup();
    for rdata in rdatas {
        w.name(&owner, Compression::Never, Canonical::Lowercase);
        w.u16(first.rtype.0);
        w.u16(first.class.0);
        w.u32(rrsig.original_ttl);
        w.u16(u16::try_from(rdata.len()).ok()?);
        w.bytes(&rdata);
    }
    Some(w.into_bytes())
}

/// RFC 1982 "after": `a` is later than `b`.
fn after(a: u32, b: u32) -> bool {
    Serial(a).partial_cmp(&Serial(b)) == Some(std::cmp::Ordering::Greater)
}

/// `rrsig` (owned by the RRset's name) validates `rrset` with one of
/// `dnskeys` (records of the signer's DNSKEY RRset) at time `now` (Unix seconds).
pub fn verify_rrsig(
    rrsig: &Rrsig,
    rrset: &[ResourceRecord],
    dnskeys: &[ResourceRecord],
    now: u64,
    budget: &mut CryptoBudget,
) -> Result<(), RrsigError> {
    if after(rrsig.inception, rrsig.expiration) {
        return Err(RrsigError::ExpiredBeforeValid);
    }
    // The time is taken modulo 2^32.
    let utc = (now % u64::from(u32::MAX)) as u32;
    if after(utc, rrsig.expiration) {
        return Err(RrsigError::Expired);
    }
    if after(rrsig.inception, utc) {
        return Err(RrsigError::NotYetValid);
    }
    let data = signed_data(rrsig, rrset).ok_or(RrsigError::LabelMismatch)?;
    let algorithm = Algorithm(rrsig.algorithm);
    let (mut found_key, mut found_supported, mut found_zone_bit, mut bogus) =
        (false, false, false, false);
    for rr in dnskeys {
        let Rdata::Dnskey(key) = &rr.rdata else {
            continue;
        };
        if rr.rtype != Rtype::DNSKEY
            || rr.name != rrsig.signer_name
            || key.protocol != 3
            || key.algorithm != rrsig.algorithm
            || key.key_tag() != rrsig.key_tag
        {
            continue;
        }
        found_key = true;
        if !algorithm.is_supported() {
            continue;
        }
        found_supported = true;
        if key.flags & Dnskey::FLAG_ZONE == 0 {
            continue;
        }
        found_zone_bit = true;
        // RFC 5011: a revoked key only validates its own revocation.
        if key.flags & Dnskey::FLAG_REVOKE != 0 && rrsig.type_covered != Rtype::DNSKEY {
            continue;
        }
        if budget.remaining_failures == 0 {
            return Err(RrsigError::TooManyFailures);
        }
        if verify_signature(algorithm, &key.public_key, &data, &rrsig.signature) {
            return Ok(());
        }
        budget.remaining_failures -= 1;
        bogus = true;
    }
    Err(if bogus {
        RrsigError::Bogus
    } else if !found_key {
        RrsigError::DnskeyMissing
    } else if !found_supported {
        RrsigError::UnsupportedAlgorithm
    } else if !found_zone_bit {
        RrsigError::NoZoneKeyBit
    } else {
        // Only revoked keys matched.
        RrsigError::DnskeyMissing
    })
}

/// Validates `rrset` with any of `rrsigs` (RRSIG records covering it); the error of the last
/// RRSIG tried is returned when none validates.
pub fn verify_rrset(
    rrset: &[ResourceRecord],
    rrsigs: &[ResourceRecord],
    dnskeys: &[ResourceRecord],
    now: u64,
    budget: &mut CryptoBudget,
) -> Result<(), RrsigError> {
    let Some(first) = rrset.first() else {
        return Err(RrsigError::Missing);
    };
    let mut last = RrsigError::Missing;
    for r in rrsigs {
        let Rdata::Rrsig(sig) = &r.rdata else {
            continue;
        };
        if sig.type_covered != first.rtype || r.name != first.name || r.class != first.class {
            continue;
        }
        match verify_rrsig(sig, rrset, dnskeys, now, budget) {
            Ok(()) => return Ok(()),
            Err(RrsigError::TooManyFailures) => return Err(RrsigError::TooManyFailures),
            Err(e) => last = e,
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests;
