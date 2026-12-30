//! Online DNSSEC signing of primary zones.
//!
//! Derived from Technitium DNS Server `Zones/PrimaryZone.cs` (`SignZone`, `UnsignZone`,
//! `ConvertToNSec`, `ConvertToNSec3`, `UpdateNSec3Parameters`, `SignRRSet`,
//! `UpdateDnssecRecordsFor`, `TryRefreshAllSignatures`, `UpdateDnsKeyTtl`; the key lifecycle and
//! CDS/CDNSKEY are in `keys`), `Zones/AuthZone.cs` (`SignAllRRSets`, `RefreshSignatures`, the
//! NSEC/NSEC3 RRset builders) and `Dnssec/DnssecPrivateKey.cs` (key types and states, RFC 7583).
//!
//! One KSK signs the DNSKEY RRset (in the Published, Ready, Active
//! and Revoked states), ZSKs in the Ready and Active states sign everything else; signatures
//! start an hour in the past and last twice the SOA EXPIRE, and are refreshed once a third of
//! that is left; NSEC/NSEC3 records take the SOA MINIMUM as TTL; NSEC3 uses SHA-1 without
//! opt-out, at most 50 iterations and 32 salt bytes (RFC 9276 recommends 0 and none); ANAME, APP and disabled records cannot be
//! signed. A new KSK is published for the largest TTL plus the propagation delay (SOA REFRESH +
//! RETRY) before it is ready for its DS at the parent.
//!
//! Names below a delegation (glue) are
//! neither signed nor in the NSEC/NSEC3 chain (RFC 4035 section 2.3), the NSEC bitmap of a
//! delegation lists only NS, DS, RRSIG and NSEC, and a change is committed with its signatures
//! and chain updates as one serial increment.

use std::collections::BTreeMap;
use std::sync::Arc;

use netronym_dnssec::digest::create_ds;
use netronym_dnssec::nsec3::{NSEC3_SHA1, base32hex, hash_owner_name};
use netronym_dnssec::{Algorithm, DigestType, SigningKey, sign_rrset};
use netronym_proto::rdata::{Dnskey, Nsec, Nsec3, Nsec3Param, TypeBitmap};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

mod keys;
pub use keys::{
    DEFAULT_PARENT_TIMING, KeyTimerPlan, KeyTimerReport, ParentTimings, UnsignProgress, UnsignState,
};

use super::manage::is_dnssec_type;
use super::{AuthZones, Changes, DnssecStatus, RecordSet, ZoneError};
use crate::options::ZoneKind;
use crate::record::{RecordInfo, now_secs};

pub const SIGNATURE_INCEPTION_OFFSET: u32 = 3600;
/// NSEC3 iteration limit for signing.
pub const MAX_SIGNING_NSEC3_ITERATIONS: u16 = 50;
pub const MAX_NSEC3_SALT_LENGTH: usize = 32;

/// Key types: key signing, zone signing and the combined signing key (one key in both roles, RFC
/// 6781 section 3.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyType {
    KeySigning,
    ZoneSigning,
    Combined,
}

impl KeyType {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyType::KeySigning => "ksk",
            KeyType::ZoneSigning => "zsk",
            KeyType::Combined => "csk",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ksk" | "keysigningkey" => Some(KeyType::KeySigning),
            "zsk" | "zonesigningkey" => Some(KeyType::ZoneSigning),
            "csk" | "combinedsigningkey" => Some(KeyType::Combined),
            _ => None,
        }
    }

    /// Signs the DNSKEY RRset and has its DS at the parent (SEP flag).
    pub fn is_sep(self) -> bool {
        matches!(self, KeyType::KeySigning | KeyType::Combined)
    }

    /// Signs the zone's data.
    pub fn signs_data(self) -> bool {
        matches!(self, KeyType::ZoneSigning | KeyType::Combined)
    }
}

/// Key states (RFC 7583 section 3.1), in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KeyState {
    Generated,
    Published,
    Ready,
    Active,
    Retired,
    Dead,
    Removed,
    Revoked,
}

impl KeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            KeyState::Generated => "generated",
            KeyState::Published => "published",
            KeyState::Ready => "ready",
            KeyState::Active => "active",
            KeyState::Retired => "retired",
            KeyState::Dead => "dead",
            KeyState::Removed => "removed",
            KeyState::Revoked => "revoked",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        [
            KeyState::Generated,
            KeyState::Published,
            KeyState::Ready,
            KeyState::Active,
            KeyState::Retired,
            KeyState::Dead,
            KeyState::Removed,
            KeyState::Revoked,
        ]
        .into_iter()
        .find(|k| k.as_str().eq_ignore_ascii_case(s))
    }
}

/// A zone's private key with its lifecycle.
#[derive(Debug, Clone)]
pub struct ZoneKey {
    pub key: Arc<SigningKey>,
    pub key_type: KeyType,
    pub state: KeyState,
    /// Unix seconds.
    pub state_changed_on: u64,
    /// When the current state may move on (Unix seconds; 0 when not timed).
    pub state_transition_by: u64,
    pub retiring: bool,
    /// ZSKs: roll over automatically after this many days in a state (0: never).
    pub rollover_days: u16,
}

impl ZoneKey {
    /// A freshly generated key.
    pub fn new(key: SigningKey, key_type: KeyType) -> Self {
        ZoneKey {
            key: Arc::new(key),
            key_type,
            state: KeyState::Generated,
            state_changed_on: now_secs(),
            state_transition_by: 0,
            retiring: false,
            rollover_days: 0,
        }
    }

    /// Zone key, SEP for KSKs, REVOKE once revoked.
    pub fn dnskey(&self) -> Dnskey {
        let mut flags = Dnskey::FLAG_ZONE;
        if self.key_type.is_sep() {
            flags |= Dnskey::FLAG_SEP;
        }
        if self.state == KeyState::Revoked {
            flags |= Dnskey::FLAG_REVOKE;
        }
        self.key.dnskey(flags)
    }

    pub fn key_tag(&self) -> u16 {
        self.dnskey().key_tag()
    }

    pub fn algorithm(&self) -> Algorithm {
        self.key.algorithm()
    }

    /// States only move forward.
    pub fn set_state(&mut self, state: KeyState, transition_in: u32, now: u64) {
        if self.state >= state {
            return;
        }
        self.state = state;
        self.state_changed_on = now;
        self.state_transition_by = if transition_in > 0 {
            now + u64::from(transition_in)
        } else {
            0
        };
    }

    /// Whether this key signs RRsets of `rtype`.
    fn signs(&self, rtype: Rtype) -> bool {
        // RFC 7344 section 4.1: CDS/CDNSKEY are signed by a key the parent's DS covers; a
        // revoked key signs only the DNSKEY RRset (RFC 5011 section 2.1).
        if matches!(rtype, Rtype::DNSKEY | Rtype::CDS | Rtype::CDNSKEY) {
            self.key_type.is_sep()
                && match self.state {
                    KeyState::Published | KeyState::Ready | KeyState::Active => true,
                    KeyState::Revoked => rtype == Rtype::DNSKEY,
                    _ => false,
                }
        } else {
            self.key_type.signs_data() && matches!(self.state, KeyState::Ready | KeyState::Active)
        }
    }
}

/// How a zone proves non-existence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NxProof {
    Nsec,
    Nsec3 { iterations: u16, salt: Vec<u8> },
}

/// A random part of the signature validity taken off each RRset's expiration (up to a tenth),
/// so signatures made together are not all due for refresh together.
fn signature_jitter(validity: u64) -> u64 {
    let span = validity / 10;
    if span == 0 {
        return 0;
    }
    netronym_dnssec::sign::random_bytes(8)
        .ok()
        .and_then(|b| b.try_into().ok())
        .map_or(0, |b: [u8; 8]| u64::from_le_bytes(b) % (span + 1))
}

fn random_salt(len: usize) -> Result<Vec<u8>, ZoneError> {
    netronym_dnssec::sign::random_bytes(len)
        .map_err(|_| ZoneError::invalid("cannot generate an NSEC3 salt"))
}

impl NxProof {
    /// NSEC3 with a random salt of `salt_length` bytes.
    pub fn nsec3(iterations: u16, salt_length: usize) -> Result<Self, ZoneError> {
        check_nsec3(iterations, salt_length)?;
        Ok(NxProof::Nsec3 {
            iterations,
            salt: random_salt(salt_length)?,
        })
    }
}

fn check_nsec3(iterations: u16, salt_length: usize) -> Result<(), ZoneError> {
    if iterations > MAX_SIGNING_NSEC3_ITERATIONS {
        return Err(ZoneError::invalid(format!(
            "NSEC3 iterations valid range is 0-{MAX_SIGNING_NSEC3_ITERATIONS}"
        )));
    }
    if salt_length > MAX_NSEC3_SALT_LENGTH {
        return Err(ZoneError::invalid(format!(
            "NSEC3 salt length valid range is 0-{MAX_NSEC3_SALT_LENGTH}"
        )));
    }
    Ok(())
}

/// RFC 5155 section 2: algorithms 1 (RSAMD5) and 5 (RSASHA1) predate NSEC3, so a zone using
/// NSEC3 must not be signed with them (use RSASHA1-NSEC3-SHA1 instead).
fn check_nsec3_algorithms(keys: &[ZoneKey]) -> Result<(), ZoneError> {
    if keys
        .iter()
        .any(|k| matches!(k.algorithm(), Algorithm::RSAMD5 | Algorithm::RSASHA1))
    {
        return Err(ZoneError::invalid(
            "NSEC3 cannot be used with the RSAMD5 or RSASHA1 algorithms (RFC 5155); use RSASHA1-NSEC3-SHA1",
        ));
    }
    Ok(())
}

/// The DNSSEC record types the signer maintains itself.
fn is_chain_type(t: Rtype) -> bool {
    matches!(t, Rtype::NSEC | Rtype::NSEC3)
}

/// What one owner name holds, for signing decisions.
struct OwnerInfo {
    name: Name,
    types: Vec<Rtype>,
    /// A delegation point (NS below the apex).
    cut: bool,
    /// Below a delegation point (glue or other occluded data).
    occluded: bool,
}

impl OwnerInfo {
    /// The RRset types signed at this name: everything at authoritative names, only DS at a
    /// delegation, nothing below one.
    fn signed_types(&self) -> Vec<Rtype> {
        if self.occluded {
            return Vec::new();
        }
        self.types
            .iter()
            .copied()
            .filter(|t| *t != Rtype::RRSIG && !is_chain_type(*t))
            .filter(|t| !self.cut || *t == Rtype::DS)
            .collect()
    }

    /// The name is in the NSEC/NSEC3 chain: it holds data other than DNSSEC metadata and is not
    /// occluded.
    fn in_chain(&self) -> bool {
        !self.occluded
            && self
                .types
                .iter()
                .any(|t| !matches!(*t, Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3))
    }

    /// The NSEC bitmap at this name.
    fn nsec_types(&self) -> Vec<Rtype> {
        let mut types = self.bitmap_types();
        types.extend([Rtype::NSEC, Rtype::RRSIG]);
        types
    }

    /// The NSEC3 bitmap at this name (`apex`: the zone apex, which lists NSEC3PARAM).
    fn nsec3_types(&self, apex: bool) -> Vec<Rtype> {
        let mut t = self.bitmap_types();
        if !self.signed_types().is_empty() || apex {
            t.push(Rtype::RRSIG);
        }
        if apex && !t.contains(&Rtype::NSEC3PARAM) {
            t.push(Rtype::NSEC3PARAM);
        }
        t
    }

    /// Types listed in the NSEC/NSEC3 bitmap (before NSEC/RRSIG are added).
    fn bitmap_types(&self) -> Vec<Rtype> {
        self.types
            .iter()
            .copied()
            .filter(|t| !matches!(*t, Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3))
            .filter(|t| !self.cut || matches!(*t, Rtype::NS | Rtype::DS))
            .collect()
    }
}

/// Changes accumulated by a signing step.
#[derive(Default)]
struct Delta {
    deleted: Changes,
    added: Changes,
}

impl Delta {
    fn extend(&mut self, other: Delta) {
        self.deleted.extend(other.deleted);
        self.added.extend(other.added);
    }
}

fn info() -> RecordInfo {
    RecordInfo::new()
}

impl AuthZones {
    /// The zone is signed with keys held here (as opposed to a zone loaded pre-signed or
    /// transferred).
    pub fn signs(&self, zone: &Name) -> bool {
        self.apex(zone).is_some_and(|a| !a.dnssec_keys.is_empty())
    }

    fn owner_infos(&self, zone: &Name) -> Vec<OwnerInfo> {
        let names = self.zone_owner_names(zone);
        let cuts: Vec<Name> = names
            .iter()
            .filter(|n| *n != zone)
            .filter(|n| {
                self.data(zone, n)
                    .is_some_and(|d| d.contains_name_server_records())
            })
            .cloned()
            .collect();
        names
            .into_iter()
            .filter_map(|name| {
                let d = self.data(zone, &name)?;
                let types = d.entries().map(|(t, _)| t).collect();
                let cut = cuts.contains(&name);
                let occluded = cuts.iter().any(|c| name != *c && name.is_subdomain_of(c));
                Some(OwnerInfo {
                    name,
                    types,
                    cut,
                    occluded,
                })
            })
            .collect()
    }

    /// RRSIGs for `rrset` from every key that signs its type.
    fn sign_set(
        &self,
        zone: &Name,
        rrset: &[ResourceRecord],
    ) -> Result<Vec<ResourceRecord>, ZoneError> {
        let apex = self
            .apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        let Some(first) = rrset.first() else {
            return Ok(Vec::new());
        };
        if matches!(first.rtype, Rtype::ANAME | Rtype::APP) {
            return Err(ZoneError::invalid(format!(
                "cannot sign RRset: the record type {} is not supported by DNSSEC signed primary zones",
                first.rtype
            )));
        }
        let expire = apex.soa_data().map_or(604_800, |s| s.expire);
        let now = now_secs();
        let inception = (now.saturating_sub(u64::from(SIGNATURE_INCEPTION_OFFSET))
            % u64::from(u32::MAX)) as u32;
        let validity = 2 * u64::from(expire);
        let expiration =
            ((now + validity - signature_jitter(validity)) % u64::from(u32::MAX)) as u32;
        let mut signers: Vec<&ZoneKey> = apex
            .dnssec_keys
            .iter()
            .filter(|k| k.signs(first.rtype))
            .collect();
        if signers.is_empty() {
            // A zone signed with a CSK: it signs the data from the start, while it waits in the
            // Published state for its DS.
            signers = apex
                .dnssec_keys
                .iter()
                .filter(|k| k.key_type == KeyType::Combined && k.state == KeyState::Published)
                .collect();
        }
        let mut out = Vec::new();
        for k in signers {
            out.push(
                sign_rrset(rrset, &k.key, k.key_tag(), zone, inception, expiration)
                    .map_err(|e| ZoneError::invalid(format!("cannot sign RRset: {e}")))?,
            );
        }
        if out.is_empty() {
            return Err(ZoneError::invalid(
                "cannot sign RRset: no private key was available",
            ));
        }
        Ok(out)
    }

    /// Replaces the RRSIGs covering `rtype` at `name` with `new` (none to remove them).
    fn replace_rrsigs(
        &mut self,
        zone: &Name,
        name: &Name,
        rtype: Rtype,
        new: Vec<ResourceRecord>,
    ) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        let data = match self.data_mut(zone, name) {
            Some(d) => d,
            None if new.is_empty() => return Ok(delta),
            None => self.data_or_add(zone, name)?,
        };
        let (mut records, mut infos) = data
            .remove_rrset(Rtype::RRSIG)
            .map(RecordSet::into_parts)
            .unwrap_or_default();
        let mut i = 0;
        while i < records.len() {
            if matches!(&records[i].rdata, Rdata::Rrsig(s) if s.type_covered == rtype) {
                delta.deleted.push((records.remove(i), infos.remove(i)));
            } else {
                i += 1;
            }
        }
        for r in new {
            delta.added.push((r.clone(), info()));
            records.push(r);
            infos.push(info());
        }
        if !records.is_empty() {
            data.set_rrset(Rtype::RRSIG, RecordSet::new(records, infos))?;
        }
        Ok(delta)
    }

    /// Signs the RRset of `rtype` at `name` (or drops its RRSIGs when the RRset is gone).
    fn resign(&mut self, zone: &Name, name: &Name, rtype: Rtype) -> Result<Delta, ZoneError> {
        let rrset: Vec<ResourceRecord> = self
            .data(zone, name)
            .map(|d| d.get_records(rtype).to_vec())
            .unwrap_or_default();
        let sigs = if rrset.is_empty() {
            Vec::new()
        } else {
            self.sign_set(zone, &rrset)?
        };
        self.replace_rrsigs(zone, name, rtype, sigs)
    }

    /// RRSIG types present at `name`.
    fn covered_types(&self, zone: &Name, name: &Name) -> Vec<Rtype> {
        let mut v: Vec<Rtype> = self
            .data(zone, name)
            .map(|d| {
                d.get_records(Rtype::RRSIG)
                    .iter()
                    .filter_map(|r| match &r.rdata {
                        Rdata::Rrsig(s) => Some(s.type_covered),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v.dedup();
        v
    }

    /// Every signable RRset carries RRSIGs and no RRSIG covers anything else (NSEC/NSEC3 and the
    /// SOA are handled separately).
    fn reconcile_signatures(&mut self, zone: &Name) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        for o in self.owner_infos(zone) {
            let signed = o.signed_types();
            let covered = self.covered_types(zone, &o.name);
            for t in &covered {
                if !signed.contains(t) && !is_chain_type(*t) {
                    delta.extend(self.replace_rrsigs(zone, &o.name, *t, Vec::new())?);
                }
            }
            for t in signed {
                if t != Rtype::SOA && !covered.contains(&t) {
                    delta.extend(self.resign(zone, &o.name, t)?);
                }
            }
        }
        Ok(delta)
    }

    /// The NSEC3 parameters of a signed zone (from its NSEC3PARAM), or `None` for NSEC.
    fn nsec3_params(&self, zone: &Name) -> Option<(u16, Vec<u8>)> {
        let apex = self.apex(zone)?;
        match &apex.data.get_records(Rtype::NSEC3PARAM).first()?.rdata {
            Rdata::Nsec3Param(p) => Some((p.iterations, p.salt.clone())),
            _ => None,
        }
    }

    /// The SOA MINIMUM, the TTL of NSEC, NSEC3 and NSEC3PARAM records (`pending` when a new
    /// SOA is about to be committed).
    fn chain_ttl(&self, zone: &Name, pending: Option<u32>) -> u32 {
        pending.unwrap_or_else(|| {
            self.apex(zone)
                .and_then(|a| a.soa_data())
                .map_or(900, |s| s.minimum)
        })
    }

    /// The NSEC or NSEC3 records the zone should have now, by owner name.
    fn desired_chain(
        &self,
        zone: &Name,
        ttl: u32,
    ) -> Result<BTreeMap<Name, ResourceRecord>, ZoneError> {
        let owners: Vec<OwnerInfo> = self
            .owner_infos(zone)
            .into_iter()
            .filter(OwnerInfo::in_chain)
            .collect();
        let mut out = BTreeMap::new();
        match self.nsec3_params(zone) {
            None => {
                let mut names: Vec<&OwnerInfo> = owners.iter().collect();
                names.sort_by(|a, b| a.name.canonical_cmp(&b.name));
                for (i, o) in names.iter().enumerate() {
                    let next = names[(i + 1) % names.len()].name.clone();
                    let types = o.nsec_types();
                    out.insert(
                        o.name.to_lowercase(),
                        ResourceRecord::new(
                            o.name.to_lowercase(),
                            ttl,
                            Rdata::Nsec(Nsec {
                                next_domain: next.to_lowercase(),
                                types: TypeBitmap::new(types),
                            }),
                        ),
                    );
                }
            }
            Some((iterations, salt)) => {
                // Names with data, and the empty non-terminals between them and the apex.
                let mut types_at: BTreeMap<Name, Vec<Rtype>> = BTreeMap::new();
                for o in &owners {
                    types_at.insert(o.name.to_lowercase(), o.nsec3_types(o.name == *zone));
                    let mut cur = o.name.parent();
                    while let Some(p) = cur {
                        if p == *zone || !p.is_subdomain_of(zone) {
                            break;
                        }
                        types_at.entry(p.to_lowercase()).or_default();
                        cur = p.parent();
                    }
                }
                let mut hashed: Vec<(Vec<u8>, Vec<Rtype>)> = types_at
                    .into_iter()
                    .filter_map(|(n, t)| {
                        hash_owner_name(&n, NSEC3_SHA1, iterations, &salt).map(|h| (h, t))
                    })
                    .collect();
                hashed.sort();
                hashed.dedup_by(|a, b| a.0 == b.0);
                for i in 0..hashed.len() {
                    let next = hashed[(i + 1) % hashed.len()].0.clone();
                    let (h, t) = &hashed[i];
                    let owner = zone
                        .prepend(base32hex(h).as_bytes())
                        .map_err(|e| ZoneError::invalid(e.to_string()))?;
                    out.insert(
                        owner.clone(),
                        ResourceRecord::new(
                            owner,
                            ttl,
                            Rdata::Nsec3(Nsec3 {
                                hash_algorithm: NSEC3_SHA1,
                                flags: 0,
                                iterations,
                                salt: salt.clone(),
                                next_hashed_owner: next,
                                types: TypeBitmap::new(t.clone()),
                            }),
                        ),
                    );
                }
            }
        }
        Ok(out)
    }

    /// Brings the NSEC/NSEC3 chain in line with the zone's data by comparing the whole chain.
    fn reconcile_chain(&mut self, zone: &Name, ttl: u32) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        // The NSEC3PARAM follows the SOA MINIMUM too.
        if let Some((iterations, salt)) = self.nsec3_params(zone) {
            let current = self
                .apex(zone)
                .and_then(|a| a.data.get_records(Rtype::NSEC3PARAM).first().cloned());
            if current.as_ref().is_some_and(|c| c.ttl != ttl) {
                let mut param = self.nsec3param_record(zone, iterations, &salt)?;
                param.ttl = ttl;
                let a = self.apex_mut_internal(zone)?;
                let (old, old_i) = a
                    .data
                    .set_rrset(
                        Rtype::NSEC3PARAM,
                        RecordSet::new(vec![param.clone()], vec![info()]),
                    )?
                    .into_parts();
                delta.deleted.extend(old.into_iter().zip(old_i));
                delta.added.push((param, info()));
                delta.extend(self.resign(zone, zone, Rtype::NSEC3PARAM)?);
            }
        }
        let desired = self.desired_chain(zone, ttl)?;
        let chain_type = if self.nsec3_params(zone).is_some() {
            Rtype::NSEC3
        } else {
            Rtype::NSEC
        };
        // Remove what is no longer wanted (including the other chain type).
        for name in self.zone_owner_names(zone) {
            for t in [Rtype::NSEC, Rtype::NSEC3] {
                let existing = self
                    .data(zone, &name)
                    .map(|d| d.get_records(t).to_vec())
                    .unwrap_or_default();
                if existing.is_empty() {
                    continue;
                }
                let keep = t == chain_type
                    && desired
                        .get(&name.to_lowercase())
                        .is_some_and(|want| existing.len() == 1 && existing[0] == *want);
                if keep {
                    continue;
                }
                let wanted_here = t == chain_type && desired.contains_key(&name.to_lowercase());
                if let Some(d) = self.data_mut(zone, &name)
                    && let Some(set) = d.remove_rrset(t)
                {
                    let (r, i) = set.into_parts();
                    delta.deleted.extend(r.into_iter().zip(i));
                }
                if !wanted_here {
                    delta.extend(self.replace_rrsigs(zone, &name, t, Vec::new())?);
                }
                self.tidy(zone, &name);
            }
        }
        // Add new or changed records.
        for (name, record) in desired {
            let present = self
                .data(zone, &name)
                .is_some_and(|d| d.get_records(chain_type).first() == Some(&record));
            if present {
                continue;
            }
            let data = self.data_or_add(zone, &name)?;
            data.set_rrset(
                chain_type,
                RecordSet::new(vec![record.clone()], vec![info()]),
            )?;
            delta.added.push((record, info()));
            delta.extend(self.resign(zone, &name, chain_type)?);
        }
        Ok(delta)
    }

    /// What `name` holds in `zone`, worked out from the name and its ancestors only (the
    /// per-name counterpart of `owner_infos`). `None` when the zone has no node there.
    fn owner_info_at(&self, zone: &Name, name: &Name) -> Option<OwnerInfo> {
        let d = self.data(zone, name)?;
        let types = d.entries().map(|(t, _)| t).collect();
        let cut = name != zone && d.contains_name_server_records();
        let mut occluded = false;
        let mut cur = name.parent();
        while let Some(a) = cur.filter(|a| a != zone && a.is_subdomain_of(zone)) {
            if self
                .data(zone, &a)
                .is_some_and(|d| d.contains_name_server_records())
            {
                occluded = true;
                break;
            }
            cur = a.parent();
        }
        Some(OwnerInfo {
            name: name.clone(),
            types,
            cut,
            occluded,
        })
    }

    /// The names a change at `touched` can affect: the names themselves, their ancestors up to
    /// the apex (empty non-terminals), and everything below a name whose NS RRset changed
    /// (a zone cut appeared or went, so the names below became or stopped being glue).
    fn affected_names(&self, zone: &Name, touched: &[(Name, Rtype)]) -> Vec<Name> {
        let mut out: std::collections::BTreeSet<Name> = std::collections::BTreeSet::new();
        for (name, t) in touched {
            if !name.is_subdomain_of(zone) {
                continue;
            }
            let mut cur = Some(name.clone());
            while let Some(n) = cur.filter(|n| n.is_subdomain_of(zone)) {
                let at_apex = n == *zone;
                out.insert(n.to_lowercase());
                if at_apex {
                    break;
                }
                cur = n.parent();
            }
            if *t == Rtype::NS && name != zone {
                // Every name below, empty non-terminals included (they are the ancestors of the
                // names with data).
                let below: Vec<Name> = self
                    .tree
                    .iter_subtree(name)
                    .filter(|(_, n)| n.parent_side.as_ref().is_some_and(|s| s.zone == *zone))
                    .map(|(k, _)| k)
                    .collect();
                for k in below {
                    let mut cur = Some(k);
                    while let Some(n) = cur.filter(|n| n != name && n.is_subdomain_of(name)) {
                        cur = n.parent();
                        if !out.insert(n.to_lowercase()) {
                            break;
                        }
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    /// `reconcile_signatures` for some names only.
    fn reconcile_signatures_at(&mut self, zone: &Name, names: &[Name]) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        for name in names {
            let Some(o) = self.owner_info_at(zone, name) else {
                continue;
            };
            let signed = o.signed_types();
            let covered = self.covered_types(zone, name);
            for t in &covered {
                if !signed.contains(t) && !is_chain_type(*t) {
                    delta.extend(self.replace_rrsigs(zone, name, *t, Vec::new())?);
                }
            }
            for t in signed {
                if t != Rtype::SOA && !covered.contains(&t) {
                    delta.extend(self.resign(zone, name, t)?);
                }
            }
        }
        Ok(delta)
    }

    /// Replaces (or with `None` removes) the NSEC/NSEC3 record at `owner`, re-signing it.
    fn put_chain_record(
        &mut self,
        zone: &Name,
        owner: &Name,
        t: Rtype,
        record: Option<ResourceRecord>,
    ) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        if let Some(d) = self.data_mut(zone, owner)
            && let Some(set) = d.remove_rrset(t)
        {
            let (r, i) = set.into_parts();
            delta.deleted.extend(r.into_iter().zip(i));
        }
        match record {
            Some(r) => {
                let data = self.data_or_add(zone, owner)?;
                data.set_rrset(t, RecordSet::new(vec![r.clone()], vec![info()]))?;
                delta.added.push((r, info()));
                delta.extend(self.resign(zone, owner, t)?);
            }
            None => {
                delta.extend(self.replace_rrsigs(zone, owner, t, Vec::new())?);
                self.tidy(zone, owner);
            }
        }
        Ok(delta)
    }

    fn chain_record_at(&self, zone: &Name, owner: &Name, t: Rtype) -> Option<ResourceRecord> {
        self.data(zone, owner)?.get_records(t).first().cloned()
    }

    /// The NSEC chain member before `name` (canonical order; the apex at worst).
    fn nsec_predecessor(&self, zone: &Name, name: &Name) -> Option<Name> {
        let mut cur = self.tree.prev_in_order(name);
        while let Some(p) = cur {
            if !p.is_subdomain_of(zone) {
                return None;
            }
            if self.chain_record_at(zone, &p, Rtype::NSEC).is_some() {
                return Some(p);
            }
            cur = self.tree.prev_in_order(&p);
        }
        None
    }

    /// The NSEC3 owner (in hash order) before the hashed label `label`, wrapping around.
    fn nsec3_predecessor(&self, zone: &Name, label: &[u8]) -> Option<Name> {
        let holds = |l: &[u8]| -> Option<Name> {
            let owner = zone.prepend(l).ok()?;
            self.chain_record_at(zone, &owner, Rtype::NSEC3)
                .map(|_| owner)
        };
        self.tree
            .child_labels_rev(zone, Some(label))
            .find_map(holds)
            .or_else(|| self.tree.child_labels_rev(zone, None).find_map(holds))
    }

    /// A name with no data of its own is an empty non-terminal of the NSEC3 chain when a name
    /// below it is in the chain.
    fn has_chain_descendant(&self, zone: &Name, name: &Name) -> bool {
        self.tree
            .iter_subtree(name)
            .filter(|(k, n)| k != name && n.parent_side.as_ref().is_some_and(|s| s.zone == *zone))
            .any(|(k, _)| self.owner_info_at(zone, &k).is_some_and(|o| o.in_chain()))
    }

    /// Updates the NSEC chain for `names` only, relinking neighbours.
    fn update_nsec_chain(
        &mut self,
        zone: &Name,
        names: &[Name],
        ttl: u32,
    ) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        let nsec = |owner: &Name, next: &Name, types: Vec<Rtype>| {
            ResourceRecord::new(
                owner.to_lowercase(),
                ttl,
                Rdata::Nsec(Nsec {
                    next_domain: next.to_lowercase(),
                    types: TypeBitmap::new(types),
                }),
            )
        };
        let next_of = |r: &ResourceRecord| match &r.rdata {
            Rdata::Nsec(n) => Some(n.next_domain.clone()),
            _ => None,
        };
        let want = |z: &Self, n: &Name| {
            z.owner_info_at(zone, n)
                .filter(OwnerInfo::in_chain)
                .map(|o| o.nsec_types())
        };
        // Names leaving the chain: the predecessor takes over their next name.
        for name in names {
            let Some(have) = self.chain_record_at(zone, name, Rtype::NSEC) else {
                continue;
            };
            if want(self, name).is_some() {
                continue;
            }
            let next = next_of(&have).ok_or_else(|| ZoneError::invalid("bad NSEC record"))?;
            if let Some(p) = self.nsec_predecessor(zone, name)
                && let Some(prec) = self.chain_record_at(zone, &p, Rtype::NSEC)
                && let Rdata::Nsec(pn) = &prec.rdata
            {
                let r = nsec(&p, &next, pn.types.types().to_vec());
                delta.extend(self.put_chain_record(zone, &p, Rtype::NSEC, Some(r))?);
            }
            delta.extend(self.put_chain_record(zone, name, Rtype::NSEC, None)?);
        }
        // Names entering or staying in the chain.
        for name in names {
            let Some(types) = want(self, name) else {
                continue;
            };
            match self.chain_record_at(zone, name, Rtype::NSEC) {
                Some(have) => {
                    let next =
                        next_of(&have).ok_or_else(|| ZoneError::invalid("bad NSEC record"))?;
                    let r = nsec(name, &next, types);
                    if r != have {
                        delta.extend(self.put_chain_record(zone, name, Rtype::NSEC, Some(r))?);
                    }
                }
                None => {
                    let p = self
                        .nsec_predecessor(zone, name)
                        .ok_or_else(|| ZoneError::invalid("the NSEC chain has no start"))?;
                    let prec = self
                        .chain_record_at(zone, &p, Rtype::NSEC)
                        .ok_or_else(|| ZoneError::invalid("the NSEC chain is broken"))?;
                    let Rdata::Nsec(pn) = &prec.rdata else {
                        return Err(ZoneError::invalid("bad NSEC record"));
                    };
                    let r = nsec(name, &pn.next_domain, types);
                    let pr = nsec(&p, name, pn.types.types().to_vec());
                    delta.extend(self.put_chain_record(zone, &p, Rtype::NSEC, Some(pr))?);
                    delta.extend(self.put_chain_record(zone, name, Rtype::NSEC, Some(r))?);
                }
            }
        }
        Ok(delta)
    }

    /// Updates the NSEC3 chain for `names` only.
    fn update_nsec3_chain(
        &mut self,
        zone: &Name,
        names: &[Name],
        ttl: u32,
        iterations: u16,
        salt: &[u8],
    ) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        let nsec3 = |owner: &Name, next: Vec<u8>, types: Vec<Rtype>| {
            ResourceRecord::new(
                owner.clone(),
                ttl,
                Rdata::Nsec3(Nsec3 {
                    hash_algorithm: NSEC3_SHA1,
                    flags: 0,
                    iterations,
                    salt: salt.to_vec(),
                    next_hashed_owner: next,
                    types: TypeBitmap::new(types),
                }),
            )
        };
        let parts = |r: &ResourceRecord| match &r.rdata {
            Rdata::Nsec3(n) => Some((n.next_hashed_owner.clone(), n.types.types().to_vec())),
            _ => None,
        };
        // (name, hashed label, owner, wanted bitmap)
        let mut plan = Vec::new();
        for name in names {
            let Some(h) = hash_owner_name(name, NSEC3_SHA1, iterations, salt) else {
                continue;
            };
            let label = base32hex(&h);
            let owner = zone
                .prepend(label.as_bytes())
                .map_err(|e| ZoneError::invalid(e.to_string()))?;
            plan.push((name.clone(), h, label, owner));
        }
        let want = |z: &Self, name: &Name| -> Option<Vec<Rtype>> {
            match z.owner_info_at(zone, name) {
                Some(o) if o.in_chain() => Some(o.nsec3_types(name == zone)),
                Some(o) if o.occluded => None,
                _ if name != zone && z.has_chain_descendant(zone, name) => Some(Vec::new()),
                _ => None,
            }
        };
        for (name, _, label, owner) in &plan {
            let Some(have) = self.chain_record_at(zone, owner, Rtype::NSEC3) else {
                continue;
            };
            if want(self, name).is_some() {
                continue;
            }
            let (next, _) = parts(&have).ok_or_else(|| ZoneError::invalid("bad NSEC3 record"))?;
            if let Some(p) = self.nsec3_predecessor(zone, label.as_bytes())
                && p != *owner
                && let Some((_, types)) = self
                    .chain_record_at(zone, &p, Rtype::NSEC3)
                    .as_ref()
                    .and_then(parts)
            {
                delta.extend(self.put_chain_record(
                    zone,
                    &p,
                    Rtype::NSEC3,
                    Some(nsec3(&p, next, types)),
                )?);
            }
            delta.extend(self.put_chain_record(zone, owner, Rtype::NSEC3, None)?);
        }
        for (name, h, label, owner) in &plan {
            let Some(types) = want(self, name) else {
                continue;
            };
            match self.chain_record_at(zone, owner, Rtype::NSEC3) {
                Some(have) => {
                    let (next, _) =
                        parts(&have).ok_or_else(|| ZoneError::invalid("bad NSEC3 record"))?;
                    let r = nsec3(owner, next, types);
                    if r != have {
                        delta.extend(self.put_chain_record(zone, owner, Rtype::NSEC3, Some(r))?);
                    }
                }
                None => {
                    let p = self
                        .nsec3_predecessor(zone, label.as_bytes())
                        .ok_or_else(|| ZoneError::invalid("the NSEC3 chain is empty"))?;
                    let (pnext, ptypes) = self
                        .chain_record_at(zone, &p, Rtype::NSEC3)
                        .as_ref()
                        .and_then(parts)
                        .ok_or_else(|| ZoneError::invalid("the NSEC3 chain is broken"))?;
                    delta.extend(self.put_chain_record(
                        zone,
                        &p,
                        Rtype::NSEC3,
                        Some(nsec3(&p, h.clone(), ptypes)),
                    )?);
                    delta.extend(self.put_chain_record(
                        zone,
                        owner,
                        Rtype::NSEC3,
                        Some(nsec3(owner, pnext, types)),
                    )?);
                }
            }
        }
        Ok(delta)
    }

    /// Re-signs what a change touched and updates the chain. Returns the DNSSEC records removed
    /// and added.
    /// `soa_minimum` is the MINIMUM of an SOA committed with the change.
    ///
    /// Only the names the change can affect are visited, so an edit costs the same in a large
    /// zone as in a small one. A new SOA MINIMUM (the TTL of every chain record) takes the full
    /// path.
    pub(super) fn maintain_dnssec(
        &mut self,
        zone: &Name,
        touched: &[(Name, Rtype)],
        soa_minimum: Option<u32>,
    ) -> Result<(Changes, Changes), ZoneError> {
        let current_ttl = self.chain_ttl(zone, None);
        if soa_minimum.is_some_and(|m| m != current_ttl) {
            return self.maintain_dnssec_full(zone, touched, soa_minimum);
        }
        let mut delta = Delta::default();
        let mut done: Vec<(Name, Rtype)> = Vec::new();
        for (name, t) in touched {
            if *t == Rtype::SOA || is_dnssec_type(*t) || done.contains(&(name.clone(), *t)) {
                continue;
            }
            done.push((name.clone(), *t));
            let signable = self
                .owner_info_at(zone, name)
                .is_some_and(|o| o.signed_types().contains(t));
            if signable {
                delta.extend(self.resign(zone, name, *t)?);
            }
        }
        let names = self.affected_names(zone, touched);
        delta.extend(self.reconcile_signatures_at(zone, &names)?);
        delta.extend(match self.nsec3_params(zone) {
            None => self.update_nsec_chain(zone, &names, current_ttl)?,
            Some((iterations, salt)) => {
                self.update_nsec3_chain(zone, &names, current_ttl, iterations, &salt)?
            }
        });
        for name in &names {
            self.tidy(zone, name);
        }
        Ok((delta.deleted, delta.added))
    }

    /// `maintain_dnssec` over the whole zone.
    fn maintain_dnssec_full(
        &mut self,
        zone: &Name,
        touched: &[(Name, Rtype)],
        soa_minimum: Option<u32>,
    ) -> Result<(Changes, Changes), ZoneError> {
        let mut delta = Delta::default();
        let mut done: Vec<(Name, Rtype)> = Vec::new();
        for (name, t) in touched {
            if *t == Rtype::SOA || is_dnssec_type(*t) || done.contains(&(name.clone(), *t)) {
                continue;
            }
            done.push((name.clone(), *t));
            let signable = self
                .owner_info_at(zone, name)
                .is_some_and(|o| o.signed_types().contains(t));
            if signable {
                delta.extend(self.resign(zone, name, *t)?);
            }
        }
        delta.extend(self.reconcile_signatures(zone)?);
        let ttl = self.chain_ttl(zone, soa_minimum);
        delta.extend(self.reconcile_chain(zone, ttl)?);
        for name in self.zone_owner_names(zone) {
            self.tidy(zone, &name);
        }
        Ok((delta.deleted, delta.added))
    }

    /// RRSIGs for the zone's new ZONEMD, replacing the old ones; called by `commit_raw`.
    pub(super) fn resign_zonemd(&mut self, zone: &Name) -> Result<(Changes, Changes), ZoneError> {
        let d = self.resign(zone, zone, Rtype::ZONEMD)?;
        Ok((d.deleted, d.added))
    }

    /// RRSIGs for the zone's new SOA, replacing the old ones; called by `commit`.
    pub(super) fn resign_soa(
        &mut self,
        zone: &Name,
        soa: &ResourceRecord,
    ) -> Result<(Changes, Changes), ZoneError> {
        let sigs = self.sign_set(zone, std::slice::from_ref(soa))?;
        let d = self.replace_rrsigs(zone, zone, Rtype::SOA, sigs)?;
        Ok((d.deleted, d.added))
    }

    fn primary_apex(&self, zone: &Name) -> Result<&super::ApexZone, ZoneError> {
        let a = self
            .apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        if a.kind != ZoneKind::Primary {
            return Err(ZoneError::invalid(format!(
                "only primary zones can be signed, {zone} is a {} zone",
                a.kind
            )));
        }
        Ok(a)
    }

    /// Adds the keys, their DNSKEY RRset, RRSIGs for every RRset and the
    /// NSEC or NSEC3 chain, committed as one change.
    pub fn sign_zone(
        &mut self,
        zone: &Name,
        keys: Vec<ZoneKey>,
        dnskey_ttl: u32,
        proof: NxProof,
    ) -> Result<(), ZoneError> {
        let apex = self.primary_apex(zone)?;
        if apex.dnssec_status != DnssecStatus::Unsigned || !apex.dnssec_keys.is_empty() {
            return Err(ZoneError::invalid(
                "cannot sign zone: the zone is already signed",
            ));
        }
        if let NxProof::Nsec3 { iterations, salt } = &proof {
            check_nsec3(*iterations, salt.len())?;
            check_nsec3_algorithms(&keys)?;
        }
        let has = |t: KeyType| keys.iter().any(|k| k.key_type == t);
        if !has(KeyType::Combined) {
            if !has(KeyType::KeySigning) {
                return Err(ZoneError::invalid(
                    "the private keys must contain at least one Key Signing Key (or a combined signing key)",
                ));
            }
            if !has(KeyType::ZoneSigning) {
                return Err(ZoneError::invalid(
                    "the private keys must contain at least one Zone Signing Key (or a combined signing key)",
                ));
            }
        }
        let mut tags: Vec<u16> = keys.iter().map(ZoneKey::key_tag).collect();
        tags.sort();
        tags.dedup();
        if tags.len() != keys.len() {
            return Err(ZoneError::invalid(
                "key tag collision; generate the keys again",
            ));
        }
        // Records that cannot be signed are refused.
        let mut max_ttl = 0;
        for (r, i) in self.zone_records(zone) {
            if matches!(r.rtype, Rtype::ANAME | Rtype::APP) {
                return Err(ZoneError::invalid(format!(
                    "cannot sign zone: the record type {} is not supported by DNSSEC signed primary zones",
                    r.rtype
                )));
            }
            if i.disabled {
                return Err(ZoneError::invalid(
                    "cannot sign zone: signing disabled records is not supported",
                ));
            }
            if is_dnssec_type(r.rtype) {
                return Err(ZoneError::invalid(
                    "cannot sign zone: the zone already holds DNSSEC records",
                ));
            }
            if r.name == *zone && matches!(r.rtype, Rtype::CDS | Rtype::CDNSKEY) {
                return Err(ZoneError::invalid(format!(
                    "cannot sign zone: remove the apex {} records first (the signer publishes its own)",
                    r.rtype
                )));
            }
            max_ttl = max_ttl.max(r.ttl);
        }
        let propagation = apex
            .soa_data()
            .map_or(0, |s| s.refresh.saturating_add(s.retry));
        let now = now_secs();
        let mut keys = keys;
        for k in &mut keys {
            match k.key_type {
                KeyType::KeySigning | KeyType::Combined => k.set_state(
                    KeyState::Published,
                    max_ttl.saturating_add(propagation),
                    now,
                ),
                KeyType::ZoneSigning => k.set_state(KeyState::Ready, 0, now),
            }
        }

        let snapshot = self.clone();
        let result = (|| {
            let mut added: Changes = Vec::new();
            {
                let a = self.apex_mut_internal(zone)?;
                a.dnssec_keys = keys;
            }
            let dnskeys: Vec<ResourceRecord> = self
                .apex(zone)
                .map(|a| {
                    a.dnssec_keys
                        .iter()
                        .map(|k| {
                            ResourceRecord::new(zone.clone(), dnskey_ttl, Rdata::Dnskey(k.dnskey()))
                        })
                        .collect()
                })
                .unwrap_or_default();
            let infos = vec![info(); dnskeys.len()];
            added.extend(dnskeys.iter().cloned().zip(infos.iter().cloned()));
            let a = self.apex_mut_internal(zone)?;
            a.data
                .set_rrset(Rtype::DNSKEY, RecordSet::new(dnskeys, infos))?;
            if let NxProof::Nsec3 { iterations, salt } = &proof {
                let param = self.nsec3param_record(zone, *iterations, salt)?;
                let a = self.apex_mut_internal(zone)?;
                a.data.set_rrset(
                    Rtype::NSEC3PARAM,
                    RecordSet::new(vec![param.clone()], vec![info()]),
                )?;
                added.push((param, info()));
            }
            let mut touched = vec![
                (zone.clone(), Rtype::DNSKEY),
                (zone.clone(), Rtype::NSEC3PARAM),
            ];
            touched.retain(|(n, t)| self.data(zone, n).is_some_and(|d| d.rrset(*t).is_some()));
            let mut delta = Delta::default();
            for (n, t) in &touched {
                delta.extend(self.resign(zone, n, *t)?);
            }
            delta.extend(self.reconcile_signatures(zone)?);
            let ttl = self.chain_ttl(zone, None);
            delta.extend(self.reconcile_chain(zone, ttl)?);
            added.extend(delta.added);
            let a = self.apex_mut_internal(zone)?;
            for k in &mut a.dnssec_keys {
                if k.key_type == KeyType::ZoneSigning && k.state == KeyState::Ready {
                    k.set_state(KeyState::Active, 0, now);
                }
            }
            a.update_dnssec_status();
            self.commit_raw(zone, delta.deleted, added)
        })();
        if result.is_err() {
            *self = snapshot;
        }
        result
    }

    fn apex_mut_internal(&mut self, zone: &Name) -> Result<&mut super::ApexZone, ZoneError> {
        self.apex_zone_mut(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))
    }

    fn nsec3param_record(
        &self,
        zone: &Name,
        iterations: u16,
        salt: &[u8],
    ) -> Result<ResourceRecord, ZoneError> {
        let ttl = self
            .apex(zone)
            .and_then(|a| a.soa_data())
            .map_or(900, |s| s.minimum);
        Ok(ResourceRecord::new(
            zone.clone(),
            ttl,
            Rdata::Nsec3Param(Nsec3Param {
                hash_algorithm: NSEC3_SHA1,
                flags: 0,
                iterations,
                salt: salt.to_vec(),
            }),
        ))
    }

    /// Removes every DNSSEC record and the keys.
    pub fn unsign_zone(&mut self, zone: &Name) -> Result<(), ZoneError> {
        let apex = self.primary_apex(zone)?;
        if apex.dnssec_status == DnssecStatus::Unsigned && apex.dnssec_keys.is_empty() {
            return Err(ZoneError::invalid(
                "cannot unsign zone: the zone is not signed",
            ));
        }
        let mut deleted: Changes = Vec::new();
        for name in self.zone_owner_names(zone) {
            if let Some(d) = self.data_mut(zone, &name) {
                for t in [
                    Rtype::DNSKEY,
                    Rtype::CDS,
                    Rtype::CDNSKEY,
                    Rtype::RRSIG,
                    Rtype::NSEC,
                    Rtype::NSEC3PARAM,
                    Rtype::NSEC3,
                ] {
                    if let Some(set) = d.remove_rrset(t) {
                        let (r, i) = set.into_parts();
                        deleted.extend(r.into_iter().zip(i));
                    }
                }
            }
            self.tidy(zone, &name);
        }
        let a = self.apex_mut_internal(zone)?;
        a.dnssec_keys.clear();
        a.unsign = None;
        a.update_dnssec_status();
        self.commit_raw(zone, deleted, Vec::new())
    }

    pub fn convert_to_nsec(&mut self, zone: &Name) -> Result<(), ZoneError> {
        self.primary_apex(zone)?;
        if self.apex(zone).map(|a| a.dnssec_status) != Some(DnssecStatus::SignedWithNsec3)
            || !self.signs(zone)
        {
            return Err(ZoneError::invalid(
                "cannot convert to NSEC: the zone must be signed with NSEC3 for conversion",
            ));
        }
        self.change_proof(zone, None)
    }

    pub fn convert_to_nsec3(
        &mut self,
        zone: &Name,
        iterations: u16,
        salt_length: usize,
    ) -> Result<(), ZoneError> {
        self.primary_apex(zone)?;
        if self.apex(zone).map(|a| a.dnssec_status) != Some(DnssecStatus::SignedWithNsec)
            || !self.signs(zone)
        {
            return Err(ZoneError::invalid(
                "cannot convert to NSEC3: the zone must be signed with NSEC for conversion",
            ));
        }
        check_nsec3(iterations, salt_length)?;
        check_nsec3_algorithms(self.apex(zone).map_or(&[][..], |a| &a.dnssec_keys[..]))?;
        let salt = random_salt(salt_length)?;
        self.change_proof(zone, Some((iterations, salt)))
    }

    /// Updates the NSEC3 parameters (a new random salt each time).
    pub fn update_nsec3_parameters(
        &mut self,
        zone: &Name,
        iterations: u16,
        salt_length: usize,
    ) -> Result<(), ZoneError> {
        self.primary_apex(zone)?;
        if self.apex(zone).map(|a| a.dnssec_status) != Some(DnssecStatus::SignedWithNsec3)
            || !self.signs(zone)
        {
            return Err(ZoneError::invalid(
                "cannot update NSEC3 parameters: the zone must be signed with NSEC3 first",
            ));
        }
        check_nsec3(iterations, salt_length)?;
        let salt = random_salt(salt_length)?;
        self.change_proof(zone, Some((iterations, salt)))
    }

    fn change_proof(
        &mut self,
        zone: &Name,
        nsec3: Option<(u16, Vec<u8>)>,
    ) -> Result<(), ZoneError> {
        let snapshot = self.clone();
        let result = (|| {
            let mut deleted: Changes = Vec::new();
            let mut added: Changes = Vec::new();
            let a = self.apex_mut_internal(zone)?;
            if let Some(set) = a.data.remove_rrset(Rtype::NSEC3PARAM) {
                let (r, i) = set.into_parts();
                deleted.extend(r.into_iter().zip(i));
            }
            if let Some((iterations, salt)) = &nsec3 {
                let param = self.nsec3param_record(zone, *iterations, salt)?;
                let a = self.apex_mut_internal(zone)?;
                a.data.set_rrset(
                    Rtype::NSEC3PARAM,
                    RecordSet::new(vec![param.clone()], vec![info()]),
                )?;
                added.push((param, info()));
            }
            // The old NSEC3PARAM's RRSIGs go; the new one is signed by `maintain_dnssec`.
            let d = self.replace_rrsigs(zone, zone, Rtype::NSEC3PARAM, Vec::new())?;
            deleted.extend(d.deleted);
            let (d, ad) = self.maintain_dnssec_full(zone, &[], None)?;
            deleted.extend(d);
            added.extend(ad);
            self.apex_mut_internal(zone)?.update_dnssec_status();
            self.commit_raw(zone, deleted, added)
        })();
        if result.is_err() {
            *self = snapshot;
        }
        result
    }

    /// Needs every key Ready or Active.
    pub fn update_dnskey_ttl(&mut self, zone: &Name, ttl: u32) -> Result<(), ZoneError> {
        let apex = self.primary_apex(zone)?;
        if !self.signs(zone) {
            return Err(ZoneError::invalid("the zone is not signed"));
        }
        if apex
            .dnssec_keys
            .iter()
            .any(|k| !matches!(k.state, KeyState::Ready | KeyState::Active))
        {
            return Err(ZoneError::invalid(
                "cannot update DNSKEY TTL value: one or more private keys have state other than Ready or Active",
            ));
        }
        let snapshot = self.clone();
        let result = (|| {
            let a = self.apex_mut_internal(zone)?;
            let old = a
                .data
                .remove_rrset(Rtype::DNSKEY)
                .map(RecordSet::into_parts)
                .unwrap_or_default();
            let new: Vec<ResourceRecord> = old
                .0
                .iter()
                .cloned()
                .map(|mut r| {
                    r.ttl = ttl;
                    r
                })
                .collect();
            let infos = vec![info(); new.len()];
            a.data
                .set_rrset(Rtype::DNSKEY, RecordSet::new(new.clone(), infos.clone()))?;
            let mut deleted: Changes = old.0.into_iter().zip(old.1).collect();
            let mut added: Changes = new.into_iter().zip(infos).collect();
            let mut d = self.resign(zone, zone, Rtype::DNSKEY)?;
            d.extend(self.sync_cds(zone)?);
            let chain_ttl = self.chain_ttl(zone, None);
            d.extend(self.reconcile_chain(zone, chain_ttl)?);
            deleted.extend(d.deleted);
            added.extend(d.added);
            self.commit_raw(zone, deleted, added)
        })();
        if result.is_err() {
            *self = snapshot;
        }
        result
    }

    /// Re-signs RRsets whose signatures have less than a third of their validity left. Returns
    /// whether anything changed.
    pub fn refresh_signatures(&mut self, zone: &Name, now: u64) -> Result<bool, ZoneError> {
        if !self.signs(zone) {
            return Ok(false);
        }
        let mut due: Vec<(Name, Rtype)> = Vec::new();
        for name in self.zone_owner_names(zone) {
            let Some(d) = self.data(zone, &name) else {
                continue;
            };
            for r in d.get_records(Rtype::RRSIG) {
                let Rdata::Rrsig(s) = &r.rdata else { continue };
                let validity = s.expiration.wrapping_sub(s.inception);
                let refresh_at = u64::from(s.expiration.wrapping_sub(validity / 3));
                if (now % u64::from(u32::MAX)) > refresh_at
                    && !due.contains(&(name.clone(), s.type_covered))
                {
                    due.push((name.clone(), s.type_covered));
                }
            }
        }
        if due.is_empty() {
            return Ok(false);
        }
        let snapshot = self.clone();
        let result = (|| {
            let mut delta = Delta::default();
            for (name, t) in &due {
                if *t != Rtype::SOA {
                    delta.extend(self.resign(zone, name, *t)?);
                }
            }
            // The SOA is re-signed with the serial increment.
            self.commit_raw(zone, delta.deleted, delta.added)
        })();
        match result {
            Ok(()) => Ok(true),
            Err(e) => {
                *self = snapshot;
                Err(e)
            }
        }
    }

    /// DS records for the zone's KSKs, SHA-256 and SHA-384.
    pub fn ds_records(&self, zone: &Name, ttl: u32) -> Vec<ResourceRecord> {
        let Some(a) = self.apex(zone) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for k in a.dnssec_keys.iter().filter(|k| {
            k.key_type.is_sep()
                && !matches!(
                    k.state,
                    KeyState::Generated | KeyState::Dead | KeyState::Removed | KeyState::Revoked
                )
        }) {
            for dt in [DigestType::SHA256, DigestType::SHA384] {
                if let Some(ds) = create_ds(zone, &k.dnskey(), dt) {
                    out.push(ResourceRecord::new(zone.clone(), ttl, Rdata::Ds(ds)));
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
