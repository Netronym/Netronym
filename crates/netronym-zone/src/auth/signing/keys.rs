//! DNSSEC key lifecycle: adding, publishing, activating, rolling over, retiring, revoking and
//! unpublishing keys, and the key part of the DNSSEC timer (RFC 7583 timings).
//!
//! Derived from Technitium DNS Server `Zones/PrimaryZone.cs`: `GenerateAndAddPrivateKey`,
//! `UpdatePrivateKey`, `DeletePrivateKey`, `PublishAllGeneratedKeys`, `ActivateZskDnsKeys`,
//! `ActivateKskDnsKey`, `RolloverDnsKey`, `RetireDnsKeyAsync`, `RetireKskDnsKeysAsync`,
//! `RetireZskDnsKeys`, `DeactivateZskDnsKeys`, `RevokeKskDnsKeys`, `UnpublishDnsKeys` and
//! `DnssecTimerCallback`.
//!
//! The timer needs three answers from the DNS (the DS RRset at the parent, its TTL and the
//! parent's SOA timers), which the server looks up between `plan_key_timer` and
//! `run_key_timer`. Each step that changes records is committed on its own.

use netronym_dnssec::digest::{create_ds, dnskey_matches_ds};
use netronym_dnssec::{Algorithm, DigestType, SigningKey};
use netronym_proto::rdata::{Dnskey, Ds};

use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};

use super::{Delta, KeyState, KeyType, ZoneKey, info, is_chain_type};
use crate::auth::{AuthZones, DnssecStatus, RecordSet, ZoneError};
use crate::record::now_secs;

/// Fallback for the DS TTL and the parent's propagation delay when the lookups fail.
pub const DEFAULT_PARENT_TIMING: u32 = 24 * 60 * 60;

/// What retiring a KSK waits for: the DS TTL at the parent and the parent zone's propagation
/// delay (its SOA REFRESH + RETRY).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParentTimings {
    pub ds_ttl: u32,
    pub propagation: u32,
}

impl Default for ParentTimings {
    fn default() -> Self {
        ParentTimings {
            ds_ttl: DEFAULT_PARENT_TIMING,
            propagation: DEFAULT_PARENT_TIMING,
        }
    }
}

impl ParentTimings {
    /// From a parent zone hosted here, else the defaults (for offline tools, which
    /// cannot query).
    pub fn local(zones: &AuthZones, zone: &Name) -> Self {
        let Some(parent) = zone.parent().and_then(|p| zones.find_apex_zone(&p)) else {
            return Self::default();
        };
        let ds_ttl = zones
            .get_rrset(parent.name(), zone, Rtype::DS)
            .and_then(|s| s.records().iter().map(|r| r.ttl).min())
            .unwrap_or(0);
        let propagation = parent
            .soa_data()
            .map_or(DEFAULT_PARENT_TIMING, |s| s.refresh.saturating_add(s.retry));
        ParentTimings {
            ds_ttl,
            propagation,
        }
    }
}

/// The keys the DNSSEC timer acts on, decided from their states. Key tags are those at planning
/// time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyTimerPlan {
    /// KSKs whose publication time passed: now Ready, their DS can go to the parent.
    pub ksk_now_ready: Vec<u16>,
    /// Ready KSKs that become Active once the parent publishes their DS.
    pub ksk_to_activate: Vec<u16>,
    pub ksk_to_retire: Vec<u16>,
    pub ksk_to_revoke: Vec<u16>,
    pub zsk_to_activate: Vec<u16>,
    pub zsk_to_retire: Vec<u16>,
    pub zsk_to_rollover: Vec<u16>,
    /// KSKs and CSKs due for their automatic rollover.
    pub ksk_to_rollover: Vec<u16>,
    pub to_unpublish: Vec<u16>,
}

impl KeyTimerPlan {
    pub fn is_empty(&self) -> bool {
        *self == KeyTimerPlan::default()
    }

    /// The parent's DS RRset must be looked up.
    pub fn needs_ds(&self) -> bool {
        !self.ksk_to_activate.is_empty()
    }

    /// The DS TTL and the parent's SOA must be looked up.
    pub fn needs_parent_timings(&self) -> bool {
        !self.ksk_to_retire.is_empty()
    }
}

/// A safe unsigning (RFC 8078 section 4): the zone publishes the "delete" CDS/CDNSKEY records
/// and stays signed until the parent's DS RRset is gone and cached copies have expired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignState {
    /// Unix seconds.
    pub requested_on: u64,
    /// When the parent was first seen without a DS RRset (0: not yet).
    pub ds_gone_since: u64,
    /// The DS TTL (plus the parent's propagation delay) last seen while the DS was there:
    /// how long resolvers may still hold it.
    pub ds_hold: u32,
}

/// What the unsign step of a timer pass found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsignProgress {
    /// The parent still publishes a DS (or could not be asked).
    Waiting,
    /// The DS is gone; cached copies may live until the given Unix time.
    DsGone { unsign_at: u64 },
    /// The zone was unsigned.
    Unsigned,
}

/// RFC 8078 section 4: CDS `0 0 0 00` and CDNSKEY `0 3 0 AA==` ask the parent to remove the DS.
fn delete_cds() -> (Ds, Dnskey) {
    (
        Ds {
            key_tag: 0,
            algorithm: 0,
            digest_type: 0,
            digest: vec![0],
        },
        Dnskey {
            flags: 0,
            protocol: 3,
            algorithm: 0,
            public_key: vec![0],
        },
    )
}

/// What a timer pass did.
#[derive(Debug, Clone, Default)]
pub struct KeyTimerReport {
    /// Key states changed (the zone must be saved).
    pub keys_changed: bool,
    /// Records changed (secondaries must be notified).
    pub records_changed: bool,
    /// Log lines.
    pub messages: Vec<String>,
}

fn tags(list: &[u16]) -> String {
    list.iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

impl AuthZones {
    fn signed_zone(&self, zone: &Name) -> Result<&super::super::ApexZone, ZoneError> {
        let a = self.primary_apex(zone)?;
        if a.dnssec_status == DnssecStatus::Unsigned || !self.signs(zone) {
            return Err(ZoneError::invalid("the zone must be signed"));
        }
        Ok(a)
    }

    fn keys(&self, zone: &Name) -> &[ZoneKey] {
        self.apex(zone).map_or(&[][..], |a| &a.dnssec_keys[..])
    }

    fn keys_mut(&mut self, zone: &Name) -> Result<&mut Vec<ZoneKey>, ZoneError> {
        Ok(&mut self.apex_mut_internal(zone)?.dnssec_keys)
    }

    pub(in crate::auth) fn key(&self, zone: &Name, tag: u16) -> Result<&ZoneKey, ZoneError> {
        self.keys(zone)
            .iter()
            .find(|k| k.key_tag() == tag)
            .ok_or_else(|| ZoneError::invalid(format!("no such private key: {tag}")))
    }

    fn key_mut(&mut self, zone: &Name, tag: u16) -> Result<&mut ZoneKey, ZoneError> {
        self.keys_mut(zone)?
            .iter_mut()
            .find(|k| k.key_tag() == tag)
            .ok_or_else(|| ZoneError::invalid(format!("no such private key: {tag}")))
    }

    pub fn dnskey_ttl(&self, zone: &Name) -> u32 {
        self.apex(zone)
            .and_then(|a| a.data.get_records(Rtype::DNSKEY).first())
            .map_or(DEFAULT_PARENT_TIMING, |r| r.ttl)
    }

    /// SOA REFRESH + RETRY.
    fn propagation_delay(&self, zone: &Name) -> u32 {
        self.apex(zone)
            .and_then(|a| a.soa_data())
            .map_or(0, |s| s.refresh.saturating_add(s.retry))
    }

    fn max_rrsig_ttl(&self, zone: &Name) -> u32 {
        self.zone_owner_names(zone)
            .iter()
            .filter_map(|n| self.data(zone, n))
            .flat_map(|d| d.get_records(Rtype::RRSIG).iter().map(|r| r.ttl))
            .max()
            .unwrap_or(0)
    }

    /// The DNSKEY RRset follows the published keys (every state but Generated), re-signed.
    fn sync_dnskeys(&mut self, zone: &Name) -> Result<Delta, ZoneError> {
        let ttl = self.dnskey_ttl(zone);
        let wanted: Vec<ResourceRecord> = self
            .keys(zone)
            .iter()
            .filter(|k| k.state != KeyState::Generated)
            .map(|k| ResourceRecord::new(zone.clone(), ttl, Rdata::Dnskey(k.dnskey())))
            .collect();
        let mut delta = Delta::default();
        let a = self.apex_mut_internal(zone)?;
        let current = a.data.get_records(Rtype::DNSKEY).to_vec();
        if current != wanted {
            if let Some(set) = a.data.remove_rrset(Rtype::DNSKEY) {
                let (r, i) = set.into_parts();
                delta.deleted.extend(r.into_iter().zip(i));
            }
            let infos = vec![info(); wanted.len()];
            delta
                .added
                .extend(wanted.iter().cloned().zip(infos.iter().cloned()));
            a.data
                .set_rrset(Rtype::DNSKEY, RecordSet::new(wanted, infos))?;
        }
        delta.extend(self.resign(zone, zone, Rtype::DNSKEY)?);
        delta.extend(self.sync_cds(zone)?);
        Ok(delta)
    }

    /// The CDS/CDNSKEY RRsets (RFC 7344) announce the KSKs the parent's DS should cover: those
    /// Ready or Active and not retiring (the retiring ones only while no successor is there), so
    /// a parent that scans for CDS/CDNSKEY (RFC 7344 section 6, RFC 8078) follows rollovers by
    /// itself. CDS uses SHA-256 (RFC 8624).
    pub(super) fn sync_cds(&mut self, zone: &Name) -> Result<Delta, ZoneError> {
        let ttl = self.dnskey_ttl(zone);
        let ready = |k: &&ZoneKey| {
            k.key_type.is_sep() && matches!(k.state, KeyState::Ready | KeyState::Active)
        };
        let keys = self.keys(zone);
        let mut wanted: Vec<&ZoneKey> = keys.iter().filter(ready).filter(|k| !k.retiring).collect();
        if wanted.is_empty() {
            wanted = keys.iter().filter(ready).collect();
        }
        let (cds, cdnskey): (Vec<ResourceRecord>, Vec<ResourceRecord>) =
            if self.apex(zone).is_some_and(|a| a.unsign.is_some()) {
                let (d, k) = delete_cds();
                (
                    vec![ResourceRecord::new(zone.clone(), ttl, Rdata::Cds(d))],
                    vec![ResourceRecord::new(zone.clone(), ttl, Rdata::Cdnskey(k))],
                )
            } else {
                (
                    wanted
                        .iter()
                        .filter_map(|k| create_ds(zone, &k.dnskey(), DigestType::SHA256))
                        .map(|d| ResourceRecord::new(zone.clone(), ttl, Rdata::Cds(d)))
                        .collect(),
                    wanted
                        .iter()
                        .map(|k| ResourceRecord::new(zone.clone(), ttl, Rdata::Cdnskey(k.dnskey())))
                        .collect(),
                )
            };
        let mut delta = Delta::default();
        for (t, records) in [(Rtype::CDS, cds), (Rtype::CDNSKEY, cdnskey)] {
            let a = self.apex_mut_internal(zone)?;
            if a.data.get_records(t) == records.as_slice() {
                continue;
            }
            if let Some(set) = a.data.remove_rrset(t) {
                let (r, i) = set.into_parts();
                delta.deleted.extend(r.into_iter().zip(i));
            }
            if !records.is_empty() {
                let infos = vec![info(); records.len()];
                delta
                    .added
                    .extend(records.iter().cloned().zip(infos.iter().cloned()));
                a.data.set_rrset(t, RecordSet::new(records, infos))?;
            }
            delta.extend(self.resign(zone, zone, t)?);
        }
        Ok(delta)
    }

    /// Commits a CDS/CDNSKEY change, if there is one.
    fn commit_cds(&mut self, zone: &Name) -> Result<bool, ZoneError> {
        self.atomically(|z| {
            let delta = z.sync_cds(zone)?;
            if delta.added.is_empty() && delta.deleted.is_empty() {
                return Ok(false);
            }
            z.commit_delta(zone, delta)?;
            Ok(true)
        })
    }

    /// Runs `f`, putting everything back when it fails.
    fn atomically<T>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<T, ZoneError>,
    ) -> Result<T, ZoneError> {
        let snapshot = self.clone();
        let result = f(self);
        if result.is_err() {
            *self = snapshot;
        }
        result
    }

    /// Commits a key change, with the NSEC/NSEC3 chain following any apex type added or
    /// removed (CDS/CDNSKEY appear and disappear with the keys).
    fn commit_delta(&mut self, zone: &Name, mut delta: Delta) -> Result<(), ZoneError> {
        let ttl = self.chain_ttl(zone, None);
        delta.extend(self.reconcile_chain(zone, ttl)?);
        self.commit_raw(zone, delta.deleted, delta.added)
    }

    /// The zone is being unsigned safely.
    pub fn unsign_pending(&self, zone: &Name) -> bool {
        self.apex(zone).is_some_and(|a| a.unsign.is_some())
    }

    fn not_unsigning(&self, zone: &Name) -> Result<(), ZoneError> {
        if self.unsign_pending(zone) {
            return Err(ZoneError::invalid(
                "the zone is being unsigned; cancel the unsigning first",
            ));
        }
        Ok(())
    }

    /// Starts a safe unsigning (RFC 8078 section 4): publishes the "delete" CDS/CDNSKEY
    /// records; the DNSSEC timer unsigns the zone once the parent has removed its DS and
    /// resolvers can no longer hold it.
    pub fn begin_unsign(&mut self, zone: &Name) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        self.not_unsigning(zone)?;
        self.atomically(|z| {
            z.apex_mut_internal(zone)?.unsign = Some(UnsignState {
                requested_on: now_secs(),
                ds_gone_since: 0,
                ds_hold: 0,
            });
            let delta = z.sync_cds(zone)?;
            z.commit_delta(zone, delta)
        })
    }

    /// Cancels a safe unsigning: the CDS/CDNSKEY records announce the keys again.
    pub fn cancel_unsign(&mut self, zone: &Name) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        if !self.unsign_pending(zone) {
            return Err(ZoneError::invalid("the zone is not being unsigned"));
        }
        self.atomically(|z| {
            z.apex_mut_internal(zone)?.unsign = None;
            let delta = z.sync_cds(zone)?;
            z.commit_delta(zone, delta)
        })
    }

    /// The unsign step of the DNSSEC timer. `parent_has_ds`: whether the parent publishes a DS
    /// RRset for the zone (`None`: it could not be asked). `parent`: the DS TTL and the
    /// parent's propagation delay, while the DS is there.
    pub fn run_unsign_timer(
        &mut self,
        zone: &Name,
        parent_has_ds: Option<bool>,
        parent: ParentTimings,
        now: u64,
    ) -> Result<UnsignProgress, ZoneError> {
        let Some(state) = self.apex(zone).and_then(|a| a.unsign.clone()) else {
            return Ok(UnsignProgress::Waiting);
        };
        let mut next = state.clone();
        let progress = match parent_has_ds {
            None => UnsignProgress::Waiting,
            Some(true) => {
                next.ds_gone_since = 0;
                next.ds_hold = parent.ds_ttl.saturating_add(parent.propagation);
                UnsignProgress::Waiting
            }
            Some(false) => {
                if next.ds_gone_since == 0 {
                    next.ds_gone_since = now;
                }
                let unsign_at = next.ds_gone_since + u64::from(next.ds_hold);
                if now >= unsign_at {
                    self.unsign_zone(zone)?;
                    return Ok(UnsignProgress::Unsigned);
                }
                UnsignProgress::DsGone { unsign_at }
            }
        };
        if next != state {
            self.apex_mut_internal(zone)?.unsign = Some(next);
        }
        Ok(progress)
    }

    /// A new key in the Generated state (not published).
    /// `rsa_bits` applies to RSA algorithms (default 2048). Returns its key tag.
    pub fn generate_key(
        &mut self,
        zone: &Name,
        key_type: KeyType,
        algorithm: Algorithm,
        rsa_bits: Option<usize>,
        rollover_days: u16,
    ) -> Result<u16, ZoneError> {
        self.not_unsigning(zone)?;
        let a = self.signed_zone(zone)?;
        if a.dnssec_status == DnssecStatus::SignedWithNsec3
            && matches!(algorithm, Algorithm::RSAMD5 | Algorithm::RSASHA1)
        {
            return Err(ZoneError::invalid(
                "NSEC3 cannot be used with the RSAMD5 or RSASHA1 algorithms (RFC 5155)",
            ));
        }
        for _ in 0..5 {
            let key = match rsa_bits {
                Some(bits) => SigningKey::generate_with_size(algorithm, bits),
                None => SigningKey::generate(algorithm),
            }
            .map_err(|e| ZoneError::invalid(format!("cannot generate private key: {e}")))?;
            let mut key = ZoneKey::new(key, key_type);
            key.rollover_days = rollover_days;
            let tag = key.key_tag();
            if self.keys(zone).iter().all(|k| k.key_tag() != tag) {
                self.keys_mut(zone)?.push(key);
                return Ok(tag);
            }
        }
        Err(ZoneError::invalid(
            "failed to add private key: key tag collision, please try again",
        ))
    }

    /// Adds an existing private key (bring your own key) in the Generated state. Returns its
    /// key tag.
    pub fn import_key(
        &mut self,
        zone: &Name,
        key_type: KeyType,
        key: SigningKey,
        rollover_days: u16,
    ) -> Result<u16, ZoneError> {
        self.not_unsigning(zone)?;
        let a = self.signed_zone(zone)?;
        if a.dnssec_status == DnssecStatus::SignedWithNsec3
            && matches!(key.algorithm(), Algorithm::RSAMD5 | Algorithm::RSASHA1)
        {
            return Err(ZoneError::invalid(
                "NSEC3 cannot be used with the RSAMD5 or RSASHA1 algorithms (RFC 5155)",
            ));
        }
        let mut key = ZoneKey::new(key, key_type);
        key.rollover_days = rollover_days;
        let tag = key.key_tag();
        if self.keys(zone).iter().any(|k| k.key_tag() == tag) {
            return Err(ZoneError::invalid(format!(
                "the zone already has a key with tag {tag}"
            )));
        }
        self.keys_mut(zone)?.push(key);
        Ok(tag)
    }

    pub fn set_key_rollover_days(
        &mut self,
        zone: &Name,
        tag: u16,
        days: u16,
    ) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        self.key_mut(zone, tag)?.rollover_days = days;
        Ok(())
    }

    /// Only keys never published.
    pub fn delete_key(&mut self, zone: &Name, tag: u16) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        if self.key(zone, tag)?.state != KeyState::Generated {
            return Err(ZoneError::invalid(
                "cannot delete private key: only keys with Generated state can be deleted",
            ));
        }
        self.keys_mut(zone)?.retain(|k| k.key_tag() != tag);
        Ok(())
    }

    /// Adds their DNSKEYs; they wait the DNSKEY TTL plus the
    /// propagation delay in the Published state.
    pub fn publish_generated_keys(&mut self, zone: &Name) -> Result<Vec<u16>, ZoneError> {
        self.signed_zone(zone)?;
        self.not_unsigning(zone)?;
        let ttl = self.dnskey_ttl(zone);
        let delay = ttl.saturating_add(self.propagation_delay(zone));
        let now = now_secs();
        self.atomically(|z| {
            let mut published = Vec::new();
            for k in z.keys_mut(zone)? {
                if k.state == KeyState::Generated {
                    k.set_state(KeyState::Published, delay, now);
                    published.push(k.key_tag());
                }
            }
            if published.is_empty() {
                return Err(ZoneError::invalid(
                    "cannot publish DNSKEY: no generated private keys were found",
                ));
            }
            let delta = z.sync_dnskeys(zone)?;
            z.commit_delta(zone, delta)?;
            Ok(published)
        })
    }

    /// Makes a Ready KSK Active without checking the parent.
    pub fn activate_ksk(&mut self, zone: &Name, tag: u16) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        let k = self.key_mut(zone, tag)?;
        if !k.key_type.is_sep() {
            return Err(ZoneError::invalid(
                "cannot activate private key: only a Key Signing Key (KSK) can be activated",
            ));
        }
        if k.state != KeyState::Ready {
            return Err(ZoneError::invalid(
                "cannot activate private key: the Key Signing Key (KSK) must be in 'Ready' state",
            ));
        }
        if k.retiring {
            return Err(ZoneError::invalid(
                "cannot activate private key: the Key Signing Key (KSK) is already set to retire",
            ));
        }
        k.set_state(KeyState::Active, 0, now_secs());
        self.commit_cds(zone)?;
        Ok(())
    }

    /// Generates and publishes a successor with the same algorithm
    /// (and RSA size) and marks the key to retire once the successor is active. Returns the
    /// successor's key tag.
    pub fn rollover_key(&mut self, zone: &Name, tag: u16) -> Result<u16, ZoneError> {
        self.signed_zone(zone)?;
        self.not_unsigning(zone)?;
        let k = self.key(zone, tag)?;
        if !matches!(k.state, KeyState::Ready | KeyState::Active) {
            return Err(ZoneError::invalid(
                "cannot rollover private key: the private key state must be Ready or Active to be able to rollover",
            ));
        }
        if k.retiring {
            return Err(ZoneError::invalid(
                "cannot rollover private key: the private key is already set to retire",
            ));
        }
        let (key_type, algorithm, bits, days) =
            (k.key_type, k.algorithm(), k.key.rsa_bits(), k.rollover_days);
        self.atomically(|z| {
            let new = z.generate_key(zone, key_type, algorithm, bits, days)?;
            z.publish_generated_keys(zone)?;
            z.key_mut(zone, tag)?.retiring = true;
            z.commit_cds(zone)?;
            Ok(new)
        })
    }

    /// Manual retire: a KSK in the Ready or Active state or an
    /// Active ZSK, when a successor (of any algorithm with a matching key of the other type)
    /// is in place.
    pub fn retire_key(
        &mut self,
        zone: &Name,
        tag: u16,
        parent: ParentTimings,
    ) -> Result<(), ZoneError> {
        self.signed_zone(zone)?;
        let k = self.key(zone, tag)?;
        let now = now_secs();
        let retired = match (k.key_type, k.state) {
            (KeyType::KeySigning | KeyType::Combined, KeyState::Ready | KeyState::Active) => !self
                .retire_ksks(zone, &[tag], true, parent, now)?
                .is_empty(),
            (KeyType::KeySigning | KeyType::Combined, _) => {
                return Err(ZoneError::invalid(
                    "cannot retire private key: the KSK private key state must be Ready or Active to be able to retire",
                ));
            }
            (KeyType::ZoneSigning, KeyState::Active) => {
                !self.retire_zsks(zone, &[tag], true, now)?.is_empty()
            }
            (KeyType::ZoneSigning, _) => {
                return Err(ZoneError::invalid(
                    "cannot retire private key: the ZSK private key state must be Active to be able to retire",
                ));
            }
        };
        if !retired {
            return Err(ZoneError::invalid(
                "cannot retire private key: no successor key was found to safely retire the key",
            ));
        }
        self.commit_cds(zone)?;
        Ok(())
    }

    /// A KSK retires when another KSK (same algorithm for a
    /// rollover; any algorithm with an active ZSK of its own for a manual retire) is Active, or
    /// both are Ready. Returns the retired key tags.
    fn retire_ksks(
        &mut self,
        zone: &Name,
        retire: &[u16],
        ignore_algorithm: bool,
        parent: ParentTimings,
        now: u64,
    ) -> Result<Vec<u16>, ZoneError> {
        let mut retired = Vec::new();
        for &tag in retire {
            let Ok(k) = self.key(zone, tag) else { continue };
            let (alg, state, kind) = (k.algorithm(), k.state, k.key_type);
            let keys = self.keys(zone);
            // A KSK hands over to a KSK, a CSK to a CSK.
            let safe = keys.iter().any(|o| {
                if o.key_type != kind || o.key_tag() == tag || o.retiring {
                    return false;
                }
                if o.algorithm() != alg {
                    if !ignore_algorithm {
                        return false;
                    }
                    let has_zsk = kind == KeyType::Combined
                        || keys.iter().any(|z| {
                            z.key_type == KeyType::ZoneSigning
                                && z.algorithm() == o.algorithm()
                                && z.state == KeyState::Active
                                && !z.retiring
                        });
                    if !has_zsk {
                        return false;
                    }
                }
                o.state == KeyState::Active
                    || (o.state == KeyState::Ready && state == KeyState::Ready)
            });
            if safe {
                let wait = parent.ds_ttl.saturating_add(parent.propagation);
                self.key_mut(zone, tag)?
                    .set_state(KeyState::Retired, wait, now);
                retired.push(tag);
                if kind == KeyType::Combined {
                    // Its successor already signs the data: drop its data signatures.
                    self.atomically(|z| {
                        let mut delta = z.remove_signatures_by(zone, &[tag])?;
                        delta.extend(z.sync_dnskeys(zone)?);
                        z.commit_delta(zone, delta)
                    })?;
                }
            }
        }
        Ok(retired)
    }

    /// ZSK retirement: a ZSK retires when another
    /// non-retiring Active ZSK (same algorithm for a rollover; any algorithm with a matching
    /// KSK for a manual retire) exists; its signatures are removed. Returns the retired tags.
    fn retire_zsks(
        &mut self,
        zone: &Name,
        retire: &[u16],
        ignore_algorithm: bool,
        now: u64,
    ) -> Result<Vec<u16>, ZoneError> {
        let mut retired = Vec::new();
        for &tag in retire {
            let Ok(k) = self.key(zone, tag) else { continue };
            let alg = k.algorithm();
            let keys = self.keys(zone);
            let safe = keys.iter().any(|o| {
                if o.key_type != KeyType::ZoneSigning
                    || o.key_tag() == tag
                    || o.state != KeyState::Active
                    || o.retiring
                {
                    return false;
                }
                if o.algorithm() == alg {
                    return true;
                }
                ignore_algorithm
                    && keys.iter().any(|ksk| {
                        ksk.key_type == KeyType::KeySigning
                            && ksk.algorithm() == o.algorithm()
                            && matches!(ksk.state, KeyState::Ready | KeyState::Active)
                            && !ksk.retiring
                    })
            });
            if safe {
                retired.push(tag);
            }
        }
        if retired.is_empty() {
            return Ok(retired);
        }
        let wait = self
            .max_rrsig_ttl(zone)
            .saturating_add(self.propagation_delay(zone));
        self.atomically(|z| {
            for &tag in &retired {
                z.key_mut(zone, tag)?
                    .set_state(KeyState::Retired, wait, now);
            }
            let delta = z.remove_signatures_by(zone, &retired)?;
            z.commit_delta(zone, delta)
        })?;
        Ok(retired)
    }

    /// Removes the RRSIGs made with the keys `tags`.
    fn remove_signatures_by(&mut self, zone: &Name, tags: &[u16]) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        for name in self.zone_owner_names(zone) {
            let Some(d) = self.data_mut(zone, &name) else {
                continue;
            };
            let Some(set) = d.remove_rrset(Rtype::RRSIG) else {
                continue;
            };
            let (records, infos) = set.into_parts();
            let (mut keep, mut keep_info) = (Vec::new(), Vec::new());
            for (r, i) in records.into_iter().zip(infos) {
                if matches!(&r.rdata, Rdata::Rrsig(s) if tags.contains(&s.key_tag)) {
                    delta.deleted.push((r, i));
                } else {
                    keep.push(r);
                    keep_info.push(i);
                }
            }
            if !keep.is_empty() {
                d.set_rrset(Rtype::RRSIG, RecordSet::new(keep, keep_info))?;
            }
            self.tidy(zone, &name);
        }
        Ok(delta)
    }

    /// Re-signs every RRset (now also with the Ready ZSKs), then
    /// the ZSKs become Active.
    fn activate_zsks(&mut self, zone: &Name, activate: &[u16], now: u64) -> Result<(), ZoneError> {
        self.atomically(|z| {
            let delta = z.resign_all(zone)?;
            for &tag in activate {
                z.key_mut(zone, tag)?.set_state(KeyState::Active, 0, now);
            }
            z.commit_delta(zone, delta)
        })
    }

    /// Re-signs every RRset with the keys that now sign it (the SOA goes with the commit).
    fn resign_all(&mut self, zone: &Name) -> Result<Delta, ZoneError> {
        let mut delta = Delta::default();
        for o in self.owner_infos(zone) {
            let mut types = o.signed_types();
            types.extend(o.types.iter().copied().filter(|t| is_chain_type(*t)));
            for t in types {
                if t != Rtype::SOA {
                    delta.extend(self.resign(zone, &o.name, t)?);
                }
            }
        }
        Ok(delta)
    }

    /// The DNSKEYs get the REVOKE flag (and so new key tags) and
    /// stay published for the RFC 7583 section 3.3.4 modified query interval.
    fn revoke_ksks(
        &mut self,
        zone: &Name,
        revoke: &[u16],
        now: u64,
    ) -> Result<Vec<u16>, ZoneError> {
        let ttl = self.dnskey_ttl(zone);
        let interval = (ttl / 2).clamp(3600, 15 * 24 * 3600);
        self.atomically(|z| {
            let mut new_tags = Vec::new();
            for &tag in revoke {
                let k = z.key_mut(zone, tag)?;
                k.set_state(KeyState::Revoked, interval, now);
                new_tags.push(k.key_tag());
            }
            let delta = z.sync_dnskeys(zone)?;
            z.commit_delta(zone, delta)?;
            Ok(new_tags)
        })
    }

    /// Removes the DNSKEYs and the private keys for good.
    fn unpublish_keys(&mut self, zone: &Name, dead: &[u16]) -> Result<(), ZoneError> {
        self.atomically(|z| {
            z.keys_mut(zone)?.retain(|k| !dead.contains(&k.key_tag()));
            // What remains must still sign the DNSKEY RRset and the data.
            let live: Vec<&ZoneKey> = z
                .keys(zone)
                .iter()
                .filter(|k| matches!(k.state, KeyState::Ready | KeyState::Active))
                .collect();
            if !live.iter().any(|k| k.key_type.is_sep())
                || !live.iter().any(|k| k.key_type.signs_data())
            {
                return Err(ZoneError::invalid(
                    "cannot unpublish DNSKEYs: the remaining keys would not sign the zone",
                ));
            }
            let mut delta = z.sync_dnskeys(zone)?;
            delta.extend(z.remove_signatures_by(zone, dead)?);
            z.commit_delta(zone, delta)
        })
    }

    /// First half of the DNSSEC timer: decides what is due. KSKs whose publication time passed
    /// become Ready and ZSKs become Ready (to be activated) right away; nothing else changes here.
    pub fn plan_key_timer(&mut self, zone: &Name, now: u64) -> KeyTimerPlan {
        let mut plan = KeyTimerPlan::default();
        if !self.signs(zone) || self.unsign_pending(zone) {
            return plan;
        }
        let Ok(keys) = self.keys_mut(zone) else {
            return plan;
        };
        for k in keys.iter_mut() {
            let tag = k.key_tag();
            let due = now > k.state_transition_by;
            let rollover_due = k.rollover_days > 0
                && !k.retiring
                && now > k.state_changed_on + u64::from(k.rollover_days) * 86_400;
            // CSKs follow the KSK lifecycle (their DS is at the parent).
            let sep = if k.key_type.is_sep() {
                KeyType::KeySigning
            } else {
                KeyType::ZoneSigning
            };
            match (sep, k.state) {
                (KeyType::KeySigning, KeyState::Active) if rollover_due => {
                    plan.ksk_to_rollover.push(tag);
                }
                (KeyType::KeySigning, KeyState::Published) if due => {
                    k.set_state(KeyState::Ready, 0, now);
                    plan.ksk_now_ready.push(tag);
                    plan.ksk_to_activate.push(tag);
                }
                (KeyType::KeySigning, KeyState::Ready) if k.retiring => {
                    plan.ksk_to_retire.push(tag);
                }
                (KeyType::KeySigning, KeyState::Ready) => plan.ksk_to_activate.push(tag),
                (KeyType::KeySigning, KeyState::Active) if k.retiring => {
                    plan.ksk_to_retire.push(tag);
                }
                (KeyType::KeySigning, KeyState::Retired) if due => plan.ksk_to_revoke.push(tag),
                (KeyType::KeySigning, KeyState::Revoked) if due => plan.to_unpublish.push(tag),
                (KeyType::ZoneSigning, KeyState::Published) if due => {
                    k.set_state(KeyState::Ready, 0, now);
                    plan.zsk_to_activate.push(tag);
                }
                (KeyType::ZoneSigning, KeyState::Ready) => plan.zsk_to_activate.push(tag),
                (KeyType::ZoneSigning, KeyState::Active) if k.retiring => {
                    plan.zsk_to_retire.push(tag);
                }
                (KeyType::ZoneSigning, KeyState::Active) if rollover_due => {
                    plan.zsk_to_rollover.push(tag);
                }
                (KeyType::ZoneSigning, KeyState::Retired) if due => plan.to_unpublish.push(tag),
                _ => {}
            }
        }
        plan
    }

    /// The DNSKEYs whose DS must be found at the parent.
    pub fn dnskeys_for(&self, zone: &Name, tags: &[u16]) -> Vec<(u16, Dnskey)> {
        self.keys(zone)
            .iter()
            .filter(|k| tags.contains(&k.key_tag()))
            .map(|k| (k.key_tag(), k.dnskey()))
            .collect()
    }

    /// DS matching: the keys among `tags` with a DS in
    /// `ds` (key tag, algorithm and digest). The root zone has no parent: all of them.
    pub fn keys_with_ds(&self, zone: &Name, tags: &[u16], ds: &[Ds]) -> Vec<u16> {
        if zone.is_root() {
            return tags.to_vec();
        }
        self.dnskeys_for(zone, tags)
            .into_iter()
            .filter(|(tag, key)| {
                ds.iter().any(|d| {
                    d.key_tag == *tag
                        && d.algorithm == key.algorithm
                        && dnskey_matches_ds(zone, key, d)
                })
            })
            .map(|(tag, _)| tag)
            .collect()
    }

    /// Second half of the DNSSEC timer, in this order: KSK activation (for the
    /// keys whose DS the parent publishes), KSK retirement, KSK revocation, ZSK activation, ZSK
    /// retirement, ZSK rollover, unpublishing, then the signature refresh.
    pub fn run_key_timer(
        &mut self,
        zone: &Name,
        plan: &KeyTimerPlan,
        ds_published: &[u16],
        parent: ParentTimings,
        now: u64,
    ) -> KeyTimerReport {
        let mut report = KeyTimerReport::default();
        if !self.signs(zone) {
            return report;
        }
        let fail = |report: &mut KeyTimerReport, what: &str, e: ZoneError| {
            report.messages.push(format!("{what} failed: {e}"));
        };
        if !plan.ksk_now_ready.is_empty() {
            report.keys_changed = true;
            report.messages.push(format!(
                "The KSK DNSKEYs ({}) are ready for changing the DS records at the parent zone",
                tags(&plan.ksk_now_ready)
            ));
            // A CSK that is now Ready starts signing the data (next to its predecessor).
            let csk_ready = plan.ksk_now_ready.iter().any(|t| {
                self.key(zone, *t)
                    .is_ok_and(|k| k.key_type == KeyType::Combined)
            });
            if csk_ready {
                match self.atomically(|z| {
                    let delta = z.resign_all(zone)?;
                    z.commit_delta(zone, delta)
                }) {
                    Ok(()) => report.records_changed = true,
                    Err(e) => fail(&mut report, "signing with the new CSK", e),
                }
            }
        }
        let activate: Vec<u16> = plan
            .ksk_to_activate
            .iter()
            .copied()
            .filter(|t| ds_published.contains(t))
            .collect();
        let mut activated = Vec::new();
        for &tag in &activate {
            if let Ok(k) = self.key_mut(zone, tag)
                && k.state == KeyState::Ready
            {
                k.set_state(KeyState::Active, 0, now);
                activated.push(tag);
            }
        }
        if !activated.is_empty() {
            report.keys_changed = true;
            report.messages.push(format!(
                "The KSK DNSKEYs ({}) were activated successfully",
                tags(&activated)
            ));
        }
        if !plan.ksk_to_retire.is_empty() {
            match self.retire_ksks(zone, &plan.ksk_to_retire, false, parent, now) {
                Ok(r) if !r.is_empty() => {
                    report.keys_changed = true;
                    report.messages.push(format!(
                        "The KSK DNSKEYs ({}) were retired successfully",
                        tags(&r)
                    ));
                }
                Ok(_) => {}
                Err(e) => fail(&mut report, "retiring KSKs", e),
            }
        }
        if !plan.ksk_to_revoke.is_empty() {
            match self.revoke_ksks(zone, &plan.ksk_to_revoke, now) {
                Ok(_) => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The KSK DNSKEYs ({}) were revoked successfully",
                        tags(&plan.ksk_to_revoke)
                    ));
                }
                Err(e) => fail(&mut report, "revoking KSKs", e),
            }
        }
        if !plan.zsk_to_activate.is_empty() {
            match self.activate_zsks(zone, &plan.zsk_to_activate, now) {
                Ok(()) => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The ZSK DNSKEYs ({}) were activated successfully",
                        tags(&plan.zsk_to_activate)
                    ));
                }
                Err(e) => fail(&mut report, "activating ZSKs", e),
            }
        }
        if !plan.zsk_to_retire.is_empty() {
            match self.retire_zsks(zone, &plan.zsk_to_retire, false, now) {
                Ok(r) if !r.is_empty() => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The ZSK DNSKEYs ({}) were retired successfully",
                        tags(&r)
                    ));
                }
                Ok(_) => {}
                Err(e) => fail(&mut report, "retiring ZSKs", e),
            }
        }
        for &tag in &plan.ksk_to_rollover {
            match self.rollover_key(zone, tag) {
                Ok(new) => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The DNSKEY ({tag}) is rolling over to the new DNSKEY ({new}); its DS replaces the old one at the parent once ready"
                    ));
                }
                Err(e) => fail(&mut report, "rolling over a KSK", e),
            }
        }
        for &tag in &plan.zsk_to_rollover {
            match self.rollover_key(zone, tag) {
                Ok(new) => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The ZSK DNSKEY ({tag}) is rolling over to the new ZSK DNSKEY ({new})"
                    ));
                }
                Err(e) => fail(&mut report, "rolling over a ZSK", e),
            }
        }
        if !plan.to_unpublish.is_empty() {
            match self.unpublish_keys(zone, &plan.to_unpublish) {
                Ok(()) => {
                    report.keys_changed = true;
                    report.records_changed = true;
                    report.messages.push(format!(
                        "The DNSKEYs ({}) were unpublished successfully",
                        tags(&plan.to_unpublish)
                    ));
                }
                Err(e) => fail(&mut report, "unpublishing DNSKEYs", e),
            }
        }
        match self.commit_cds(zone) {
            Ok(true) => {
                report.records_changed = true;
                report
                    .messages
                    .push("CDS/CDNSKEY records updated for the parent zone".to_string());
            }
            Ok(false) => {}
            Err(e) => fail(&mut report, "updating CDS/CDNSKEY", e),
        }
        match self.refresh_signatures(zone, now) {
            Ok(true) => {
                report.records_changed = true;
                report
                    .messages
                    .push("DNSSEC signatures refreshed".to_string());
            }
            Ok(false) => {}
            Err(e) => fail(&mut report, "refreshing DNSSEC signatures", e),
        }
        report
    }
}
