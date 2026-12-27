//! Automated updates of the root trust anchors (RFC 5011).
//!
//! The root DNSKEY RRset is fetched at the RFC 5011 section 2.3 active refresh interval and
//! considered only when a key trusted now signs it. A new key (SEP flag) is pending for the add
//! hold-down (30 days) and trusted after it if it stays published; a trusted key that goes
//! missing stays trusted; a key published with the REVOKE flag and signed by itself is revoked
//! at once and forgotten after the remove hold-down (30 days). Keys matching the configured
//! anchors (the built-in IANA list or `root_trust_anchors`) are trusted from the start, so an
//! update of that list still takes effect; a revocation overrides it. The state survives
//! restarts in `<data_dir>/root-anchors.json`.

use std::path::{Path, PathBuf};

use netronym_dnssec::DigestType;
use netronym_dnssec::digest::{create_ds, dnskey_matches_ds};
use netronym_dnssec::rrsig::{CryptoBudget, verify_rrset};
use netronym_proto::rdata::{Dnskey, Ds};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};
use serde::{Deserialize, Serialize};

/// RFC 5011 section 2.4.1.
pub const ADD_HOLD_DOWN: u64 = 30 * 86_400;
pub const REMOVE_HOLD_DOWN: u64 = 30 * 86_400;

/// RFC 5011 section 4 key states (Start and Removed are absence from the list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AnchorState {
    AddPending,
    Valid,
    Missing,
    Revoked,
}

/// One managed key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedKey {
    pub algorithm: u8,
    /// The DNSKEY flags without REVOKE.
    pub flags: u16,
    /// Base64.
    pub public_key: String,
    pub state: AnchorState,
    /// Unix seconds: when the state last changed.
    pub since: u64,
    /// AddPending: trusted from then on; Revoked: forgotten from then on.
    #[serde(default)]
    pub until: u64,
}

impl ManagedKey {
    fn dnskey(&self, revoked: bool) -> Option<Dnskey> {
        let public_key = data_encoding::BASE64
            .decode(self.public_key.as_bytes())
            .ok()?;
        Some(Dnskey {
            flags: if revoked {
                self.flags | Dnskey::FLAG_REVOKE
            } else {
                self.flags
            },
            protocol: 3,
            algorithm: self.algorithm,
            public_key,
        })
    }

    fn is(&self, key: &Dnskey) -> bool {
        self.algorithm == key.algorithm
            && data_encoding::BASE64
                .decode(self.public_key.as_bytes())
                .is_ok_and(|p| p == key.public_key)
    }

    fn trusted(&self) -> bool {
        matches!(self.state, AnchorState::Valid | AnchorState::Missing)
    }
}

/// The persisted state.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedAnchors {
    pub keys: Vec<ManagedKey>,
    /// Unix seconds of the last successful refresh.
    #[serde(default)]
    pub last_refresh: u64,
}

fn ds_of(r: &ResourceRecord) -> Option<&Ds> {
    match &r.rdata {
        Rdata::Ds(d) => Some(d),
        _ => None,
    }
}

fn matches_configured(key: &Dnskey, configured: &[ResourceRecord]) -> bool {
    configured.iter().filter_map(ds_of).any(|d| {
        d.key_tag == key.key_tag()
            && d.algorithm == key.algorithm
            && dnskey_matches_ds(&Name::root(), key, d)
    })
}

/// What one refresh found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RefreshOutcome {
    /// Key states changed (the state must be saved and the anchors reapplied).
    pub changed: bool,
    pub messages: Vec<String>,
}

impl ManagedAnchors {
    fn find(&self, key: &Dnskey) -> Option<usize> {
        self.keys.iter().position(|k| k.is(key))
    }

    fn set_state(&mut self, i: usize, state: AnchorState, until: u64, now: u64) -> bool {
        let k = &mut self.keys[i];
        if k.state == state {
            return false;
        }
        k.state = state;
        k.since = now;
        k.until = until;
        true
    }

    /// The keys trusted now, as DNSKEY records (managed Valid/Missing keys and keys of the
    /// RRset matching the configured anchors, unless revoked).
    fn trusted_keys(
        &self,
        rrset: &[ResourceRecord],
        configured: &[ResourceRecord],
    ) -> Vec<ResourceRecord> {
        rrset
            .iter()
            .filter(|r| match &r.rdata {
                Rdata::Dnskey(k) if k.flags & Dnskey::FLAG_REVOKE == 0 => {
                    match self.find(k).map(|i| &self.keys[i]) {
                        Some(m) => {
                            m.trusted()
                                || (m.state != AnchorState::Revoked
                                    && matches_configured(k, configured))
                        }
                        None => matches_configured(k, configured),
                    }
                }
                _ => false,
            })
            .cloned()
            .collect()
    }

    /// RFC 5011 section 4: applies one observation of the root DNSKEY RRset with its RRSIGs.
    /// An RRset no trusted key signs is ignored.
    pub fn observe(
        &mut self,
        rrset: &[ResourceRecord],
        rrsigs: &[ResourceRecord],
        configured: &[ResourceRecord],
        now: u64,
    ) -> RefreshOutcome {
        let mut out = RefreshOutcome::default();
        let rrset: Vec<ResourceRecord> = rrset
            .iter()
            .filter(|r| r.rtype == Rtype::DNSKEY && r.name.is_root())
            .cloned()
            .collect();
        let trusted = self.trusted_keys(&rrset, configured);
        if trusted.is_empty()
            || verify_rrset(&rrset, rrsigs, &trusted, now, &mut CryptoBudget::default()).is_err()
        {
            out.messages
                .push("the root DNSKEY RRset is not signed by a trusted key; ignored".into());
            return out;
        }
        let mut seen: Vec<usize> = Vec::new();
        for r in &rrset {
            let Rdata::Dnskey(key) = &r.rdata else {
                continue;
            };
            if key.flags & Dnskey::FLAG_SEP == 0 {
                continue;
            }
            let tag = key.key_tag();
            if key.flags & Dnskey::FLAG_REVOKE != 0 {
                // Only a key that signs its own revocation counts (RFC 5011 section 2.1).
                let own: Vec<ResourceRecord> = rrsigs
                    .iter()
                    .filter(|s| matches!(&s.rdata, Rdata::Rrsig(sig) if sig.key_tag == tag))
                    .cloned()
                    .collect();
                let self_signed = verify_rrset(
                    &rrset,
                    &own,
                    std::slice::from_ref(r),
                    now,
                    &mut CryptoBudget::default(),
                )
                .is_ok();
                let mut plain = key.clone();
                plain.flags &= !Dnskey::FLAG_REVOKE;
                let known = self.find(&plain).or_else(|| {
                    // A configured anchor seen for the first time as revoked.
                    matches_configured(&plain, configured).then(|| {
                        self.keys.push(ManagedKey {
                            algorithm: plain.algorithm,
                            flags: plain.flags,
                            public_key: data_encoding::BASE64.encode(&plain.public_key),
                            state: AnchorState::Valid,
                            since: now,
                            until: 0,
                        });
                        self.keys.len() - 1
                    })
                });
                if let Some(i) = known
                    && self_signed
                {
                    seen.push(i);
                    if self.keys[i].state != AnchorState::Revoked {
                        self.set_state(i, AnchorState::Revoked, now + REMOVE_HOLD_DOWN, now);
                        out.changed = true;
                        out.messages.push(format!(
                            "root key {} was revoked and is no longer trusted",
                            plain.key_tag()
                        ));
                    }
                }
                continue;
            }
            match self.find(key) {
                None => {
                    let configured_now = matches_configured(key, configured);
                    self.keys.push(ManagedKey {
                        algorithm: key.algorithm,
                        flags: key.flags,
                        public_key: data_encoding::BASE64.encode(&key.public_key),
                        state: if configured_now {
                            AnchorState::Valid
                        } else {
                            AnchorState::AddPending
                        },
                        since: now,
                        until: if configured_now {
                            0
                        } else {
                            now + ADD_HOLD_DOWN
                        },
                    });
                    seen.push(self.keys.len() - 1);
                    out.changed = true;
                    out.messages.push(if configured_now {
                        format!("root key {tag} is a configured trust anchor")
                    } else {
                        format!("new root key {tag} seen; trusted after the 30-day hold-down if it stays")
                    });
                }
                Some(i) => {
                    seen.push(i);
                    let k = self.keys[i].clone();
                    match k.state {
                        AnchorState::AddPending if now >= k.until => {
                            out.changed |= self.set_state(i, AnchorState::Valid, 0, now);
                            out.messages
                                .push(format!("root key {tag} is now a trust anchor"));
                        }
                        AnchorState::Missing => {
                            out.changed |= self.set_state(i, AnchorState::Valid, 0, now);
                        }
                        _ => {}
                    }
                }
            }
        }
        // Keys not in the RRset.
        let mut i = 0;
        while i < self.keys.len() {
            if seen.contains(&i) {
                i += 1;
                continue;
            }
            match self.keys[i].state {
                AnchorState::AddPending => {
                    // RFC 5011 section 4: a pending key that goes away starts over.
                    self.keys.remove(i);
                    seen.iter_mut().for_each(|s| {
                        if *s > i {
                            *s -= 1;
                        }
                    });
                    out.changed = true;
                    continue;
                }
                AnchorState::Valid => {
                    out.changed |= self.set_state(i, AnchorState::Missing, 0, now);
                }
                AnchorState::Revoked if now >= self.keys[i].until => {
                    self.keys.remove(i);
                    seen.iter_mut().for_each(|s| {
                        if *s > i {
                            *s -= 1;
                        }
                    });
                    out.changed = true;
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
        self.last_refresh = now;
        out
    }

    /// The trust anchors to validate with: the configured ones that are not revoked, plus the
    /// managed keys trusted now (as SHA-256 DS records).
    pub fn anchors(&self, configured: &[ResourceRecord]) -> Vec<ResourceRecord> {
        let revoked: Vec<Dnskey> = self
            .keys
            .iter()
            .filter(|k| k.state == AnchorState::Revoked)
            .filter_map(|k| k.dnskey(false))
            .collect();
        let mut out: Vec<ResourceRecord> = configured
            .iter()
            .filter(|r| {
                ds_of(r).is_none_or(|d| {
                    !revoked
                        .iter()
                        .any(|k| d.key_tag == k.key_tag() && dnskey_matches_ds(&Name::root(), k, d))
                })
            })
            .cloned()
            .collect();
        for k in self.keys.iter().filter(|k| k.trusted()) {
            let Some(key) = k.dnskey(false) else { continue };
            if matches_configured(&key, &out) {
                continue;
            }
            if let Some(ds) = create_ds(&Name::root(), &key, DigestType::SHA256) {
                out.push(ResourceRecord::new(Name::root(), 0, Rdata::Ds(ds)));
            }
        }
        out
    }

    pub fn load(path: &Path) -> Result<Option<Self>, String> {
        match std::fs::read(path) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|e| format!("{}: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let tmp = path.with_extension("json.tmp");
        let mut json = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        json.push(b'\n');
        std::fs::write(&tmp, json).map_err(|e| format!("{}: {e}", tmp.display()))?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// RFC 5011 section 2.3: the active refresh interval after a successful fetch (`ttl`: the
/// DNSKEY RRset's original TTL; `sig_validity`: seconds until its RRSIGs expire) and the retry
/// interval after a failure.
pub fn refresh_interval(ttl: u32, sig_validity: u64) -> u64 {
    (u64::from(ttl) / 2)
        .min(sig_validity / 2)
        .clamp(3600, 15 * 86_400)
}

pub fn retry_interval(ttl: u32, sig_validity: u64) -> u64 {
    (u64::from(ttl) / 10)
        .min(sig_validity / 10)
        .clamp(3600, 86_400)
}

/// One active refresh (RFC 5011 section 2.3): fetches the root DNSKEY RRset through the server
/// itself (fresh, with CD so a stale anchor set cannot block the update), applies it and, when
/// the state changed, installs the new anchors. Returns the outcome and the seconds until the
/// next refresh.
pub async fn refresh_once(
    pipeline: &crate::Pipeline,
    state: &mut ManagedAnchors,
    configured: &[ResourceRecord],
    now: u64,
) -> Result<(RefreshOutcome, u64), String> {
    pipeline
        .recursor()
        .cache()
        .delete_rrset(&Name::root(), Rtype::DNSKEY);
    let q = netronym_proto::Question::new(Name::root(), Rtype::DNSKEY);
    let m = pipeline
        .direct_query_cd(q, true, true, std::time::Duration::from_secs(10))
        .await
        .ok_or("no answer to the root DNSKEY query")?;
    let rrset: Vec<ResourceRecord> = m
        .answers
        .iter()
        .filter(|r| r.rtype == Rtype::DNSKEY && r.name.is_root())
        .cloned()
        .collect();
    let rrsigs: Vec<ResourceRecord> = m
        .answers
        .iter()
        .filter(|r| {
            r.name.is_root()
                && matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == Rtype::DNSKEY)
        })
        .cloned()
        .collect();
    if rrset.is_empty() || rrsigs.is_empty() {
        return Err(format!(
            "the root DNSKEY query returned {} without a signed DNSKEY RRset",
            m.rcode
        ));
    }
    let (ttl, validity) = rrsigs
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Rrsig(s) => Some((
                s.original_ttl,
                u64::from(s.expiration).saturating_sub(now % u64::from(u32::MAX)),
            )),
            _ => None,
        })
        .fold((u32::MAX, u64::MAX), |(t, v), (a, b)| (t.min(a), v.min(b)));
    let outcome = state.observe(&rrset, &rrsigs, configured, now);
    if outcome.changed {
        netronym_resolver::anchors::set_root_trust_anchors(state.anchors(configured));
    }
    Ok((outcome, refresh_interval(ttl, validity)))
}

static LAST_FAILURE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// Why the last root trust anchor refresh failed, while the next one has not succeeded.
pub fn last_failure() -> Option<String> {
    LAST_FAILURE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn note_failure(e: Option<String>) {
    *LAST_FAILURE.lock().unwrap_or_else(|e| e.into_inner()) = e;
}

/// Runs RFC 5011 refreshes for as long as the server runs: loads the saved state (applying it
/// at once), refreshes after a minute and then at the active refresh interval, and saves the
/// state when it changes.
pub fn spawn_updater(
    pipeline: std::sync::Arc<crate::Pipeline>,
    data_dir: &Path,
) -> tokio::task::JoinHandle<()> {
    let path = state_path(data_dir);
    let configured = netronym_resolver::anchors::root_trust_anchors().to_vec();
    let mut state = match ManagedAnchors::load(&path) {
        Ok(Some(s)) => {
            netronym_resolver::anchors::set_root_trust_anchors(s.anchors(&configured));
            s
        }
        Ok(None) => ManagedAnchors::default(),
        Err(e) => {
            tracing::error!("root trust anchor state not loaded, starting over: {e}");
            ManagedAnchors::default()
        }
    };
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        loop {
            let now = netronym_zone::record::now_secs();
            let wait = match refresh_once(&pipeline, &mut state, &configured, now).await {
                Ok((outcome, next)) => {
                    note_failure(None);
                    for msg in &outcome.messages {
                        tracing::info!("root trust anchors: {msg}");
                    }
                    if outcome.changed
                        && let Err(e) = state.save(&path)
                    {
                        tracing::error!("saving the root trust anchor state failed: {e}");
                    }
                    next
                }
                Err(e) => {
                    tracing::warn!("root trust anchor refresh failed: {e}");
                    note_failure(Some(e.to_string()));
                    retry_interval(172_800, 15 * 86_400)
                }
            };
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
        }
    })
}

/// Where the state lives.
pub fn state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("root-anchors.json")
}

#[cfg(test)]
mod tests;
