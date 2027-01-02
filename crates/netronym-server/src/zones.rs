//! Hosted zones at runtime: loading from the zone store and zone files, saving changed zones,
//! and deleting expired records.
//!
//! Derived from Technitium DNS Server `ZoneManagers/AuthZoneManager.cs` (`LoadAllZoneFiles`, the 5
//! s debounced `SaveZoneFile` timer), the per-zone record expiry timers in `Zones/ApexZone.cs` and
//! the DNSSEC timer of `Zones/PrimaryZone.cs` (signature refresh and key states). Zones from
//! `[[zone]]` files in the configuration are reloaded from their files on every start and never
//! written to the store.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;

use netronym_proto::rdata::Ds;
use netronym_proto::{Name, Question, Rcode, Rdata, Rtype};
use netronym_zone::auth::AuthZones;
use netronym_zone::auth::signing::{DEFAULT_PARENT_TIMING, KeyTimerPlan, ParentTimings};
use netronym_zone::record::now_secs;
use netronym_zone::store::ZoneStore;
use tokio::sync::Notify;

use crate::audit::AuditLog;
use crate::notify::Notifier;
use crate::pipeline::Pipeline;

const SAVE_DELAY: Duration = Duration::from_secs(5);
/// Longest sleep between record expiry checks, so records added later are noticed.
const EXPIRY_CHECK_MAX: Duration = Duration::from_secs(60);
/// Delay before the first DNSSEC timer pass (the period is `dnssec_timer_interval`).
const DNSSEC_TIMER_INITIAL: Duration = Duration::from_secs(30);
/// Timeout for the DS and SOA lookups of the DNSSEC timer.
const DNSSEC_LOOKUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Shared zone state for the request pipeline and background tasks.
#[derive(Debug)]
pub struct ZoneManager {
    zones: Arc<RwLock<AuthZones>>,
    store: Option<ZoneStore>,
    /// Zones loaded from configured zone files (not persisted).
    file_zones: BTreeSet<Name>,
    dirty: Mutex<BTreeSet<Name>>,
    changed: Notify,
    notifier: OnceLock<Arc<Notifier>>,
    /// Answers the DNSSEC timer's DS and SOA lookups.
    resolver: OnceLock<Arc<Pipeline>>,
    audit: OnceLock<Arc<AuditLog>>,
}

/// Zone states are only taken for every zone up to this many; beyond it, for the zones a
/// request names.
const STATE_ALL_LIMIT: usize = 512;

/// What a zone looks like to the change history.
fn zone_state(zones: &AuthZones, name: &Name) -> Option<serde_json::Value> {
    use netronym_zone::auth::DnssecStatus;
    let a = zones.apex(name)?;
    Some(serde_json::json!({
        "kind": a.kind.as_str(),
        "disabled": a.data.disabled(),
        "dnssec": match a.dnssec_status {
            DnssecStatus::Unsigned => "unsigned",
            DnssecStatus::SignedWithNsec => "nsec",
            DnssecStatus::SignedWithNsec3 => "nsec3",
        },
        "options": netronym_zone::store::OptionsDoc::from(&a.options),
    }))
}

/// The zones before an edit, as far as the change history needs them.
struct Before {
    names: BTreeSet<Name>,
    states: std::collections::BTreeMap<Name, Option<serde_json::Value>>,
}

impl Before {
    fn take(zones: &mut AuthZones, hints: &[String]) -> Before {
        let names: BTreeSet<Name> = zones.zone_names().cloned().collect();
        let mut wanted: BTreeSet<Name> = hints.iter().filter_map(|h| Name::parse(h).ok()).collect();
        if names.len() <= STATE_ALL_LIMIT {
            wanted.extend(names.iter().cloned());
        }
        let states = wanted
            .into_iter()
            .map(|n| {
                let state = zone_state(zones, &n);
                (n, state)
            })
            .collect();
        zones.begin_capture();
        Before { names, states }
    }

    /// Hands what changed to the change history.
    fn record(self, zones: &mut AuthZones, audit: &AuditLog, changed: &[Name]) {
        use crate::audit::{Change, Op, cap, diff, records};
        let captured = zones.take_capture();
        let after: BTreeSet<Name> = zones.zone_names().cloned().collect();
        let mut check: BTreeSet<Name> = changed.iter().cloned().collect();
        check.extend(self.states.keys().cloned());
        check.extend(after.symmetric_difference(&self.names).cloned());
        for zone in check {
            let now = zone_state(zones, &zone);
            let before = match self.states.get(&zone) {
                Some(s) => s.clone(),
                None if !self.names.contains(&zone) => None,
                None => continue,
            };
            let ops = match (before, now) {
                (Some(b), Some(a)) => diff(&b, &a),
                (None, Some(a)) => vec![Op {
                    path: String::new(),
                    new: Some(a),
                    ..Op::default()
                }],
                (Some(b), None) => vec![Op {
                    path: String::new(),
                    old: Some(b),
                    ..Op::default()
                }],
                (None, None) => Vec::new(),
            };
            if !ops.is_empty() {
                let (ops, truncated) = cap(ops);
                audit.change(
                    Change::ZoneState {
                        zone: zone.to_string(),
                        ops,
                        truncated,
                    },
                    "zones.changed",
                );
            }
        }
        for c in captured {
            let (added, removed, truncated) = records(&c.added, &c.removed);
            audit.change(
                Change::Zone {
                    zone: c.zone.to_string(),
                    added,
                    removed,
                    truncated,
                },
                "zones.changed",
            );
        }
    }
}

impl ZoneManager {
    pub fn new(
        zones: Arc<RwLock<AuthZones>>,
        store: Option<ZoneStore>,
        file_zones: BTreeSet<Name>,
    ) -> Self {
        ZoneManager {
            zones,
            store,
            file_zones,
            dirty: Mutex::new(BTreeSet::new()),
            changed: Notify::new(),
            notifier: OnceLock::new(),
            resolver: OnceLock::new(),
            audit: OnceLock::new(),
        }
    }

    /// Lets requests that edit zones record what they changed.
    pub fn set_audit(&self, audit: Arc<AuditLog>) {
        let _ = self.audit.set(audit);
    }

    /// Secondaries are notified when a zone changes.
    pub fn set_notifier(&self, notifier: Arc<Notifier>) {
        let _ = self.notifier.set(notifier);
    }

    /// The DNSSEC timer looks up DS records and parent SOAs through `pipeline`; without it,
    /// only parent zones hosted here are consulted.
    pub fn set_resolver(&self, pipeline: Arc<Pipeline>) {
        let _ = self.resolver.set(pipeline);
    }

    /// A zone's records changed: notify its secondaries and save it.
    pub fn zone_changed(&self, zone: &Name) {
        if let Some(n) = self.notifier.get() {
            n.trigger(zone);
        }
        self.mark_dirty(zone);
    }

    /// Runs `op` on the zones under the write lock. `op` returns its result and the zones it
    /// changed, which are then saved (or their files deleted, for zones that are gone) and
    /// announced to their secondaries.
    pub fn edit<T>(
        &self,
        op: impl FnOnce(&mut AuthZones) -> Result<(T, Vec<Name>), String>,
    ) -> Result<T, String> {
        // Only inside a change context (a request) is anything captured: refreshes, expiry and
        // DNSSEC timers don't come through here.
        let audit = self
            .audit
            .get()
            .filter(|_| crate::audit::current().is_some());
        let (out, changed) = {
            let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
            let hints = crate::audit::current()
                .map(|c| c.zone_hints.clone())
                .unwrap_or_default();
            let before = audit.map(|_| Before::take(&mut zones, &hints));
            let result = op(&mut zones);
            if let (Some(audit), Some(before)) = (audit, before) {
                let changed = result.as_ref().map(|(_, c)| c.as_slice()).unwrap_or(&[]);
                before.record(&mut zones, audit, changed);
            }
            result?
        };
        for zone in &changed {
            self.zone_changed(zone);
        }
        Ok(out)
    }

    pub fn zones(&self) -> &Arc<RwLock<AuthZones>> {
        &self.zones
    }

    pub fn store(&self) -> Option<&ZoneStore> {
        self.store.as_ref()
    }

    pub fn is_file_zone(&self, zone: &Name) -> bool {
        self.file_zones.contains(zone)
    }

    /// Schedules `zone` to be saved, or its file deleted when the zone
    /// is gone.
    pub fn mark_dirty(&self, zone: &Name) {
        if self.store.is_none() || self.file_zones.contains(zone) {
            return;
        }
        self.dirty
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(zone.clone());
        self.changed.notify_one();
    }

    /// Writes every pending zone now.
    pub fn flush(&self) {
        let Some(store) = &self.store else { return };
        let pending = std::mem::take(&mut *self.dirty.lock().unwrap_or_else(|e| e.into_inner()));
        if pending.is_empty() {
            return;
        }
        let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
        for zone in pending {
            if zones.apex(&zone).is_none() {
                // Deleted (e.g. removed through a secondary catalog).
                match store.delete(&zone) {
                    Ok(()) => tracing::info!(%zone, "zone file deleted"),
                    Err(e) => tracing::warn!(%zone, "deleting zone file failed: {e}"),
                }
                continue;
            }
            match store.save(&zones, &zone) {
                Ok(()) => tracing::debug!(%zone, "zone saved"),
                Err(e) => {
                    tracing::error!(%zone, "saving zone failed: {e}");
                    // Retry on the next flush.
                    self.dirty
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(zone);
                }
            }
        }
    }

    /// Saves zones a few seconds after they change, batching bursts of changes.
    pub fn spawn_saver(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                me.changed.notified().await;
                tokio::time::sleep(SAVE_DELAY).await;
                let me2 = me.clone();
                let _ = tokio::task::spawn_blocking(move || me2.flush()).await;
            }
        })
    }

    /// Deletes records whose expiry TTL has passed.
    pub fn expire_records(&self) -> Option<u64> {
        let now = now_secs();
        let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
        for zone in zones.expire_records(now) {
            tracing::info!(%zone, "expired records deleted");
            self.zone_changed(&zone);
        }
        zones.next_record_expiry(now)
    }

    /// One pass of the DNSSEC timer over every zone signed here: key state
    /// transitions (KSK activation once the parent publishes the DS, retirement, revocation,
    /// ZSK activation and automatic rollover, unpublishing) and the signature refresh. Returns
    /// the zones whose records changed.
    pub async fn dnssec_maintenance(&self) -> Vec<Name> {
        let signed: Vec<Name> = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .zone_names()
                .filter(|z| zones.signs(z))
                .cloned()
                .collect()
        };
        let mut changed = Vec::new();
        for zone in signed {
            if self
                .zones
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .unsign_pending(&zone)
            {
                if self.unsign_step(&zone).await {
                    changed.push(zone.clone());
                }
                continue;
            }
            let now = now_secs();
            let plan = self
                .zones
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .plan_key_timer(&zone, now);
            let ds_published = if plan.needs_ds() {
                self.ds_published(&zone, &plan).await
            } else {
                Vec::new()
            };
            let parent = if plan.needs_parent_timings() {
                self.parent_timings(&zone).await
            } else {
                ParentTimings::default()
            };
            let report = self
                .zones
                .write()
                .unwrap_or_else(|e| e.into_inner())
                .run_key_timer(&zone, &plan, &ds_published, parent, now_secs());
            for m in &report.messages {
                tracing::info!(%zone, "{m}");
            }
            if report.records_changed {
                changed.push(zone.clone());
                self.zone_changed(&zone);
            } else if report.keys_changed {
                self.mark_dirty(&zone);
            }
        }
        changed
    }

    /// One pass of a safe unsigning: unsigns the zone once its parent has dropped the DS and
    /// resolvers can no longer hold it; refreshes signatures meanwhile. Returns whether the
    /// zone's records changed.
    async fn unsign_step(&self, zone: &Name) -> bool {
        use netronym_zone::auth::signing::UnsignProgress;
        let has_ds = match self.resolver.get() {
            Some(p) => p.parent_has_ds(zone).await,
            None => {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                zone.parent()
                    .and_then(|p| zones.find_apex_zone(&p))
                    .map(|_| !local_parent_ds(&zones, zone).is_empty())
            }
        };
        let parent = if has_ds == Some(true) {
            self.parent_timings(zone).await
        } else {
            ParentTimings::default()
        };
        let now = now_secs();
        let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
        let mut changed = false;
        let state = |z: &AuthZones| z.apex(zone).and_then(|a| a.unsign.clone());
        let before = state(&zones);
        match zones.run_unsign_timer(zone, has_ds, parent, now) {
            Ok(UnsignProgress::Unsigned) => {
                tracing::info!(%zone, "the parent removed the DS: the zone is now unsigned");
                changed = true;
            }
            Ok(UnsignProgress::DsGone { unsign_at }) => {
                tracing::info!(%zone, "the parent removed the DS; unsigning in {}s", unsign_at.saturating_sub(now));
            }
            Ok(UnsignProgress::Waiting) => {}
            Err(e) => tracing::error!(%zone, "unsigning failed: {e}"),
        }
        if !changed && state(&zones) != before {
            self.mark_dirty(zone);
        }
        match zones.refresh_signatures(zone, now) {
            Ok(true) => changed = true,
            Ok(false) => {}
            Err(e) => tracing::error!(%zone, "refreshing DNSSEC signatures failed: {e}"),
        }
        drop(zones);
        if changed {
            self.zone_changed(zone);
        }
        changed
    }

    /// The keys to activate whose DS the parent
    /// publishes. The DS RRset is looked up fresh (its cache entries dropped first) and must be
    /// validated (AD) or come from a parent zone hosted here.
    async fn ds_published(&self, zone: &Name, plan: &KeyTimerPlan) -> Vec<u16> {
        let ds: Vec<Ds> = match self.resolver.get() {
            Some(p) => match p.parent_ds(zone).await {
                netronym_zone::auth::ParentDs::Secure(ds) => ds,
                _ => Vec::new(),
            },
            None => {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                local_parent_ds(&zones, zone)
            }
        };
        self.zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .keys_with_ds(zone, &plan.ksk_to_activate, &ds)
    }

    async fn parent_timings(&self, zone: &Name) -> ParentTimings {
        let Some(p) = self.resolver.get() else {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            return ParentTimings::local(&zones, zone);
        };
        let mut t = ParentTimings::default();
        let q = Question::new(zone.clone(), Rtype::DS);
        if let Some(m) = p.direct_query(q, false, DNSSEC_LOOKUP_TIMEOUT).await
            && m.rcode == Rcode::NOERROR
        {
            t.ds_ttl = m
                .answers
                .iter()
                .filter(|r| r.rtype == Rtype::DS)
                .map(|r| r.ttl)
                .min()
                .unwrap_or(0);
        }
        let parent = zone.parent().unwrap_or_else(Name::root);
        let q = Question::new(parent, Rtype::SOA);
        if let Some(m) = p.direct_query(q, false, DNSSEC_LOOKUP_TIMEOUT).await
            && m.rcode == Rcode::NOERROR
        {
            let soa = m
                .answers
                .iter()
                .chain(&m.authority)
                .find_map(|r| match &r.rdata {
                    Rdata::Soa(s) => Some(s.refresh.saturating_add(s.retry)),
                    _ => None,
                });
            t.propagation = soa.unwrap_or(DEFAULT_PARENT_TIMING);
        }
        t
    }

    /// Runs the DNSSEC timer every `period` (first after 30 s, or `period` if shorter).
    pub fn spawn_dnssec_timer(self: &Arc<Self>, period: Duration) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        let period = period.max(Duration::from_secs(1));
        tokio::spawn(async move {
            tokio::time::sleep(DNSSEC_TIMER_INITIAL.min(period)).await;
            loop {
                me.dnssec_maintenance().await;
                tokio::time::sleep(period).await;
            }
        })
    }

    pub fn spawn_record_expiry(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                let next = me.expire_records();
                let wait = next.map_or(EXPIRY_CHECK_MAX, |s| {
                    Duration::from_secs(s.max(1)).min(EXPIRY_CHECK_MAX)
                });
                tokio::time::sleep(wait).await;
            }
        })
    }
}

/// The DS RRset for `zone` in a parent zone hosted here.
fn local_parent_ds(zones: &AuthZones, zone: &Name) -> Vec<Ds> {
    let Some(parent) = zone.parent().and_then(|p| zones.find_apex_zone(&p)) else {
        return Vec::new();
    };
    zones
        .get_rrset(parent.name(), zone, Rtype::DS)
        .map(|s| {
            s.records()
                .iter()
                .filter_map(|r| match &r.rdata {
                    Rdata::Ds(d) => Some(d.clone()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::{ResourceRecord, Rtype};
    use netronym_zone::auth::PrimaryZoneDefaults;
    use netronym_zone::record::RecordInfo;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn edits_in_a_change_context_record_state_and_record_changes() {
        use crate::audit::{AuditConfig, AuditLog, Change, Context, with_context};
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path(), &AuditConfig::default()).unwrap();
        let mut z = AuthZones::new();
        z.create_primary(&n("existing."), &PrimaryZoneDefaults::default())
            .unwrap();
        let m = ZoneManager::new(Arc::new(RwLock::new(z)), None, BTreeSet::new());
        m.set_audit(log.clone());
        let run = |hints: Vec<String>, f: &dyn Fn(&mut AuthZones)| {
            let ctx = Context::new("zones.test", "", hints);
            with_context(ctx.clone(), || {
                m.edit(|z| {
                    f(z);
                    Ok(((), Vec::new()))
                })
                .unwrap()
            });
            ctx.changes()
        };
        // Nothing is captured outside a context.
        m.edit(|z| {
            z.add_record(
                &n("existing."),
                ResourceRecord::parse("a.existing. 300 A 192.0.2.1", &Name::root(), 300).unwrap(),
                RecordInfo::new(),
            )
            .unwrap();
            Ok(((), Vec::new()))
        })
        .unwrap();

        let c = run(vec![], &|z| {
            z.create_primary(&n("fresh."), &PrimaryZoneDefaults::default())
                .unwrap();
        });
        assert!(
            matches!(&c[..], [Change::ZoneState { zone, ops, .. }] if zone == "fresh." && ops[0].old.is_none() && ops[0].new.is_some()),
            "{c:?}"
        );

        let c = run(vec!["existing.".into()], &|z| {
            let mut o = z.apex(&n("existing.")).unwrap().options.clone();
            o.validate_zone = !o.validate_zone;
            z.set_zone_options(&n("existing."), o).unwrap();
            z.add_record(
                &n("existing."),
                ResourceRecord::parse("b.existing. 300 A 192.0.2.2", &Name::root(), 300).unwrap(),
                RecordInfo::new(),
            )
            .unwrap();
        });
        assert!(
            matches!(&c[0], Change::ZoneState { zone, ops, .. } if zone == "existing." && ops[0].path == "options.validate_zone"),
            "{c:?}"
        );
        assert!(
            matches!(&c[1], Change::Zone { added, .. } if added == &["b.existing. 300 IN A 192.0.2.2"]),
            "{c:?}"
        );

        let c = run(vec![], &|z| {
            z.remove_zone(&n("fresh."));
        });
        assert!(
            matches!(&c[..], [Change::ZoneState { zone, ops, .. }] if zone == "fresh." && ops[0].new.is_none() && ops[0].old.is_some()),
            "{c:?}"
        );
    }

    #[test]
    fn saves_dirty_zones_but_not_file_zones() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path()).unwrap();
        let mut z = AuthZones::new();
        z.create_primary(&n("stored."), &PrimaryZoneDefaults::default())
            .unwrap();
        z.create_primary(&n("file."), &PrimaryZoneDefaults::default())
            .unwrap();
        let m = ZoneManager::new(
            Arc::new(RwLock::new(z)),
            Some(store.clone()),
            [n("file.")].into(),
        );
        m.mark_dirty(&n("stored."));
        m.mark_dirty(&n("file."));
        m.flush();
        assert!(store.path_for(&n("stored.")).exists());
        assert!(!store.path_for(&n("file.")).exists());
    }

    #[tokio::test]
    async fn dnssec_timer_activates_ksk_once_the_parent_has_the_ds() {
        use netronym_dnssec::{Algorithm, SigningKey};
        use netronym_zone::auth::signing::{KeyState, KeyType, NxProof, ZoneKey};
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path()).unwrap();
        let mut z = AuthZones::new();
        let (parent, zone) = (n("parent."), n("child.parent."));
        z.create_primary(&parent, &PrimaryZoneDefaults::default())
            .unwrap();
        z.create_primary(&zone, &PrimaryZoneDefaults::default())
            .unwrap();
        let ksk = ZoneKey::new(
            SigningKey::generate(Algorithm::ED25519).unwrap(),
            KeyType::KeySigning,
        );
        let zsk = ZoneKey::new(
            SigningKey::generate(Algorithm::ED25519).unwrap(),
            KeyType::ZoneSigning,
        );
        z.sign_zone(&zone, vec![ksk, zsk], 3600, NxProof::Nsec)
            .unwrap();
        // The KSK's publication time is over.
        z.apex_zone_mut(&zone).unwrap().dnssec_keys[0].state_transition_by = 1;
        let m = ZoneManager::new(
            Arc::new(RwLock::new(z)),
            Some(store.clone()),
            BTreeSet::new(),
        );
        let ksk_state =
            |m: &ZoneManager| m.zones().read().unwrap().apex(&zone).unwrap().dnssec_keys[0].state;
        assert_eq!(
            m.dnssec_maintenance().await,
            std::slice::from_ref(&zone),
            "the ready KSK is announced with CDS/CDNSKEY"
        );
        assert!(
            m.zones()
                .read()
                .unwrap()
                .get_rrset(&zone, &zone, Rtype::CDS)
                .is_some()
        );
        assert_eq!(ksk_state(&m), KeyState::Ready, "no DS at the parent yet");
        m.flush();
        assert!(store.path_for(&zone).exists(), "key state saved");
        assert!(!store.path_for(&parent).exists());

        // The parent publishes the DS: the KSK becomes Active.
        {
            let mut zones = m.zones().write().unwrap();
            for ds in zones.ds_records(&zone, 3600) {
                zones.add_record(&parent, ds, RecordInfo::new()).unwrap();
            }
        }
        m.dnssec_maintenance().await;
        assert_eq!(ksk_state(&m), KeyState::Active);
    }

    #[tokio::test]
    async fn safe_unsigning_waits_for_the_parent() {
        use netronym_dnssec::{Algorithm, SigningKey};
        use netronym_zone::auth::signing::{KeyType, NxProof, ZoneKey};
        let mut z = AuthZones::new();
        let (parent, zone) = (n("parent."), n("child.parent."));
        z.create_primary(&parent, &PrimaryZoneDefaults::default())
            .unwrap();
        z.create_primary(&zone, &PrimaryZoneDefaults::default())
            .unwrap();
        let csk = ZoneKey::new(
            SigningKey::generate(Algorithm::ED25519).unwrap(),
            KeyType::Combined,
        );
        z.sign_zone(&zone, vec![csk], 3600, NxProof::Nsec).unwrap();
        for ds in z.ds_records(&zone, 60) {
            z.add_record(&parent, ds, RecordInfo::new()).unwrap();
        }
        z.begin_unsign(&zone).unwrap();
        let m = ZoneManager::new(Arc::new(RwLock::new(z)), None, BTreeSet::new());
        let signed = |m: &ZoneManager| m.zones().read().unwrap().signs(&zone);
        m.dnssec_maintenance().await;
        assert!(signed(&m), "the parent still has the DS");
        let hold = m
            .zones()
            .read()
            .unwrap()
            .apex(&zone)
            .unwrap()
            .unsign
            .as_ref()
            .unwrap()
            .ds_hold;
        // The DS TTL (60) plus the parent's SOA REFRESH + RETRY (900 + 300).
        assert_eq!(
            hold,
            60 + 1200,
            "the DS TTL is remembered to wait out caches"
        );

        // The parent drops the DS; with no TTL seen to wait out, the zone is unsigned.
        {
            let mut zones = m.zones().write().unwrap();
            zones.delete_records(&parent, &zone, Rtype::DS).unwrap();
            zones
                .apex_zone_mut(&zone)
                .unwrap()
                .unsign
                .as_mut()
                .unwrap()
                .ds_hold = 0;
        }
        m.dnssec_maintenance().await;
        assert!(!signed(&m));
        assert!(
            m.zones()
                .read()
                .unwrap()
                .get_rrset(&zone, &zone, Rtype::CDS)
                .is_none()
        );
    }

    #[test]
    fn expiry_marks_zone_dirty() {
        let dir = tempfile::tempdir().unwrap();
        let store = ZoneStore::open(dir.path()).unwrap();
        let mut z = AuthZones::new();
        let zone = n("stored.");
        z.create_primary(&zone, &PrimaryZoneDefaults::default())
            .unwrap();
        let info = RecordInfo {
            expiry_ttl: 1,
            last_modified: now_secs() - 100,
            ..RecordInfo::new()
        };
        let rr = ResourceRecord::parse("old.stored. 60 A 192.0.2.1", &Name::root(), 0).unwrap();
        z.add_record(&zone, rr, info).unwrap();
        let m = ZoneManager::new(
            Arc::new(RwLock::new(z)),
            Some(store.clone()),
            BTreeSet::new(),
        );
        // Already past its expiry when added, so the next pass deletes it.
        assert_eq!(m.expire_records(), None);
        assert!(
            m.zones()
                .read()
                .unwrap()
                .get_rrset(&zone, &n("old.stored."), Rtype::A)
                .is_none()
        );
        m.flush();
        assert!(store.path_for(&zone).exists());
    }
}
