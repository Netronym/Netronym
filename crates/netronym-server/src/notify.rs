//! Sending NOTIFY (RFC 1996) to secondaries when a zone changes.
//!
//! Derived from Technitium DNS Server `Zones/ApexZone.cs` (`TriggerNotify`, `NotifyTimerCallback`,
//! `NotifyNameServerAsync`, `RemoveFromNotifyFailedList`): a change schedules a NOTIFY round 5 s
//! later (changes in between share it); name servers that fail are retried after the zone's SOA
//! RETRY (at least `min_retry`) until they answer or pull the zone.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::Duration;

use netronym_client::{ClientSettings, DnsClient, NameServerAddress};
use netronym_proto::{Header, Message, Name, Opcode, Question, Rcode, Rtype};
use netronym_zone::auth::AuthZones;
use netronym_zone::options::NotifyMode;

use crate::nameservers::NsResolver;

/// NOTIFY timing.
#[derive(Debug, Clone)]
pub struct NotifySettings {
    /// Delay between a change and the NOTIFY round.
    pub delay: Duration,
    pub timeout: Duration,
    pub retries: u32,
    /// Lower bound for the retry interval of failed name servers (seconds).
    pub min_retry: u32,
    /// Destination port; 53 except in tests.
    pub port: u16,
}

impl Default for NotifySettings {
    fn default() -> Self {
        NotifySettings {
            delay: Duration::from_secs(5),
            timeout: Duration::from_secs(10),
            retries: 3,
            min_retry: 300,
            port: 53,
        }
    }
}

#[derive(Debug, Default)]
struct ZoneState {
    /// A round is scheduled.
    triggered: bool,
    /// Name servers (host names or addresses) whose last NOTIFY failed.
    failed: HashSet<String>,
    /// Name servers being notified right now.
    in_progress: HashSet<String>,
}

/// Sends NOTIFY for hosted zones.
#[derive(Debug)]
pub struct Notifier {
    zones: Arc<RwLock<AuthZones>>,
    ns: NsResolver,
    settings: NotifySettings,
    state: Mutex<HashMap<Name, ZoneState>>,
    /// Cluster secondaries, notified for the cluster's zones besides the zone's own list.
    cluster: Arc<crate::cluster::PeersCell>,
    me: Weak<Notifier>,
}

/// One NOTIFY destination: a label (host name or address) and its addresses.
struct Target {
    label: String,
    addresses: Vec<IpAddr>,
}

impl Notifier {
    pub fn new(
        zones: Arc<RwLock<AuthZones>>,
        ns: NsResolver,
        settings: NotifySettings,
        cluster: Arc<crate::cluster::PeersCell>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Notifier {
            zones,
            ns,
            settings,
            state: Mutex::new(HashMap::new()),
            cluster,
            me: me.clone(),
        })
    }

    /// The cluster secondaries to notify for `zone`.
    fn cluster_targets(&self, zone: &Name) -> Vec<IpAddr> {
        let peers = self.cluster.get();
        if peers.secondaries.is_empty() {
            return Vec::new();
        }
        let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
        peers.notify_targets(&zones, zone)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Name, ZoneState>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The zone's notify mode, or `None` when it cannot send NOTIFY now (missing, disabled or
    /// not a type with secondaries).
    fn mode(&self, zone: &Name) -> Option<NotifyMode> {
        let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
        let apex = zones.apex(zone)?;
        if !apex.is_active() || !AuthZones::is_transferable(apex.kind) {
            return None;
        }
        // Catalog members notify as their catalog does unless overridden.
        Some(zones.effective_options(zone)?.notify)
    }

    /// Schedules a NOTIFY round for `zone`.
    pub fn trigger(&self, zone: &Name) {
        match self.mode(zone) {
            None => return,
            Some(NotifyMode::None) if self.cluster_targets(zone).is_empty() => {
                self.lock().remove(zone);
                return;
            }
            Some(_) => {}
        }
        {
            let mut state = self.lock();
            let s = state.entry(zone.clone()).or_default();
            if s.triggered {
                return;
            }
            s.triggered = true;
        }
        self.schedule(zone.clone(), self.settings.delay, false);
    }

    /// Triggers every hosted zone that sends NOTIFY.
    pub fn trigger_all(&self) {
        let names: Vec<Name> = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .zone_names()
            .cloned()
            .collect();
        for zone in names {
            self.trigger(&zone);
        }
    }

    fn schedule(&self, zone: Name, delay: Duration, only_failed: bool) {
        let Some(me) = self.me.upgrade() else { return };
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            me.round(zone, only_failed).await;
        });
    }

    async fn round(self: Arc<Self>, zone: Name, retry_round: bool) {
        // A triggered round notifies everyone; a retry round only the failed name servers.
        let only_failed = {
            let mut state = self.lock();
            let s = state.entry(zone.clone()).or_default();
            let only_failed = retry_round && !s.triggered;
            if !retry_round {
                s.triggered = false;
            }
            only_failed
        };
        let Some(mode) = self.mode(&zone) else { return };
        let targets = self.targets(&zone, mode).await;
        let failed_before = self
            .lock()
            .get(&zone)
            .map(|s| s.failed.clone())
            .unwrap_or_default();
        let mut tasks = Vec::new();
        let mut notified = HashSet::new();
        for t in targets {
            if only_failed && !failed_before.contains(&t.label) {
                continue;
            }
            notified.insert(t.label.clone());
            if t.addresses.is_empty() {
                tracing::warn!(%zone, name_server = %t.label, "cannot notify: no address");
                self.set_failed(&zone, &t.label, true);
                continue;
            }
            let me = self.clone();
            let zone = zone.clone();
            tasks.push(tokio::spawn(async move { me.notify_one(&zone, t).await }));
        }
        for t in tasks {
            let _ = t.await;
        }
        // Forget failures of name servers no longer in the zone; retry the rest later.
        let retry = {
            let mut state = self.lock();
            let s = state.entry(zone.clone()).or_default();
            if !only_failed {
                s.failed.retain(|f| notified.contains(f));
            }
            !s.failed.is_empty() && !s.triggered
        };
        if retry {
            let soa_retry = {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                zones
                    .apex(&zone)
                    .and_then(|a| a.soa_data())
                    .map_or(0, |s| s.retry)
            };
            let wait = soa_retry.max(self.settings.min_retry);
            self.schedule(zone, Duration::from_secs(u64::from(wait)), true);
        }
    }

    async fn targets(&self, zone: &Name, mode: NotifyMode) -> Vec<Target> {
        let (servers, specified) = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            let (Some(apex), Some(options)) = (zones.apex(zone), zones.effective_options(zone))
            else {
                return Vec::new();
            };
            // The catalog zone itself
            // notifies the secondary catalog servers, its members the specified servers.
            let specified = if options.notify
                == NotifyMode::SeparateNameServersForCatalogAndMemberZones
                && apex.kind == netronym_zone::options::ZoneKind::Catalog
            {
                options.notify_secondary_catalog_name_servers
            } else {
                options.notify_name_servers
            };
            (zones.zone_name_servers(zone, true), specified)
        };
        let mut out = Vec::new();
        let zone_servers = matches!(
            mode,
            NotifyMode::ZoneNameServers | NotifyMode::BothZoneAndSpecifiedNameServers
        );
        let specified_servers = matches!(
            mode,
            NotifyMode::SpecifiedNameServers
                | NotifyMode::BothZoneAndSpecifiedNameServers
                | NotifyMode::SeparateNameServersForCatalogAndMemberZones
        );
        if zone_servers {
            for ns in &servers {
                out.push(Target {
                    label: ns.host.to_string(),
                    addresses: self.ns.addresses(ns).await,
                });
            }
        }
        if specified_servers {
            out.extend(specified.into_iter().map(|ip| Target {
                label: ip.to_string(),
                addresses: vec![ip],
            }));
        }
        for ip in self.cluster_targets(zone) {
            let label = ip.to_string();
            if !out.iter().any(|t| t.label == label || t.addresses == [ip]) {
                out.push(Target {
                    label,
                    addresses: vec![ip],
                });
            }
        }
        out
    }

    fn set_failed(&self, zone: &Name, label: &str, failed: bool) {
        let mut state = self.lock();
        let s = state.entry(zone.clone()).or_default();
        if failed {
            s.failed.insert(label.to_string());
        } else {
            s.failed.remove(label);
        }
    }

    async fn notify_one(&self, zone: &Name, target: Target) {
        {
            let mut state = self.lock();
            let s = state.entry(zone.clone()).or_default();
            if !s.in_progress.insert(target.label.clone()) {
                return;
            }
        }
        let soa = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones.apex(zone).and_then(|a| a.soa().cloned())
        };
        let ok = match soa {
            Some(soa) => self.send(zone, soa, &target).await,
            None => false,
        };
        self.set_failed(zone, &target.label, !ok);
        if let Some(s) = self.lock().get_mut(zone) {
            s.in_progress.remove(&target.label);
        }
    }

    async fn send(
        &self,
        zone: &Name,
        soa: netronym_proto::ResourceRecord,
        target: &Target,
    ) -> bool {
        let servers: Vec<NameServerAddress> = target
            .addresses
            .iter()
            .filter_map(|ip| {
                NameServerAddress::parse(&SocketAddr::new(*ip, self.settings.port).to_string()).ok()
            })
            .collect();
        let client = DnsClient::new(
            servers,
            ClientSettings {
                timeout: self.settings.timeout,
                retries: self.settings.retries,
                concurrency: 1,
                ipv6_mode: netronym_client::Ipv6Mode::Enabled,
                ..ClientSettings::default()
            },
        );
        let request = Message {
            header: Header {
                opcode: Opcode::NOTIFY,
                aa: true,
                ..Header::default()
            },
            questions: vec![Question::new(zone.clone(), Rtype::SOA)],
            answers: vec![soa],
            ..Message::default()
        };
        match client.raw_resolve(&request).await {
            Ok(r) if matches!(r.message.rcode, Rcode::NOERROR | Rcode::NOTIMP) => {
                tracing::info!(%zone, name_server = %target.label, "notified");
                true
            }
            Ok(r) => {
                tracing::warn!(%zone, name_server = %target.label, rcode = %r.message.rcode, "NOTIFY refused");
                false
            }
            Err(e) => {
                tracing::warn!(%zone, name_server = %target.label, "NOTIFY failed: {e}");
                false
            }
        }
    }

    /// A secondary that transferred the zone no longer
    /// needs a NOTIFY retry.
    pub fn transferred(&self, zone: &Name, host: Option<&Name>, address: IpAddr) {
        let mut state = self.lock();
        if let Some(s) = state.get_mut(zone) {
            if let Some(h) = host {
                s.failed.remove(&h.to_string());
            }
            s.failed.remove(&address.to_string());
        }
    }

    /// Name servers whose last NOTIFY failed (for tests and status display).
    pub fn failed(&self, zone: &Name) -> Vec<String> {
        let mut v: Vec<String> = self
            .lock()
            .get(zone)
            .map(|s| s.failed.iter().cloned().collect())
            .unwrap_or_default();
        v.sort();
        v
    }
}
