//! The DHCP server: `[dhcp]` scopes from
//! `netronym-dhcp` served on UDP port 67, with leases registered in hosted zones.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/DhcpServer.cs` (GPL-3.0), translated to
//! Rust and modified.
//!
//! ```toml
//! [dhcp]
//! enabled = true
//! [[dhcp.scope]]
//! name = "lan"
//! range = ["192.168.1.100", "192.168.1.199"]
//! subnet_mask = "255.255.255.0"
//! router = "192.168.1.1"
//! domain_name = "home.arpa"
//! ```
//!
//! A request belongs to the scope whose network holds the relay agent's address (`giaddr`)
//! or, for local clients, an address of the interface it arrived on; that address is the
//! server identifier. Replies go to the relay agent, to `ciaddr`, or are broadcast on the
//! arrival interface (RFC 2131 4.1). Linux only (it needs `IP_PKTINFO`).
//!
//! Leases with a name in the scope's domain get an A record in the zone hosted here for that
//! domain and a PTR record in the reverse zone (both created as primary zones when missing);
//! the records go when the lease ends, except for reservations with a host name. Leases are saved
//! in `<data_dir>/dhcp/leases.json`.
//!
//! A scope's `notify` sends a notification (`[notifications]`) for each new dynamic lease
//! (`new_lease`: not renewals or reservations) or only for MAC addresses the scope never leased
//! to before (`new_device`). The MAC addresses seen are kept in `<data_dir>/dhcp/seen-macs.json`,
//! seeded with those of the leases and reservations at start.

#[cfg(target_os = "linux")]
pub(crate) mod net;
#[cfg(target_os = "linux")]
pub use net::ProbeAnswer;

/// This host's interface in a scope's network: the one DHCP requests for it arrive on.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ScopeInterface {
    pub scope: String,
    /// `eth0`, `net002` ...; absent when no interface of this host is in the scope's network,
    /// so the scope can't be served here.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// This host's address there (what clients see as the DHCP server).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub address: Option<std::net::Ipv4Addr>,
}

/// The interface of this host in the network of each scope (`range` and `subnet_mask`).
pub fn scope_interfaces(scopes: &[netronym_dhcp::config::ScopeConfig]) -> Vec<ScopeInterface> {
    #[cfg(target_os = "linux")]
    let ifaces = net::interfaces();
    scopes
        .iter()
        .map(|s| {
            #[cfg(target_os = "linux")]
            let found = {
                let mask = u32::from(s.subnet_mask);
                let network = u32::from(s.range[0]) & mask;
                ifaces
                    .iter()
                    .find(|i| u32::from(i.address) & mask == network)
                    .map(|i| (i.name.clone(), i.address))
            };
            #[cfg(not(target_os = "linux"))]
            let found: Option<(String, std::net::Ipv4Addr)> = None;
            ScopeInterface {
                scope: s.name.clone(),
                address: found.as_ref().map(|f| f.1),
                interface: found.map(|f| f.0),
            }
        })
        .collect()
}

use crate::events::{DhcpLeaseEvent, EventKind, LeaseAction};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_dhcp::scope::Event;
use netronym_dhcp::{Lease, Message, MessageType, Scope, ScopeConfig, ScopeSettings};
use netronym_proto::{Name, Rdata, ResourceRecord, Rtype};
use netronym_zone::auth::PrimaryZoneDefaults;
use netronym_zone::options::ZoneKind;
use netronym_zone::record::RecordInfo;
use serde::{Deserialize, Serialize};

use crate::zones::ZoneManager;

/// The `[dhcp]` section.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DhcpSection {
    /// Serve DHCP (needs port 67: root or `CAP_NET_BIND_SERVICE`, and `CAP_NET_RAW` for ping
    /// checks without unprivileged ping). Changing it needs a restart.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, rename = "scope", skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<ScopeConfig>,
}

impl DhcpSection {
    /// Checks every scope; names unique, ranges not overlapping.
    pub fn check(&self) -> Result<Vec<ScopeSettings>, String> {
        let mut out: Vec<ScopeSettings> = Vec::new();
        for c in &self.scopes {
            let s = ScopeSettings::new(c).map_err(|e| e.to_string())?;
            for o in &out {
                if o.config.name.eq_ignore_ascii_case(&c.name) {
                    return Err(format!("DHCP scope {:?} is defined twice", c.name));
                }
                if s.start <= o.end && o.start <= s.end {
                    return Err(format!(
                        "DHCP scopes {:?} and {:?} overlap",
                        o.config.name, c.name
                    ));
                }
            }
            out.push(s);
        }
        Ok(out)
    }
}

/// Ports (fixed outside tests).
#[derive(Debug, Clone, Copy)]
pub struct Ports {
    pub bind: Ipv4Addr,
    pub server: u16,
    pub client: u16,
    /// Where replies to relay agents go.
    pub relay: u16,
}

impl Default for Ports {
    fn default() -> Ports {
        Ports {
            bind: Ipv4Addr::UNSPECIFIED,
            server: 67,
            client: 68,
            relay: 67,
        }
    }
}

/// How often expired leases are removed.
const EXPIRY_EVERY: Duration = Duration::from_secs(10);
/// Ping-check retries before giving up on an address.
const MAX_CONFLICTS: usize = 4;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A lease with its scope, for the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ScopeLease {
    pub scope: String,
    pub address: String,
    pub hardware_address: String,
    /// Hex.
    pub client_id: String,
    pub host_name: Option<String>,
    /// Unix seconds.
    pub obtained: u64,
    pub expires: u64,
    pub reserved: bool,
}

/// The DHCP service.
pub struct DhcpService {
    scopes: Mutex<Vec<Scope>>,
    zones: Arc<ZoneManager>,
    defaults: PrimaryZoneDefaults,
    lease_file: PathBuf,
    section: Mutex<DhcpSection>,
    notifier: std::sync::OnceLock<Arc<crate::notifications::Notifier>>,
    events: std::sync::OnceLock<Arc<crate::events::EventHub>>,
    /// MAC addresses each scope has leased to (for `notify = "new_device"`).
    seen: Mutex<SeenMacs>,
}

/// Scope → MAC addresses (`aa-bb-...`) it ever leased an address to.
type SeenMacs = BTreeMap<String, BTreeSet<String>>;

fn seen_file(lease_file: &Path) -> PathBuf {
    lease_file.with_file_name("seen-macs.json")
}

fn save_seen(path: &Path, seen: &SeenMacs) {
    let written = (|| -> std::io::Result<()> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(seen).unwrap_or_default())?;
        std::fs::rename(tmp, path)
    })();
    if let Err(e) = written {
        tracing::warn!(error = %e, "DHCP seen MAC addresses not saved");
    }
}

impl std::fmt::Debug for DhcpService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DhcpService")
            .field("lease_file", &self.lease_file)
            .finish()
    }
}

/// The running socket and timer.
pub struct Running {
    tasks: Vec<tokio::task::JoinHandle<()>>,
    pub addr: SocketAddrV4,
    service: Arc<DhcpService>,
}

impl Running {
    pub fn service(&self) -> Arc<DhcpService> {
        self.service.clone()
    }

    pub fn shutdown(self) {
        for t in &self.tasks {
            t.abort();
        }
        self.service.save();
    }
}

impl DhcpService {
    /// Loads the scopes and saved leases.
    pub fn new(
        section: &DhcpSection,
        data_dir: &Path,
        zones: Arc<ZoneManager>,
        defaults: PrimaryZoneDefaults,
    ) -> Result<Arc<DhcpService>, String> {
        let lease_file = data_dir.join("dhcp").join("leases.json");
        let mut saved = netronym_dhcp::store::load(&lease_file)?;
        let t = now();
        let scopes: Vec<Scope> = section
            .check()?
            .into_iter()
            .map(|s| {
                let mut scope = Scope::new(s);
                if let Some(l) = saved.remove(scope.name()) {
                    scope.restore(l, t);
                }
                scope
            })
            .collect();
        let seen_path = seen_file(&lease_file);
        let loaded: SeenMacs = std::fs::read(&seen_path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut seen = loaded.clone();
        for s in &scopes {
            let macs = seen.entry(s.name().to_string()).or_default();
            macs.extend(s.leases().iter().map(Lease::hardware_address));
            macs.extend(s.settings.config.reservations.iter().filter_map(|r| {
                netronym_dhcp::config::parse_mac(&r.mac)
                    .map(|m| netronym_dhcp::message::hex_dashed(&m))
            }));
        }
        seen.retain(|_, m| !m.is_empty());
        if seen != loaded {
            save_seen(&seen_path, &seen);
        }
        Ok(Arc::new(DhcpService {
            scopes: Mutex::new(scopes),
            zones,
            defaults,
            lease_file,
            section: Mutex::new(section.clone()),
            notifier: std::sync::OnceLock::new(),
            events: std::sync::OnceLock::new(),
            seen: Mutex::new(seen),
        }))
    }

    /// Lets new leases send notifications.
    pub fn set_notifier(&self, n: Arc<crate::notifications::Notifier>) {
        let _ = self.notifier.set(n);
    }

    /// Records that `scope` leased to `mac`; returns whether it never had before.
    fn remember(&self, scope: &str, mac: &[u8]) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let added = seen
            .entry(scope.to_string())
            .or_default()
            .insert(netronym_dhcp::message::hex_dashed(mac));
        if added {
            save_seen(&seen_file(&self.lease_file), &seen);
        }
        added
    }

    /// Where `dhcp_lease` events are published.
    pub fn set_events(&self, events: Arc<crate::events::EventHub>) {
        let _ = self.events.set(events);
    }

    /// Sends the notifications the scope asks for about its new leases; `prior`: the addresses
    /// the client had before the request; `new_devices`: [`apply`](Self::apply)'s answer for
    /// `events`.
    fn notify(
        &self,
        settings: &ScopeSettings,
        events: &[Event],
        prior: &[Ipv4Addr],
        new_devices: &[bool],
    ) {
        use netronym_dhcp::config::LeaseNotify;
        let c = &settings.config;
        for (e, &new_device) in events.iter().zip(new_devices) {
            let Event::Leased(l) = e else { continue };
            let wanted = !l.reserved
                && match c.notify {
                    LeaseNotify::Off => false,
                    LeaseNotify::NewLease => !prior.contains(&l.address),
                    LeaseNotify::NewDevice => new_device,
                };
            if let (true, Some(n)) = (wanted, self.notifier.get()) {
                let info = crate::notifications::LeaseInfo {
                    scope: c.name.clone(),
                    host_name: l.host_name.clone(),
                    address: l.address,
                    mac: l.mac.clone(),
                    obtained: l.obtained,
                    expires: l.expires,
                    comments: None,
                    new_device,
                };
                n.lease(&info, &c.notify_channels);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Scope>> {
        self.scopes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Writes the lease file.
    pub fn save(&self) {
        let file: netronym_dhcp::store::LeaseFile = self
            .lock()
            .iter()
            .map(|s| (s.name().to_string(), s.leases()))
            .collect();
        if let Err(e) = netronym_dhcp::store::save(&self.lease_file, &file) {
            tracing::warn!(error = %e, "DHCP leases not saved");
        }
    }

    /// Current leases of every scope.
    pub fn leases(&self) -> Vec<ScopeLease> {
        self.lock()
            .iter()
            .flat_map(|s| {
                s.leases().into_iter().map(|l| ScopeLease {
                    scope: s.name().to_string(),
                    address: l.address.to_string(),
                    hardware_address: l.hardware_address(),
                    client_id: netronym_dhcp::message::hex_dashed(&l.client_id),
                    host_name: l.host_name.clone(),
                    obtained: l.obtained,
                    expires: l.expires,
                    reserved: l.reserved,
                })
            })
            .collect()
    }

    /// How long [`Dhcp::probe`] listens for offers: dnsmasq (home routers, Pi-hole) pings an
    /// address for about 3 seconds before offering it.
    pub const PROBE_WAIT: Duration = Duration::from_secs(6);

    /// Looks for other DHCP servers on the network of scope `name`: broadcasts a DISCOVER out
    /// of the interface in that network and returns the offers from servers other than this
    /// one (a second DHCP server makes clients get addresses from either).
    #[cfg(target_os = "linux")]
    pub async fn probe(&self, name: &str) -> Result<Vec<ProbeAnswer>, String> {
        let (network, mask) = {
            let scopes = self.lock();
            let s = scopes
                .iter()
                .find(|s| s.name().eq_ignore_ascii_case(name))
                .ok_or_else(|| format!("no DHCP scope {name:?}"))?;
            (s.settings.network, s.settings.mask)
        };
        let local = net::interfaces()
            .into_iter()
            .find(|i| u32::from(i.address) & mask == network)
            .map(|i| i.address)
            .ok_or_else(|| "no interface of this host is in the scope's network".to_string())?;
        let answers = net::probe(local, Self::PROBE_WAIT).await.map_err(|e| {
            format!("probe failed: {e} (port 68 needs root or CAP_NET_BIND_SERVICE)")
        })?;
        let mine = local.to_string();
        Ok(answers.into_iter().filter(|a| a.server != mine).collect())
    }

    /// The address, MAC and host name of every lease that has not ended (for runtime clients).
    pub fn active(&self) -> Vec<(Ipv4Addr, Vec<u8>, Option<String>)> {
        let t = now();
        self.lock()
            .iter()
            .flat_map(|s| s.leases())
            .filter(|l| l.expires > t)
            .map(|l| (l.address, l.mac, l.host_name))
            .collect()
    }

    /// Ends a lease (by client id, hex); returns whether it existed.
    pub fn remove_lease(&self, scope: &str, client_id: &str) -> bool {
        let Some(id) = netronym_dhcp::config::parse_hex(client_id) else {
            return false;
        };
        let ended = {
            let mut scopes = self.lock();
            scopes
                .iter_mut()
                .find(|s| s.name() == scope)
                .and_then(|s| s.remove_lease(&id).map(|e| (s.settings.clone(), e)))
        };
        match ended {
            Some((settings, e)) => {
                self.apply(&settings, &[e], &[]);
                self.save();
                true
            }
            None => false,
        }
    }

    /// Applies a changed `[dhcp]` section: scopes are added, changed (keeping leases) or
    /// removed. Returns whether anything changed; turning DHCP on or off needs a restart.
    pub fn reconfigure(&self, section: &DhcpSection) -> Result<bool, String> {
        let checked = section.check()?;
        {
            let cur = self.section.lock().unwrap_or_else(|e| e.into_inner());
            if cur.scopes == section.scopes {
                return Ok(false);
            }
        }
        let mut ended: Vec<(ScopeSettings, Event)> = Vec::new();
        {
            let mut scopes = self.lock();
            let mut old: HashMap<String, Scope> = scopes
                .drain(..)
                .map(|s| (s.name().to_string(), s))
                .collect();
            for settings in checked {
                let scope = match old.remove(&settings.config.name) {
                    Some(mut s) => {
                        let events = s.reconfigure(settings.clone());
                        ended.extend(events.into_iter().map(|e| (settings.clone(), e)));
                        s
                    }
                    None => Scope::new(settings),
                };
                scopes.push(scope);
            }
            for (_, s) in old {
                for l in s.leases() {
                    ended.push((s.settings.clone(), Event::Released(l)));
                }
            }
        }
        for (settings, e) in &ended {
            self.apply(settings, std::slice::from_ref(e), &[]);
        }
        *self.section.lock().unwrap_or_else(|e| e.into_inner()) = section.clone();
        self.save();
        Ok(true)
    }

    /// Updates DNS for lease events and announces them: new leases (`prior`: the addresses the
    /// client had before, so a renewal is not announced) and every ended one. For each event,
    /// whether it is a lease to a device the scope never leased to before.
    fn apply(&self, settings: &ScopeSettings, events: &[Event], prior: &[Ipv4Addr]) -> Vec<bool> {
        let mut new_devices = Vec::with_capacity(events.len());
        for e in events {
            let mut new_device = false;
            match e {
                Event::Leased(l) => {
                    tracing::info!(scope = %settings.config.name, address = %l.address, mac = %l.hardware_address(), host = ?l.host_name, "DHCP lease");
                    if let Err(err) = self.register(settings, l) {
                        tracing::warn!(scope = %settings.config.name, host = ?l.host_name, error = %err, "DHCP lease not registered in DNS");
                    }
                    new_device = self.remember(&settings.config.name, &l.mac);
                    if !prior.contains(&l.address) {
                        self.announce(settings, l, LeaseAction::Leased, new_device);
                    }
                }
                Event::Released(l) => {
                    tracing::info!(scope = %settings.config.name, address = %l.address, mac = %l.hardware_address(), "DHCP lease ended");
                    let keep = l.reserved
                        && settings
                            .reservation_for(&l.mac)
                            .is_some_and(|r| r.address == l.address && r.host_name.is_some());
                    if !keep && let Err(err) = self.unregister(settings, l) {
                        tracing::warn!(scope = %settings.config.name, error = %err, "DHCP lease records not removed");
                    }
                    self.announce(settings, l, LeaseAction::Released, false);
                }
            }
            new_devices.push(new_device);
        }
        new_devices
    }

    fn announce(&self, settings: &ScopeSettings, l: &Lease, action: LeaseAction, new_device: bool) {
        if let Some(hub) = self.events.get() {
            hub.publish(EventKind::DhcpLease(DhcpLeaseEvent {
                action,
                scope: settings.config.name.clone(),
                address: l.address.to_string(),
                hardware_address: l.hardware_address(),
                host_name: l.host_name.clone(),
                obtained: l.obtained,
                expires: l.expires,
                reserved: l.reserved,
                new_device,
            }));
        }
    }

    /// The lease's owner name, when it belongs in DNS.
    fn dns_name(settings: &ScopeSettings, l: &Lease) -> Option<Name> {
        let domain = settings.domain.as_ref()?;
        if !settings.config.dns_updates {
            return None;
        }
        let host = l.host_name.as_ref()?;
        if !host.ends_with(&format!(".{domain}")) {
            return None;
        }
        Name::parse(&format!("{host}.")).ok()
    }

    /// The zone to hold `name`: the hosted primary or forwarder zone holding it, else a new
    /// primary zone `create`.
    fn zone_for(&self, name: &Name, create: &Name) -> Result<Name, String> {
        let found = {
            let zones = self.zones.zones().read().unwrap_or_else(|e| e.into_inner());
            zones
                .find_apex_zone(name)
                .map(|a| (a.name().clone(), a.kind))
        };
        match found {
            Some((z, ZoneKind::Primary | ZoneKind::Forwarder)) => {
                if self.zones.is_file_zone(&z) {
                    return Err(format!(
                        "zone {z} comes from a zone file and is not changed"
                    ));
                }
                Ok(z)
            }
            Some((z, kind)) if z == *create => Err(format!(
                "zone {z} is a {kind:?} zone; DHCP needs a primary zone"
            )),
            _ => {
                let defaults = self.defaults.clone();
                let c = create.clone();
                self.zones.edit(|z| {
                    z.create_primary(&c, &defaults).map_err(|e| e.to_string())?;
                    Ok(((), vec![c.clone()]))
                })?;
                tracing::info!(zone = %create, "DHCP created a primary zone");
                Ok(create.clone())
            }
        }
    }

    fn reverse_names(address: Ipv4Addr, mask: u32) -> Result<(Name, Name), String> {
        let o = address.octets();
        let ptr = Name::parse(&format!(
            "{}.{}.{}.{}.in-addr.arpa.",
            o[3], o[2], o[1], o[0]
        ))
        .map_err(|e| e.to_string())?;
        let n = (mask.leading_ones() / 8).max(1) as usize;
        let zone: Vec<String> = o[..n].iter().rev().map(|b| b.to_string()).collect();
        let zone =
            Name::parse(&format!("{}.in-addr.arpa.", zone.join("."))).map_err(|e| e.to_string())?;
        Ok((ptr, zone))
    }

    fn register(&self, settings: &ScopeSettings, l: &Lease) -> Result<(), String> {
        let Some(name) = Self::dns_name(settings, l) else {
            return Ok(());
        };
        let domain = Name::parse(&format!(
            "{}.",
            settings.domain.as_deref().unwrap_or_default()
        ))
        .map_err(|e| e.to_string())?;
        let zone = self.zone_for(&name, &domain)?;
        let ttl = settings.config.dns_ttl;
        let comments = format!("Via '{}' DHCP scope", settings.config.name);
        let address = l.address;
        let overwrite = l.reserved || settings.config.dns_overwrite;
        let n = name.clone();
        let z = zone.clone();
        let c = comments.clone();
        let skipped = self.zones.edit(|zones| {
            let existing: Vec<Ipv4Addr> = zones
                .get_rrset(&z, &n, Rtype::A)
                .map(|set| {
                    set.records()
                        .iter()
                        .filter_map(|r| match r.rdata {
                            Rdata::A(a) => Some(a),
                            _ => None,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if !overwrite && existing.iter().any(|a| *a != address) {
                return Ok((true, Vec::new()));
            }
            if existing == [address] {
                return Ok((false, Vec::new()));
            }
            let r = ResourceRecord::new(n.clone(), ttl, Rdata::A(address));
            zones
                .set_records(&z, vec![(r, RecordInfo::with_comments(c.clone()))])
                .map_err(|e| e.to_string())?;
            Ok((false, vec![z.clone()]))
        })?;
        if skipped {
            return Err(format!(
                "{name} already has an A record for another address (dns_overwrite is off)"
            ));
        }
        let (ptr, rzone_default) = Self::reverse_names(address, settings.mask)?;
        let rzone = self.zone_for(&ptr, &rzone_default)?;
        self.zones.edit(|zones| {
            let r = ResourceRecord::new(ptr.clone(), ttl, Rdata::Ptr(name.clone()));
            zones
                .set_records(
                    &rzone,
                    vec![(r, RecordInfo::with_comments(comments.clone()))],
                )
                .map_err(|e| e.to_string())?;
            Ok(((), vec![rzone.clone()]))
        })
    }

    fn unregister(&self, settings: &ScopeSettings, l: &Lease) -> Result<(), String> {
        let Some(name) = Self::dns_name(settings, l) else {
            return Ok(());
        };
        let (ptr, _) = Self::reverse_names(l.address, settings.mask)?;
        let targets: Vec<(Name, Rtype, Rdata)> = vec![
            (name.clone(), Rtype::A, Rdata::A(l.address)),
            (ptr.clone(), Rtype::PTR, Rdata::Ptr(name)),
        ];
        for (owner, rtype, rdata) in targets {
            let zone = {
                let zones = self.zones.zones().read().unwrap_or_else(|e| e.into_inner());
                zones.find_apex_zone(&owner).map(|a| a.name().clone())
            };
            let Some(zone) = zone else { continue };
            if self.zones.is_file_zone(&zone) {
                continue;
            }
            self.zones.edit(|zones| {
                let gone = zones
                    .delete_record(&zone, &owner, rtype, &rdata)
                    .map_err(|e| e.to_string())?;
                Ok(((), if gone { vec![zone.clone()] } else { Vec::new() }))
            })?;
        }
        Ok(())
    }

    /// Finds the scope for a request and the server identifier to use.
    fn find_scope(
        scopes: &[Scope],
        req: &Message,
        local: Ipv4Addr,
        iface: &[(Ipv4Addr, Ipv4Addr)],
    ) -> Option<(usize, Ipv4Addr)> {
        if !req.giaddr.is_unspecified() {
            let i = scopes
                .iter()
                .position(|s| s.settings.in_network(req.giaddr))?;
            let sid = if local.is_unspecified() || local.is_broadcast() {
                iface.first()?.0
            } else {
                local
            };
            return Some((i, sid));
        }
        for (addr, _) in iface {
            if let Some(i) = scopes.iter().position(|s| s.settings.in_network(*addr)) {
                return Some((i, *addr));
            }
        }
        None
    }

    /// Answers one request: the reply and where it goes (`None`: broadcast on the interface).
    async fn handle(
        &self,
        req: &Message,
        local: Ipv4Addr,
        iface: &[(Ipv4Addr, Ipv4Addr)],
    ) -> Option<(Message, Ipv4Addr, ScopeSettings)> {
        let mut attempts = 0;
        loop {
            let (processed, settings, sid, prior) = {
                let mut scopes = self.lock();
                let (i, sid) = Self::find_scope(&scopes, req, local, iface)?;
                let prior = scopes[i].addresses_of(&req.chaddr);
                let p = scopes[i].process(req, sid, now());
                (p, scopes[i].settings.clone(), sid, prior)
            };
            let c = &settings.config;
            if let (Some(addr), true) = (processed.new_offer, c.ping_check)
                && attempts < MAX_CONFLICTS
                && self.in_use(addr, c).await
            {
                tracing::warn!(scope = %c.name, address = %addr, "DHCP address answers ping; not offered");
                let mut scopes = self.lock();
                if let Some(s) = scopes.iter_mut().find(|s| s.name() == c.name) {
                    s.conflict(addr, now());
                }
                attempts += 1;
                continue;
            }
            if !processed.events.is_empty() {
                let new_devices = self.apply(&settings, &processed.events, &prior);
                self.notify(&settings, &processed.events, &prior, &new_devices);
                self.save();
            }
            if processed
                .reply
                .as_ref()
                .is_some_and(|r| r.message_type() == Some(MessageType::Offer))
                && c.offer_delay_ms > 0
            {
                tokio::time::sleep(Duration::from_millis(u64::from(c.offer_delay_ms))).await;
            }
            return processed.reply.map(|r| (r, sid, settings));
        }
    }

    async fn in_use(&self, addr: Ipv4Addr, c: &ScopeConfig) -> bool {
        let timeout = Duration::from_millis(u64::from(c.ping_timeout_ms.max(100)));
        for _ in 0..c.ping_retries.max(1) {
            match netronym_client::ping::ping(addr.into(), timeout).await {
                Ok(()) => return true,
                Err(e) if e.starts_with("ping is unavailable") => {
                    tracing::warn!(error = %e, "DHCP ping check skipped");
                    return false;
                }
                Err(_) => {}
            }
        }
        false
    }

    /// Ends expired leases.
    pub fn expire(&self) {
        let ended: Vec<(ScopeSettings, Vec<Event>)> = {
            let mut scopes = self.lock();
            let t = now();
            scopes
                .iter_mut()
                .map(|s| (s.settings.clone(), s.expire(t)))
                .filter(|(_, e)| !e.is_empty())
                .collect()
        };
        if ended.is_empty() {
            return;
        }
        for (settings, events) in &ended {
            self.apply(settings, events, &[]);
        }
        self.save();
    }

    /// Serves DHCP on `ports` (Linux).
    #[cfg(target_os = "linux")]
    pub async fn start(self: &Arc<Self>, ports: Ports) -> std::io::Result<Running> {
        let sock = Arc::new(net::bind(ports.bind, ports.server)?);
        let addr = match sock.local_addr()? {
            std::net::SocketAddr::V4(a) => a,
            std::net::SocketAddr::V6(_) => SocketAddrV4::new(ports.bind, ports.server),
        };
        let me = self.clone();
        let rx = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let (n, arrival) = match net::recv(&sock, &mut buf).await {
                    Ok(x) => x,
                    Err(e) => {
                        tracing::debug!(error = %e, "DHCP receive failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(req) = Message::parse(&buf[..n]) else {
                    continue;
                };
                let me = me.clone();
                let sock = sock.clone();
                tokio::spawn(async move { me.serve(&sock, req, arrival, ports).await });
            }
        });
        let me = self.clone();
        let timer = tokio::spawn(async move {
            let mut tick = tokio::time::interval(EXPIRY_EVERY);
            loop {
                tick.tick().await;
                let me = me.clone();
                let _ = tokio::task::spawn_blocking(move || me.expire()).await;
            }
        });
        tracing::info!(%addr, "DHCP server started");
        Ok(Running {
            tasks: vec![rx, timer],
            addr,
            service: self.clone(),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub async fn start(self: &Arc<Self>, _ports: Ports) -> std::io::Result<Running> {
        Err(std::io::Error::other("the DHCP server needs Linux"))
    }

    #[cfg(target_os = "linux")]
    async fn serve(
        &self,
        sock: &tokio::net::UdpSocket,
        req: Message,
        arrival: net::Arrival,
        ports: Ports,
    ) {
        if req.op != netronym_dhcp::message::BOOTREQUEST || req.hops > 16 {
            return;
        }
        let iface: Vec<(Ipv4Addr, Ipv4Addr)> = net::interfaces()
            .into_iter()
            .filter(|a| a.ifindex == arrival.ifindex)
            .map(|a| (a.address, a.mask))
            .collect();
        let Some((reply, sid, _)) = self.handle(&req, arrival.local, &iface).await else {
            tracing::debug!(from = %arrival.from, mac = %req.hardware_address(), kind = ?req.message_type(), "DHCP request not answered");
            return;
        };
        let max = req.max_message_size();
        let Ok(wire) = reply.encode(max) else {
            tracing::warn!("DHCP reply does not fit the client's message size");
            return;
        };
        let nak = reply.message_type() == Some(MessageType::Nak);
        let result = if !req.giaddr.is_unspecified() {
            sock.send_to(&wire, SocketAddrV4::new(req.giaddr, ports.relay))
                .await
                .map(|_| ())
        } else if !nak && !req.ciaddr.is_unspecified() {
            sock.send_to(&wire, SocketAddrV4::new(req.ciaddr, ports.client))
                .await
                .map(|_| ())
        } else {
            net::send_via(
                sock,
                &wire,
                SocketAddrV4::new(Ipv4Addr::BROADCAST, ports.client),
                arrival.ifindex,
                sid,
            )
            .await
        };
        if let Err(e) = result {
            tracing::warn!(error = %e, "DHCP reply not sent");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_zone_names() {
        let (ptr, zone) =
            DhcpService::reverse_names(Ipv4Addr::new(192, 168, 1, 7), 0xffff_ff00).unwrap();
        assert_eq!(ptr.to_string(), "7.1.168.192.in-addr.arpa.");
        assert_eq!(zone.to_string(), "1.168.192.in-addr.arpa.");
        let (_, zone) =
            DhcpService::reverse_names(Ipv4Addr::new(10, 1, 2, 3), 0xfffc_0000).unwrap();
        assert_eq!(zone.to_string(), "10.in-addr.arpa.");
    }

    #[test]
    fn section_checks() {
        let s: DhcpSection = toml::from_str(
            r#"enabled = true
               [[scope]]
               name = "a"
               range = ["10.0.0.10", "10.0.0.50"]
               subnet_mask = "255.255.255.0"
               [[scope]]
               name = "b"
               range = ["10.0.0.40", "10.0.0.60"]
               subnet_mask = "255.255.255.0""#,
        )
        .unwrap();
        assert!(s.check().unwrap_err().contains("overlap"));
        let mut s2 = s.clone();
        s2.scopes[1].range = ["10.0.0.70".parse().unwrap(), "10.0.0.80".parse().unwrap()];
        s2.scopes[1].name = "A".into();
        assert!(s2.check().unwrap_err().contains("twice"));
        s2.scopes[1].name = "b".into();
        assert_eq!(s2.check().unwrap().len(), 2);
    }
}
