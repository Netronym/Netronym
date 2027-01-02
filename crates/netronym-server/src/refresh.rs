//! Refreshing secondary and stub zones from their primaries.
//!
//! Derived from Technitium DNS Server `Zones/SecondaryZone.cs` (`CreateAsync` SOA probe,
//! `RefreshTimerCallback`, `RefreshZoneAsync`, `TriggerRefresh`, `TriggerResync`) and
//! `Zones/StubZone.cs` (the same for stub zones): a refresh probes the primary's SOA, transfers
//! (IXFR when the zone is current enough, else AXFR, falling back from IXFR to AXFR on
//! NOTIMP/REFUSED or a broken difference sequence) when the serial is newer, and reschedules itself
//! after SOA REFRESH, or SOA RETRY after a failure (with server-wide minimums). A zone that is not
//! refreshed before SOA EXPIRE stops answering.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use netronym_client::{
    ClientSettings, DnsClient, Ipv6Mode, NameServerAddress, Protocol, XfrSettings, stream_exchange,
    zone_transfer,
};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::serial::Serial;
use netronym_proto::tsig::TsigKey;
use netronym_proto::{Header, Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};
use netronym_zone::auth::{AuthZones, ParentDs};
use netronym_zone::options::{ZoneKind, ZoneOptions};
use netronym_zone::record::now_secs;

use crate::nameservers::NsResolver;
use crate::notify::Notifier;

const TSIG_FUDGE: u16 = 300;

/// Refresh timing.
#[derive(Debug, Clone)]
pub struct RefreshSettings {
    /// Delay before a triggered refresh.
    pub trigger_delay: Duration,
    pub soa_timeout: Duration,
    pub xfr_timeout: Duration,
    pub retries: u32,
    pub min_refresh: u32,
    pub min_retry: u32,
    /// Port used for primaries given without one; 53 except in tests.
    pub default_port: u16,
    /// Trust anchors for XFR-over-TLS primaries.
    pub tls: Arc<netronym_client::TlsSettings>,
}

impl Default for RefreshSettings {
    fn default() -> Self {
        RefreshSettings {
            trigger_delay: Duration::from_secs(5),
            soa_timeout: Duration::from_secs(10),
            xfr_timeout: Duration::from_secs(120),
            retries: 2,
            min_refresh: 300,
            min_retry: 300,
            default_port: 53,
            tls: netronym_client::TlsSettings::system(),
        }
    }
}

#[derive(Debug, Default)]
struct ZoneTimer {
    /// Bumped on every reschedule; a sleeping timer whose generation changed exits.
    generation: u64,
    /// A refresh is pending or running because of a trigger.
    triggered: bool,
    /// Transfer the whole zone regardless of serials.
    resync: bool,
    running: bool,
    /// A trigger (NOTIFY) arrived while a refresh was running: refresh again right after it.
    pending: bool,
    /// Last refresh failed.
    failed: bool,
    /// The zone expiry the store is believed to hold (outer `None`: not known yet).
    saved_expiry: Option<Option<u64>>,
}

/// Status of a refreshed zone, for display and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshStatus {
    pub failed: bool,
    pub running: bool,
    pub validation_failed: bool,
}

/// Something that wants to know when a zone's records changed (to save it).
pub type ChangeHook = Box<dyn Fn(&Name) + Send + Sync>;

/// Looks up what the parent says about a zone's DS RRset (for ZONEMD signature checks).
pub type ParentDsLookup = Box<
    dyn Fn(Name) -> std::pin::Pin<Box<dyn std::future::Future<Output = ParentDs> + Send>>
        + Send
        + Sync,
>;

/// Keeps secondary and stub zones up to date.
pub struct Refresher {
    zones: Arc<RwLock<AuthZones>>,
    ns: NsResolver,
    tsig_keys: Arc<crate::keyring::Keyring>,
    notifier: Arc<Notifier>,
    settings: RefreshSettings,
    ipv6: Ipv6Mode,
    udp_payload_size: u16,
    timers: Mutex<HashMap<Name, ZoneTimer>>,
    on_change: OnceLock<ChangeHook>,
    parent_ds: OnceLock<ParentDsLookup>,
    me: Weak<Refresher>,
}

impl std::fmt::Debug for Refresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refresher")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

/// A successful refresh attempt: the new expiry (seconds from now) and whether the zone changed.
struct Refreshed {
    expire: u32,
    changed: bool,
}

impl Refreshed {
    fn unchanged(expire: u32) -> Self {
        Self {
            expire,
            changed: false,
        }
    }

    fn changed(expire: u32) -> Self {
        Self {
            expire,
            changed: true,
        }
    }
}

type Outcome = Result<Refreshed, String>;

/// An expiry-only refresh is saved when the stored expiry lags the new one by this fraction of
/// SOA EXPIRE (as a divisor).
const EXPIRY_SAVE_FRACTION: u64 = 10;

/// Whether an expiry-only refresh must reach the store: the saved expiry may lag the true one by
/// less than a tenth of SOA EXPIRE (so a restart never trusts a zone longer than it should) and
/// is never later than it. `saved` is what the refresher believes the store holds; `previous`
/// is the in-memory expiry, which any other save (API edit, zone_changed, catalog update) writes.
/// A new expiry below `previous` (SOA EXPIRE lowered) is therefore saved even when it is above
/// `saved`, since the stored one may be the later one.
fn expiry_needs_saving(saved: Option<u64>, previous: Option<u64>, new: u64, expire: u32) -> bool {
    new < previous.unwrap_or(0)
        || match saved {
            None => true,
            Some(s) => new < s || new - s >= u64::from(expire) / EXPIRY_SAVE_FRACTION,
        }
}

fn soa_of(r: &ResourceRecord) -> Option<&netronym_proto::rdata::Soa> {
    match &r.rdata {
        Rdata::Soa(s) => Some(s),
        _ => None,
    }
}

/// RFC 1982 "is `received` newer than `current`".
fn update_available(current: u32, received: u32) -> bool {
    Serial(received) > Serial(current)
}

fn expire_option(m: &Message) -> Option<u32> {
    m.edns.as_ref()?.options.iter().find_map(|o| match o {
        EdnsOption::Expire(Some(v)) => Some(*v),
        _ => None,
    })
}

impl Refresher {
    pub fn new(
        zones: Arc<RwLock<AuthZones>>,
        ns: NsResolver,
        tsig_keys: Arc<crate::keyring::Keyring>,
        notifier: Arc<Notifier>,
        settings: RefreshSettings,
        ipv6: Ipv6Mode,
        udp_payload_size: u16,
    ) -> Arc<Self> {
        Arc::new_cyclic(|me| Refresher {
            zones,
            ns,
            tsig_keys,
            notifier,
            settings,
            ipv6,
            udp_payload_size,
            timers: Mutex::new(HashMap::new()),
            on_change: OnceLock::new(),
            parent_ds: OnceLock::new(),
            me: me.clone(),
        })
    }

    /// Called when a refresh changed a zone, or moved its expiry far enough that the stored copy
    /// must follow (at most a tenth of SOA EXPIRE behind).
    pub fn set_change_hook(&self, hook: ChangeHook) {
        let _ = self.on_change.set(hook);
    }

    /// Lets ZONEMD verification check a signed zone's keys against the parent's DS RRset.
    pub fn set_parent_ds_lookup(&self, lookup: ParentDsLookup) {
        let _ = self.parent_ds.set(lookup);
    }

    /// Runs the change hook for a zone changed outside a refresh (dynamic updates).
    pub fn zone_changed(&self, zone: &Name) {
        if let Some(hook) = self.on_change.get() {
            hook(zone);
        }
    }

    /// UPDATE forwarding for secondary zones: sends `request` to the zone's
    /// primaries (over TLS when the zone transfers over TLS, else over the protocol the request
    /// came in on), signed with `key` when the request was. The response keeps the request's ID.
    pub async fn forward_update(
        &self,
        zone: &Name,
        request: &Message,
        over_tcp: bool,
        key: Option<&TsigKey>,
    ) -> Result<Message, String> {
        let (options, soa) = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            let a = zones.apex(zone).ok_or("zone not found")?;
            (
                zones
                    .effective_options(zone)
                    .unwrap_or_else(|| a.options.clone()),
                a.soa().cloned().ok_or("zone has no SOA")?,
            )
        };
        let protocol = if options.primary_zone_transfer_protocol == "tls" {
            Protocol::Tls
        } else if over_tcp {
            Protocol::Tcp
        } else {
            Protocol::Udp
        };
        let primaries = self.primaries(zone, &options, &soa, protocol).await;
        if primaries.is_empty() {
            return Err("no primary name server addresses".into());
        }
        let mut response = self.query(&primaries, request.clone(), key).await?;
        response.header.id = request.header.id;
        Ok(response)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Name, ZoneTimer>> {
        self.timers.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn status(&self, zone: &Name) -> Option<RefreshStatus> {
        let validation_failed = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .apex(zone)
            .is_some_and(|a| a.validation_failed);
        self.lock().get(zone).map(|t| RefreshStatus {
            failed: t.failed,
            running: t.running,
            validation_failed,
        })
    }

    fn zone_info(&self, zone: &Name) -> Option<(ZoneKind, bool, ZoneOptions, ResourceRecord)> {
        let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
        let a = zones.apex(zone)?;
        Some((
            a.kind,
            a.data.disabled(),
            zones.effective_options(zone)?,
            a.soa()?.clone(),
        ))
    }

    fn schedule(&self, zone: &Name, delay: Duration) {
        let generation = {
            let mut timers = self.lock();
            let t = timers.entry(zone.clone()).or_default();
            t.generation += 1;
            t.generation
        };
        let Some(me) = self.me.upgrade() else { return };
        let zone = zone.clone();
        tokio::spawn(async move {
            tokio::time::sleep(delay).await;
            let current = me.lock().get(&zone).map(|t| t.generation);
            if current == Some(generation) {
                me.refresh(zone).await;
            }
        });
    }

    /// Refresh soon (after a NOTIFY, at startup, after enabling).
    pub fn trigger(&self, zone: &Name) {
        self.trigger_after(zone, self.settings.trigger_delay);
    }

    fn trigger_after(&self, zone: &Name, delay: Duration) {
        match self.zone_info(zone) {
            Some((kind, false, ..)) if kind.is_refreshed() => {}
            _ => return,
        }
        {
            let mut timers = self.lock();
            let t = timers.entry(zone.clone()).or_default();
            if t.running {
                tracing::debug!(%zone, "refresh running; another one queued");
                t.pending = true;
                return;
            }
            if t.triggered {
                tracing::debug!(%zone, "refresh already scheduled");
                return;
            }
            t.triggered = true;
        }
        self.schedule(zone, delay);
    }

    /// Transfer the whole zone now, even when disabled.
    pub fn resync(&self, zone: &Name) {
        {
            let mut timers = self.lock();
            let t = timers.entry(zone.clone()).or_default();
            if t.triggered {
                return;
            }
            t.triggered = true;
            t.resync = true;
        }
        self.schedule(zone, Duration::ZERO);
    }

    /// Triggers every secondary and stub zone.
    pub fn trigger_all(&self) {
        let names: Vec<Name> = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .tree()
            .iter()
            .filter_map(|(k, n)| n.apex.as_ref().filter(|a| a.kind.is_refreshed()).map(|_| k))
            .collect();
        for zone in names {
            self.trigger(&zone);
        }
    }

    /// Stops refreshing a deleted zone.
    pub fn forget(&self, zone: &Name) {
        self.lock().remove(zone);
    }

    async fn refresh(self: Arc<Self>, zone: Name) {
        let resync = {
            let mut timers = self.lock();
            let t = timers.entry(zone.clone()).or_default();
            t.running = true;
            t.resync
        };
        let Some((kind, disabled, options, soa)) = self.zone_info(&zone) else {
            self.lock().remove(&zone);
            return;
        };
        if !kind.is_refreshed() || (disabled && !resync) {
            if let Some(t) = self.lock().get_mut(&zone) {
                t.running = false;
                t.triggered = false;
            }
            return;
        }
        let outcome = self.refresh_once(&zone, kind, &options, &soa, resync).await;
        let (delay, failed) = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            let latest = zones.apex(&zone).and_then(|a| a.soa_data()).cloned();
            let refresh = latest
                .as_ref()
                .map_or(0, |s| s.refresh)
                .max(self.settings.min_refresh);
            let retry = latest
                .as_ref()
                .map_or(0, |s| s.retry)
                .max(self.settings.min_retry);
            match &outcome {
                Ok(_) if zones.apex(&zone).is_some_and(|a| a.validation_failed) => (retry, false),
                Ok(_) => (refresh, false),
                Err(_) => (retry, true),
            }
        };
        match &outcome {
            Ok(r) => {
                let expiry = now_secs() + u64::from(r.expire);
                let previous = {
                    let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
                    let previous = zones.apex(&zone).and_then(|a| a.expiry);
                    let _ = zones.set_zone_expiry(&zone, Some(expiry));
                    previous
                };
                // `previous` is what the store holds until the first skipped save.
                let save = {
                    let mut timers = self.lock();
                    let t = timers.entry(zone.clone()).or_default();
                    let saved = *t.saved_expiry.get_or_insert(previous);
                    let save = r.changed || expiry_needs_saving(saved, previous, expiry, r.expire);
                    if save {
                        t.saved_expiry = Some(Some(expiry));
                    }
                    save
                };
                if save {
                    if !r.changed {
                        tracing::debug!(%zone, expiry, "zone expiry saved");
                    }
                    if let Some(hook) = self.on_change.get() {
                        hook(&zone);
                    }
                } else {
                    tracing::debug!(%zone, expiry, "zone expiry kept in memory");
                }
            }
            Err(e) => tracing::warn!(%zone, "zone refresh failed: {e}"),
        }
        let pending = {
            let mut timers = self.lock();
            let t = timers.entry(zone.clone()).or_default();
            t.failed = failed;
            t.running = false;
            t.triggered = std::mem::take(&mut t.pending);
            if !failed {
                t.resync = false;
            }
            t.triggered
        };
        let delay = if pending {
            self.settings.trigger_delay
        } else {
            Duration::from_secs(u64::from(delay))
        };
        self.schedule(&zone, delay);
    }

    /// Secondary catalog zone provisioning after a transfer: member zones are created
    /// (and refreshed), deleted or updated; each change is saved.
    fn provision_catalog(&self, catalog: &Name, previous: &std::collections::BTreeMap<Name, Name>) {
        let result = self
            .zones
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .provision_secondary_catalog(catalog, previous);
        let changes = match result {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(%catalog, "provisioning the secondary catalog failed: {e}");
                return;
            }
        };
        let hook = self.on_change.get();
        for zone in &changes.removed {
            tracing::info!(%zone, %catalog, "zone removed via secondary catalog");
            self.forget(zone);
            if let Some(h) = hook {
                h(zone);
            }
        }
        for zone in &changes.added {
            tracing::info!(%zone, %catalog, "zone added via secondary catalog");
            if let Some(h) = hook {
                h(zone);
            }
            self.trigger_after(zone, Duration::ZERO);
        }
        for zone in &changes.updated {
            if let Some(h) = hook {
                h(zone);
            }
        }
    }

    /// The primaries to refresh from:
    /// the configured addresses, else the zone's NS record named by SOA MNAME, else MNAME.
    async fn primaries(
        &self,
        zone: &Name,
        options: &ZoneOptions,
        soa: &ResourceRecord,
        protocol: Protocol,
    ) -> Vec<NameServerAddress> {
        let port_for = |p: u16| {
            if p == 53 {
                self.settings.default_port
            } else {
                p
            }
        };
        let mut out = Vec::new();
        if !options.primary_name_servers.is_empty() {
            for s in &options.primary_name_servers {
                // Parsed with the transfer protocol so a bare address gets its default port.
                let Ok(addr) = NameServerAddress::parse_with_protocol(s, protocol)
                    .or_else(|_| NameServerAddress::parse(s))
                else {
                    tracing::warn!(%zone, primary = %s, "invalid primary name server address");
                    continue;
                };
                let port = port_for(addr.port());
                match addr.ip_endpoint() {
                    Some(ep) => out.extend(self.addr(
                        SocketAddr::new(ep.ip(), port),
                        &addr.host(),
                        protocol,
                    )),
                    None => {
                        let Ok(host) = Name::from_api_str(addr.host().trim_end_matches('.')) else {
                            continue;
                        };
                        for ip in self.ns.lookup(&host).await {
                            out.extend(self.addr(
                                SocketAddr::new(ip, port),
                                &addr.host(),
                                protocol,
                            ));
                        }
                    }
                }
            }
            return out;
        }
        let Some(mname) = soa_of(soa).map(|s| s.mname.clone()) else {
            return out;
        };
        let servers = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .zone_name_servers(zone, false);
        let ips: Vec<IpAddr> = match servers.iter().find(|s| s.host == mname) {
            Some(ns) => self.ns.addresses(ns).await,
            None => Vec::new(),
        };
        let ips = if ips.is_empty() {
            self.ns.lookup(&mname).await
        } else {
            ips
        };
        let port = port_for(53);
        for ip in ips {
            out.extend(self.addr(SocketAddr::new(ip, port), &mname.to_string(), protocol));
        }
        out
    }

    /// A disabled IPv6 mode never stops the server from reaching configured primaries.
    fn client_ipv6(&self) -> Ipv6Mode {
        if self.ipv6 == Ipv6Mode::Disabled {
            Ipv6Mode::Enabled
        } else {
            self.ipv6
        }
    }

    fn addr(&self, ep: SocketAddr, host: &str, protocol: Protocol) -> Option<NameServerAddress> {
        let host = host.trim_end_matches('.');
        let parsed = if host.parse::<IpAddr>().is_ok() || host.is_empty() {
            NameServerAddress::from_socket_addr(ep, protocol)
        } else {
            NameServerAddress::from_domain_and_addr(host, ep, protocol)
        };
        parsed.ok()
    }

    fn tsig_key(&self, options: &ZoneOptions) -> Result<Option<TsigKey>, String> {
        let Some(name) = options
            .primary_zone_transfer_tsig_key_name
            .as_deref()
            .filter(|n| !n.is_empty())
        else {
            return Ok(None);
        };
        let key_name = Name::from_api_str(name.trim_end_matches('.')).map_err(|e| e.to_string())?;
        self.tsig_keys
            .get()
            .get(&key_name)
            .cloned()
            .map(Some)
            .ok_or_else(|| format!("TSIG key '{name}' is not configured"))
    }

    /// A single query to the primaries over `protocol`, TSIG-signed when a key is given.
    async fn query(
        &self,
        primaries: &[NameServerAddress],
        request: Message,
        key: Option<&TsigKey>,
    ) -> Result<Message, String> {
        let client = DnsClient::new(
            primaries.to_vec(),
            ClientSettings {
                timeout: self.settings.soa_timeout,
                retries: self.settings.retries,
                concurrency: 1,
                udp_payload_size: self.udp_payload_size,
                ipv6_mode: if self.ipv6 == Ipv6Mode::Disabled {
                    Ipv6Mode::Enabled
                } else {
                    self.ipv6
                },
                tls: self.settings.tls.clone(),
                ..ClientSettings::default()
            },
        );
        let Some(key) = key else {
            return client
                .raw_resolve(&request)
                .await
                .map(|r| r.message)
                .map_err(|e| e.to_string());
        };
        // TSIG: sign and verify around each attempt, over a
        // stream connection.
        let settings = XfrSettings {
            timeout: self.settings.soa_timeout,
            ipv6_mode: self.client_ipv6(),
            tsig: Some((key.clone(), TSIG_FUDGE)),
            tls: self.settings.tls.clone(),
            ..XfrSettings::default()
        };
        let mut last = String::from("no primaries");
        for server in primaries {
            let server = match server.protocol() {
                Protocol::Udp => server
                    .with_protocol(Protocol::Tcp)
                    .unwrap_or_else(|_| server.clone()),
                _ => server.clone(),
            };
            match stream_exchange(&server, &request, &settings).await {
                Ok(m) => return Ok(m),
                Err(e) => last = e.to_string(),
            }
        }
        Err(last)
    }

    async fn refresh_once(
        &self,
        zone: &Name,
        kind: ZoneKind,
        options: &ZoneOptions,
        soa: &ResourceRecord,
        resync: bool,
    ) -> Outcome {
        tracing::debug!(%zone, %kind, "zone refresh started");
        if kind == ZoneKind::Stub {
            return self.refresh_stub(zone, options, soa, resync).await;
        }
        let protocol = match options.primary_zone_transfer_protocol.as_str() {
            "tls" => Protocol::Tls,
            _ => Protocol::Tcp,
        };
        let primaries = self.primaries(zone, options, soa, protocol).await;
        if primaries.is_empty() {
            return Err("no primary name server addresses".into());
        }
        tracing::debug!(%zone, primaries = ?primaries.iter().map(ToString::to_string).collect::<Vec<_>>(), "refreshing from");
        let key = self.tsig_key(options)?;
        let current = soa_of(soa).map_or(0, |s| s.serial);
        let current_expire = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .apex(zone)
                .map_or(0, |a| a.current_expire_value(now_secs()))
        };
        let probe_req = || Message {
            header: Header::default(),
            questions: vec![Question::new(zone.clone(), Rtype::SOA)],
            edns: Some(Edns {
                udp_payload_size: self.udp_payload_size,
                options: vec![EdnsOption::Expire(None)],
                ..Edns::default()
            }),
            ..Message::default()
        };
        if !resync && kind != ZoneKind::SecondaryForwarder && kind != ZoneKind::SecondaryCatalog {
            let resp = self
                .query(&primaries, probe_req(), key.as_ref())
                .await
                .map_err(|e| format!("SOA probe: {e}"))?;
            if resp.rcode != Rcode::NOERROR {
                return Err(format!("SOA probe answered {}", resp.rcode));
            }
            let received = resp
                .answers
                .first()
                .filter(|r| r.rtype == Rtype::SOA && r.name == *zone)
                .ok_or("SOA probe returned no SOA")?;
            let rs = soa_of(received).ok_or("bad SOA")?;
            if !update_available(current, rs.serial) {
                tracing::debug!(%zone, serial = current, "zone is up to date");
                return Ok(Refreshed::unchanged(match expire_option(&resp) {
                    Some(e) => e.min(rs.expire).max(current_expire),
                    None => rs.expire,
                }));
            }
        }
        let expired = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones.apex(zone).is_none_or(|a| a.is_expired(now_secs()))
        };
        let mut use_ixfr = !expired && !resync;
        let xfr_settings = XfrSettings {
            timeout: self.settings.xfr_timeout,
            ipv6_mode: if self.ipv6 == Ipv6Mode::Disabled {
                Ipv6Mode::Enabled
            } else {
                self.ipv6
            },
            tsig: key.clone().map(|k| (k, TSIG_FUDGE)),
            tls: self.settings.tls.clone(),
            ..XfrSettings::default()
        };
        loop {
            let mut request = Message {
                header: Header::default(),
                questions: vec![Question::new(
                    zone.clone(),
                    if use_ixfr { Rtype::IXFR } else { Rtype::AXFR },
                )],
                edns: Some(Edns {
                    udp_payload_size: self.udp_payload_size,
                    options: vec![EdnsOption::Expire(None)],
                    ..Edns::default()
                }),
                ..Message::default()
            };
            if use_ixfr {
                request.authority.push(soa.clone());
            }
            let mut last_err = String::from("no primaries");
            let mut response = None;
            for server in &primaries {
                match zone_transfer(server, &request, &xfr_settings).await {
                    Ok(r) => {
                        response = Some(r);
                        break;
                    }
                    Err(e) => last_err = format!("{server}: {e}"),
                }
            }
            let Some(resp) = response else {
                return Err(last_err);
            };
            let m = resp.message;
            if use_ixfr && matches!(m.rcode, Rcode::NOTIMP | Rcode::REFUSED) {
                use_ixfr = false;
                continue;
            }
            if m.rcode != Rcode::NOERROR {
                return Err(format!(
                    "zone transfer answered {} by {}",
                    m.rcode, resp.server
                ));
            }
            let first = m
                .answers
                .first()
                .filter(|r| r.name == *zone)
                .and_then(soa_of)
                .ok_or("zone transfer does not start with the zone's SOA")?;
            let xfr_serial = first.serial;
            let xfr_expire = first.expire;
            if !(resync || update_available(current, xfr_serial)) {
                tracing::debug!(%zone, serial = current, "zone is up to date");
                return Ok(Refreshed::unchanged(match expire_option(&m) {
                    Some(e) => e.min(xfr_expire).max(current_expire),
                    None => xfr_expire,
                }));
            }
            let previous_members = (kind == ZoneKind::SecondaryCatalog).then(|| {
                self.zones
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .catalog_member_index(zone)
            });
            let applied = {
                let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
                if use_ixfr {
                    zones
                        .sync_incremental_transfer(zone, &m.answers)
                        .map(|_| ())
                } else {
                    zones.sync_zone_transfer(zone, &m.answers)
                }
            };
            if let Err(e) = applied {
                if use_ixfr {
                    tracing::info!(%zone, "IXFR could not be applied ({e}); retrying with AXFR");
                    use_ixfr = false;
                    continue;
                }
                return Err(format!("zone transfer could not be applied: {e}"));
            }
            tracing::info!(
                %zone,
                serial = xfr_serial,
                server = %resp.server,
                messages = resp.messages,
                kind = if use_ixfr { "IXFR" } else { "AXFR" },
                "zone refreshed"
            );
            if let Some(previous) = previous_members {
                self.provision_catalog(zone, &previous);
            }
            // A zone failing ZONEMD verification is not served or
            // passed on, and is refreshed again after SOA RETRY.
            let signed = options.validate_zone
                && self
                    .zones
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get_rrset(zone, zone, Rtype::DNSKEY)
                    .is_some();
            let parent = match self.parent_ds.get() {
                Some(lookup) if signed => lookup(zone.clone()).await,
                _ => ParentDs::Unknown,
            };
            let outcome = {
                let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
                if options.validate_zone {
                    Some(zones.verify_and_mark(zone, &parent))
                } else {
                    zones.clear_validation_failure(zone);
                    None
                }
            };
            match &outcome {
                Some(netronym_zone::auth::ZonemdOutcome::Invalid(why)) => {
                    tracing::warn!(%zone, "ZONEMD validation failed: {why}");
                }
                Some(netronym_zone::auth::ZonemdOutcome::Absent) => {
                    tracing::info!(%zone, "ZONEMD validation cannot occur: the zone has no ZONEMD RRset");
                }
                Some(netronym_zone::auth::ZonemdOutcome::Valid) => {
                    tracing::info!(%zone, "ZONEMD validation succeeded");
                }
                None => {}
            }
            let validation_failed = outcome.is_some_and(|o| o.failed());
            if !validation_failed {
                // Pass the change on to our own secondaries.
                self.notifier.trigger(zone);
            }
            return Ok(Refreshed::changed(
                expire_option(&m).map_or(xfr_expire, |e| e.min(xfr_expire)),
            ));
        }
    }

    async fn refresh_stub(
        &self,
        zone: &Name,
        options: &ZoneOptions,
        soa: &ResourceRecord,
        resync: bool,
    ) -> Outcome {
        let primaries = self.primaries(zone, options, soa, Protocol::Udp).await;
        if primaries.is_empty() {
            return Err("no primary name server addresses".into());
        }
        let probe = Message {
            header: Header::default(),
            questions: vec![Question::new(zone.clone(), Rtype::SOA)],
            edns: Some(Edns {
                udp_payload_size: self.udp_payload_size,
                ..Edns::default()
            }),
            ..Message::default()
        };
        let resp = self.query(&primaries, probe, None).await?;
        if resp.rcode != Rcode::NOERROR {
            return Err(format!("SOA probe answered {}", resp.rcode));
        }
        let received = resp
            .answers
            .first()
            .filter(|r| r.rtype == Rtype::SOA && r.name == *zone)
            .cloned()
            .ok_or("SOA probe returned no SOA")?;
        let rs = soa_of(&received).cloned().ok_or("bad SOA")?;
        let current = soa_of(soa).map_or(0, |s| s.serial);
        if !resync && !update_available(current, rs.serial) {
            return Ok(Refreshed::unchanged(rs.expire));
        }
        let tcp: Vec<NameServerAddress> = primaries
            .iter()
            .filter_map(|p| p.with_protocol(Protocol::Tcp).ok())
            .collect();
        let ns_req = Message {
            header: Header::default(),
            questions: vec![Question::new(zone.clone(), Rtype::NS)],
            ..Message::default()
        };
        let ns = self.query(&tcp, ns_req, None).await?;
        if ns.rcode != Rcode::NOERROR {
            return Err(format!("NS query answered {}", ns.rcode));
        }
        self.zones
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .sync_stub(zone, received, &ns.answers, &ns.additional)
            .map_err(|e| e.to_string())?;
        tracing::info!(%zone, serial = rs.serial, "stub zone refreshed");
        Ok(Refreshed::changed(rs.expire))
    }

    /// Creates a secondary or stub zone: probes the primary's SOA
    /// (unless `ignore_soa_failure` and it fails, then a placeholder SOA is used) and adds the
    /// zone, which stays inactive until its first refresh.
    pub async fn create_zone(
        &self,
        zone: &Name,
        kind: ZoneKind,
        options: ZoneOptions,
        ignore_soa_failure: bool,
        server_domain: &Name,
    ) -> Result<(), String> {
        let protocol = if kind == ZoneKind::Stub {
            Protocol::Udp
        } else {
            Protocol::Tcp
        };
        let placeholder = || {
            ResourceRecord::parse(
                &format!("{zone} 0 IN SOA {server_domain} invalid. 0 300 60 604800 900"),
                &Name::root(),
                0,
            )
            .map_err(|e| e.to_string())
        };
        let probe = async {
            // The primaries must be configured.
            if options.primary_name_servers.is_empty() {
                return Err::<ResourceRecord, String>(
                    "primary name server addresses are required".into(),
                );
            }
            let primaries = self
                .primaries(zone, &options, &placeholder()?, protocol)
                .await;
            if primaries.is_empty() {
                return Err("no primary name server addresses".into());
            }
            let key = if kind == ZoneKind::Stub {
                None
            } else {
                self.tsig_key(&options)?
            };
            let req = Message {
                header: Header::default(),
                questions: vec![Question::new(zone.clone(), Rtype::SOA)],
                edns: Some(Edns {
                    udp_payload_size: self.udp_payload_size,
                    ..Edns::default()
                }),
                ..Message::default()
            };
            let resp = self.query(&primaries, req, key.as_ref()).await?;
            resp.answers
                .into_iter()
                .find(|r| r.rtype == Rtype::SOA && r.name == *zone)
                .ok_or_else(|| "primary did not return the zone's SOA".to_string())
        };
        // No SOA probe (a forwarder zone's SOA is a
        // placeholder), at least one primary required.
        let soa = if matches!(
            kind,
            ZoneKind::SecondaryForwarder | ZoneKind::SecondaryCatalog
        ) {
            drop(probe);
            if options.primary_name_servers.is_empty() {
                return Err("primary name server addresses are required".into());
            }
            netronym_zone::auth::placeholder_soa(zone, server_domain, 0)
                .map_err(|e| e.to_string())?
        } else {
            match probe.await {
                Ok(s) => s,
                Err(e) if ignore_soa_failure => {
                    tracing::warn!(%zone, "SOA probe failed ({e}); using a placeholder SOA");
                    placeholder()?
                }
                Err(e) => return Err(e),
            }
        };
        self.zones
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .create_refreshed_zone(zone, kind, soa, options)
            .map_err(|e| e.to_string())?;
        if let Some(hook) = self.on_change.get() {
            hook(zone);
        }
        self.trigger_after(zone, Duration::ZERO);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::expiry_needs_saving;

    #[test]
    fn unknown_saved_expiry_is_saved() {
        assert!(expiry_needs_saving(None, None, 1_000, 3600));
    }

    #[test]
    fn small_lag_is_kept_in_memory() {
        assert!(!expiry_needs_saving(Some(1_000), Some(1_300), 1_359, 3600));
    }

    #[test]
    fn lag_of_a_tenth_is_saved() {
        assert!(expiry_needs_saving(Some(1_000), Some(1_300), 1_360, 3600));
        assert!(expiry_needs_saving(Some(1_000), Some(1_300), 5_000, 3600));
    }

    #[test]
    fn earlier_expiry_is_saved() {
        assert!(expiry_needs_saving(Some(1_000), Some(1_000), 999, 3600));
    }

    #[test]
    fn lowered_expiry_is_saved_after_another_save_wrote_the_later_one() {
        // Another save wrote the in-memory 1_500; the refresher still thinks the store holds
        // 1_000. SOA EXPIRE was lowered, so the new expiry 1_200 is below 1_500 but within the
        // tenth of `saved`.
        assert!(expiry_needs_saving(Some(1_000), Some(1_500), 1_200, 3600));
        assert!(!expiry_needs_saving(Some(1_000), Some(1_100), 1_200, 3600));
    }

    #[test]
    fn zero_expire_always_saves() {
        assert!(expiry_needs_saving(Some(1_000), Some(1_000), 1_000, 0));
    }
}
