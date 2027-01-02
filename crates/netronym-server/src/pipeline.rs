//! Request pipeline.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/DnsServer.cs`: `ProcessRequestAsync`
//! (validation, FORMERR / BADVERS paths), `PostProcessQueryAsync` (EDNS on responses),
//! `ProcessQueryAsync` (opcode and query type dispatch), `ProcessAuthoritativeQueryAsync` and
//! `ProcessCNAMEAsync`.
//!
//! Recursion (`ProcessRecursiveQueryAsync` and the recursive branches of `ProcessCNAMEAsync`) is
//! driven from here; the resolution itself is in [`crate::recursion`]. TSIG-signed requests are
//! verified before processing and their responses signed after encoding. Zone transfers
//! (`ProcessZoneTransferQueryAsync`) produce several messages, which TCP sends in order and TSIG
//! signs as a chain. Per-zone query access (`IsQueryAllowedAsync`) is checked before answering
//! from a hosted zone. NOTIFY for secondary zones triggers a refresh (`ProcessNotifyQueryAsync`).
//! UPDATE is applied to primary and forwarder zones and forwarded by secondaries
//! (`ProcessUpdateQueryAsync`). FWD answers are forwarded (`ProcessRecursiveQueryAsync` with
//! conditional forwarders) and ANAME/ALIAS resolved (`ProcessANAMEAsync`). DNS apps hook in
//! through [`recordtypes`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock, RwLock};

use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::message::HEADER_LEN;
use netronym_proto::net::Subnet;
use netronym_proto::tsig::{SignedMessage, TsigKeys, VerifiedRequest, verify_request};
use netronym_proto::{
    Header, Message, Name, Opcode, Question, Rclass, Rcode, Rdata, ResourceRecord, Rtype,
};
use netronym_resolver::ResolverContext;
use netronym_zone::auth::{AuthZones, MAX_CNAME_HOPS};

use crate::access::{
    PolicyDenied, TransferDenied, query_allowed, transfer_allowed, update_allowed,
    update_policy_allows,
};
use crate::nameservers::NsResolver;
use crate::notify::{Notifier, NotifySettings};
use crate::recursion::{RecursionSettings, Recursor, Route};
use crate::refresh::{RefreshSettings, Refresher};

/// Zone transfer messages are cut at this many
/// (uncompressed) octets, as compression pointers only reach 16 KiB into a message.
pub const MAX_XFR_RESPONSE_SIZE: usize = 16_384;

/// RFC 8914 info codes used here.
const EDE_NOT_SUPPORTED: u16 = 21;
const EDE_INVALID_QUERY_TYPE: u16 = 30;
const EDE_OTHER: u16 = 0;
/// An ANAME resolution: `None` drops the request, `Some(None)` is a failure.
type AnameFuture<'a> =
    std::pin::Pin<Box<dyn Future<Output = Option<Option<Vec<ResourceRecord>>>> + Send + 'a>>;

/// draft-farrokhi-dnsop-ede-nta.
const EDE_NEGATIVE_TRUST_ANCHOR: u16 = 33;

/// Transport a request arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Udp,
    Tcp,
    /// DNS-over-TLS (RFC 7858).
    Tls,
    /// DNS-over-HTTPS (RFC 8484), or plain HTTP behind a trusted reverse proxy.
    Https,
    /// DNS-over-QUIC (RFC 9250).
    Quic,
}

impl Protocol {
    /// Every transport but UDP carries whole messages over a reliable stream (no truncation,
    /// zone transfers allowed).
    pub fn is_stream(self) -> bool {
        self != Protocol::Udp
    }
}

/// A ClientID (`<id>.dns.example.com` in DoT/DoQ, `/dns-query/<id>` in DoH): a host name label,
/// lowercased, kept inline so contexts stay `Copy`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ClientId {
    len: u8,
    bytes: [u8; 63],
}

impl ClientId {
    /// `None` unless `id` is a valid ClientID (see `netronym_filter::clients::validate_client_id`).
    pub fn new(id: &str) -> Option<ClientId> {
        netronym_filter::clients::validate_client_id(id).ok()?;
        let mut bytes = [0u8; 63];
        bytes[..id.len()].copy_from_slice(id.to_ascii_lowercase().as_bytes());
        Some(ClientId {
            len: id.len() as u8,
            bytes,
        })
    }

    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes[..self.len as usize]).unwrap_or_default()
    }
}

impl std::fmt::Debug for ClientId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// Per-request facts carried through the pipeline.
#[derive(Debug, Clone, Copy)]
pub struct RequestContext {
    pub remote: SocketAddr,
    pub local: SocketAddr,
    pub protocol: Protocol,
    /// From the TLS server name or the DoH path.
    pub client_id: Option<ClientId>,
}

/// Server-wide settings that affect responses.
#[derive(Debug, Clone)]
pub struct PipelineSettings {
    /// Advertised EDNS UDP payload size and UDP response cap.
    pub udp_payload_size: u16,
    /// Recursive answers are validated (and DO requests get
    /// DNSSEC records and AD).
    pub dnssec_validation: bool,
    pub recursion: RecursionSettings,
    /// Keys accepted on signed requests.
    pub tsig_keys: Arc<TsigKeys>,
    /// Networks allowed to transfer every zone, bypassing zone settings.
    pub zone_transfer_allowed_networks: Vec<Subnet>,
    /// Networks whose NOTIFY is accepted for any secondary zone, besides the zones' primaries.
    pub notify_allowed_networks: Vec<Subnet>,
    pub notify: NotifySettings,
    pub refresh: RefreshSettings,
    /// Special-use zones answered locally (`special.rs`).
    pub locally_served_zones: bool,
    /// Proxies whose ECS client address is trusted.
    pub trusted_proxies: Vec<netronym_proto::net::AccessControl>,
    pub rate_limit: crate::ratelimit::RateLimitConfig,
    /// DNS Cookies (RFC 7873, RFC 9018).
    pub cookies: crate::cookies::CookieSettings,
    /// Requests dropped by client or question (`[access]`).
    pub access: crate::features::Access,
    /// Default records for hosted zones.
    pub default_records: crate::features::DefaultRecords,
    /// What is learned about clients at run time (`clients.rs`).
    pub runtime_clients: crate::clients::RuntimeClientsConfig,
    /// SVCB data of the DDR records at `_dns.resolver.arpa` (RFC 9462); empty without TLS.
    pub ddr: Vec<String>,
}

impl Default for PipelineSettings {
    fn default() -> Self {
        PipelineSettings {
            udp_payload_size: netronym_proto::edns::DEFAULT_UDP_PAYLOAD_SIZE,
            dnssec_validation: true,
            recursion: RecursionSettings::default(),
            tsig_keys: Arc::default(),
            zone_transfer_allowed_networks: Vec::new(),
            notify_allowed_networks: Vec::new(),
            notify: NotifySettings::default(),
            refresh: RefreshSettings::default(),
            cookies: crate::cookies::CookieSettings::default(),
            locally_served_zones: true,
            trusted_proxies: Vec::new(),
            rate_limit: crate::ratelimit::RateLimitConfig::default(),
            access: crate::features::Access::default(),
            default_records: crate::features::DefaultRecords::default(),
            runtime_clients: crate::clients::RuntimeClientsConfig::default(),
            ddr: Vec::new(),
        }
    }
}

/// The request processor shared by all listeners.
#[derive(Debug)]
pub struct Pipeline {
    zones: Arc<RwLock<AuthZones>>,
    settings: PipelineSettings,
    recursor: Arc<Recursor>,
    ns: NsResolver,
    notifier: Arc<Notifier>,
    refresher: Arc<Refresher>,
    /// The TSIG keys in use (`settings.tsig_keys` until a reload changes them).
    keyring: Arc<crate::keyring::Keyring>,
    /// The cluster's secondaries, when this node is a cluster's primary.
    cluster: Arc<crate::cluster::PeersCell>,
    filters: OnceLock<Arc<crate::filterlists::FilterService>>,
    stats: OnceLock<Arc<netronym_stats::Stats>>,
    anomalies: OnceLock<Arc<crate::anomalies::AnomalyService>>,
    audit: OnceLock<Arc<crate::audit::AuditLog>>,
    log_export: RwLock<Option<Arc<crate::logexport::LogExport>>>,
    dnstap: RwLock<Option<Arc<crate::dnstap::Dnstap>>>,
    /// Whether `dnstap` holds a tap: the query path looks here before taking the lock.
    dnstap_on: std::sync::atomic::AtomicBool,
    custom_upstreams:
        std::sync::Mutex<HashMap<Vec<String>, Arc<crate::recursion::CustomUpstreams>>>,
    feature_hooks: RwLock<Arc<recordtypes::FeatureHooks>>,
    special: crate::special::SpecialZones,
    live: RwLock<Arc<LiveSettings>>,
    clients: Arc<crate::clients::ClientDirectory>,
    identifier: Arc<crate::identify::Identifier>,
    metrics: crate::metrics::Metrics,
    events: Arc<crate::events::EventHub>,
}

/// The settings a configuration reload changes in a running pipeline.
#[derive(Debug)]
pub struct LiveSettings {
    pub locally_served_zones: bool,
    pub trusted_proxies: Vec<netronym_proto::net::AccessControl>,
    pub rate_limit: crate::ratelimit::RateLimitConfig,
    pub rate_limiter: Arc<crate::ratelimit::RateLimiter>,
    pub access: Arc<crate::features::Access>,
    pub default_records: Arc<crate::features::DefaultRecords>,
}

impl Pipeline {
    pub fn new(zones: AuthZones, settings: PipelineSettings) -> Self {
        Self::with_zones(Arc::new(RwLock::new(zones)), settings)
    }

    /// A pipeline serving zones shared with other components (the zone manager).
    pub fn with_zones(zones: Arc<RwLock<AuthZones>>, settings: PipelineSettings) -> Self {
        let recursor = Arc::new(Recursor::new(
            zones.clone(),
            settings.recursion.clone(),
            settings.udp_payload_size,
            settings.dnssec_validation,
        ));
        recursor.init();
        let ns = NsResolver::new(zones.clone(), recursor.clone());
        let cluster = Arc::new(crate::cluster::PeersCell::default());
        let notifier = Notifier::new(
            zones.clone(),
            ns.clone(),
            settings.notify.clone(),
            cluster.clone(),
        );
        let keyring = Arc::new(crate::keyring::Keyring::new(settings.tsig_keys.clone()));
        let refresher = Refresher::new(
            zones.clone(),
            ns.clone(),
            keyring.clone(),
            notifier.clone(),
            settings.refresh.clone(),
            settings.recursion.resolver.ipv6_mode,
            settings.udp_payload_size,
        );
        let rate_limiter =
            crate::ratelimit::RateLimiter::new(&settings.rate_limit).unwrap_or_else(|e| {
                tracing::error!(error = %e, "rate limiting off");
                crate::ratelimit::RateLimiter::disabled()
            });
        let live = LiveSettings {
            locally_served_zones: settings.locally_served_zones,
            trusted_proxies: settings.trusted_proxies.clone(),
            rate_limit: settings.rate_limit.clone(),
            rate_limiter: Arc::new(rate_limiter),
            access: Arc::new(settings.access.clone()),
            default_records: Arc::new(settings.default_records.clone()),
        };
        let clients = Arc::new(crate::clients::ClientDirectory::new(
            settings.runtime_clients.clone(),
        ));
        let events = Arc::new(crate::events::EventHub::new());
        clients.set_events(events.clone());
        let identifier = Arc::new(crate::identify::Identifier::new(&settings.runtime_clients));
        let special = crate::special::SpecialZones::with_ddr(&settings.ddr);
        Pipeline {
            zones,
            settings,
            recursor,
            ns,
            notifier,
            refresher,
            keyring,
            cluster,
            filters: OnceLock::new(),
            stats: OnceLock::new(),
            anomalies: OnceLock::new(),
            audit: OnceLock::new(),
            log_export: RwLock::new(None),
            dnstap: RwLock::new(None),
            dnstap_on: std::sync::atomic::AtomicBool::new(false),
            custom_upstreams: std::sync::Mutex::new(HashMap::new()),
            feature_hooks: RwLock::new(Arc::new(recordtypes::FeatureHooks::default())),
            special,
            live: RwLock::new(Arc::new(live)),
            clients,
            identifier,
            metrics: crate::metrics::Metrics::default(),
            events,
        }
    }

    /// Where events (`GET /events`) and stored query log rows (`GET /querylog/stream`) are
    /// published.
    pub fn events(&self) -> &Arc<crate::events::EventHub> {
        &self.events
    }

    /// Sets the cluster's secondaries (allowed to transfer and notified for the cluster's
    /// zones); the cluster's zones are announced to them when they changed.
    pub fn set_cluster_peers(&self, peers: crate::cluster::ClusterPeers) {
        let catalog = peers.catalog.clone();
        if self.cluster.set(peers)
            && let Some(c) = catalog
        {
            let members: Vec<Name> = {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                zones
                    .zone_names()
                    .filter(|z| {
                        zones
                            .apex(z)
                            .is_some_and(|a| a.options.catalog.as_ref() == Some(&c))
                    })
                    .cloned()
                    .collect()
            };
            self.notifier.trigger(&c);
            for m in members {
                self.notifier.trigger(&m);
            }
        }
    }

    pub fn cluster_peers(&self) -> Arc<crate::cluster::ClusterPeers> {
        self.cluster.get()
    }

    /// The TSIG keys in use.
    pub fn tsig_keys(&self) -> Arc<TsigKeys> {
        self.keyring.get()
    }

    pub fn refresher(&self) -> &Arc<Refresher> {
        &self.refresher
    }

    pub fn notifier(&self) -> &Arc<Notifier> {
        &self.notifier
    }

    pub fn recursor(&self) -> &Arc<Recursor> {
        &self.recursor
    }

    /// The main cache's size counters; `None` when `[cache] sizing_advice` is off.
    pub fn cache_sizing(&self) -> Option<netronym_resolver::cache::SizingStats> {
        self.recursor.cache().sizing()
    }

    /// The main cache's counters with the advice made from them.
    pub fn cache_sizing_report(
        &self,
    ) -> Option<(
        netronym_resolver::cache::SizingStats,
        netronym_resolver::cache::SizingAdvice,
    )> {
        let stats = self.cache_sizing()?;
        let advice = netronym_resolver::cache::advise(&stats);
        Some((stats, advice))
    }

    /// The second-opinion checker's state; `None` when `[upstream_check]` is off.
    pub fn upstream_checks(&self) -> Option<crate::upstreamcheck::CheckView> {
        self.recursor.upstream_checks().map(|c| c.view())
    }

    /// A snapshot of every upstream's health, without those of upstreams the filtering
    /// configuration no longer has.
    pub fn upstream_health(&self) -> Vec<netronym_client::HealthSnapshot> {
        self.prune_custom_upstreams();
        self.recursor.upstream_health()
    }

    /// The recursor's maintenance, and every few seconds the dropping of custom upstreams that
    /// are gone from the filtering configuration (before the probes would ask them).
    pub fn spawn_maintenance(self: &Arc<Self>) {
        drop(self.recursor.spawn_maintenance());
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(5));
            loop {
                tick.tick().await;
                let Some(me) = weak.upgrade() else { return };
                me.prune_custom_upstreams();
            }
        });
    }

    /// The resolver cache and the caches of groups' and clients' own upstreams.
    fn all_caches(&self) -> Vec<Arc<netronym_resolver::cache::DnsCache>> {
        let mut out = vec![self.recursor.cache().clone()];
        out.extend(
            self.custom_upstreams
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .map(|c| c.cache().clone()),
        );
        out
    }

    /// Empties every cache; returns how many entries there were.
    pub fn flush_cache(&self) -> u64 {
        self.all_caches()
            .iter()
            .map(|c| {
                let n = c.total_entries();
                c.flush();
                n
            })
            .sum()
    }

    /// Removes `name` and everything below it from every cache;
    /// returns whether anything was cached.
    pub fn delete_cached(&self, name: &Name) -> bool {
        self.all_caches()
            .iter()
            .fold(false, |found, c| c.delete_zone(name) | found)
    }

    /// Entries in every cache.
    pub fn cache_entries(&self) -> u64 {
        self.all_caches().iter().map(|c| c.total_entries()).sum()
    }

    pub fn settings(&self) -> &PipelineSettings {
        &self.settings
    }

    pub fn zones(&self) -> &Arc<RwLock<AuthZones>> {
        &self.zones
    }

    /// A question answered by this server as if asked over TCP,
    /// with recursion allowed whatever the recursion settings say, bounded by `timeout`.
    pub async fn direct_query(
        &self,
        question: Question,
        dnssec_ok: bool,
        timeout: std::time::Duration,
    ) -> Option<Message> {
        self.direct_query_cd(question, dnssec_ok, false, timeout)
            .await
    }

    /// `direct_query` with the CD bit: the answer comes back even when it does not validate.
    pub async fn direct_query_cd(
        &self,
        question: Question,
        dnssec_ok: bool,
        checking_disabled: bool,
        timeout: std::time::Duration,
    ) -> Option<Message> {
        self.direct_query_noted(question, dnssec_ok, checking_disabled, timeout)
            .await
            .map(|(message, _)| message)
    }

    /// `direct_query_cd` that also returns what the request's filtering decided.
    pub(crate) async fn direct_query_noted(
        &self,
        question: Question,
        dnssec_ok: bool,
        checking_disabled: bool,
        timeout: std::time::Duration,
    ) -> Option<(Message, meta::QueryMeta)> {
        let mut request = Message::query(0, question);
        request.header.rd = true;
        request.header.cd = checking_disabled;
        request.edns = Some(Edns {
            dnssec_ok,
            ..Edns::default()
        });
        let any: SocketAddr = (std::net::Ipv4Addr::UNSPECIFIED, 0).into();
        let ctx = RequestContext {
            remote: any,
            local: any,
            protocol: Protocol::Tcp,
            client_id: None,
        };
        let answer = meta::scope(Box::pin(async {
            let mut responses = self.process_request(&ctx, &request, true, None).await?;
            let message = (!responses.is_empty()).then(|| responses.remove(0))?;
            Some((message, meta::read(Clone::clone)?))
        }));
        tokio::time::timeout(timeout, answer).await.ok().flatten()
    }

    /// The zone's DS RRset at its parent, looked up fresh through this server (its cache
    /// entries for the zone dropped first). Only a validated answer (AD) or one from a parent
    /// zone hosted here (AA) counts; anything else is `Unknown`. For the root zone: the root
    /// trust anchors.
    pub async fn parent_ds(&self, zone: &Name) -> netronym_zone::auth::ParentDs {
        use netronym_zone::auth::ParentDs;
        if zone.is_root() {
            // The root has no parent: its trust anchors stand in for the DS RRset.
            let ds: Vec<_> = netronym_resolver::anchors::root_trust_anchors()
                .iter()
                .filter_map(|r| match &r.rdata {
                    Rdata::Ds(d) => Some(d.clone()),
                    _ => None,
                })
                .collect();
            return if ds.is_empty() {
                ParentDs::Unknown
            } else {
                ParentDs::Secure(ds)
            };
        }
        self.recursor.cache().delete_zone(zone);
        let q = Question::new(zone.clone(), Rtype::DS);
        let Some(m) = self
            .direct_query(q, true, std::time::Duration::from_secs(10))
            .await
        else {
            return ParentDs::Unknown;
        };
        if !(m.header.ad || m.header.aa) || !matches!(m.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
            return ParentDs::Unknown;
        }
        let ds: Vec<_> = m
            .answers
            .iter()
            .filter(|r| r.name == *zone)
            .filter_map(|r| match &r.rdata {
                Rdata::Ds(d) => Some(d.clone()),
                _ => None,
            })
            .collect();
        if ds.is_empty() {
            ParentDs::None
        } else {
            ParentDs::Secure(ds)
        }
    }

    /// Whether the zone's parent publishes a DS RRset for it, validated or not (for a safe
    /// unsigning: with an insecure parent the DS does not matter either way). `None` when the
    /// parent could not be asked; the root has no parent.
    pub async fn parent_has_ds(&self, zone: &Name) -> Option<bool> {
        if zone.is_root() {
            return Some(false);
        }
        self.recursor.cache().delete_zone(zone);
        let q = Question::new(zone.clone(), Rtype::DS);
        let m = self
            .direct_query(q, true, std::time::Duration::from_secs(10))
            .await?;
        if !matches!(m.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
            return None;
        }
        Some(
            m.answers
                .iter()
                .any(|r| r.name == *zone && r.rtype == Rtype::DS),
        )
    }

    fn recursion_allowed(&self, ctx: &RequestContext) -> bool {
        self.recursor.is_allowed(ctx.remote.ip())
    }

    /// Processes one raw request and returns the encoded response, or `None` to drop the
    /// request. For transports that carry one message per request (UDP); see [`Self::handle_all`].
    pub async fn handle(&self, ctx: &RequestContext, raw: &[u8]) -> Option<Vec<u8>> {
        self.handle_all(ctx, raw).await?.into_iter().next()
    }

    /// Processes one raw request and returns every encoded response message (more than one only
    /// for zone transfers over TCP), or `None` to drop the request (and, on TCP, close the
    /// connection).
    pub async fn handle_all(&self, ctx: &RequestContext, raw: &[u8]) -> Option<Vec<Vec<u8>>> {
        let tap = if self.dnstap_on.load(std::sync::atomic::Ordering::Relaxed) {
            self.dnstap
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
                .filter(|_| !crate::probes::is_probe_packet(raw))
        } else {
            None
        };
        let query_ns = tap.as_ref().map(|_| crate::dnstap::now_ns());
        // Boxed: the request's future is large, and the scope wraps it once more.
        let out = meta::scope(Box::pin(self.handle_all_inner(ctx, raw))).await;
        if let (Some(t), Some(at)) = (tap, query_ns) {
            t.client(
                ctx,
                raw,
                out.as_ref().and_then(|v| v.first()).map(Vec::as_slice),
                at,
            );
        }
        out
    }

    /// The client networks over the rate limit now, at most `max`.
    pub fn rate_limited(&self, max: usize) -> Vec<String> {
        self.live().rate_limiter.limited(max)
    }

    /// The Prometheus counters.
    pub fn metrics(&self) -> &crate::metrics::Metrics {
        &self.metrics
    }

    /// Device type recognition (`identify.rs`).
    pub fn identifier(&self) -> &Arc<crate::identify::Identifier> {
        &self.identifier
    }

    /// What is learned about clients at run time.
    pub fn clients(&self) -> &Arc<crate::clients::ClientDirectory> {
        &self.clients
    }

    /// The MAC address and runtime name `filtering` needs to identify the client at `ip`.
    pub(crate) fn client_extras(
        &self,
        ip: std::net::IpAddr,
        filtering: &netronym_filter::Filtering,
    ) -> (Option<crate::clients::Mac>, Option<String>) {
        let mac = if filtering.uses_mac() {
            self.clients.mac(ip)
        } else {
            None
        };
        let name = if filtering.uses_host_names() {
            self.clients.host_name(ip, Some(filtering))
        } else {
            None
        };
        (mac, name)
    }

    /// Turns the query log and statistics on.
    pub fn set_stats(&self, stats: Arc<netronym_stats::Stats>) {
        stats.set_live_sink(self.events.querylog_sink());
        let _ = self.stats.set(stats);
    }

    /// The query log and statistics, when on.
    pub fn stats(&self) -> Option<&Arc<netronym_stats::Stats>> {
        self.stats.get()
    }

    /// Lets applied DNS UPDATE messages be recorded in the change history (when `[audit]`
    /// asks for it).
    pub fn set_audit(&self, audit: Arc<crate::audit::AuditLog>) {
        let _ = self.audit.set(audit);
    }

    /// Turns the per-device unusual activity watch on (see `anomalies.rs`).
    pub fn set_anomalies(&self, anomalies: Arc<crate::anomalies::AnomalyService>) {
        let _ = self.anomalies.set(anomalies);
    }

    /// The unusual activity watch, when set up.
    pub fn anomalies(&self) -> Option<&Arc<crate::anomalies::AnomalyService>> {
        self.anomalies.get()
    }

    /// The filtering service, when set up.
    pub fn filter_service(&self) -> Option<&Arc<crate::filterlists::FilterService>> {
        self.filters.get()
    }

    /// Starts, restarts or stops the query log export (including the OTLP logs, see `otlp.rs`);
    /// returns whether the settings changed. `host` names this server in OTLP resources. Needs a
    /// Tokio runtime.
    pub fn set_log_export(
        &self,
        config: &crate::logexport::LogExportConfig,
        otlp: &crate::otlp::OtlpConfig,
        host: &str,
    ) -> bool {
        let mut cur = self.log_export.write().unwrap_or_else(|e| e.into_inner());
        let otlp = crate::otlp::logs_target(otlp);
        let unchanged = match cur.as_ref() {
            Some(e) => e.matches(config, &otlp, host),
            None => config.is_empty() && otlp.is_none(),
        };
        if unchanged {
            return false;
        }
        *cur = (!config.is_empty() || otlp.is_some()).then(|| {
            let mut http = self.recursor.http_settings(1024 * 1024);
            http.timeout = std::time::Duration::from_secs(30);
            Arc::new(crate::logexport::LogExport::start(
                config.clone(),
                otlp,
                host,
                http,
            ))
        });
        true
    }

    /// Starts, restarts or stops the dnstap output; returns whether the settings changed.
    /// `identity` is the default identity (the server's name).
    pub fn set_dnstap(&self, config: &crate::dnstap::DnstapConfig, identity: &str) -> bool {
        let mut cur = self.dnstap.write().unwrap_or_else(|e| e.into_inner());
        let wanted = config.is_enabled();
        match cur.as_ref() {
            Some(t) if wanted && t.matches(config, identity) => return false,
            None if !wanted => return false,
            _ => {}
        }
        // The old tap first: its drop uninstalls the upstream observer and ends its writer
        // (with a STOP), so the new one starts clean.
        drop(cur.take());
        if wanted {
            *cur = crate::dnstap::Dnstap::start(config, identity);
        } else {
            crate::dnstap::deactivate();
        }
        self.dnstap_on
            .store(cur.is_some(), std::sync::atomic::Ordering::Relaxed);
        true
    }

    fn log_export(&self) -> Option<Arc<crate::logexport::LogExport>> {
        self.log_export
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    async fn handle_all_inner(&self, ctx: &RequestContext, raw: &[u8]) -> Option<Vec<Vec<u8>>> {
        let parsed = Message::from_wire_info(raw);
        // Probes are answered here and kept out of the log, statistics, metrics and rate limits.
        if let Ok((m, _)) = &parsed
            && crate::probes::is_probe(m)
        {
            let r = self.error(m, Opcode::QUERY, Rcode::NXDOMAIN, false, None);
            return Some(vec![self.encode(m.edns.as_ref(), &r, ctx.protocol, 0)?]);
        }
        let ctx = &match &parsed {
            Ok((m, _)) => self.client_context(ctx, m),
            Err(_) => *ctx,
        };
        if self.access_drops(ctx, parsed.as_ref().ok().map(|(m, _)| m)) {
            if let Ok((m, _)) = &parsed {
                self.record_query(ctx, m, None);
            }
            return None;
        }
        // DoH checks the rate itself, to answer 429.
        let decision = match ctx.protocol {
            Protocol::Https => crate::ratelimit::RateDecision::Allow,
            p => self
                .rate_limiter()
                .check(ctx.remote.ip(), p == Protocol::Udp),
        };
        match decision {
            crate::ratelimit::RateDecision::Allow => {}
            crate::ratelimit::RateDecision::Drop => return None,
            crate::ratelimit::RateDecision::Truncate => {
                let (m, _) = parsed.ok()?;
                let mut r = self.error(&m, m.header.opcode, Rcode::NOERROR, false, None);
                r.header.tc = true;
                return Some(vec![self.encode(m.edns.as_ref(), &r, ctx.protocol, 0)?]);
            }
        }
        let ra = self.recursion_allowed(ctx);
        if let Ok((m, _)) = &parsed {
            match self.app_request_action(ctx, m).await {
                recordtypes::ControllerAction::Allow => {}
                recordtypes::ControllerAction::Drop => {
                    self.record_query(ctx, m, None);
                    return None;
                }
                recordtypes::ControllerAction::Refuse => {
                    let mut r = self.error(m, m.header.opcode, Rcode::REFUSED, ra, None);
                    r.header.cd = m.header.cd;
                    self.log_query(ctx, m, &r);
                    return Some(vec![self.encode(m.edns.as_ref(), &r, ctx.protocol, 0)?]);
                }
            }
        }
        match parsed {
            Ok((_, info)) if info.tsig_offset.is_some() => self.handle_signed(ctx, raw, ra).await,
            Ok((m, _)) => {
                let r = self.process_request(ctx, &m, ra, None).await?;
                if let Some(first) = r.first() {
                    self.log_query(ctx, &m, first);
                }
                self.encode_all(&m, r, ctx.protocol, None)
            }
            Err(_) => Some(vec![self.encode(
                None,
                &formerr_from_raw(raw, ra)?,
                ctx.protocol,
                0,
            )?]),
        }
    }

    /// The settings a reload can change.
    pub fn live(&self) -> Arc<LiveSettings> {
        self.live.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The rate limiter (DoH checks it before decoding a request).
    pub fn rate_limiter(&self) -> Arc<crate::ratelimit::RateLimiter> {
        self.live().rate_limiter.clone()
    }

    /// Applies reloaded settings; returns what changed. The rate limiter keeps its counts unless
    /// its configuration changed.
    pub fn apply_live(&self, settings: &PipelineSettings) -> Result<Vec<&'static str>, String> {
        let old = self.live();
        let mut changed = Vec::new();
        let rate_limiter = if settings.rate_limit == old.rate_limit {
            old.rate_limiter.clone()
        } else {
            changed.push("rate_limit");
            Arc::new(crate::ratelimit::RateLimiter::new(&settings.rate_limit)?)
        };
        if settings.locally_served_zones != old.locally_served_zones {
            changed.push("locally_served_zones");
        }
        if settings.trusted_proxies != old.trusted_proxies {
            changed.push("trusted_proxies");
        }
        if settings.access != *old.access {
            changed.push("access");
        }
        if settings.default_records != *old.default_records {
            changed.push("default_records");
        }
        if self.keyring.set(settings.tsig_keys.clone()) {
            changed.push("tsig_keys");
        }
        // Nothing below can fail (a bad signatures file is logged and the previous one kept),
        // so a reload never stops with the settings half applied.
        let clients_changed = self.clients.reconfigure(&settings.runtime_clients);
        let identify_changed = self.identifier.reconfigure(&settings.runtime_clients);
        if clients_changed || identify_changed {
            changed.push("runtime_clients");
        }
        *self.live.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(LiveSettings {
            locally_served_zones: settings.locally_served_zones,
            trusted_proxies: settings.trusted_proxies.clone(),
            rate_limit: settings.rate_limit.clone(),
            rate_limiter,
            access: Arc::new(settings.access.clone()),
            default_records: Arc::new(settings.default_records.clone()),
        });
        Ok(changed)
    }

    /// The request's client: a trusted proxy may name it in
    /// an EDNS Client Subnet option with a full-length prefix.
    fn client_context(&self, ctx: &RequestContext, request: &Message) -> RequestContext {
        let live = self.live();
        if live.trusted_proxies.is_empty()
            || !netronym_proto::net::is_address_allowed(
                ctx.remote.ip(),
                &live.trusted_proxies,
                false,
            )
        {
            return *ctx;
        }
        let ecs = request.edns.as_ref().and_then(|e| {
            e.options.iter().find_map(|o| match o {
                EdnsOption::ClientSubnet(c) => Some(c),
                _ => None,
            })
        });
        match ecs {
            Some(c) if c.source_prefix == if c.address.is_ipv4() { 32 } else { 128 } => {
                RequestContext {
                    remote: SocketAddr::new(c.address, 0),
                    ..*ctx
                }
            }
            _ => *ctx,
        }
    }

    /// The signed request path: verify, answer the unsigned request, sign the response.
    async fn handle_signed(
        &self,
        ctx: &RequestContext,
        raw: &[u8],
        ra: bool,
    ) -> Option<Vec<Vec<u8>>> {
        let signed = match SignedMessage::parse(raw) {
            Ok(Some(s)) => s,
            // A TSIG record without TSIG RDATA.
            _ => {
                return Some(vec![self.encode(
                    None,
                    &formerr_from_raw(raw, ra)?,
                    ctx.protocol,
                    0,
                )?]);
            }
        };
        let request = &signed.message;
        if request
            .questions
            .iter()
            .any(|q| !q.name.is_valid_domain_name())
        {
            let mut r = self.error(request, request.header.opcode, Rcode::FORMERR, ra, None);
            r.header.id = u16::from_be_bytes([raw[0], raw[1]]);
            return Some(vec![self.encode(
                request.edns.as_ref(),
                &r,
                ctx.protocol,
                0,
            )?]);
        }
        let now = netronym_zone::record::now_secs();
        let verified = match verify_request(raw, &signed, &self.keyring.get(), now) {
            Ok(v) => v,
            Err((failure, response)) => {
                tracing::info!(
                    remote = %ctx.remote,
                    key = %signed.key_name,
                    "TSIG verification failed: {:?}",
                    failure
                );
                return Some(vec![response]);
            }
        };
        let responses = self
            .process_request(ctx, request, ra, Some(&verified.key.name))
            .await?;
        if let Some(first) = responses.first() {
            self.log_query(ctx, request, first);
        }
        self.encode_all(request, responses, ctx.protocol, Some(&verified))
    }

    /// Encodes the response messages, signing them when the request was signed. Over UDP only
    /// one message is sent: an IXFR answer that does not fit becomes the single current SOA
    /// (RFC 1995 section 2).
    fn encode_all(
        &self,
        request: &Message,
        mut responses: Vec<Message>,
        protocol: Protocol,
        signer: Option<&VerifiedRequest>,
    ) -> Option<Vec<Vec<u8>>> {
        let reserve = signer.map_or(0, |v| netronym_proto::tsig::record_len(&v.key, 0));
        let now = netronym_zone::record::now_secs();
        let mut wires = Vec::with_capacity(responses.len());
        if protocol == Protocol::Udp {
            let ixfr = request.question().is_some_and(|q| q.qtype == Rtype::IXFR);
            let max = Message::effective_udp_payload_size(
                request.edns.as_ref(),
                self.settings.udp_payload_size,
            )
            .saturating_sub(reserve);
            let mut first = responses.swap_remove(0);
            if ixfr
                && !first.answers.is_empty()
                && !(responses.is_empty() && first.to_wire().is_ok_and(|w| w.len() <= max))
            {
                first.answers.truncate(1);
                first.authority.clear();
                first.additional.clear();
            }
            wires.push(self.encode(request.edns.as_ref(), &first, protocol, reserve)?);
        } else {
            for r in &responses {
                wires.push(self.encode(request.edns.as_ref(), r, protocol, reserve)?);
            }
        }
        let Some(v) = signer else {
            return Some(wires);
        };
        let mut chain = v.stream_signer();
        let mut out = Vec::with_capacity(wires.len());
        for w in wires {
            match chain.sign(&w, now) {
                Ok(s) => out.push(s),
                Err(e) => {
                    tracing::warn!("signing response failed: {e}");
                    return None;
                }
            }
        }
        Some(out)
    }

    /// Encodes a response for the transport: UDP responses are fitted to the client's payload size
    /// with the UDP truncation rules; TCP responses must fit in 65535 octets. `reserve` octets
    /// are left free for a TSIG record.
    pub fn encode(
        &self,
        request_edns: Option<&Edns>,
        response: &Message,
        protocol: Protocol,
        reserve: usize,
    ) -> Option<Vec<u8>> {
        match protocol {
            Protocol::Udp => {
                let max = Message::effective_udp_payload_size(
                    request_edns,
                    self.settings.udp_payload_size,
                );
                response.encode_for_udp(max.saturating_sub(reserve)).ok()
            }
            _ => response.to_wire_max(65_535 - reserve).ok(),
        }
    }

    /// Processes an unsigned request (or a verified one with its TSIG
    /// record removed; `tsig_key` names the key that signed it).
    pub async fn process_request(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
        tsig_key: Option<&Name>,
    ) -> Option<Vec<Message>> {
        if request
            .questions
            .iter()
            .any(|q| !q.name.is_valid_domain_name())
        {
            return Some(vec![self.error(
                request,
                request.header.opcode,
                Rcode::FORMERR,
                ra,
                None,
            )]);
        }
        if let Some(edns) = &request.edns
            && edns.version != 0
        {
            let mut resp = self.error(request, request.header.opcode, Rcode::BADVERS, ra, None);
            resp.edns = Some(self.response_edns(request, Vec::new()));
            return Some(vec![resp]);
        }
        use crate::cookies::CookieVerdict;
        let verdict = self.settings.cookies.verdict(
            request,
            netronym_proto::net::canonical_ip(ctx.remote.ip()),
            ctx.protocol == Protocol::Udp,
        );
        match &verdict {
            CookieVerdict::BadCookie(cookie) => {
                let mut resp =
                    self.error(request, request.header.opcode, Rcode::BADCOOKIE, ra, None);
                resp.edns = Some(self.response_edns(request, vec![cookie.clone()]));
                return Some(vec![resp]);
            }
            CookieVerdict::Truncate => {
                let mut resp = self.error(request, request.header.opcode, Rcode::NOERROR, ra, None);
                resp.header.tc = true;
                resp.edns = Some(self.response_edns(request, Vec::new()));
                return Some(vec![resp]);
            }
            _ => {}
        }
        let mut responses = self
            .process_request_inner(ctx, request, ra, tsig_key)
            .await?;
        if let CookieVerdict::Answer(cookie) = &verdict {
            for r in &mut responses {
                crate::cookies::add_to(r, cookie);
            }
        }
        Some(responses)
    }

    async fn process_request_inner(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
        tsig_key: Option<&Name>,
    ) -> Option<Vec<Message>> {
        let is_xfr = match (request.questions.as_slice(), request.header.opcode) {
            ([q], Opcode::QUERY) if !request.header.qr && q.qclass == Rclass::IN => {
                q.qtype == Rtype::IXFR || (q.qtype == Rtype::AXFR && ctx.protocol.is_stream())
            }
            _ => false,
        };
        if is_xfr {
            let messages = self.zone_transfer(ctx, request, tsig_key).await;
            return Some(
                messages
                    .into_iter()
                    .map(|m| self.post_process(request, m))
                    .collect(),
            );
        }
        let response = self.process_query(ctx, request, ra, tsig_key).await?;
        let response = if request.header.opcode == Opcode::QUERY {
            let response = self.builtin_post(ctx, request, response).await;
            self.post_process_hooks(ctx, request, response).await?
        } else {
            response
        };
        Some(vec![self.post_process(request, response)])
    }

    async fn zone_transfer(
        &self,
        ctx: &RequestContext,
        request: &Message,
        tsig_key: Option<&Name>,
    ) -> Vec<Message> {
        let refused = |rcode: Rcode| {
            let mut r = self.error(request, Opcode::QUERY, rcode, false, None);
            r.header.cd = false;
            r.edns = None;
            vec![r]
        };
        let Some(q) = request.question().cloned() else {
            return refused(Rcode::FORMERR);
        };
        let zone = q.name.clone();
        let peers = self.cluster.get();
        let snapshot = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .apex(&zone)
                .filter(|a| a.is_active() && AuthZones::is_transferable(a.kind))
                .map(|a| {
                    (
                        peers.allows_transfer(&zones, &zone, ctx.remote.ip(), tsig_key),
                        a.kind,
                        zones
                            .effective_options(&zone)
                            .unwrap_or_else(|| a.options.clone()),
                        zones.zone_name_servers(&zone, true),
                        a.soa_data().map_or(0, |s| s.expire),
                    )
                })
        };
        let Some((cluster_secondary, kind, options, secondaries, expire)) = snapshot else {
            return refused(Rcode::REFUSED);
        };
        let remote = ctx.remote.ip();
        if cluster_secondary {
            tracing::debug!(%zone, remote = %ctx.remote, "zone transfer to a cluster secondary");
        } else if let Err(why) = transfer_allowed(
            &options,
            &secondaries,
            &self.ns,
            remote,
            tsig_key,
            &self.settings.zone_transfer_allowed_networks,
        )
        .await
        {
            let reason = match why {
                TransferDenied::Address => "address not allowed",
                TransferDenied::Tsig => "TSIG key required",
            };
            tracing::info!(%zone, remote = %ctx.remote, "zone transfer refused: {reason}");
            return refused(Rcode::REFUSED);
        }
        tracing::info!(%zone, remote = %ctx.remote, qtype = %q.qtype, "zone transfer");
        let records = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            if q.qtype == Rtype::IXFR {
                match request.authority.as_slice() {
                    [soa] if soa.rtype == Rtype::SOA => {
                        zones.incremental_transfer_records(&zone, soa)
                    }
                    _ => return refused(Rcode::FORMERR),
                }
            } else {
                zones.zone_transfer_records(&zone)
            }
        };
        let Some(records) = records else {
            return refused(Rcode::REFUSED);
        };
        let edns = request.edns.as_ref().map(|e| {
            // RFC 7314: answer an empty EXPIRE option with the zone's expire time.
            let asks_expire = e
                .options
                .iter()
                .any(|o| matches!(o, EdnsOption::Expire(None)));
            let options = if asks_expire
                && matches!(
                    kind,
                    netronym_zone::options::ZoneKind::Primary
                        | netronym_zone::options::ZoneKind::Forwarder
                ) {
                vec![EdnsOption::Expire(Some(expire))]
            } else {
                Vec::new()
            };
            self.response_edns(request, options)
        });
        let template = Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode: Opcode::QUERY,
                aa: true,
                rd: request.header.rd,
                ..Header::default()
            },
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            edns,
            ..Message::default()
        };
        let messages = split_transfer(&template, records);
        if matches!(
            options.notify,
            netronym_zone::options::NotifyMode::ZoneNameServers
                | netronym_zone::options::NotifyMode::BothZoneAndSpecifiedNameServers
        ) {
            let host = self.ns.is_name_server(&secondaries, remote).await;
            self.notifier.transferred(&zone, host.as_ref(), remote);
        } else {
            self.notifier.transferred(&zone, None, remote);
        }
        messages
    }

    /// A NOTIFY from a secondary zone's primary (or an
    /// allowed network) schedules a refresh unless the announced serial is not newer.
    async fn process_notify(&self, ctx: &RequestContext, request: &Message) -> Message {
        let reply = |rcode: Rcode| {
            let mut r = self.error(request, Opcode::NOTIFY, rcode, false, None);
            r.header.cd = false;
            r.edns = None;
            r
        };
        let Some(q) = request.question() else {
            return reply(Rcode::FORMERR);
        };
        let zone = q.name.clone();
        let snapshot = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .apex(&zone)
                .filter(|a| {
                    !a.data.disabled()
                        && matches!(
                            a.kind,
                            netronym_zone::options::ZoneKind::Secondary
                                | netronym_zone::options::ZoneKind::SecondaryForwarder
                                | netronym_zone::options::ZoneKind::SecondaryCatalog
                        )
                })
                .map(|a| {
                    (
                        zones
                            .effective_options(a.name())
                            .unwrap_or_else(|| a.options.clone()),
                        a.soa().cloned(),
                        a.soa_data().map(|s| s.serial),
                    )
                })
        };
        let Some((options, soa, local_serial)) = snapshot else {
            return reply(Rcode::REFUSED);
        };
        let remote = netronym_proto::net::canonical_ip(ctx.remote.ip());
        let allowed = self
            .settings
            .notify_allowed_networks
            .iter()
            .any(|n| n.contains(remote))
            || self.is_primary(&zone, &options, soa.as_ref(), remote).await;
        if !allowed {
            tracing::info!(%zone, remote = %ctx.remote, "NOTIFY refused: not from a primary");
            return reply(Rcode::REFUSED);
        }
        tracing::info!(%zone, remote = %ctx.remote, "NOTIFY received");
        // RFC 1996 section 3.11: a NOTIFY is a hint to check the SOA, not its answer. An
        // announced serial no newer than ours is logged, and the SOA query still runs: a
        // primary can announce a stale SOA, and
        // trusting it would leave the change waiting for the next SOA refresh.
        if let (Some(Rdata::Soa(announced)), Some(local)) =
            (request.answers.first().map(|r| &r.rdata), local_serial)
            && netronym_proto::serial::Serial(announced.serial)
                .partial_cmp(&netronym_proto::serial::Serial(local))
                != Some(std::cmp::Ordering::Greater)
        {
            tracing::debug!(%zone, announced = announced.serial, local, "NOTIFY announces no newer serial; checking the SOA anyway");
        }
        self.refresher.trigger(&zone);
        reply(Rcode::NOERROR)
    }

    /// True when `remote` is one of the zone's primary name servers.
    async fn is_primary(
        &self,
        zone: &Name,
        options: &netronym_zone::options::ZoneOptions,
        soa: Option<&ResourceRecord>,
        remote: std::net::IpAddr,
    ) -> bool {
        if !options.primary_name_servers.is_empty() {
            for p in &options.primary_name_servers {
                let Ok(addr) = netronym_client::NameServerAddress::parse(p) else {
                    continue;
                };
                match addr.ip_endpoint() {
                    Some(ep) if ep.ip() == remote => return true,
                    Some(_) => {}
                    None => {
                        let Ok(host) = Name::from_api_str(addr.host().trim_end_matches('.')) else {
                            continue;
                        };
                        if self.ns.lookup(&host).await.contains(&remote) {
                            return true;
                        }
                    }
                }
            }
            return false;
        }
        let Some(Rdata::Soa(s)) = soa.map(|r| &r.rdata) else {
            return false;
        };
        let servers = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .zone_name_servers(zone, false);
        let primary: Vec<_> = servers.into_iter().filter(|n| n.host == s.mname).collect();
        if self.ns.is_name_server(&primary, remote).await.is_some() {
            return true;
        }
        self.ns.lookup(&s.mname).await.contains(&remote)
    }

    /// Primary zones apply the update (RFC 2136), secondary
    /// zones forward it to their primary.
    async fn process_update(
        &self,
        ctx: &RequestContext,
        request: &Message,
        tsig_key: Option<&Name>,
    ) -> Message {
        let reply = |rcode: Rcode| {
            let mut r = self.error(request, Opcode::UPDATE, rcode, false, None);
            r.header.cd = false;
            r.edns = None;
            r
        };
        let q = match request.questions.as_slice() {
            [q] if q.qtype == Rtype::SOA => q,
            _ => return reply(Rcode::FORMERR),
        };
        if q.qclass != Rclass::IN {
            return reply(Rcode::NOTAUTH);
        }
        let found = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .find_apex_zone(&q.name)
                .filter(|a| !a.data.disabled())
                .map(|a| {
                    (
                        a.name().clone(),
                        a.kind,
                        a.options.clone(),
                        zones.zone_name_servers(a.name(), true),
                    )
                })
        };
        let Some((zone, kind, options, secondaries)) = found else {
            return reply(Rcode::NOTAUTH);
        };
        tracing::info!(%zone, remote = %ctx.remote, "zone UPDATE received");
        use netronym_zone::options::ZoneKind;
        match kind {
            ZoneKind::Primary | ZoneKind::Forwarder => {
                let prerequisites = {
                    let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                    zones.check_update_prerequisites(&zone, &request.answers)
                };
                if let Err(rcode) = prerequisites {
                    return reply(rcode);
                }
                if !self
                    .update_permitted(ctx, &zone, &options, &secondaries, tsig_key, request)
                    .await
                {
                    return reply(Rcode::REFUSED);
                }
                let comment = format!(
                    "Via Dynamic Updates (RFC 2136){} from '{}'",
                    tsig_key.map_or(String::new(), |k| format!(" using key '{k}'")),
                    ctx.remote
                );
                let audit = self.audit.get().filter(|a| a.dns_updates());
                let (result, captured) = {
                    let mut zones = self.zones.write().unwrap_or_else(|e| e.into_inner());
                    if audit.is_some() {
                        zones.begin_capture();
                    }
                    // Checked again under the write lock: the update applies to the zone its
                    // prerequisites were checked against.
                    let result = zones
                        .check_update_prerequisites(&zone, &request.answers)
                        .and_then(|()| zones.prescan_update(&zone, &request.authority))
                        .map(|()| {
                            zones.apply_update(
                                &zone,
                                &request.authority,
                                &request.additional,
                                &comment,
                            )
                        });
                    (result, zones.take_capture())
                };
                match result {
                    Err(rcode) => reply(rcode),
                    Ok(Err(e)) => {
                        tracing::warn!(%zone, remote = %ctx.remote, "zone UPDATE failed: {e}");
                        reply(Rcode::SERVFAIL)
                    }
                    Ok(Ok(changed)) => {
                        if changed {
                            self.notifier.trigger(&zone);
                            self.refresher.zone_changed(&zone);
                            if let Some(audit) = audit {
                                record_update(audit, ctx, tsig_key, &zone, captured);
                            }
                        }
                        tracing::info!(%zone, remote = %ctx.remote, changed, "zone UPDATE applied");
                        reply(Rcode::NOERROR)
                    }
                }
            }
            ZoneKind::Secondary | ZoneKind::SecondaryForwarder => {
                if !self
                    .update_permitted(ctx, &zone, &options, &secondaries, tsig_key, request)
                    .await
                {
                    return reply(Rcode::REFUSED);
                }
                let key = match tsig_key {
                    Some(name) => match self.keyring.get().get(name) {
                        Some(k) => Some(k.clone()),
                        None => {
                            tracing::warn!(%zone, key = %name, "TSIG key for forwarding the UPDATE is not configured");
                            return reply(Rcode::SERVFAIL);
                        }
                    },
                    None => None,
                };
                let over_tcp = ctx.protocol.is_stream();
                match self
                    .refresher
                    .forward_update(&zone, request, over_tcp, key.as_ref())
                    .await
                {
                    Ok(response) => {
                        tracing::info!(%zone, remote = %ctx.remote, rcode = %response.rcode, "zone UPDATE forwarded to the primary");
                        response
                    }
                    Err(e) => {
                        tracing::warn!(%zone, remote = %ctx.remote, "forwarding zone UPDATE failed: {e}");
                        reply(Rcode::SERVFAIL)
                    }
                }
            }
            _ => reply(Rcode::NOTAUTH),
        }
    }

    /// The zone's update access, then its security policies.
    async fn update_permitted(
        &self,
        ctx: &RequestContext,
        zone: &Name,
        options: &netronym_zone::options::ZoneOptions,
        secondaries: &[netronym_zone::auth::ZoneNameServer],
        tsig_key: Option<&Name>,
        request: &Message,
    ) -> bool {
        if !update_allowed(options, secondaries, &self.ns, ctx.remote.ip()).await {
            tracing::info!(%zone, remote = %ctx.remote, "zone UPDATE refused: address not allowed");
            return false;
        }
        match update_policy_allows(&options.update_policies, tsig_key, &request.authority) {
            Ok(()) => true,
            Err(PolicyDenied::Tsig) => {
                tracing::info!(%zone, remote = %ctx.remote, "zone UPDATE refused: TSIG key required by the security policy");
                false
            }
            Err(PolicyDenied::Record(name, rtype)) => {
                tracing::info!(%zone, remote = %ctx.remote, %name, %rtype, "zone UPDATE refused by the security policy");
                false
            }
        }
    }

    /// An authoritative query with a client address: refuses clients the zone's query
    /// access does not allow.
    async fn authoritative_query_checked(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
    ) -> Option<Message> {
        let checks = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            let qname = &request.question()?.name;
            let apex = zones.find_apex_zone(qname).filter(|a| a.is_active())?;
            if zones.effective_query_access(apex) == netronym_zone::options::QueryAccess::Allow {
                drop(zones);
                return self.authoritative_query(request, ra);
            }
            let options = zones
                .effective_options(apex.name())
                .unwrap_or_else(|| apex.options.clone());
            let servers = if options.query_access == netronym_zone::options::QueryAccess::Allow {
                Vec::new()
            } else {
                zones.zone_name_servers(apex.name(), false)
            };
            (options, servers)
        };
        if !query_allowed(&checks.0, &checks.1, &self.ns, ctx.remote.ip()).await {
            let mut r = self.error(request, Opcode::QUERY, Rcode::REFUSED, ra, None);
            r.header.cd = false;
            r.edns = None;
            return Some(r);
        }
        self.authoritative_query(request, ra)
    }

    /// Post-processing of a response (without post-processor apps).
    fn post_process(&self, request: &Message, mut response: Message) -> Message {
        if request.edns.is_none() {
            response.edns = None;
            return response;
        }
        if response.edns.is_some() {
            return response;
        }
        let options = request
            .edns
            .as_ref()
            .and_then(|e| {
                e.options.iter().find_map(|o| match o {
                    EdnsOption::ClientSubnet(ecs) => Some(EdnsOption::ClientSubnet(
                        netronym_proto::ClientSubnet::new(ecs.address, ecs.source_prefix, 0),
                    )),
                    _ => None,
                })
            })
            .into_iter()
            .collect();
        response.edns = Some(self.response_edns(request, options));
        response
    }

    fn response_edns(&self, request: &Message, options: Vec<EdnsOption>) -> Edns {
        Edns {
            udp_payload_size: self.settings.udp_payload_size,
            dnssec_ok: self.settings.dnssec_validation && request.dnssec_ok(),
            options,
            ..Edns::default()
        }
    }

    /// The common error response: echoes ID, opcode, RD, CD and the question, and
    /// carries EDNS only when the request did.
    fn error(
        &self,
        request: &Message,
        opcode: Opcode,
        rcode: Rcode,
        ra: bool,
        ede: Option<u16>,
    ) -> Message {
        let edns = request.edns.as_ref().map(|_| {
            let options = ede
                .map(|info_code| EdnsOption::ExtendedError {
                    info_code,
                    extra_text: String::new(),
                })
                .into_iter()
                .collect();
            self.response_edns(request, options)
        });
        Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode,
                rd: request.header.rd,
                ra,
                cd: request.header.cd,
                ..Header::default()
            },
            rcode,
            questions: request.questions.clone(),
            edns,
            ..Message::default()
        }
    }

    async fn process_query(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
        tsig_key: Option<&Name>,
    ) -> Option<Message> {
        if request.header.qr {
            return None;
        }
        match request.header.opcode {
            Opcode::QUERY => {}
            // Boxed: their state is large and would otherwise be part of every query's.
            Opcode::NOTIFY => return Some(Box::pin(self.process_notify(ctx, request)).await),
            Opcode::UPDATE => {
                return Some(Box::pin(self.process_update(ctx, request, tsig_key)).await);
            }
            op => return Some(self.error(request, op, Rcode::NOTIMP, ra, None)),
        }
        let [question] = request.questions.as_slice() else {
            return Some(self.error(request, Opcode::QUERY, Rcode::FORMERR, ra, None));
        };
        if question.qclass != Rclass::IN {
            return Some(self.error(request, Opcode::QUERY, Rcode::REFUSED, ra, None));
        }
        match question.qtype {
            Rtype::AXFR if ctx.protocol == Protocol::Udp => {
                return Some(self.error(request, Opcode::QUERY, Rcode::FORMERR, false, None));
            }
            Rtype::AXFR | Rtype::IXFR => {
                // Zone transfers are handled in `process_request`; this is not reached.
                let mut r = self.error(request, Opcode::QUERY, Rcode::REFUSED, false, None);
                r.header.cd = false;
                return Some(r);
            }
            Rtype::RRSIG | Rtype::FWD | Rtype::APP | Rtype::CHILD_NS | Rtype::PARENT_NS => {
                return Some(self.error(
                    request,
                    Opcode::QUERY,
                    Rcode::REFUSED,
                    ra,
                    Some(EDE_NOT_SUPPORTED),
                ));
            }
            Rtype::OPT | Rtype::TSIG | Rtype::NXNAME => {
                return Some(self.error(
                    request,
                    Opcode::QUERY,
                    Rcode::FORMERR,
                    ra,
                    Some(EDE_INVALID_QUERY_TYPE),
                ));
            }
            _ => {}
        }
        // Special-use zones are answered on the recursive path (after the filter's rewrites),
        // unless a zone hosted here (other than the root) holds the name.
        let special_first = request.header.rd
            && ra
            && self.live().locally_served_zones
            && self.special.covers(&question.name)
            && {
                let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
                zones
                    .find_apex_zone(&question.name)
                    .is_none_or(|a| a.name().is_root() || !a.is_active())
            };
        if let Some(r) = self.dns64_ptr(ctx, request, ra).await {
            return Some(r);
        }
        // Apps may answer for special-use zones before the built-in answers.
        if special_first && let Some(r) = self.app_authoritative(ctx, request, ra).await {
            return Some(r);
        }
        if !special_first && let Some(response) = self.process_authoritative(ctx, request, ra).await
        {
            if question.qtype == Rtype::ANY && ctx.protocol == Protocol::Udp {
                // Force TCP for ANY.
                let mut r = self.error(request, Opcode::QUERY, response.rcode, ra, None);
                r.header.aa = true;
                r.header.tc = true;
                return Some(r);
            }
            return Some(response);
        }
        if !request.header.rd || !ra {
            return Some(self.error(request, Opcode::QUERY, Rcode::REFUSED, ra, None));
        }
        if question.qtype == Rtype::ANY && ctx.protocol == Protocol::Udp {
            // Force TCP for ANY.
            let mut r = self.error(request, Opcode::QUERY, Rcode::NOERROR, ra, None);
            r.header.tc = true;
            return Some(r);
        }
        self.process_recursive_query(ctx, request, Route::Default)
            .await
    }

    /// An authoritative query, for the hosted zones alone (special zones and
    /// apps are handled by the callers).
    fn authoritative_query(&self, request: &Message, ra: bool) -> Option<Message> {
        let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
        zones.query(request, ra)
    }

    async fn process_authoritative(
        &self,
        ctx: &RequestContext,
        request: &Message,
        ra: bool,
    ) -> Option<Message> {
        let mut response = self.authoritative_with_features(ctx, request, ra).await?;
        let qtype = request.question()?.qtype;
        // An app's answer is processed again, so a CNAME or ANAME
        // it returns is resolved; bounded in case apps keep answering with APP records.
        for _ in 0..8 {
            if response.rcode != Rcode::NOERROR {
                return Some(response);
            }
            if let Some(last) = response.last_answer() {
                if last.rtype != qtype && qtype != Rtype::ANY {
                    let context = Arc::new(ResolverContext::default());
                    match last.rtype {
                        Rtype::CNAME => {
                            return self
                                .process_cname(ctx, request, response, ra, context)
                                .await;
                        }
                        Rtype::ANAME | Rtype::ALIAS => {
                            return self
                                .process_aname(ctx, request, response, ra, context)
                                .await;
                        }
                        _ => {}
                    }
                }
                return Some(response);
            }
            let first = netronym_resolver::cache::first_authority(&response).cloned();
            match first.as_ref().map(|r| r.rtype) {
                Some(Rtype::NS) if request.header.rd && ra => {
                    // A hosted zone delegates the name: resolve it from the delegation, bypassing
                    // forwarders (the name servers come from the hosted zone via the resolver
                    // cache).
                    return self
                        .process_recursive_query(ctx, request, Route::Forced)
                        .await;
                }
                Some(Rtype::FWD) => {
                    let fwds = Route::Conditional(Arc::new(response.authority.clone()));
                    let mut response = self.process_recursive_query(ctx, request, fwds).await?;
                    if let Some(first) = &first {
                        self.add_nta_disclosure(&mut response, first);
                    }
                    return Some(response);
                }
                Some(Rtype::APP) => {
                    response = self.process_app(ctx, request, &response, ra).await?;
                }
                _ => return Some(response),
            }
        }
        Some(response)
    }

    /// The EDE for a FWD record that turns DNSSEC validation off (a negative trust
    /// anchor), with the record's comments as the text.
    fn add_nta_disclosure(&self, response: &mut Message, fwd: &ResourceRecord) {
        let Rdata::Fwd(f) = &fwd.rdata else { return };
        if !self.settings.dnssec_validation || f.dnssec_validation {
            return;
        }
        let Some(edns) = response.edns.as_mut() else {
            return;
        };
        let comments = {
            let zones = self.zones.read().unwrap_or_else(|e| e.into_inner());
            zones
                .find_apex_zone(&fwd.name)
                .and_then(|a| zones.get_rrset(a.name(), &fwd.name, Rtype::FWD))
                .and_then(|set| set.info_for(&fwd.rdata).map(|i| i.comments.clone()))
                .unwrap_or_default()
        };
        edns.options.push(EdnsOption::ExtendedError {
            info_code: EDE_NEGATIVE_TRUST_ANCHOR,
            extra_text: comments,
        });
    }

    /// Replaces ANAME/ALIAS answers with the target's records of
    /// the question type, renamed to the owner and capped at its TTL. Targets are looked up in
    /// hosted zones first, then resolved.
    async fn process_aname(
        &self,
        ctx: &RequestContext,
        request: &Message,
        response: Message,
        ra: bool,
        context: Arc<ResolverContext>,
    ) -> Option<Message> {
        let question = request.question()?.clone();
        let mut answers = Vec::new();
        let mut errors = false;
        let mut pending = false;
        for rr in &response.answers {
            if matches!(rr.rtype, Rtype::ANAME | Rtype::ALIAS) {
                pending = true;
                match self
                    .resolve_aname(ctx, request, &question, rr, 0, ra, &context)
                    .await?
                {
                    Some(records) => answers.extend(records),
                    None => errors = true,
                }
            } else if !pending {
                answers.push(rr.clone());
            }
        }
        let (rcode, authority) = match (answers.is_empty(), errors) {
            (true, true) => (Rcode::SERVFAIL, Vec::new()),
            (true, false) => (Rcode::NOERROR, response.authority.clone()),
            _ => (Rcode::NOERROR, Vec::new()),
        };
        Some(Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode: Opcode::QUERY,
                aa: true,
                rd: request.header.rd,
                ra,
                cd: request.header.cd,
                ..Header::default()
            },
            rcode,
            questions: request.questions.clone(),
            answers,
            authority,
            ..Message::default()
        })
    }

    /// Resolves an ANAME. `Ok(None)` drops the request; `Some(None)` is a failure.
    #[allow(clippy::too_many_arguments)]
    fn resolve_aname<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        question: &'a Question,
        aname: &'a ResourceRecord,
        mut query_count: usize,
        ra: bool,
        context: &'a Arc<ResolverContext>,
    ) -> AnameFuture<'a> {
        Box::pin(async move {
            let (Rdata::Aname(target) | Rdata::Alias(netronym_proto::rdata::Alias { target, .. })) =
                &aname.rdata
            else {
                return Some(None);
            };
            if aname.name == *target {
                return Some(None);
            }
            let mut last_domain = target.clone();
            let ecs: Vec<EdnsOption> = if self.settings.recursion.ecs.enabled {
                request
                    .edns
                    .iter()
                    .flat_map(|e| e.options.iter())
                    .filter(|o| matches!(o, EdnsOption::ClientSubnet(_)))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            loop {
                let new_request = Message {
                    header: Header {
                        rd: request.header.rd,
                        cd: request.header.cd,
                        ..Header::default()
                    },
                    questions: vec![Question::new(last_domain.clone(), question.qtype)],
                    edns: Some(Edns {
                        udp_payload_size: self.settings.udp_payload_size,
                        dnssec_ok: self.settings.dnssec_validation && request.dnssec_ok(),
                        options: ecs.clone(),
                        ..Edns::default()
                    }),
                    ..Message::default()
                };
                let new_response = match self
                    .authoritative_query_checked(ctx, &new_request, ra)
                    .await
                {
                    None => {
                        self.recursor
                            .recursive_resolve(
                                &new_request,
                                ctx.remote.ip(),
                                Route::Default,
                                context.clone(),
                            )
                            .await?
                    }
                    Some(r) if r.answers.is_empty() && !r.authority.is_empty() => {
                        match netronym_resolver::cache::first_authority(&r).map(|f| f.rtype) {
                            Some(Rtype::NS) => {
                                self.recursor
                                    .recursive_resolve(
                                        &new_request,
                                        ctx.remote.ip(),
                                        Route::Forced,
                                        context.clone(),
                                    )
                                    .await?
                            }
                            Some(Rtype::FWD) => {
                                self.recursor
                                    .recursive_resolve(
                                        &new_request,
                                        ctx.remote.ip(),
                                        Route::Conditional(Arc::new(r.authority.clone())),
                                        context.clone(),
                                    )
                                    .await?
                            }
                            Some(Rtype::APP) => self.process_app(ctx, &new_request, &r, ra).await?,
                            _ => r,
                        }
                    }
                    Some(r) => r,
                };
                if new_response.rcode != Rcode::NOERROR {
                    return Some(None);
                }
                let Some(last) = new_response.last_answer() else {
                    return Some(Some(Vec::new()));
                };
                if last.rtype == question.qtype {
                    return Some(Some(
                        new_response
                            .answers
                            .iter()
                            .filter(|a| a.rtype == question.qtype)
                            .map(|a| {
                                let mut r = a.clone();
                                r.name = aname.name.clone();
                                r.ttl = r.ttl.min(aname.ttl);
                                r
                            })
                            .collect(),
                    ));
                }
                match &last.rdata {
                    Rdata::Aname(_) | Rdata::Alias(_) if new_response.answers.len() == 1 => {
                        last_domain = match &last.rdata {
                            Rdata::Aname(t)
                            | Rdata::Alias(netronym_proto::rdata::Alias { target: t, .. }) => {
                                t.clone()
                            }
                            _ => return Some(None),
                        };
                    }
                    Rdata::Aname(_) | Rdata::Alias(_) => {
                        // Several ANAME records: resolve each one.
                        query_count += 1;
                        let mut out = Vec::new();
                        let mut failed = false;
                        for a in &new_response.answers {
                            match self
                                .resolve_aname(ctx, request, question, a, query_count, ra, context)
                                .await?
                            {
                                Some(records) => out.extend(records),
                                None => failed = true,
                            }
                        }
                        return Some(if failed && out.is_empty() {
                            None
                        } else {
                            Some(out)
                        });
                    }
                    Rdata::Cname(t) => last_domain = t.clone(),
                    _ => return Some(Some(Vec::new())),
                }
                query_count += 1;
                if query_count >= MAX_CNAME_HOPS {
                    return Some(None);
                }
            }
        })
    }

    /// Follows the CNAME chain across hosted zones and, when
    /// recursion is allowed and desired, through the resolver. `None` drops the request.
    async fn process_cname(
        &self,
        ctx: &RequestContext,
        request: &Message,
        response: Message,
        ra: bool,
        context: Arc<ResolverContext>,
    ) -> Option<Message> {
        let Some(question) = request.question() else {
            return Some(response);
        };
        let request_ecs: Vec<EdnsOption> = if self.settings.recursion.ecs.enabled {
            request
                .edns
                .as_ref()
                .map(|e| {
                    e.options
                        .iter()
                        .filter(|o| matches!(o, EdnsOption::ClientSubnet(_)))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut new_answer = response.answers.clone();
        // NSEC/NSEC3 (and their RRSIGs) proving a wildcard answer are kept.
        let mut new_authority: Vec<ResourceRecord> = response
            .authority
            .iter()
            .filter(|r| match &r.rdata {
                Rdata::Nsec(_) | Rdata::Nsec3(_) => true,
                Rdata::Rrsig(s) => matches!(s.type_covered, Rtype::NSEC | Rtype::NSEC3),
                _ => false,
            })
            .cloned()
            .collect();
        let mut aa = response.header.aa;
        let mut ad = response.header.ad;
        let mut recursed = false;
        let mut last_rr = response.last_answer().cloned();
        let mut last_response = response;
        let mut new_response: Option<Message> = None;
        let mut loop_domain: Option<Name> = None;
        let mut query_count = 0;

        while let Some(Rdata::Cname(target)) = last_rr.as_ref().map(|r| r.rdata.clone()) {
            if last_rr.as_ref().is_some_and(|r| r.name == target) {
                loop_domain = Some(target);
                break;
            }
            if !target.is_valid_domain_name() {
                new_response = Some(self.error(request, Opcode::QUERY, Rcode::FORMERR, ra, None));
                break;
            }
            let new_request = Message {
                header: Header {
                    rd: request.header.rd,
                    cd: request.header.cd,
                    ..Header::default()
                },
                questions: vec![Question {
                    name: target,
                    qtype: question.qtype,
                    qclass: question.qclass,
                }],
                edns: Some(Edns {
                    udp_payload_size: self.settings.udp_payload_size,
                    dnssec_ok: self.settings.dnssec_validation && request.dnssec_ok(),
                    options: request_ecs.clone(),
                    ..Edns::default()
                }),
                ..Message::default()
            };
            let recursion = new_request.header.rd && ra;
            let r = match self
                .authoritative_query_checked(ctx, &new_request, ra)
                .await
            {
                None if recursion => {
                    recursed = true;
                    aa = false;
                    self.recursor
                        .recursive_resolve(
                            &new_request,
                            ctx.remote.ip(),
                            Route::Default,
                            context.clone(),
                        )
                        .await?
                }
                None => {
                    new_response = None;
                    break;
                }
                Some(r)
                    if r.answers
                        .last()
                        .is_some_and(|l| matches!(l.rtype, Rtype::ANAME | Rtype::ALIAS)) =>
                {
                    // The original request is passed here.
                    self.process_aname(ctx, request, r, ra, context.clone())
                        .await?
                }
                Some(r) if r.answers.is_empty() && !r.authority.is_empty() => {
                    match netronym_resolver::cache::first_authority(&r).map(|f| f.rtype) {
                        Some(Rtype::NS) if recursion => {
                            recursed = true;
                            aa = false;
                            self.recursor
                                .recursive_resolve(
                                    &new_request,
                                    ctx.remote.ip(),
                                    Route::Forced,
                                    context.clone(),
                                )
                                .await?
                        }
                        Some(Rtype::FWD) => {
                            recursed = true;
                            aa = false;
                            self.recursor
                                .recursive_resolve(
                                    &new_request,
                                    ctx.remote.ip(),
                                    Route::Conditional(Arc::new(r.authority.clone())),
                                    context.clone(),
                                )
                                .await?
                        }
                        Some(Rtype::APP) => self.process_app(ctx, &new_request, &r, ra).await?,
                        _ => r,
                    }
                }
                Some(r) => r,
            };
            let next_last = r.last_answer().cloned();
            ad &= r.header.ad;
            new_response = Some(r);
            let Some(next_last) = next_last else {
                break;
            };
            let r = new_response
                .as_ref()
                .map(|r| r.answers.clone())
                .unwrap_or_default();
            if next_last.rtype != Rtype::CNAME {
                new_answer.extend(r);
                break;
            }
            for rec in r {
                if matches!(rec.rtype, Rtype::CNAME | Rtype::DNAME) && new_answer.contains(&rec) {
                    loop_domain = match &rec.rdata {
                        Rdata::Cname(t) | Rdata::Dname(t) => Some(t.clone()),
                        _ => None,
                    };
                    break;
                }
                new_answer.push(rec);
            }
            if loop_domain.is_some() {
                break;
            }
            if let Some(r) = &new_response {
                last_response = r.clone();
            }
            last_rr = Some(next_last);
            query_count += 1;
            if query_count >= MAX_CNAME_HOPS {
                break;
            }
        }

        let header = Header {
            id: request.header.id,
            qr: true,
            opcode: Opcode::QUERY,
            aa,
            rd: request.header.rd,
            ra,
            ad,
            cd: request.header.cd,
            ..Header::default()
        };
        let Some(new_response) = new_response else {
            new_authority.extend(last_response.authority);
            return Some(Message {
                header,
                rcode: Rcode::NOERROR,
                questions: request.questions.clone(),
                answers: new_answer,
                authority: new_authority,
                additional: last_response.additional,
                ..Message::default()
            });
        };
        let rcode = if loop_domain.is_some() || query_count >= MAX_CNAME_HOPS {
            Rcode::SERVFAIL
        } else {
            new_response.rcode
        };
        new_authority.extend(new_response.authority);
        let edns = match loop_domain {
            Some(d) => {
                let mut options = vec![EdnsOption::ExtendedError {
                    info_code: EDE_OTHER,
                    extra_text: format!("CNAME loop detected at {d}"),
                }];
                if let Some(e) = &new_response.edns {
                    options.extend(e.options.iter().cloned());
                }
                Some(self.response_edns(request, options))
            }
            // Extended errors and ECS from a recursive answer travel with its OPT record.
            None if recursed => new_response.edns.clone(),
            None => None,
        };
        Some(Message {
            header,
            rcode,
            questions: request.questions.clone(),
            answers: new_answer,
            authority: new_authority,
            additional: new_response.additional,
            edns,
        })
    }
}

/// FORMERR for a request that failed to parse, built from its raw header. Datagrams shorter
/// than a header are dropped.
fn formerr_from_raw(raw: &[u8], ra: bool) -> Option<Message> {
    if raw.len() < HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let flags = u16::from_be_bytes([raw[2], raw[3]]);
    Some(Message {
        header: Header {
            id,
            qr: true,
            opcode: Opcode::from(((flags >> 11) & 0xf) as u8),
            rd: flags & 0x0100 != 0,
            ra,
            cd: flags & 0x0010 != 0,
            ..Header::default()
        },
        rcode: Rcode::FORMERR,
        ..Message::default()
    })
}

mod builtin;
mod filter;
pub(crate) mod meta;
pub mod recordtypes;
pub use filter::HookFuture;
pub use recordtypes::{
    AppRecord, AppRecordHandler, AuthoritativeHandler, ClassHooks, ControllerAction, FeatureHooks,
    FeatureHost, PostProcessor, QueryLogEntry, QueryLogger, RequestBlockingHandler,
    RequestController,
};

/// Records an applied DNS UPDATE message in the change history.
fn record_update(
    audit: &crate::audit::AuditLog,
    ctx: &RequestContext,
    tsig_key: Option<&Name>,
    zone: &Name,
    captured: Vec<netronym_zone::auth::Captured>,
) {
    use crate::audit::{Actor, ActorKind, Change, Via, records};
    let changes: Vec<Change> = captured
        .into_iter()
        .map(|c| {
            let (added, removed, truncated) = records(&c.added, &c.removed);
            Change::Zone {
                zone: c.zone.to_string(),
                added,
                removed,
                truncated,
            }
        })
        .collect();
    let mut actor = Actor::new(
        ActorKind::DnsUpdate,
        tsig_key.map_or_else(|| "unsigned".to_string(), ToString::to_string),
        Via::Dns,
    );
    actor.address = Some(ctx.remote.ip());
    audit.record(
        actor,
        "zones.dns_update",
        &zone.to_string(),
        changes,
        serde_json::Map::new(),
    );
}

#[cfg(test)]
mod tests;

/// Zone transfer records in messages of about
/// [`MAX_XFR_RESPONSE_SIZE`] uncompressed octets. The question goes in the first message only;
/// every message carries the template's header and OPT record.
pub fn split_transfer(template: &Message, records: Vec<ResourceRecord>) -> Vec<Message> {
    let question_len: usize = template
        .questions
        .iter()
        .map(|q| q.name.as_wire().len() + 4)
        .sum();
    let mut messages = Vec::new();
    let mut current = Message {
        answers: Vec::new(),
        ..template.clone()
    };
    let mut size = HEADER_LEN + question_len;
    for r in records {
        if size >= MAX_XFR_RESPONSE_SIZE && !current.answers.is_empty() {
            messages.push(std::mem::replace(
                &mut current,
                Message {
                    questions: Vec::new(),
                    answers: Vec::new(),
                    ..template.clone()
                },
            ));
            size = HEADER_LEN;
        }
        let mut w = netronym_proto::wire::Writer::new();
        size += r.write(&mut w).map_or(0, |()| w.len());
        current.answers.push(r);
    }
    messages.push(current);
    messages
}
