//! Recursive resolution for clients.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/DnsServer.cs`: `IsRecursionAllowed`,
//! `RecursiveResolveAsync` (ECS policy, cache lookup, prefetch trigger, request coalescing,
//! serve-stale timing), `RecursiveResolverBackgroundTaskAsync`, `DefaultRecursiveResolveAsync`
//! (forwarders, else iterative resolution), `PrepareRecursiveResolveResponse`, `QueryCache`,
//! `PrefetchCacheAsync`, and `ResolverDnsCache.cs` (hosted zones layered over the cache).
//!
//! Forwarders are one client with a strategy (sequential, parallel, fastest, weighted, round
//! robin) and per-upstream circuit breakers: an upstream that keeps failing is skipped until a
//! background probe (`. NS` every 5 s once its backoff has passed) gets an answer, backups are
//! asked only while no member is available, and when nothing is available everyone is asked at
//! once. With serve-stale on and every global upstream down, stale answers are sent at once.
//! Outcomes and latencies are kept in a [`HealthRegistry`] for the API and metrics.
//!
//! Conditional forwarding follows `PriorityConditionalForwarderResolveAsync`,
//! `ConcurrentConditionalForwarderResolveAsync` and `ConditionalForwarderResolveAsync`: FWD
//! records grouped by priority, each group queried concurrently, the special forwarder
//! `this-server` resolving through the default path. Hosted FWD zones met during iterative
//! resolution are forwarded from the resolver cache (`ResolverDnsCache.QueryAsync`).
//!
//! With DNSSEC validation on, every resolution is validated (FWD records carry their own
//! switch); AD is set when every answer (or authority) record is secure. A resolution that fails
//! validation answers SERVFAIL with the Extended DNS Errors explaining why, while requests with
//! CD get the response as received.
//!
//! Filtering (including CNAME cloaking checks) and apps run in the pipeline around it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use crate::upstreamcheck::Checker;
use netronym_client::{
    ClientError, ClientSettings, DnsClient, HealthRegistry, HealthSnapshot, NameServerAddress,
    Protocol, Strategy, UpstreamOptions, parse_entry,
};
use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::net::{AccessControl, Subnet, is_address_allowed, is_private_ip};
use netronym_proto::rdata::{ForwarderProxyType, Fwd, TransportProtocol};
use netronym_proto::{
    DnssecStatus, Header, Message, Name, Opcode, Question, Rcode, Rdata, ResourceRecord, Rtype,
};
use netronym_resolver::cache::{EDE_OTHER, first_authority};
use netronym_resolver::forward::usable_cache_response;
use netronym_resolver::{
    CacheSettings, DnsCache, ExtendedError, PrefetchCache, QueryOptions, RecursiveHostResolver,
    RecursiveResolver, RecursiveSettings, Resolution, ResolverCache, ResolverContext,
    forward_resolve, forward_resolve_within,
};
use netronym_zone::auth::AuthZones;
use tokio::sync::{Semaphore, watch};

const RECURSIVE_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(60);
/// Answer stale data this long before the client gives up.
const SERVE_STALE_TIME_DIFFERENCE: Duration = Duration::from_millis(200);
/// How often upstreams with an open breaker are probed.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Probes in flight at once.
const MAX_PROBES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecursionMode {
    Deny,
    Allow,
    #[default]
    AllowOnlyForPrivateNetworks,
    UseSpecifiedNetworkAcl,
}

/// EDNS Client Subnet policy.
#[derive(Debug, Clone)]
pub struct EcsSettings {
    pub enabled: bool,
    pub ipv4_prefix: u8,
    pub ipv6_prefix: u8,
    pub ipv4_override: Option<Subnet>,
    pub ipv6_override: Option<Subnet>,
}

impl Default for EcsSettings {
    fn default() -> Self {
        EcsSettings {
            enabled: false,
            ipv4_prefix: 24,
            ipv6_prefix: 56,
            ipv4_override: None,
            ipv6_override: None,
        }
    }
}

/// Recursion settings.
#[derive(Debug, Clone)]
pub struct RecursionSettings {
    pub mode: RecursionMode,
    pub acl: Vec<AccessControl>,
    pub forwarders: Vec<(NameServerAddress, UpstreamOptions)>,
    pub forwarder_strategy: Strategy,
    pub forwarder_retries: u32,
    pub forwarder_timeout: Duration,
    pub forwarder_concurrency: usize,
    /// Servers asked when the forwarders (or iterative resolution) fail (AdGuard Home
    /// `fallback_dns`).
    pub fallback: Vec<(NameServerAddress, UpstreamOptions)>,
    /// Servers for reverse lookups of private addresses (AdGuard Home `local_ptr_upstreams`);
    /// empty: resolved like any other name.
    pub private_ptr_upstreams: Vec<(NameServerAddress, UpstreamOptions)>,
    /// Forward names without a dot (`false`: answer NXDOMAIN; Pi-hole `domainNeeded`).
    pub forward_single_label: bool,
    /// Answers with one of these addresses become NXDOMAIN (AdGuard Home `bogus_nxdomain`).
    pub bogus_nxdomain: Vec<netronym_proto::net::Subnet>,
    /// Domains that are never forwarded or resolved (Pi-hole `dns.domain.local`): what zones,
    /// rewrites and hosts files here do not answer gets NXDOMAIN.
    pub local_domains: Vec<Name>,
    /// Second opinions on global forwarders' answers; `None`: off.
    pub upstream_check: Option<crate::upstreamcheck::UpstreamCheckSettings>,
    pub resolver: RecursiveSettings,
    pub cache: CacheSettings,
    /// How long the server waits for a resolution before answering SERVFAIL.
    pub client_timeout: Duration,
    /// How long to wait for a resolution before serving stale records (RFC 8767 suggests 1.8 s).
    pub serve_stale_max_wait: Duration,
    pub prefetch: bool,
    /// Minimum original TTL for an answer to be prefetched (seconds).
    pub prefetch_eligibility: u32,
    /// Prefetch when the remaining TTL drops to this (seconds).
    pub prefetch_trigger: u32,
    pub ecs: EcsSettings,
    /// Resolutions running at once.
    pub max_concurrent_resolutions: usize,
    /// Resolutions queued or running; more are dropped.
    pub resolver_queue_size: usize,
}

impl Default for RecursionSettings {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        RecursionSettings {
            mode: RecursionMode::default(),
            acl: Vec::new(),
            forwarders: Vec::new(),
            forwarder_strategy: Strategy::Parallel,
            forwarder_retries: 3,
            forwarder_timeout: Duration::from_millis(2000),
            forwarder_concurrency: 2,
            fallback: Vec::new(),
            private_ptr_upstreams: Vec::new(),
            forward_single_label: true,
            bogus_nxdomain: Vec::new(),
            local_domains: Vec::new(),
            upstream_check: None,
            resolver: RecursiveSettings::default(),
            cache: CacheSettings::default(),
            client_timeout: Duration::from_millis(2000),
            serve_stale_max_wait: Duration::from_millis(1800),
            prefetch: true,
            prefetch_eligibility: 2,
            prefetch_trigger: 9,
            ecs: EcsSettings::default(),
            max_concurrent_resolutions: cores * 100,
            resolver_queue_size: cores * 100 * 50,
        }
    }
}

/// Hosted zones answer first, then the cache; the deeper of the two
/// closest delegations wins.
pub struct ServerResolverCache {
    zones: Arc<RwLock<AuthZones>>,
    cache: Arc<DnsCache>,
    /// Resolves hosted FWD zones met during resolution; unset in the cache used for that
    /// resolution itself.
    recursor: OnceLock<Weak<Recursor>>,
}

impl ServerResolverCache {
    fn auth_query(&self, request: &Message) -> Option<Message> {
        self.zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .query(request, true)
    }

    pub fn closest_delegation(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
    ) -> Option<Message> {
        let auth = self
            .zones
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .query_closest_delegation(request);
        let cache = self.cache.query_closest_delegation(request, ecs);
        pick_deeper(auth, cache)
    }
}

fn is_answer(m: &Message) -> bool {
    m.rcode != Rcode::NOERROR
        || !m.answers.is_empty()
        || m.authority.is_empty()
        || first_authority(m).is_some_and(|r| r.rtype == Rtype::SOA)
}

/// Prefers `auth`'s delegation unless `cache` has a deeper one.
fn pick_deeper(auth: Option<Message>, cache: Option<Message>) -> Option<Message> {
    match auth {
        Some(a) if !a.authority.is_empty() => {
            if let Some(c) = cache.filter(|c| !c.authority.is_empty())
                && let (Some(ca), Some(aa)) = (first_authority(&c), first_authority(&a))
                && ca.name.label_count() > aa.name.label_count()
            {
                return Some(c);
            }
            Some(a)
        }
        _ => cache,
    }
}

impl ResolverCache for ServerResolverCache {
    fn query(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message> {
        let auth = self.auth_query(request);
        if let Some(a) = &auth
            && is_answer(a)
        {
            return auth;
        }
        let cache = self.cache.query(request, ecs, opts);
        if let Some(c) = &cache
            && is_answer(c)
        {
            return cache;
        }
        pick_deeper(auth, cache)
    }

    fn query_resolving<'a>(
        &'a self,
        request: &'a Message,
        ecs: Option<&'a ClientSubnet>,
        opts: QueryOptions,
    ) -> std::pin::Pin<Box<dyn Future<Output = Option<Message>> + Send + 'a>> {
        Box::pin(async move {
            let found = self.query(request, ecs, opts)?;
            let recursor = self.recursor.get().and_then(Weak::upgrade);
            let (Some(recursor), Some(question)) = (recursor, request.question()) else {
                return Some(found);
            };
            if !found.answers.is_empty()
                || first_authority(&found).is_none_or(|f| f.rtype != Rtype::FWD)
            {
                return Some(found);
            }
            // The request's own ECS, a
            // cache that does not forward again.
            let cache: Arc<dyn ResolverCache> = Arc::new(ServerResolverCache {
                zones: self.zones.clone(),
                cache: self.cache.clone(),
                recursor: OnceLock::new(),
            });
            let fwds = Arc::new(found.authority.clone());
            match recursor
                .conditional_resolve(
                    question.clone(),
                    request_ecs(request).cloned(),
                    cache,
                    fwds,
                    Arc::new(ResolverContext::default()),
                )
                .await
            {
                Ok(r) => Some(r.message),
                Err(e) => {
                    tracing::debug!(%question, "conditional forwarding failed: {e}");
                    None
                }
            }
        })
    }

    fn cache_response(
        &self,
        response: &Message,
        zone_cut: Option<&Name>,
        ecs: Option<Subnet>,
        errors: &[ExtendedError],
    ) {
        self.cache.cache_response(response, zone_cut, ecs, errors);
    }

    fn cache_failure(&self, question: &Question, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        self.cache.cache_failure(question, ecs, errors);
    }

    fn cache_bad(&self, response: &Message, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        self.cache.cache_bad_response(response, ecs, errors);
    }
}

/// Upstream servers chosen by a filtering group or client, with a cache of their own so their
/// answers never mix with the server's resolution (or another group's).
#[derive(Debug)]
pub struct CustomUpstreams {
    /// For names no domain entry covers; `None`: the server's own resolution.
    client: Option<DnsClient>,
    /// `[/domain/]servers` entries, most specific first; no servers: the server's resolution.
    domains: Vec<(Name, Option<DnsClient>)>,
    cache: Arc<DnsCache>,
    last_sweep: Mutex<std::time::Instant>,
}

/// Where a custom upstream setup sends a name.
pub enum CustomRoute<'a> {
    Servers(&'a DnsClient),
    /// The server's own resolution.
    Server,
}

impl CustomUpstreams {
    /// Whether `name` goes to custom servers rather than the server's own resolution.
    pub fn uses_servers(&self, name: &Name) -> bool {
        matches!(self.route(name), CustomRoute::Servers(_))
    }

    /// Whether a `[/domain/]servers` entry of the policy sends `name` to servers of its own.
    pub fn routes_domain(&self, name: &Name) -> bool {
        self.domains
            .iter()
            .find(|(d, _)| name.is_subdomain_of(d))
            .is_some_and(|(_, c)| c.is_some())
    }

    /// The servers for `name`: the most specific domain entry, else the default ones.
    pub fn route(&self, name: &Name) -> CustomRoute<'_> {
        let chosen = self
            .domains
            .iter()
            .find(|(d, _)| name.is_subdomain_of(d))
            .map_or(self.client.as_ref(), |(_, c)| c.as_ref());
        match chosen {
            Some(c) => CustomRoute::Servers(c),
            None => CustomRoute::Server,
        }
    }
}

/// Default servers, and domains with their servers (most specific first).
pub type ParsedUpstreams = (
    Vec<(NameServerAddress, UpstreamOptions)>,
    Vec<(Name, Vec<(NameServerAddress, UpstreamOptions)>)>,
);

/// Splits upstream entries into default servers and `[/a.example/b.example/]servers` entries
/// (AdGuard Home's syntax; several servers are separated by spaces, none means the server's
/// own resolution). Each server may end in `;weight=N` and `;backup`.
pub fn parse_upstreams(entries: &[String]) -> Result<ParsedUpstreams, String> {
    let parse = |s: &str| parse_entry(s).map_err(|e| format!("upstream {s:?}: {e}"));
    let mut defaults = Vec::new();
    let mut domains = Vec::new();
    for e in entries.iter().map(|e| e.trim()).filter(|e| !e.is_empty()) {
        let Some(rest) = e.strip_prefix("[/") else {
            defaults.push(parse(e)?);
            continue;
        };
        let (names, servers) = rest
            .split_once("/]")
            .ok_or_else(|| format!("upstream {e:?}: expected [/domain/]server"))?;
        let servers = servers
            .split_whitespace()
            .map(parse)
            .collect::<Result<Vec<_>, _>>()?;
        for n in names.split('/').filter(|n| !n.is_empty()) {
            let valid = n.trim_end_matches('.').split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
            if !valid {
                return Err(format!("upstream {e:?}: invalid domain {n:?}"));
            }
            let text = if n.ends_with('.') {
                n.to_string()
            } else {
                format!("{n}.")
            };
            let name: Name = text
                .parse()
                .map_err(|err| format!("upstream {e:?}: domain {n:?}: {err}"))?;
            domains.push((name.to_lowercase(), servers.clone()));
        }
    }
    domains.sort_by_key(|(n, _)| std::cmp::Reverse(n.label_count()));
    Ok((defaults, domains))
}

impl CustomUpstreams {
    /// The cache of the group's or client's own upstreams.
    pub fn cache(&self) -> &Arc<DnsCache> {
        &self.cache
    }
}

/// Whether `name` is the reverse name of a private address (RFC 1918, CGNAT, link-local,
/// loopback, ULA, IPv6 link-local): `10.in-addr.arpa.` and below, and so on.
pub fn is_private_reverse(name: &Name) -> bool {
    let labels: Vec<String> = name
        .labels()
        .map(|l| String::from_utf8_lossy(l).to_ascii_lowercase())
        .collect();
    let n = labels.len();
    if n >= 3 && labels[n - 2] == "in-addr" && labels[n - 1] == "arpa" {
        let octet = |i: usize| {
            (n - 2)
                .checked_sub(1 + i)
                .and_then(|j| labels.get(j))
                .and_then(|l| l.parse::<u8>().ok())
        };
        return match (octet(0), octet(1)) {
            (Some(10 | 127), _) => true,
            (Some(172), Some(b)) => (16..32).contains(&b),
            (Some(192), Some(168)) => true,
            (Some(169), Some(254)) => true,
            (Some(100), Some(b)) => (64..128).contains(&b),
            _ => false,
        };
    }
    if n >= 4 && labels[n - 2] == "ip6" && labels[n - 1] == "arpa" {
        let nib = |i: usize| {
            (n - 2)
                .checked_sub(1 + i)
                .and_then(|j| labels.get(j))
                .filter(|l| l.len() == 1)
                .and_then(|l| u8::from_str_radix(l, 16).ok())
        };
        return match (nib(0), nib(1), nib(2)) {
            (Some(0xf), Some(0xc | 0xd), _) => true,
            (Some(0xf), Some(0xe), Some(n)) => (8..12).contains(&n),
            _ => false,
        };
    }
    false
}

/// A finished resolution shared with every request waiting on it: the answer, and the one for
/// requests with CD (which differs when validation failed).
#[derive(Debug, Clone)]
struct Resolved {
    message: Message,
    cd_message: Message,
    extended_errors: Vec<ExtendedError>,
    /// The server that gave the answer, for the query log.
    server: Option<String>,
}

type Waiter = watch::Receiver<Option<Arc<Resolved>>>;

/// How a resolution reaches upstream servers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// Forwarders if configured, else iterative resolution.
    Default,
    /// Iterative resolution even when forwarders are configured (a hosted zone delegates the
    /// name).
    Forced,
    /// The FWD records of a conditional forwarder zone.
    Conditional(Arc<Vec<ResourceRecord>>),
}

/// The client transport for a FWD record's protocol.
fn fwd_protocol(p: TransportProtocol) -> Protocol {
    match p {
        TransportProtocol::TCP | TransportProtocol::TCP_PROXY => Protocol::Tcp,
        TransportProtocol::TLS => Protocol::Tls,
        TransportProtocol::HTTPS | TransportProtocol::HTTPS_JSON => Protocol::Https,
        TransportProtocol::QUIC => Protocol::Quic,
        _ => Protocol::Udp,
    }
}

fn is_positive(rcode: Rcode) -> bool {
    matches!(rcode, Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN)
}

/// Forwarders known to this server for FWD records; more distinct FWD records than this start
/// the list afresh.
const MAX_FWD_CLIENTS: usize = 1024;
/// How long a FWD record's forwarder is kept after its last use (so the forwarders of removed
/// records, and their statistics, go).
const FWD_CLIENT_IDLE: Duration = Duration::from_secs(600);

/// The health key of a FWD record's forwarder: apart from the same address as a global
/// forwarder, and from the same address through another proxy, so that each one's outcomes are
/// its own.
fn fwd_health_key(server: &NameServerAddress, fwd: &Fwd) -> String {
    let kind = match fwd.proxy_type {
        ForwarderProxyType::HTTP => Some("http"),
        ForwarderProxyType::SOCKS5 => Some("socks5"),
        _ => None,
    };
    match (kind, &fwd.proxy) {
        (Some(kind), Some(p)) => format!(
            "{} (FWD via {kind}://{}:{})",
            server.original(),
            p.address,
            p.port
        ),
        _ if fwd.proxy_type == ForwarderProxyType::NO_PROXY => {
            format!("{} (FWD, no proxy)", server.original())
        }
        _ => format!("{} (FWD)", server.original()),
    }
}

/// Resolves download host names through the recursor's usual route (forwarders, else
/// iterative resolution), like a client's query.
struct DownloadResolver {
    cache: Arc<ServerResolverCache>,
    /// Before the recursor is shared ([`Recursor::init`]).
    fallback: Arc<dyn netronym_client::HostResolver>,
}

impl std::fmt::Debug for DownloadResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DownloadResolver").finish_non_exhaustive()
    }
}

impl netronym_client::HostResolver for DownloadResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        ipv6: netronym_client::Ipv6Mode,
    ) -> netronym_client::resolve::BoxFuture<'a, Result<(IpAddr, u32), ClientError>> {
        Box::pin(async move {
            let Some(recursor) = self.cache.recursor.get().and_then(Weak::upgrade) else {
                return self.fallback.resolve(host, ipv6).await;
            };
            let err = |reason: String| ClientError::NameServerLookup {
                host: host.to_string(),
                reason,
            };
            if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
                return Ok((ip, netronym_client::address::IP_ENDPOINT_DEFAULT_TTL));
            }
            let name =
                Name::from_api_str(host.trim_end_matches('.')).map_err(|e| err(e.to_string()))?;
            let mut types = Vec::new();
            if ipv6 != netronym_client::Ipv6Mode::Disabled {
                types.push(Rtype::AAAA);
            }
            types.push(Rtype::A);
            let mut last = "no IP address was found".to_string();
            for t in types {
                let request = Message::query(0, Question::new(name.clone(), t));
                let Some(r) = recursor
                    .recursive_resolve(
                        &request,
                        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                        Route::Default,
                        Arc::new(ResolverContext::default()),
                    )
                    .await
                else {
                    continue;
                };
                if r.rcode != Rcode::NOERROR {
                    last = format!("{}", r.rcode);
                    continue;
                }
                let found = r.answers.iter().find_map(|a| match &a.rdata {
                    netronym_proto::Rdata::A(x) if t == Rtype::A => Some((IpAddr::V4(*x), a.ttl)),
                    netronym_proto::Rdata::Aaaa(x) if t == Rtype::AAAA => {
                        Some((IpAddr::V6(*x), a.ttl))
                    }
                    _ => None,
                });
                if let Some((ip, ttl)) = found {
                    return Ok((
                        ip,
                        ttl.max(netronym_client::address::IP_ENDPOINT_DEFAULT_TTL),
                    ));
                }
            }
            Err(err(last))
        })
    }
}

/// The server's recursive resolver.
pub struct Recursor {
    settings: RecursionSettings,
    udp_payload_size: u16,
    dnssec_validation: bool,
    cache: Arc<DnsCache>,
    resolver_cache: Arc<ServerResolverCache>,
    resolver: RecursiveResolver,
    /// The global forwarders (members and backups); `None` resolves iteratively.
    forwarders: Option<DnsClient>,
    /// Upstream breakers and statistics.
    health: Arc<HealthRegistry>,
    /// Settings for forwarder clients; FWD records adjust the proxy.
    client_settings: ClientSettings,
    /// The same without health tracking or a strategy, for tools that ask arbitrary servers.
    plain_settings: ClientSettings,
    host_resolver: Arc<dyn netronym_client::HostResolver>,
    /// With when each was last used.
    fwd_clients: Mutex<HashMap<Fwd, (Arc<DnsClient>, std::time::Instant)>>,
    tasks: Mutex<HashMap<String, Waiter>>,
    queued: AtomicUsize,
    running: Arc<Semaphore>,
    /// The fallback servers, when set.
    fallback: Option<DnsClient>,
    /// The private reverse lookup servers, when set.
    private_ptr: Option<DnsClient>,
    /// Second opinions on the global forwarders' answers, when on.
    upstream_checks: Option<Arc<Checker>>,
}

impl std::fmt::Debug for Recursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Recursor")
            .field("settings", &self.settings)
            .finish_non_exhaustive()
    }
}

fn task_key(q: &Question, ecs: Option<&ClientSubnet>) -> String {
    let base = format!("{} {} {}", q.name.to_lowercase(), q.qtype, q.qclass);
    match ecs {
        Some(e) => format!("{base} {}/{}", e.address, e.source_prefix),
        None => base,
    }
}

fn ede(code: u16, text: &str) -> EdnsOption {
    EdnsOption::ExtendedError {
        info_code: code,
        extra_text: text.to_string(),
    }
}

fn request_ecs(request: &Message) -> Option<&ClientSubnet> {
    request.edns.as_ref()?.options.iter().find_map(|o| match o {
        EdnsOption::ClientSubnet(c) => Some(c),
        _ => None,
    })
}

fn masked(address: IpAddr, prefix: u8) -> ClientSubnet {
    let s = Subnet::new(address, prefix);
    ClientSubnet::new(s.address(), s.prefix(), 0)
}

impl Recursor {
    /// The outbound client settings (TLS roots, proxy, IPv6 mode) forwarders use, without
    /// upstream health tracking: for tools that ask arbitrary servers.
    pub fn tool_client_settings(&self) -> &ClientSettings {
        &self.plain_settings
    }

    /// The second-opinion checker, when `[upstream_check]` is on.
    pub fn upstream_checks(&self) -> Option<&Arc<Checker>> {
        self.upstream_checks.as_ref()
    }

    /// Breakers and statistics of every upstream.
    pub fn health(&self) -> &Arc<HealthRegistry> {
        &self.health
    }

    /// A snapshot of every upstream's health.
    pub fn upstream_health(&self) -> Vec<HealthSnapshot> {
        self.health.snapshot(std::time::Instant::now())
    }

    /// Settings for HTTP downloads (filter lists, apps, update checks): the forwarders' TLS,
    /// proxy and IPv6 mode. Host names are resolved like clients' queries, through the
    /// forwarders when there are any, so downloads work where only they can reach the internet.
    pub fn http_settings(&self, max_size: usize) -> netronym_client::http::HttpSettings {
        let resolver: Arc<dyn netronym_client::HostResolver> =
            if self.client_settings.proxy.is_some() {
                self.client_settings.resolver.clone()
            } else {
                Arc::new(DownloadResolver {
                    cache: self.resolver_cache.clone(),
                    fallback: self.host_resolver.clone(),
                })
            };
        netronym_client::http::HttpSettings {
            tls: self.client_settings.tls.clone(),
            resolver,
            ipv6_mode: self.client_settings.ipv6_mode,
            proxy: self.client_settings.proxy.clone(),
            timeout: std::time::Duration::from_secs(120),
            max_size,
            user_agent: format!("Netronym/{}", env!("CARGO_PKG_VERSION")),
        }
    }

    /// Upstream servers for a filtering group or client (addresses as for forwarders).
    pub fn custom_upstreams(&self, servers: &[String]) -> Result<CustomUpstreams, String> {
        let (defaults, domains) = parse_upstreams(servers)?;
        if defaults.is_empty() && domains.is_empty() {
            return Err("no upstream servers".into());
        }
        let client = |s: Vec<(NameServerAddress, UpstreamOptions)>| {
            (!s.is_empty()).then(|| {
                let client = DnsClient::with_upstreams(s.clone(), self.client_settings.clone());
                // After the client holds the entries, or a sweep in between would drop them.
                for (a, o) in &s {
                    self.health.register(a.original(), "group", o);
                }
                client
            })
        };
        let mut cache_settings = self.cache.settings();
        cache_settings.maximum_entries = (cache_settings.maximum_entries / 10).max(1000);
        cache_settings.sizing_advice = false;
        Ok(CustomUpstreams {
            client: client(defaults),
            domains: domains.into_iter().map(|(n, s)| (n, client(s))).collect(),
            cache: Arc::new(DnsCache::new(cache_settings, self.udp_payload_size)),
            last_sweep: Mutex::new(std::time::Instant::now()),
        })
    }

    /// Resolves `request` through custom upstream servers (their cache first).
    pub async fn resolve_custom(
        &self,
        request: &Message,
        remote: IpAddr,
        up: &CustomUpstreams,
    ) -> Option<Message> {
        let question = request.question()?.clone();
        let ecs = self.effective_ecs(request, remote);
        {
            let mut last = up.last_sweep.lock().unwrap_or_else(|e| e.into_inner());
            if last.elapsed() >= Duration::from_secs(60) {
                *last = std::time::Instant::now();
                up.cache.remove_expired();
            }
        }
        let cached = up.cache.query(
            request,
            ecs.as_ref(),
            QueryOptions {
                serve_stale: false,
                reset_expiry: false,
                find_closest_name_servers: false,
            },
        );
        if let Some(cached) = usable_cache_response(cached) {
            crate::pipeline::meta::note(|m| m.cached = true);
            return Some(Self::fix_response_ecs(request, cached));
        }
        let CustomRoute::Servers(client) = up.route(&question.name) else {
            // Callers check `uses_servers` first.
            return Some(self.failure(request, "No upstream servers for this name."));
        };
        let cache: Arc<dyn ResolverCache> = up.cache.clone();
        // Boxed: forwarding's state is large, and inline it would be part of every query's.
        let work = Box::pin(forward_resolve(client, &question, cache, ecs));
        match tokio::time::timeout(self.settings.client_timeout, work).await {
            Ok(Ok(r))
                if matches!(
                    r.message.rcode,
                    Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
                ) =>
            {
                let resolved = Resolved {
                    cd_message: r.message.clone(),
                    message: r.message,
                    extended_errors: r.extended_errors,
                    server: r.server.map(|s| s.to_string()),
                };
                Some(self.prepare(request, &resolved))
            }
            Ok(Ok(r)) => {
                tracing::debug!(%question, rcode = %r.message.rcode, "custom upstreams failed");
                Some(self.failure(request, "The group's upstream servers failed to answer."))
            }
            Ok(Err(e)) => {
                tracing::debug!(%question, "custom upstreams failed: {e}");
                Some(self.failure(request, "The group's upstream servers failed to answer."))
            }
            Err(_) => Some(self.failure(request, "Waiting for the group's upstream servers.")),
        }
    }

    pub fn new(
        zones: Arc<RwLock<AuthZones>>,
        settings: RecursionSettings,
        udp_payload_size: u16,
        dnssec_validation: bool,
    ) -> Self {
        let mut cache_settings = settings.cache;
        cache_settings.dnssec_validation = dnssec_validation;
        let cache = Arc::new(DnsCache::new(cache_settings, udp_payload_size));
        let resolver_cache = Arc::new(ServerResolverCache {
            zones,
            cache: cache.clone(),
            recursor: OnceLock::new(),
        });
        let mut rs = settings.resolver.clone();
        rs.udp_payload_size = udp_payload_size;
        let resolver = RecursiveResolver::new(rs);
        let host_resolver: Arc<dyn netronym_client::HostResolver> =
            Arc::new(RecursiveHostResolver {
                resolver: resolver.clone(),
                cache: resolver_cache.clone(),
            });
        let rs = resolver.settings();
        let health = Arc::new(HealthRegistry::new());
        let client_settings = ClientSettings {
            timeout: settings.forwarder_timeout,
            retries: settings.forwarder_retries,
            concurrency: settings.forwarder_concurrency,
            udp_payload_size,
            randomize_name: rs.randomize_name,
            dnssec_validation,
            ipv6_mode: rs.ipv6_mode,
            proxy: rs.proxy.clone(),
            client_subnet: None,
            tls: rs.tls.clone(),
            // With a proxy, the proxy resolves forwarder names (allows .onion and the like);
            // otherwise they are resolved recursively.
            resolver: if rs.proxy.is_some() {
                Arc::new(netronym_client::SystemResolver)
            } else {
                host_resolver.clone()
            },
            pool: rs.pool.clone(),
            source: rs.source,
            strategy: settings.forwarder_strategy,
            health: Some(health.clone()),
            role: Some(netronym_client::observe::Role::Forwarder),
            log_http_status: true,
        };
        let plain_settings = ClientSettings {
            strategy: Strategy::Legacy,
            health: None,
            role: None,
            log_http_status: false,
            ..client_settings.clone()
        };
        let client = |servers: &[(NameServerAddress, UpstreamOptions)],
                      backup_role: &'static str| {
            (!servers.is_empty()).then(|| {
                let client = DnsClient::with_upstreams(servers.to_vec(), client_settings.clone());
                // After the client holds the entries, or a sweep in between would drop them.
                for (a, o) in servers {
                    health.register(
                        a.original(),
                        if o.backup { "backup" } else { backup_role },
                        o,
                    );
                }
                client
            })
        };
        let forwarders = client(&settings.forwarders, "forwarder");
        let fallback = client(&settings.fallback, "fallback");
        let private_ptr = client(&settings.private_ptr_upstreams, "private_ptr");
        let upstream_checks = settings
            .upstream_check
            .as_ref()
            .map(|c| Arc::new(Checker::new(c, &plain_settings)));
        Recursor {
            upstream_checks,
            fallback,
            private_ptr,
            running: Arc::new(Semaphore::new(settings.max_concurrent_resolutions.max(1))),
            settings,
            udp_payload_size,
            dnssec_validation,
            cache,
            resolver_cache,
            resolver,
            forwarders,
            health,
            client_settings,
            plain_settings,
            host_resolver,
            fwd_clients: Mutex::new(HashMap::new()),
            tasks: Mutex::new(HashMap::new()),
            queued: AtomicUsize::new(0),
        }
    }

    pub fn settings(&self) -> &RecursionSettings {
        &self.settings
    }

    /// Lets the resolver cache forward names in hosted conditional forwarder zones; call once
    /// the recursor is shared.
    pub fn init(self: &Arc<Self>) {
        let _ = self.resolver_cache.recursor.set(Arc::downgrade(self));
    }

    pub fn cache(&self) -> &Arc<DnsCache> {
        &self.cache
    }

    pub fn is_allowed(&self, remote: IpAddr) -> bool {
        let remote = netronym_proto::net::canonical_ip(remote);
        match self.settings.mode {
            RecursionMode::Deny => false,
            RecursionMode::Allow => true,
            RecursionMode::AllowOnlyForPrivateNetworks => is_private_ip(remote),
            RecursionMode::UseSpecifiedNetworkAcl => {
                is_address_allowed(remote, &self.settings.acl, true)
            }
        }
    }

    /// Removes expired entries every minute, and probes upstreams whose breaker is open every
    /// five seconds.
    pub fn spawn_maintenance(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let probes = weak.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(PROBE_INTERVAL);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(me) = probes.upgrade() else { return };
                me.probe_upstreams().await;
            }
        });
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(me) = weak.upgrade() else { return };
                let removed = me.cache.remove_expired();
                if removed > 0 {
                    tracing::debug!(
                        removed,
                        entries = me.cache.total_entries(),
                        "cache maintenance"
                    );
                }
                me.sweep_upstreams(std::time::Instant::now());
            }
        })
    }

    /// Drops the forwarders of FWD records not used for a while, then the statistics of every
    /// upstream no client holds any more (removed from the configuration).
    pub fn sweep_upstreams(&self, now: std::time::Instant) {
        self.fwd_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, (_, used)| now.saturating_duration_since(*used) < FWD_CLIENT_IDLE);
        self.health.sweep();
    }

    /// Half-open probing: asks `. NS` of every open upstream whose backoff has passed. Any
    /// reply counts as success.
    pub async fn probe_upstreams(&self) {
        let now = std::time::Instant::now();
        let due = self.health.due_probes(now);
        if due.is_empty() {
            return;
        }
        let settings = ClientSettings {
            strategy: Strategy::Legacy,
            health: None,
            retries: 1,
            role: None,
            log_http_status: false,
            ..self.client_settings.clone()
        };
        let limit = Arc::new(Semaphore::new(MAX_PROBES));
        let mut set = tokio::task::JoinSet::new();
        for entry in due {
            if !entry.health.take_probe(now) {
                continue;
            }
            let Ok(address) = NameServerAddress::parse(&entry.key) else {
                entry
                    .health
                    .record_probe(false, Duration::ZERO, std::time::Instant::now());
                continue;
            };
            let client = DnsClient::new(vec![address], settings.clone());
            let limit = limit.clone();
            set.spawn(async move {
                let _permit = limit.acquire_owned().await;
                let started = std::time::Instant::now();
                let ok = client
                    .raw_resolve(&client.build_query(Question::new(Name::root(), Rtype::NS)))
                    .await
                    .is_ok();
                entry
                    .health
                    .record_probe(ok, started.elapsed(), std::time::Instant::now());
            });
        }
        while set.join_next().await.is_some() {}
    }

    /// The upstream ECS policy: the client network to resolve for, or `Err` for a request whose
    /// ECS option cannot be used (FORMERR).
    fn effective_ecs(&self, request: &Message, remote: IpAddr) -> Option<ClientSubnet> {
        let e = &self.settings.ecs;
        if !e.enabled {
            return None;
        }
        let remote = netronym_proto::net::canonical_ip(remote);
        let overridden = match remote {
            IpAddr::V4(_) => e.ipv4_override,
            IpAddr::V6(_) => e.ipv6_override,
        };
        match request_ecs(request) {
            None => {
                if let Some(o) = overridden {
                    Some(masked(o.address(), o.prefix()))
                } else if !is_private_ip(remote) {
                    let prefix = if remote.is_ipv4() {
                        e.ipv4_prefix
                    } else {
                        e.ipv6_prefix
                    };
                    Some(masked(remote, prefix))
                } else {
                    None
                }
            }
            Some(c) if c.source_prefix == 0 || is_private_ip(c.address) => None,
            Some(_) if overridden.is_some() => overridden.map(|o| masked(o.address(), o.prefix())),
            Some(c) => {
                let max = if c.address.is_ipv4() {
                    e.ipv4_prefix
                } else {
                    e.ipv6_prefix
                };
                Some(masked(c.address, c.source_prefix.min(max)))
            }
        }
    }

    /// The ECS option for a response: only when the client sent one, echoing its address and
    /// source prefix.
    fn fix_response_ecs(request: &Message, mut response: Message) -> Message {
        let client = request_ecs(request).cloned();
        if let Some(edns) = &mut response.edns {
            let scope = edns.options.iter().find_map(|o| match o {
                EdnsOption::ClientSubnet(c) => Some(c.scope_prefix),
                _ => None,
            });
            edns.options
                .retain(|o| !matches!(o, EdnsOption::ClientSubnet(_)));
            if let (Some(c), Some(scope)) = (client, scope) {
                edns.options
                    .push(EdnsOption::ClientSubnet(ClientSubnet::new(
                        c.address,
                        c.source_prefix,
                        scope,
                    )));
            }
        }
        response
    }

    fn query_cache(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        serve_stale: bool,
        reset_expiry: bool,
    ) -> Option<Message> {
        usable_cache_response(self.cache.query(
            request,
            ecs,
            QueryOptions {
                serve_stale,
                reset_expiry,
                find_closest_name_servers: false,
            },
        ))
    }

    /// Recursive resolution for a client request. `None` drops the request.
    pub async fn recursive_resolve(
        self: &Arc<Self>,
        request: &Message,
        remote: IpAddr,
        route: Route,
        context: Arc<ResolverContext>,
    ) -> Option<Message> {
        let question = request.question()?.clone();
        if route == Route::Default
            && ((!self.settings.forward_single_label
                && question.name.label_count() == 1
                && question.qtype != Rtype::DS)
                || self
                    .settings
                    .local_domains
                    .iter()
                    .any(|d| question.name.is_subdomain_of(d)))
        {
            return Some(self.answer_nxdomain(request));
        }
        let response = self
            .recursive_resolve_inner(request, remote, route, context, &question)
            .await?;
        if !self.settings.bogus_nxdomain.is_empty() && self.is_bogus(&response) {
            return Some(self.answer_nxdomain(request));
        }
        Some(response)
    }

    /// Whether an answer holds an address listed in `bogus_nxdomain`.
    fn is_bogus(&self, response: &Message) -> bool {
        response.answers.iter().any(|r| {
            let ip = match &r.rdata {
                netronym_proto::Rdata::A(a) => IpAddr::V4(*a),
                netronym_proto::Rdata::Aaaa(a) => IpAddr::V6(*a),
                _ => return false,
            };
            self.settings.bogus_nxdomain.iter().any(|n| n.contains(ip))
        })
    }

    /// NXDOMAIN without records (single-label names, bogus answers).
    fn answer_nxdomain(&self, request: &Message) -> Message {
        let mut m = self.failure(request, "");
        m.rcode = Rcode::NXDOMAIN;
        if let Some(e) = m.edns.as_mut() {
            e.options.clear();
        }
        m
    }

    /// Asks one server for `name`'s A records, for the "test upstream" button: the time taken
    /// and the answer, or why it failed.
    pub async fn test_upstream(
        &self,
        server: &str,
        name: &Name,
    ) -> Result<(Duration, String), String> {
        let (address, _) = parse_entry(server).map_err(|e| format!("{server:?}: {e}"))?;
        // One try, so a dead server is reported quickly. Nothing is recorded for its health.
        let settings = ClientSettings {
            retries: 1,
            timeout: self.plain_settings.timeout.min(Duration::from_secs(3)),
            ..self.plain_settings.clone()
        };
        let client = DnsClient::new(vec![address], settings);
        let started = std::time::Instant::now();
        let r = client
            .resolve(Question::new(name.clone(), Rtype::A))
            .await
            .map_err(|e| e.to_string())?;
        let answers: Vec<String> = r
            .message
            .answers
            .iter()
            .filter(|a| a.rtype == Rtype::A)
            .map(|a| a.rdata.to_string())
            .collect();
        Ok((
            started.elapsed(),
            format!("{} {}", r.message.rcode, answers.join(" "))
                .trim()
                .to_string(),
        ))
    }

    async fn recursive_resolve_inner(
        self: &Arc<Self>,
        request: &Message,
        remote: IpAddr,
        route: Route,
        context: Arc<ResolverContext>,
        question: &Question,
    ) -> Option<Message> {
        let question = question.clone();
        let ecs = self.effective_ecs(request, remote);

        let (cached, candidate) = self.cache.query_with_prefetch(
            request,
            ecs.as_ref(),
            QueryOptions::default(),
            self.settings.prefetch.then_some((
                self.settings.prefetch_eligibility,
                self.settings.prefetch_trigger,
            )),
        );
        let usable = usable_cache_response(cached);
        self.cache
            .note_lookup(&question, ecs.is_some(), usable.is_some());
        if let Some(cached) = usable {
            crate::pipeline::meta::note(|m| m.cached = true);
            if let Some(name) = candidate
                // A conditional forwarder only refreshes names inside its zone cut.
                && match &route {
                    Route::Conditional(fwds) => {
                        fwds.first().is_none_or(|f| name.is_subdomain_of(&f.name))
                    }
                    _ => true,
                }
            {
                let trigger = Question::new(name, question.qtype);
                if !self
                    .lock_tasks()
                    .contains_key(&task_key(&trigger, ecs.as_ref()))
                {
                    let me = self.clone();
                    let ecs = ecs.clone();
                    let route = route.clone();
                    tokio::spawn(async move { me.prefetch(trigger, ecs, route).await });
                }
            }
            return Some(Self::fix_response_ecs(request, cached));
        }

        let default_route = matches!(route, Route::Default);
        let mut rx = self.start_resolution(&question, ecs.clone(), route, false, context)?;
        let client_timeout = self.settings.client_timeout;
        let serve_stale = self.cache.settings().serve_stale;
        let wait = |rx: &mut Waiter, d: Duration| {
            let mut rx = rx.clone();
            async move {
                match tokio::time::timeout(d, rx.wait_for(Option::is_some)).await {
                    Ok(Ok(v)) => v.clone(),
                    _ => None,
                }
            }
        };
        if serve_stale {
            // With every global upstream down there is nothing to wait for: stale at once.
            let all_down = default_route
                && self
                    .forwarders
                    .as_ref()
                    .is_some_and(|c| c.all_benched(std::time::Instant::now()));
            let first = if all_down {
                Duration::ZERO
            } else {
                self.settings
                    .serve_stale_max_wait
                    .min(client_timeout.saturating_sub(SERVE_STALE_TIME_DIFFERENCE))
            };
            if !first.is_zero()
                && let Some(r) = wait(&mut rx, first).await
            {
                return Some(self.prepare(request, &r));
            }
            if let Some(stale) = self.query_cache(request, ecs.as_ref(), true, false) {
                crate::pipeline::meta::note(|m| m.cached = true);
                return Some(Self::fix_response_ecs(request, stale));
            }
            if let Some(r) = wait(&mut rx, client_timeout.saturating_sub(first)).await {
                return Some(self.prepare(request, &r));
            }
        } else if let Some(r) = wait(&mut rx, client_timeout).await {
            return Some(self.prepare(request, &r));
        }
        Some(self.failure(request, "Waiting for resolver. Please try again."))
    }

    fn lock_tasks(&self) -> std::sync::MutexGuard<'_, HashMap<String, Waiter>> {
        self.tasks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Joins the in-flight resolution for the question or starts one. `None` when the resolver
    /// queue is full (or, for a prefetch, when nothing needs waiting for).
    fn start_resolution(
        self: &Arc<Self>,
        question: &Question,
        ecs: Option<ClientSubnet>,
        route: Route,
        prefetch: bool,
        context: Arc<ResolverContext>,
    ) -> Option<Waiter> {
        let key = task_key(question, ecs.as_ref());
        let tx = {
            let mut tasks = self.lock_tasks();
            if let Some(rx) = tasks.get(&key) {
                return (!prefetch).then(|| rx.clone());
            }
            if self.queued.fetch_add(1, Ordering::AcqRel)
                >= self.settings.resolver_queue_size.max(1)
            {
                self.queued.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            let (tx, rx) = watch::channel(None);
            tasks.insert(key.clone(), rx);
            tx
        };
        let rx = tx.subscribe();
        let me = self.clone();
        let question = question.clone();
        tokio::spawn(async move {
            let permit = me.running.clone().acquire_owned().await;
            let resolved = me
                .background(&question, ecs, route, prefetch, context)
                .await;
            drop(permit);
            me.lock_tasks().remove(&key);
            me.queued.fetch_sub(1, Ordering::AcqRel);
            let _ = tx.send(Some(Arc::new(resolved)));
        });
        (!prefetch).then_some(rx)
    }

    async fn prefetch(
        self: Arc<Self>,
        question: Question,
        ecs: Option<ClientSubnet>,
        route: Route,
    ) {
        let _ = self.start_resolution(
            &question,
            ecs,
            route,
            true,
            Arc::new(ResolverContext::default()),
        );
    }

    fn prefetch_cache(&self, question: &Question) -> Arc<dyn ResolverCache> {
        let rc = self.resolver_cache.clone();
        Arc::new(PrefetchCache {
            inner: self.resolver_cache.clone(),
            question: question.clone(),
            closest: Box::new(move |req, ecs| rc.closest_delegation(req, ecs)),
        })
    }

    async fn background(
        self: &Arc<Self>,
        question: &Question,
        ecs: Option<ClientSubnet>,
        route: Route,
        prefetch: bool,
        context: Arc<ResolverContext>,
    ) -> Resolved {
        let cache: Arc<dyn ResolverCache> = if prefetch {
            self.prefetch_cache(question)
        } else {
            self.resolver_cache.clone()
        };
        let dnssec = self.dnssec_validation;
        let work = async {
            match route {
                Route::Default => {
                    self.default_resolve(question, cache, ecs.clone(), dnssec, context)
                        .await
                }
                Route::Forced => self
                    .resolver
                    .resolve(question, cache, ecs.clone(), dnssec, context)
                    .await
                    .map_err(|e| e.to_string()),
                Route::Conditional(fwds) => {
                    self.clone()
                        .conditional_resolve(question.clone(), ecs.clone(), cache, fwds, context)
                        .await
                }
            }
        };
        let outcome = match tokio::time::timeout(RECURSIVE_RESOLUTION_TIMEOUT, work).await {
            Ok(Ok(r))
                if matches!(
                    r.message.rcode,
                    Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
                ) =>
            {
                Ok(r)
            }
            Ok(Ok(r)) => Err(format!(
                "all name servers failed to answer {question}; last response RCODE={}{}",
                r.message.rcode,
                r.server.map(|s| format!(" from {s}")).unwrap_or_default()
            )),
            Ok(Err(e)) => Err(e),
            Err(_) => Err(format!("resolving {question} timed out")),
        };
        match outcome {
            Ok(r) => Resolved {
                cd_message: r.message.clone(),
                message: r.message,
                extended_errors: r.extended_errors,
                server: r.server.map(|s| s.to_string()),
            },
            Err(e) => {
                tracing::debug!(%question, "resolution failed: {e}");
                let serve_stale = self.cache.settings().serve_stale;
                let mut req = Message::query(0, question.clone());
                req.header.cd = dnssec;
                req.edns = Some(Edns {
                    udp_payload_size: self.udp_payload_size,
                    dnssec_ok: dnssec,
                    ..Edns::default()
                });
                match self.query_cache(&req, ecs.as_ref(), serve_stale, serve_stale) {
                    Some(m) if !dnssec || m.header.ad => Resolved {
                        cd_message: m.clone(),
                        message: m,
                        extended_errors: Vec::new(),
                        server: None,
                    },
                    Some(m) => {
                        // The cached response may be bogus (a bad cache entry, read with CD).
                        let bogus = |records: &[ResourceRecord]| {
                            records.iter().any(|r| {
                                !matches!(
                                    r.dnssec,
                                    DnssecStatus::Disabled
                                        | DnssecStatus::Secure
                                        | DnssecStatus::Insecure
                                        | DnssecStatus::Indeterminate
                                )
                            })
                        };
                        let failed =
                            !is_positive(m.rcode) || bogus(&m.answers) || bogus(&m.authority);
                        if failed {
                            let options = m
                                .edns
                                .as_ref()
                                .map(|e| {
                                    e.options
                                        .iter()
                                        .filter(|o| matches!(o, EdnsOption::ExtendedError { .. }))
                                        .cloned()
                                        .collect()
                                })
                                .unwrap_or_default();
                            Resolved {
                                message: Message {
                                    header: Header {
                                        qr: true,
                                        rd: true,
                                        ra: true,
                                        cd: dnssec,
                                        ..Header::default()
                                    },
                                    rcode: Rcode::SERVFAIL,
                                    questions: vec![question.clone()],
                                    edns: Some(Edns {
                                        udp_payload_size: self.udp_payload_size,
                                        dnssec_ok: dnssec,
                                        options,
                                        ..Edns::default()
                                    }),
                                    ..Message::default()
                                },
                                cd_message: m,
                                extended_errors: Vec::new(),
                                server: None,
                            }
                        } else {
                            Resolved {
                                cd_message: m.clone(),
                                message: m,
                                extended_errors: Vec::new(),
                                server: None,
                            }
                        }
                    }
                    None => {
                        let m = Message {
                            header: Header {
                                qr: true,
                                rd: true,
                                ra: true,
                                cd: dnssec,
                                ..Header::default()
                            },
                            rcode: Rcode::SERVFAIL,
                            questions: vec![question.clone()],
                            edns: Some(Edns {
                                udp_payload_size: self.udp_payload_size,
                                dnssec_ok: dnssec,
                                options: vec![ede(EDE_OTHER, "Resolver exception")],
                                ..Edns::default()
                            }),
                            ..Message::default()
                        };
                        Resolved {
                            cd_message: m.clone(),
                            message: m,
                            extended_errors: Vec::new(),
                            server: None,
                        }
                    }
                }
            }
        }
    }

    /// Forwarders if configured, else iterative
    /// resolution.
    async fn default_resolve(
        &self,
        question: &Question,
        cache: Arc<dyn ResolverCache>,
        ecs: Option<ClientSubnet>,
        dnssec: bool,
        context: Arc<ResolverContext>,
    ) -> Result<Resolution, String> {
        if let Some(client) = &self.private_ptr
            && is_private_reverse(&question.name)
        {
            return forward_resolve(client, question, cache, ecs)
                .await
                .map_err(|e| e.to_string());
        }
        let result = if self.forwarders.is_none() {
            self.resolver
                .resolve(question, cache, ecs.clone(), dnssec, context)
                .await
                .map_err(|e| e.to_string())
        } else {
            self.forward(question, cache, ecs.clone(), dnssec).await
        };
        match (&self.fallback, &result) {
            (Some(fb), Err(_)) => self.ask_fallback(fb, question, ecs, result).await,
            (Some(fb), Ok(r)) if !is_positive(r.message.rcode) => {
                self.ask_fallback(fb, question, ecs, result).await
            }
            _ => result,
        }
    }

    /// The fallback servers' answer, else the first attempt's.
    async fn ask_fallback(
        &self,
        fallback: &DnsClient,
        question: &Question,
        ecs: Option<ClientSubnet>,
        first: Result<Resolution, String>,
    ) -> Result<Resolution, String> {
        // The first attempt's failure is cached by now; read past it.
        let cache = self.prefetch_cache(question);
        match forward_resolve(fallback, question, cache, ecs).await {
            Ok(r) if is_positive(r.message.rcode) => {
                tracing::debug!(%question, "answered by the fallback servers");
                Ok(r)
            }
            _ => first,
        }
    }

    /// The client for a FWD record's forwarder, kept so its resolved address is reused.
    fn fwd_client(&self, fwd: &Fwd) -> Result<Arc<DnsClient>, String> {
        let now = std::time::Instant::now();
        let mut clients = self.fwd_clients.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((c, used)) = clients.get_mut(fwd) {
            *used = now;
            return Ok(c.clone());
        }
        let protocol = fwd_protocol(fwd.protocol);
        let mut server = NameServerAddress::parse(&fwd.forwarder)
            .map_err(|e| format!("invalid forwarder {}: {e}", fwd.forwarder))?;
        if server.protocol() != protocol {
            server = server
                .with_protocol(protocol)
                .map_err(|e| format!("invalid forwarder {}: {e}", fwd.forwarder))?;
        }
        let mut settings = self.client_settings.clone();
        // FWD records keep Technitium's ordering; their outcomes are recorded, never acted on.
        settings.strategy = Strategy::Legacy;
        // A FWD record's own switch decides, whatever the server setting.
        settings.dnssec_validation = fwd.dnssec_validation;
        let kind = match fwd.proxy_type {
            ForwarderProxyType::HTTP => Some(netronym_client::ProxyKind::Http),
            ForwarderProxyType::SOCKS5 => Some(netronym_client::ProxyKind::Socks5),
            _ => None,
        };
        let proxy = match (kind, &fwd.proxy) {
            (Some(kind), Some(p)) => {
                let endpoint = match p.address.parse::<IpAddr>() {
                    Ok(ip) => netronym_client::Endpoint::Ip(std::net::SocketAddr::new(ip, p.port)),
                    Err(_) => netronym_client::Endpoint::Domain(netronym_client::DomainEndpoint {
                        host: p.address.clone(),
                        port: p.port,
                    }),
                };
                let credentials =
                    (!p.username.is_empty()).then(|| (p.username.clone(), p.password.clone()));
                // FWD record proxies have no bypass list.
                Some(Arc::new(
                    netronym_client::Proxy::new(kind, endpoint, credentials)
                        .with_bypass_list(Vec::new()),
                ))
            }
            _ if fwd.proxy_type == ForwarderProxyType::NO_PROXY => None,
            _ => self.client_settings.proxy.clone(),
        };
        settings.resolver = if proxy.is_some() {
            Arc::new(netronym_client::SystemResolver)
        } else {
            self.host_resolver.clone()
        };
        settings.proxy = proxy;
        // Statistics of its own, whatever global forwarder has the same address: the outcomes
        // through this proxy must not open that one's breaker, and nothing probes this one.
        let entry = self
            .health
            .passive_entry(&fwd_health_key(&server, fwd), "conditional");
        let client = Arc::new(DnsClient::from_upstreams(
            vec![netronym_client::Upstream::new(
                server,
                UpstreamOptions::default(),
                Some(entry),
            )],
            settings,
        ));
        if clients.len() >= MAX_FWD_CLIENTS {
            clients.clear();
        }
        clients.insert(fwd.clone(), (client.clone(), now));
        Ok(client)
    }

    /// Resolves through one conditional forwarder. `zone_cut` is the FWD record's owner.
    async fn conditional_one(
        self: Arc<Self>,
        question: Question,
        ecs: Option<ClientSubnet>,
        cache: Arc<dyn ResolverCache>,
        zone_cut: Name,
        fwd: Fwd,
        context: Arc<ResolverContext>,
    ) -> Result<Resolution, String> {
        if fwd.forwarder.eq_ignore_ascii_case("this-server") {
            return self
                .default_resolve(&question, cache, ecs, fwd.dnssec_validation, context)
                .await;
        }
        let client = self.fwd_client(&fwd)?;
        forward_resolve_within(&client, &question, cache, ecs, zone_cut)
            .await
            .map_err(|e| e.to_string())
    }

    /// FWD records by ascending priority;
    /// the forwarders of one priority are asked at once and the first positive answer wins.
    pub async fn conditional_resolve(
        self: Arc<Self>,
        question: Question,
        ecs: Option<ClientSubnet>,
        cache: Arc<dyn ResolverCache>,
        fwds: Arc<Vec<ResourceRecord>>,
        context: Arc<ResolverContext>,
    ) -> Result<Resolution, String> {
        let mut groups: BTreeMap<u8, Vec<(Name, Fwd)>> = BTreeMap::new();
        for r in fwds.iter() {
            if let Rdata::Fwd(f) = &r.rdata {
                groups
                    .entry(f.priority)
                    .or_default()
                    .push((r.name.clone(), f.clone()));
            }
        }
        if groups.is_empty() {
            return Err(format!("no conditional forwarders for {question}"));
        }
        let mut cache = cache;
        let mut last: Option<Resolution> = None;
        let mut last_error: Option<String> = None;
        for group in groups.into_values() {
            match self
                .clone()
                .concurrent_conditional(&question, &ecs, &cache, group, &context)
                .await
            {
                Ok(r) if is_positive(r.message.rcode) => return Ok(r),
                Ok(r) => last = Some(r),
                Err(e) => last_error = Some(e),
            }
            // Keep lower priority forwarders from reading the failure just cached.
            cache = self.prefetch_cache(&question);
        }
        match (last, last_error) {
            (Some(r), _) => Ok(r),
            (None, Some(e)) => Err(e),
            (None, None) => Err(format!("no conditional forwarders for {question}")),
        }
    }

    async fn concurrent_conditional(
        self: Arc<Self>,
        question: &Question,
        ecs: &Option<ClientSubnet>,
        cache: &Arc<dyn ResolverCache>,
        group: Vec<(Name, Fwd)>,
        context: &Arc<ResolverContext>,
    ) -> Result<Resolution, String> {
        let mut tasks = tokio::task::JoinSet::new();
        for (zone_cut, fwd) in group {
            tasks.spawn(self.clone().conditional_one(
                question.clone(),
                ecs.clone(),
                cache.clone(),
                zone_cut,
                fwd,
                context.clone(),
            ));
        }
        let mut last: Option<Resolution> = None;
        let mut last_error: Option<String> = None;
        while let Some(done) = tasks.join_next().await {
            match done {
                Ok(Ok(r)) if is_positive(r.message.rcode) => return Ok(r),
                Ok(Ok(mut r)) => {
                    // Extended errors of earlier failures travel with the last response.
                    if let Some(prev) = last.take() {
                        r.extended_errors.splice(0..0, prev.extended_errors);
                    }
                    last = Some(r);
                }
                Ok(Err(e)) => last_error = Some(e),
                Err(e) => last_error = Some(e.to_string()),
            }
        }
        match (last, last_error) {
            (Some(r), _) => Ok(r),
            (None, Some(e)) => Err(e),
            (None, None) => Err(format!("no conditional forwarders for {question}")),
        }
    }

    /// The forwarding half of the default recursive resolution.
    async fn forward(
        &self,
        question: &Question,
        cache: Arc<dyn ResolverCache>,
        ecs: Option<ClientSubnet>,
        dnssec: bool,
    ) -> Result<Resolution, String> {
        let Some(client) = &self.forwarders else {
            return Err("no forwarders".into());
        };
        let client = if client.settings().dnssec_validation == dnssec {
            std::borrow::Cow::Borrowed(client)
        } else {
            std::borrow::Cow::Owned(client.with_settings(ClientSettings {
                dnssec_validation: dnssec,
                ..client.settings().clone()
            }))
        };
        let r = forward_resolve(&client, question, cache, ecs.clone())
            .await
            .map_err(|e| e.to_string())?;
        if let Some(c) = &self.upstream_checks {
            c.maybe_check(&client, question, ecs.is_some(), &r);
        }
        Ok(r)
    }

    fn prepare(&self, request: &Message, r: &Resolved) -> Message {
        crate::pipeline::meta::note(|m| {
            m.upstream = r.server.clone();
            m.dnssec = Some(r.message.header.ad);
        });
        let response = if request.header.cd {
            &r.cd_message
        } else {
            &r.message
        };
        let rcode = match response.rcode {
            Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN => response.rcode,
            _ => Rcode::SERVFAIL,
        };
        let dnssec_ok = self.dnssec_validation && request.dnssec_ok();
        // DNSSEC records are kept only for DNSSEC-OK requests.
        let keep = |rr: &&netronym_proto::ResourceRecord, authority: bool| {
            dnssec_ok
                || !(rr.rtype == Rtype::RRSIG
                    || (authority && matches!(rr.rtype, Rtype::NSEC | Rtype::NSEC3)))
        };
        // AD: every answer record (or, without answers, every authority record) is secure.
        // RRSIG records are not counted: their status can differ from the RRset's.
        let all_secure = |records: &[ResourceRecord]| {
            records
                .iter()
                .filter(|r| r.rtype != Rtype::RRSIG)
                .all(|r| r.dnssec == DnssecStatus::Secure)
        };
        let ad = if !response.answers.is_empty() {
            all_secure(&response.answers)
        } else {
            !response.authority.is_empty() && all_secure(&response.authority)
        };
        let answers = response
            .answers
            .iter()
            .filter(|rr| keep(rr, false))
            .cloned()
            .collect();
        let authority = response
            .authority
            .iter()
            .filter(|rr| keep(rr, true))
            .cloned()
            .collect();
        let additional = response
            .additional
            .iter()
            .filter(|rr| dnssec_ok || !matches!(rr.rtype, Rtype::RRSIG | Rtype::DNSKEY))
            .cloned()
            .collect();
        let edns = request.edns.as_ref().map(|_| {
            let mut options = Vec::new();
            let mut found_ecs = false;
            if let Some(e) = &response.edns {
                for o in &e.options {
                    match o {
                        EdnsOption::ExtendedError { .. } => options.push(o.clone()),
                        EdnsOption::ClientSubnet(c) => {
                            found_ecs = true;
                            if let Some(req) = request_ecs(request) {
                                options.push(EdnsOption::ClientSubnet(ClientSubnet::new(
                                    req.address,
                                    req.source_prefix,
                                    c.scope_prefix,
                                )));
                            }
                        }
                        _ => {}
                    }
                }
            }
            if !found_ecs && let Some(req) = request_ecs(request) {
                options.push(EdnsOption::ClientSubnet(ClientSubnet::new(
                    req.address,
                    req.source_prefix,
                    0,
                )));
            }
            options.extend(r.extended_errors.iter().map(ExtendedError::option));
            Edns {
                udp_payload_size: self.udp_payload_size,
                dnssec_ok,
                options,
                ..Edns::default()
            }
        });
        Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode: Opcode::QUERY,
                rd: true,
                ra: true,
                ad,
                cd: request.header.cd,
                ..Header::default()
            },
            rcode,
            questions: request.questions.clone(),
            answers,
            authority,
            additional,
            edns,
        }
    }

    /// SERVFAIL with an "Other" extended error.
    fn failure(&self, request: &Message, text: &str) -> Message {
        Message {
            header: Header {
                id: request.header.id,
                qr: true,
                opcode: Opcode::QUERY,
                rd: request.header.rd,
                ra: true,
                cd: request.header.cd,
                ..Header::default()
            },
            rcode: Rcode::SERVFAIL,
            questions: request.questions.clone(),
            edns: request.edns.as_ref().map(|_| Edns {
                udp_payload_size: self.udp_payload_size,
                dnssec_ok: self.dnssec_validation && request.dnssec_ok(),
                options: vec![ede(EDE_OTHER, text)],
                ..Edns::default()
            }),
            ..Message::default()
        }
    }
}
