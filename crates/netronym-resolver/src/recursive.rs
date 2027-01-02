//! Iterative resolution from the root.
//!
//! Derived from TechnitiumLibrary `Dns/DnsClient.cs` `RecursiveResolveAsync`,
//! `GetRootServersUsingRootHintsAsync`, `ResolveQueryAsync`, the zone cut sanitizers and
//! `GetMinimalResponseWithoutNSAndGlue`, plus `NameServerAddress.GetNameServersFromResponse` and
//! `DnsQuestionRecord`'s QNAME minimisation. Behavior:
//!
//! - A stack of resolution frames: resolving a name server's address pushes a frame, at most
//!   `max_stack_count` (16) deep; at most 16 referrals per frame and 8 name servers tried per
//!   referral (NXNSAttack/NRDelegationAttack mitigation); at most 100 outbound request batches per
//!   resolution.
//! - The cache is consulted at each step and returns the closest known delegation; the root is
//!   primed from the embedded hints (RFC 9609) only when nothing is cached.
//! - Name servers with known addresses are queried together through [`DnsClient`] (performance
//!   ordering, fallbacks); responses are trimmed to the zone cut (bailiwick), and a referral back to
//!   the same zone marks the server misconfigured (RFC 9520).
//! - QNAME minimisation (RFC 9156) with A queries for intermediate labels, giving up for names
//!   starting with `_` or longer than 10 minimised labels, and re-asking the full question on
//!   NXDOMAIN or unexpected answers.
//! - Unresolved name servers seen in referrals are looked up in the background after an answer
//!   (at most 4 per referral).
//!
//! - DNSSEC validation (the `validate` module) per frame: each frame tracks whether it validates
//!   and the DS records of its zone cut, takes DS from referrals, pushes a DS frame when a
//!   delegation came without one, and turns validation off below a proven unsigned delegation.
//!   Responses that fail validation are skipped like misbehaving servers and end as bad cache.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use netronym_client::DnssecFailure;
use netronym_client::client::Rejection;
use netronym_client::metadata::NameServerMetadata;
use netronym_client::proxy::Proxy;
use netronym_client::{
    ClientError, ClientSettings, ConnectionPool, DnsClient, Ipv6Mode, NameServerAddress, Protocol,
    TlsSettings,
};
use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::net::Subnet;
use netronym_proto::{
    DnssecStatus, Header, Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype,
};

use crate::cache::{
    DnsCache, EDE_NETWORK_ERROR, EDE_NO_REACHABLE_AUTHORITY, EDE_OTHER, EDE_RESOLVER_LIMIT_REACHED,
    ExtendedError, QueryOptions, first_authority, response_scope,
};
use crate::roothints;

pub const MAX_DELEGATION_HOPS: usize = 16;
pub const MAX_CNAME_HOPS: usize = 16;
pub const MAX_NS_TO_QUERY_PER_REFERRAL: usize = 8;
pub const MAX_ASYNC_NS_RESOLUTIONS_PER_REFERRAL: usize = 4;
pub const MAX_OUTBOUND_REQUESTS: i32 = 100;
const MAX_MINIMISE_COUNT: usize = 10;
const NS_RESOLUTION_TIMEOUT: Duration = Duration::from_secs(60);
/// Cap on remembered per-name-server statistics.
const MAX_METADATA_ENTRIES: usize = 50_000;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Where the resolver reads cached data and stores responses. The server
/// layers its authoritative zones on top of the [`DnsCache`].
pub trait ResolverCache: Send + Sync {
    fn query(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message>;
    fn cache_response(
        &self,
        response: &Message,
        zone_cut: Option<&Name>,
        ecs: Option<Subnet>,
        errors: &[ExtendedError],
    );
    fn cache_failure(&self, question: &Question, ecs: Option<Subnet>, errors: &[ExtendedError]);
    /// Caches a response that failed DNSSEC validation.
    fn cache_bad(&self, response: &Message, ecs: Option<Subnet>, errors: &[ExtendedError]);

    /// [`ResolverCache::query`] for use during resolution: the
    /// server's cache also resolves names in conditional forwarder zones here.
    fn query_resolving<'a>(
        &'a self,
        request: &'a Message,
        ecs: Option<&'a ClientSubnet>,
        opts: QueryOptions,
    ) -> BoxFuture<'a, Option<Message>> {
        Box::pin(async move { self.query(request, ecs, opts) })
    }
}

impl ResolverCache for DnsCache {
    fn query(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message> {
        DnsCache::query(self, request, ecs, opts)
    }

    fn cache_response(
        &self,
        response: &Message,
        zone_cut: Option<&Name>,
        ecs: Option<Subnet>,
        errors: &[ExtendedError],
    ) {
        DnsCache::cache_response(self, response, zone_cut, ecs, errors);
    }

    fn cache_failure(&self, question: &Question, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        DnsCache::cache_failure(self, question, ecs, errors);
    }

    fn cache_bad(&self, response: &Message, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        DnsCache::cache_bad_response(self, response, ecs, errors);
    }
}

/// Finds the closest delegation for a request.
pub type ClosestDelegationFn =
    Box<dyn Fn(&Message, Option<&ClientSubnet>) -> Option<Message> + Send + Sync>;

/// Wraps a cache so a prefetch refreshes `question` instead of answering it from cache.
pub struct PrefetchCache {
    pub inner: Arc<dyn ResolverCache>,
    pub question: Question,
    /// Returns the closest delegation for the prefetch question.
    pub closest: ClosestDelegationFn,
}

impl ResolverCache for PrefetchCache {
    fn query(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message> {
        if let Some(q) = request.question()
            && q.name == self.question.name
            && q.qtype == self.question.qtype
            && q.qclass == self.question.qclass
        {
            if !opts.find_closest_name_servers {
                return None;
            }
            return (self.closest)(request, ecs);
        }
        self.inner.query(request, ecs, opts)
    }

    fn query_resolving<'a>(
        &'a self,
        request: &'a Message,
        ecs: Option<&'a ClientSubnet>,
        opts: QueryOptions,
    ) -> BoxFuture<'a, Option<Message>> {
        if let Some(q) = request.question()
            && q.name == self.question.name
            && q.qtype == self.question.qtype
            && q.qclass == self.question.qclass
        {
            return Box::pin(async move { self.query(request, ecs, opts) });
        }
        self.inner.query_resolving(request, ecs, opts)
    }

    fn cache_response(
        &self,
        response: &Message,
        zone_cut: Option<&Name>,
        ecs: Option<Subnet>,
        errors: &[ExtendedError],
    ) {
        self.inner.cache_response(response, zone_cut, ecs, errors);
    }

    fn cache_failure(&self, question: &Question, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        self.inner.cache_failure(question, ecs, errors);
    }

    fn cache_bad(&self, response: &Message, ecs: Option<Subnet>, errors: &[ExtendedError]) {
        self.inner.cache_bad(response, ecs, errors);
    }
}

/// Recursive resolver settings.
/// A local copy of the root zone served on this host (RFC 8806), used for the root zone cut
/// while `usable` says the copy is current and verified.
#[derive(Clone)]
pub struct LocalRoot {
    pub server: NameServerAddress,
    pub usable: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl std::fmt::Debug for LocalRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRoot")
            .field("server", &self.server)
            .field("usable", &(self.usable)())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct RecursiveSettings {
    pub ipv6_mode: Ipv6Mode,
    pub udp_payload_size: u16,
    pub randomize_name: bool,
    pub qname_minimization: bool,
    pub retries: u32,
    pub timeout: Duration,
    pub concurrency: usize,
    pub max_stack_count: usize,
    pub minimal_response: bool,
    pub async_ns_resolution: bool,
    pub proxy: Option<Arc<Proxy>>,
    pub tls: Arc<TlsSettings>,
    pub pool: Arc<ConnectionPool>,
    /// Root servers to prime from; the embedded hints when empty (tests point this elsewhere).
    pub root_servers: Vec<NameServerAddress>,
    /// Port used for name servers learned from referrals (53; tests use another).
    pub name_server_port: u16,
    /// Accept loopback glue.
    pub allow_loopback_glue: bool,
    /// DS records of the root to validate from; the IANA root anchors when `None` (tests use
    /// their own root).
    pub trust_anchors: Option<Arc<Vec<ResourceRecord>>>,
    /// RFC 8806 local root.
    pub local_root: Option<LocalRoot>,
    /// Local addresses queries go out from.
    pub source: netronym_client::SourceAddresses,
}

impl Default for RecursiveSettings {
    fn default() -> Self {
        RecursiveSettings {
            ipv6_mode: Ipv6Mode::Disabled,
            udp_payload_size: netronym_proto::edns::DEFAULT_UDP_PAYLOAD_SIZE,
            randomize_name: false,
            qname_minimization: true,
            retries: 2,
            timeout: Duration::from_millis(1500),
            concurrency: 2,
            max_stack_count: 16,
            minimal_response: true,
            async_ns_resolution: true,
            proxy: None,
            tls: TlsSettings::system(),
            pool: ConnectionPool::global(),
            root_servers: Vec::new(),
            name_server_port: 53,
            allow_loopback_glue: false,
            trust_anchors: None,
            local_root: None,
            source: netronym_client::SourceAddresses::default(),
        }
    }
}

/// A finished resolution.
#[derive(Debug, Clone)]
pub struct Resolution {
    pub message: Message,
    pub extended_errors: Vec<ExtendedError>,
    pub server: Option<NameServerAddress>,
    /// The upstream that gave the answer, as registered with the client (`server` may have been
    /// rewritten, for example by a fallback to TCP); `None` from the cache, or without a health
    /// registry.
    pub upstream: Option<std::sync::Arc<netronym_client::health::UpstreamEntry>>,
    /// The whole answer, every CNAME hop included, came from `server` over the network: none of
    /// it from the cache or another server, and no hop left unresolved.
    pub one_server: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolveErrorKind {
    LimitReached,
    NoResponse,
    Priming,
    /// DNSSEC validation failed.
    Dnssec,
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("{message}")]
pub struct ResolveError {
    pub kind: ResolveErrorKind,
    pub message: String,
    pub extended_errors: Vec<ExtendedError>,
}

const VALIDATIONS_PER_SUSPENSION: i32 = 8;
const VALIDATION_SUSPENSIONS: i32 = 16;

/// What [`ResolverContext::take_validation`] allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationStep {
    Go,
    /// Go after yielding to other tasks.
    Yield,
    /// The resolution has done too many signature validations.
    Exhausted,
}

/// Shared per-resolution limits: outbound requests, and the
/// KeyTrap and NSEC3 hashing limits of DNSSEC validation.
#[derive(Debug)]
pub struct ResolverContext {
    outbound: AtomicI32,
    validations: AtomicI32,
    crypto: Mutex<netronym_dnssec::CryptoBudget>,
    nsec3: Mutex<netronym_dnssec::Nsec3Budget>,
}

impl Default for ResolverContext {
    fn default() -> Self {
        ResolverContext {
            outbound: AtomicI32::new(MAX_OUTBOUND_REQUESTS),
            validations: AtomicI32::new(VALIDATIONS_PER_SUSPENSION * VALIDATION_SUSPENSIONS),
            crypto: Mutex::default(),
            nsec3: Mutex::default(),
        }
    }
}

impl ResolverContext {
    /// Counts one RRSIG check against the KeyTrap limit.
    pub fn take_validation(&self) -> ValidationStep {
        let left = self.validations.fetch_sub(1, Ordering::Relaxed);
        if left <= 0 {
            ValidationStep::Exhausted
        } else if left < VALIDATIONS_PER_SUSPENSION * VALIDATION_SUSPENSIONS
            && left % VALIDATIONS_PER_SUSPENSION == 0
        {
            ValidationStep::Yield
        } else {
            ValidationStep::Go
        }
    }

    /// The failed-signature budget.
    pub fn crypto(&self) -> std::sync::MutexGuard<'_, netronym_dnssec::CryptoBudget> {
        self.crypto.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The NSEC3 hashing budget.
    pub fn nsec3(&self) -> std::sync::MutexGuard<'_, netronym_dnssec::Nsec3Budget> {
        self.nsec3.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn take_outbound(&self) -> bool {
        self.outbound.fetch_sub(1, Ordering::Relaxed) > 0
    }

    fn exhausted(&self) -> bool {
        self.outbound.load(Ordering::Relaxed) < 1
    }
}

/// A question with QNAME minimisation state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Q {
    name: Name,
    qtype: Rtype,
    qclass: netronym_proto::Rclass,
    zone_cut: Option<Name>,
    minimized: Option<Name>,
}

impl Q {
    fn new(q: &Question, minimize: bool) -> Self {
        let mut q = Q {
            name: q.name.clone(),
            qtype: q.qtype,
            qclass: q.qclass,
            zone_cut: None,
            minimized: None,
        };
        if minimize {
            q.set_zone_cut(Some(Name::root()));
        }
        q
    }

    fn set_zone_cut(&mut self, cut: Option<Name>) {
        self.minimized = cut.as_ref().and_then(|c| {
            let n = self.name.label_count();
            let z = c.label_count();
            if n <= z || !self.name.is_subdomain_of(c) {
                return None;
            }
            let m = self.name.trim_to(z + 1);
            let underscore = m.first_label().is_some_and(|l| l.first() == Some(&b'_'));
            (!underscore && m.label_count() <= MAX_MINIMISE_COUNT).then_some(m)
        });
        self.zone_cut = if self.minimized.is_some() { cut } else { None };
    }

    fn active(&self) -> bool {
        self.zone_cut.is_some()
    }

    fn minimized_type(&self) -> Rtype {
        match self.qtype {
            Rtype::DS | Rtype::AAAA => self.qtype,
            _ => Rtype::A,
        }
    }

    fn minimized_name(&self) -> &Name {
        self.minimized.as_ref().unwrap_or(&self.name)
    }

    fn wire(&self) -> Question {
        if self.active() {
            Question {
                name: self.minimized_name().clone(),
                qtype: self.minimized_type(),
                qclass: self.qclass,
            }
        } else {
            self.plain()
        }
    }

    fn plain(&self) -> Question {
        Question {
            name: self.name.clone(),
            qtype: self.qtype,
            qclass: self.qclass,
        }
    }

    /// The step after a NODATA/NXDOMAIN/failure with minimisation on: `true` to requery.
    fn advance(&mut self) -> bool {
        if !self.active() {
            return false;
        }
        if self.name == *self.minimized_name() {
            if self.qtype == self.minimized_type() {
                return false;
            }
            self.set_zone_cut(None);
        } else {
            let next = self.minimized.clone();
            self.set_zone_cut(next);
        }
        true
    }
}

#[derive(Debug, Clone, Default)]
struct Frame {
    q: Option<Q>,
    zone_cut: Option<Name>,
    servers: Vec<NameServerAddress>,
    index: usize,
    referral_limit: usize,
    hop_count: usize,
    last_response: Option<Resolution>,
    last_error: Option<String>,
    /// Set with `last_error` when the last failure was a DNSSEC validation failure.
    last_dnssec: Option<Box<DnssecFailure>>,
    /// Responses for this frame are validated.
    dnssec: bool,
    /// DS records of the current zone cut.
    last_ds: Option<Arc<Vec<ResourceRecord>>>,
}

impl Frame {
    fn q(&self) -> &Q {
        // Every frame is created with a question.
        self.q
            .as_ref()
            .unwrap_or_else(|| unreachable!("frame without question"))
    }

    fn q_mut(&mut self) -> &mut Q {
        self.q
            .as_mut()
            .unwrap_or_else(|| unreachable!("frame without question"))
    }
}

pub fn sanitize_answer_for_zone_cut(mut m: Message, cut: &Name) -> Message {
    if !cut.is_root() {
        m.answers.retain(|r| r.name.is_subdomain_of(cut));
    }
    m
}

pub fn sanitize_authority_for_zone_cut(mut m: Message, cut: &Name) -> Message {
    if cut.is_root() || m.authority.is_empty() {
        return m;
    }
    let outside = m
        .authority
        .iter()
        .any(|r| matches!(r.rtype, Rtype::SOA | Rtype::NS) && !r.name.is_subdomain_of(cut));
    if !outside {
        return m;
    }
    let soa_outside = m.rcode == Rcode::NXDOMAIN
        && first_authority(&m)
            .is_some_and(|f| f.rtype == Rtype::SOA && !f.name.is_subdomain_of(cut));
    m.authority.retain(|r| r.name.is_subdomain_of(cut));
    if soa_outside {
        m.rcode = Rcode::NOERROR;
    }
    m
}

pub fn sanitize_additional_for_zone_cut(mut m: Message, cut: &Name) -> Message {
    if !cut.is_root() {
        m.additional.retain(|r| r.name.is_subdomain_of(cut));
    }
    m
}

/// Drops referral NS/DS and their glue, and
/// additional records whose DNSSEC status is neither secure, insecure nor disabled.
pub fn minimal_response(mut m: Message) -> Message {
    let usable = |r: &ResourceRecord| {
        matches!(
            r.dnssec,
            DnssecStatus::Disabled | DnssecStatus::Secure | DnssecStatus::Insecure
        )
    };
    let has_ns = m.authority.iter().any(|r| r.rtype == Rtype::NS);
    if has_ns {
        let targets: Vec<Name> = m
            .authority
            .iter()
            .filter_map(|r| match &r.rdata {
                Rdata::Ns(t) => Some(t.clone()),
                _ => None,
            })
            .collect();
        m.authority.retain(|r| match &r.rdata {
            Rdata::Ns(_) | Rdata::Ds(_) => false,
            Rdata::Rrsig(s) => !matches!(s.type_covered, Rtype::NS | Rtype::DS),
            _ => true,
        });
        // Glue (and its RRSIGs) for the removed name servers; records without a status are kept
        // as glue checks only (they were not validated).
        m.additional.retain(|r| {
            let glue = matches!(r.rtype, Rtype::A | Rtype::AAAA | Rtype::RRSIG)
                && targets.contains(&r.name);
            !glue && (r.dnssec == DnssecStatus::Unknown || usable(r))
        });
    } else if m
        .additional
        .iter()
        .any(|r| r.dnssec != DnssecStatus::Unknown && !usable(r))
    {
        m.additional
            .retain(|r| r.dnssec == DnssecStatus::Unknown || usable(r));
    }
    m
}

/// A cache of per-name-server statistics shared across resolutions.
#[derive(Debug, Default)]
struct MetadataStore {
    map: Mutex<HashMap<Name, Arc<NameServerMetadata>>>,
}

impl MetadataStore {
    fn get(&self, ns: &Name) -> Arc<NameServerMetadata> {
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() > MAX_METADATA_ENTRIES {
            m.clear();
        }
        m.entry(ns.to_lowercase()).or_default().clone()
    }
}

/// The recursive resolver. Cheap to clone.
#[derive(Clone)]
pub struct RecursiveResolver {
    settings: Arc<RecursiveSettings>,
    metadata: Arc<MetadataStore>,
}

impl std::fmt::Debug for RecursiveResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecursiveResolver").finish_non_exhaustive()
    }
}

fn ns_address(host: &Name, ip: Option<IpAddr>, port: u16) -> Option<NameServerAddress> {
    let h = host.to_string();
    let h = h.trim_end_matches('.');
    match ip {
        Some(ip) => NameServerAddress::from_domain_and_addr(
            h,
            std::net::SocketAddr::new(ip, port),
            Protocol::Udp,
        )
        .ok(),
        None => NameServerAddress::parse_with_protocol(&format!("{h}:{port}"), Protocol::Udp).ok(),
    }
}

fn host_name(ns: &NameServerAddress) -> Option<Name> {
    ns.domain_endpoint()
        .and_then(|d| Name::from_api_str(&d.host).ok())
}

impl RecursiveResolver {
    pub fn new(settings: RecursiveSettings) -> Self {
        RecursiveResolver {
            settings: Arc::new(settings),
            metadata: Arc::new(MetadataStore::default()),
        }
    }

    pub fn settings(&self) -> &RecursiveSettings {
        &self.settings
    }

    fn client(&self, servers: Vec<NameServerAddress>, dnssec: bool) -> DnsClient {
        let s = &self.settings;
        DnsClient::new(
            servers,
            ClientSettings {
                timeout: s.timeout,
                retries: s.retries,
                concurrency: s.concurrency,
                udp_payload_size: s.udp_payload_size,
                randomize_name: s.randomize_name,
                dnssec_validation: dnssec,
                ipv6_mode: s.ipv6_mode,
                proxy: s.proxy.clone(),
                client_subnet: None,
                tls: s.tls.clone(),
                resolver: Arc::new(netronym_client::SystemResolver),
                pool: s.pool.clone(),
                source: s.source,
                // Authoritative servers are ranked by measured performance, as Technitium does.
                strategy: netronym_client::Strategy::Legacy,
                health: None,
                role: Some(netronym_client::observe::Role::Resolver),
                log_http_status: false,
            },
        )
    }

    fn name_servers_from(
        &self,
        response: &Message,
        filter_loopback: bool,
    ) -> Vec<NameServerAddress> {
        let Some(question) = response.questions.first() else {
            return Vec::new();
        };
        let ipv6 = self.settings.ipv6_mode != Ipv6Mode::Disabled;
        let source = if question.qtype == Rtype::NS
            && response.answers.iter().any(|r| r.rtype == Rtype::NS)
        {
            &response.answers
        } else {
            &response.authority
        };
        let mut out = Vec::new();
        for r in source {
            let Rdata::Ns(target) = &r.rdata else {
                continue;
            };
            if !(r.name.is_root() || question.name.is_subdomain_of(&r.name)) {
                continue;
            }
            if target.is_root() || !target.is_valid_domain_name() {
                continue;
            }
            let metadata = self.metadata.get(target);
            let (mut v4, mut v6) = (false, false);
            for a in response.additional.iter().filter(|a| a.name == *target) {
                let ip = match &a.rdata {
                    Rdata::A(ip) => IpAddr::V4(*ip),
                    Rdata::Aaaa(ip) if ipv6 => IpAddr::V6(*ip),
                    _ => continue,
                };
                if filter_loopback && ip.is_loopback() && !self.settings.allow_loopback_glue {
                    continue;
                }
                if let Some(ns) = ns_address(target, Some(ip), self.settings.name_server_port) {
                    out.push(ns.with_metadata(metadata.clone()));
                    if ip.is_ipv4() {
                        v4 = true;
                    } else {
                        v6 = true;
                    }
                }
            }
            if ((!ipv6 && !v4) || (ipv6 && (!v4 || !v6)))
                && let Some(ns) = ns_address(target, None, self.settings.name_server_port)
            {
                out.push(ns.with_metadata(metadata));
            }
        }
        out
    }

    /// Orders name servers to prefer performance (epsilon-greedy).
    fn order(
        &self,
        mut list: Vec<NameServerAddress>,
        prioritize_with_ip: bool,
    ) -> Vec<NameServerAddress> {
        fastrand::shuffle(&mut list);
        if fastrand::usize(..100) >= 5 {
            list.sort_by(|a, b| a.metadata().net_rtt().total_cmp(&b.metadata().net_rtt()));
        }
        if prioritize_with_ip {
            list.sort_by_key(|n| n.ip_endpoint().is_none());
        }
        if self.settings.ipv6_mode == Ipv6Mode::Preferred {
            sort_prefer_ipv6(&mut list);
        }
        list
    }

    /// The local root service, while its copy of the root zone is usable (RFC 8806: as soon as
    /// it is not, the real root servers are used again).
    fn local_root(&self) -> Option<NameServerAddress> {
        self.settings
            .local_root
            .as_ref()
            .filter(|l| (l.usable)())
            .map(|l| l.server.clone())
    }

    /// Primes the root NS set (RFC 9609).
    async fn root_servers(
        &self,
        cache: Arc<dyn ResolverCache>,
        dnssec: bool,
        context: Arc<ResolverContext>,
    ) -> Result<Vec<NameServerAddress>, ResolveError> {
        let s = &self.settings;
        let hints = if s.root_servers.is_empty() {
            let mut v4 = roothints::ipv4_root_servers();
            let mut v6 = roothints::ipv6_root_servers();
            fastrand::shuffle(&mut v4);
            fastrand::shuffle(&mut v6);
            match s.ipv6_mode {
                Ipv6Mode::Disabled => v4,
                Ipv6Mode::Enabled => {
                    let mut out = Vec::with_capacity(v4.len() + v6.len());
                    let (mut a, mut b) = (v6.into_iter(), v4.into_iter());
                    loop {
                        match (a.next(), b.next()) {
                            (None, None) => break,
                            (x, y) => out.extend(x.into_iter().chain(y)),
                        }
                    }
                    out
                }
                Ipv6Mode::Preferred => {
                    let mut all: Vec<_> = v6.into_iter().chain(v4).collect();
                    fastrand::shuffle(&mut all);
                    all.sort_by_key(|n| !n.ip_endpoint().is_some_and(|a| a.is_ipv6()));
                    all
                }
            }
        } else {
            s.root_servers.clone()
        };
        let client = self.client(hints, dnssec);
        let request = Message {
            header: Header {
                rd: true,
                ..Header::default()
            },
            questions: vec![Question::new(Name::root(), Rtype::NS)],
            edns: Some(Edns {
                udp_payload_size: s.udp_payload_size,
                ..Edns::default()
            }),
            ..Message::default()
        };
        let fail = |message: String| ResolveError {
            kind: ResolveErrorKind::Priming,
            message,
            extended_errors: Vec::new(),
        };
        let m = if dnssec {
            crate::forward::dnssec_resolve(
                &client,
                &Question::new(Name::root(), Rtype::NS),
                cache.clone(),
                None,
                None,
                self.trust_anchors(),
                context,
            )
            .await
            .map_err(|e| fail(format!("root priming query failed: {e}")))?
            .message
        } else {
            let resp = client
                .raw_resolve(&request)
                .await
                .map_err(|e| fail(format!("root priming query failed: {e}")))?;
            let mut m = netronym_client::client::sanitize_answer_for_qname(resp.message);
            m.set_dnssec_status_all(DnssecStatus::Disabled);
            m
        };
        if m.rcode != Rcode::NOERROR {
            return Err(fail(format!("root priming query returned {}", m.rcode)));
        }
        if m.answers.is_empty() || !m.authority.is_empty() || m.additional.is_empty() {
            return Err(fail("root priming response had no usable answer".into()));
        }
        cache.cache_response(&m, None, None, &[]);
        let mut servers = self.name_servers_from(&m, true);
        fastrand::shuffle(&mut servers);
        if s.ipv6_mode == Ipv6Mode::Preferred {
            sort_prefer_ipv6(&mut servers);
        }
        Ok(servers)
    }

    fn addresses_from_cache(
        &self,
        servers: Vec<NameServerAddress>,
        cache: &dyn ResolverCache,
    ) -> Vec<NameServerAddress> {
        let mut out = Vec::with_capacity(servers.len());
        for ns in servers {
            if ns.ip_endpoint().is_some() {
                out.push(ns);
                continue;
            }
            let Some(host) = host_name(&ns) else {
                out.push(ns);
                continue;
            };
            let mut resolved = false;
            let mut types = vec![];
            if self.settings.ipv6_mode != Ipv6Mode::Disabled {
                types.push(Rtype::AAAA);
            }
            types.push(Rtype::A);
            for t in types {
                let req = Message::query(0, Question::new(host.clone(), t));
                if let Some(resp) = cache.query(&req, None, QueryOptions::default())
                    && let Some(first) = resp.answers.first()
                {
                    let ip = match &first.rdata {
                        Rdata::A(a) if t == Rtype::A => IpAddr::V4(*a),
                        Rdata::Aaaa(a) if t == Rtype::AAAA => IpAddr::V6(*a),
                        _ => continue,
                    };
                    resolved = true;
                    out.push(ns.with_ip(ip));
                }
            }
            if !resolved {
                out.push(ns);
            }
        }
        out
    }

    fn pop(stack: &mut Vec<Frame>, cur: &mut Frame) {
        let Some(mut frame) = stack.pop() else { return };
        if frame.last_error.is_none() {
            frame.last_error = cur.last_error.take();
            frame.last_dnssec = cur.last_dnssec.take();
        }
        *cur = frame;
    }

    /// The trust anchors validation starts from.
    fn trust_anchors(&self) -> Arc<Vec<ResourceRecord>> {
        self.settings
            .trust_anchors
            .clone()
            .unwrap_or_else(crate::anchors::root_trust_anchors)
    }

    /// A fresh frame for `q`.
    fn frame(&self, q: Q, dnssec: bool) -> Frame {
        Frame {
            q: Some(q),
            dnssec,
            last_ds: dnssec.then(|| self.trust_anchors()),
            ..Frame::default()
        }
    }

    fn apply_addresses(cur: &mut Frame, answers: &[ResourceRecord]) -> bool {
        for (i, a) in answers.iter().enumerate() {
            let t = a.rtype;
            if !matches!(t, Rtype::A | Rtype::AAAA) {
                continue;
            }
            let ip = |r: &ResourceRecord| match &r.rdata {
                Rdata::A(x) => Some(IpAddr::V4(*x)),
                Rdata::Aaaa(x) => Some(IpAddr::V6(*x)),
                _ => None,
            };
            let Some(first_ip) = ip(a) else { continue };
            let Some(base) = cur.servers.get(cur.index).cloned() else {
                return false;
            };
            cur.servers[cur.index] = base.with_ip(first_ip);
            for extra in answers[i + 1..].iter().filter(|r| r.rtype == t) {
                if let Some(x) = ip(extra) {
                    cur.servers.push(base.with_ip(x));
                    if cur.referral_limit < MAX_NS_TO_QUERY_PER_REFERRAL {
                        cur.referral_limit += 1;
                    }
                }
            }
            return true;
        }
        false
    }

    /// Resolves `question` from the root (`minimalResponse` and `asyncNsResolution` from the
    /// settings). `ecs` is sent to authoritative servers below TLDs for the top-level question
    /// only.
    /// `dnssec` turns on DNSSEC validation.
    pub fn resolve<'a>(
        &'a self,
        question: &'a Question,
        cache: Arc<dyn ResolverCache>,
        ecs: Option<ClientSubnet>,
        dnssec: bool,
        context: Arc<ResolverContext>,
    ) -> BoxFuture<'a, Result<Resolution, ResolveError>> {
        Box::pin(self.resolve_inner(question, cache, ecs, dnssec, context))
    }

    async fn resolve_inner(
        &self,
        question: &Question,
        cache: Arc<dyn ResolverCache>,
        ecs: Option<ClientSubnet>,
        dnssec: bool,
        context: Arc<ResolverContext>,
    ) -> Result<Resolution, ResolveError> {
        let s = self.settings.clone();
        let mut errors: Vec<ExtendedError> = Vec::new();
        let mut async_ns: HashSet<Name> = HashSet::new();
        let ecs_subnet = ecs
            .as_ref()
            .map(|c| Subnet::new(c.address, c.source_prefix));
        let mut stack: Vec<Frame> = Vec::new();
        let mut cur = self.frame(Q::new(question, s.qname_minimization), dnssec);
        let dnssec_error = |message: String, errors: Vec<ExtendedError>| ResolveError {
            kind: ResolveErrorKind::Dnssec,
            message,
            extended_errors: errors,
        };
        let add_error = |errors: &mut Vec<ExtendedError>, e: ExtendedError| {
            if !errors.contains(&e) {
                errors.push(e);
            }
        };
        let finish =
            |mut r: Resolution, errors: &[ExtendedError], async_ns: &HashSet<Name>| -> Resolution {
                for e in errors {
                    if !r.extended_errors.contains(e) {
                        r.extended_errors.push(e.clone());
                    }
                }
                if s.minimal_response {
                    r.message = minimal_response(r.message);
                }
                if s.async_ns_resolution && !async_ns.is_empty() {
                    self.trigger_ns_resolution(async_ns.clone(), cache.clone(), dnssec);
                }
                r
            };

        'stack: loop {
            if stack.len() > s.max_stack_count {
                while !stack.is_empty() {
                    Self::pop(&mut stack, &mut cur);
                }
                let q = cur.q().plain();
                let cut = cur
                    .zone_cut
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default();
                add_error(
                    &mut errors,
                    ExtendedError::new(
                        EDE_RESOLVER_LIMIT_REACHED,
                        format!(
                            "Resolver limit reached (MaxStackCount) for {q} at delegation {cut}."
                        ),
                    ),
                );
                cache.cache_failure(&q, ecs_subnet, &errors);
                return Err(ResolveError {
                    kind: ResolveErrorKind::LimitReached,
                    message: format!(
                        "failed to resolve {q}: resolver limit reached (MaxStackCount) at delegation {cut}"
                    ),
                    extended_errors: errors,
                });
            }

            // Cache lookup for the current frame's question.
            {
                let q = cur.q().plain();
                // DO (with validation on) so DS and proofs come back; no CD, so bad cache
                // entries are not used.
                let request = Message {
                    header: Header {
                        rd: true,
                        ..Header::default()
                    },
                    questions: vec![q.clone()],
                    edns: Some(Edns {
                        udp_payload_size: s.udp_payload_size,
                        dnssec_ok: dnssec,
                        ..Edns::default()
                    }),
                    ..Message::default()
                };
                let top = stack.is_empty();
                let req_ecs = if top { ecs.as_ref() } else { None };
                if let Some(resp) = cache
                    .query_resolving(
                        &request,
                        req_ecs,
                        QueryOptions {
                            find_closest_name_servers: true,
                            ..QueryOptions::default()
                        },
                    )
                    .await
                {
                    let resolution = |m: Message| Resolution {
                        message: m,
                        extended_errors: Vec::new(),
                        server: None,
                        upstream: None,
                        one_server: false,
                    };
                    let skip_ns =
                        |cur: &mut Frame, errors: &mut Vec<ExtendedError>, last_q: &Question| {
                            if last_q.qtype == Rtype::DS {
                                // No DS: the zone is unsigned.
                                cur.dnssec = false;
                                cur.last_ds = None;
                            }
                            if matches!(last_q.qtype, Rtype::A | Rtype::AAAA) {
                                cur.index += 1;
                                let cut = cur
                                    .zone_cut
                                    .as_ref()
                                    .map(ToString::to_string)
                                    .unwrap_or_default();
                                add_error(
                                    errors,
                                    ExtendedError::new(
                                        EDE_NO_REACHABLE_AUTHORITY,
                                        format!(
                                            "Failed to resolve name server {} at delegation {cut}.",
                                            last_q.name.to_lowercase()
                                        ),
                                    ),
                                );
                            }
                        };
                    match resp.rcode {
                        Rcode::NOERROR if !resp.answers.is_empty() => {
                            if top {
                                return Ok(finish(resolution(resp), &errors, &async_ns));
                            }
                            let first = resp
                                .answers
                                .iter()
                                .find(|a| matches!(a.rtype, Rtype::A | Rtype::AAAA | Rtype::DS))
                                .map(|a| a.rtype);
                            match first {
                                Some(Rtype::DS) => {
                                    let r = crate::validate::try_get_ds(&resp, &q.name, &context);
                                    if !r.found {
                                        return Err(dnssec_error(
                                            format!(
                                                "DNSSEC validation failed due to unable to find DS records for owner name: {}",
                                                q.name.to_lowercase()
                                            ),
                                            errors,
                                        ));
                                    }
                                    for e in r.errors {
                                        add_error(&mut errors, e);
                                    }
                                    Self::pop(&mut stack, &mut cur);
                                    match r.ds {
                                        None => {
                                            cur.dnssec = false;
                                            cur.last_ds = None;
                                        }
                                        Some(ds) if !ds.is_empty() => {
                                            cur.last_ds = Some(Arc::new(ds));
                                        }
                                        Some(_) => {}
                                    }
                                }
                                Some(_) => {
                                    Self::pop(&mut stack, &mut cur);
                                    Self::apply_addresses(&mut cur, &resp.answers);
                                }
                                None => {}
                            }
                        }
                        Rcode::NOERROR if !resp.authority.is_empty() => {
                            let first = first_authority(&resp).cloned();
                            if first.as_ref().is_some_and(|f| f.rtype == Rtype::SOA) {
                                if top {
                                    return Ok(finish(resolution(resp), &errors, &async_ns));
                                }
                                Self::pop(&mut stack, &mut cur);
                                skip_ns(&mut cur, &mut errors, &q);
                            } else {
                                let mut next = self.name_servers_from(&resp, false);
                                self.drop_looping(&mut next, &stack);
                                let mut next_cut = first.map(|f| f.name);
                                let (mut next_dnssec, mut next_ds) =
                                    (cur.dnssec, cur.last_ds.clone());
                                if !next.is_empty()
                                    && cur.dnssec
                                    && let Some(cut) = &next_cut
                                {
                                    let r = crate::validate::try_get_ds(&resp, cut, &context);
                                    if r.found {
                                        for e in r.errors {
                                            add_error(&mut errors, e);
                                        }
                                        match r.ds {
                                            None => {
                                                next_dnssec = false;
                                                next_ds = None;
                                            }
                                            Some(ds) if !ds.is_empty() => {
                                                next_ds = Some(Arc::new(ds));
                                            }
                                            Some(_) => {}
                                        }
                                    }
                                }
                                if next.is_empty() {
                                    next_cut = None;
                                    // Look for name servers with glue for a parent zone.
                                    let mut cur_name = q.name.parent();
                                    while let Some(parent) = cur_name {
                                        cur_name = parent.parent();
                                        let preq = Message::query(
                                            0,
                                            Question::new(parent.clone(), Rtype::PARENT_NS),
                                        );
                                        let Some(presp) = cache.query(
                                            &preq,
                                            None,
                                            QueryOptions {
                                                find_closest_name_servers: true,
                                                ..QueryOptions::default()
                                            },
                                        ) else {
                                            continue;
                                        };
                                        next = self.name_servers_from(&presp, false);
                                        self.drop_looping(&mut next, &stack);
                                        if !next.is_empty() {
                                            next_cut = presp
                                                .answers
                                                .iter()
                                                .chain(&presp.authority)
                                                .find(|r| r.rtype == Rtype::NS)
                                                .map(|r| r.name.clone());
                                            if next_cut.is_none() {
                                                next.clear();
                                            }
                                            break;
                                        }
                                    }
                                }
                                if next_cut.as_ref().is_some_and(Name::is_root)
                                    && let Some(local) = self.local_root()
                                {
                                    next = vec![local];
                                }
                                if !next.is_empty() {
                                    let prioritize = s.async_ns_resolution || !stack.is_empty();
                                    if cur.q().active() {
                                        cur.q_mut().set_zone_cut(next_cut.clone());
                                    }
                                    cur.zone_cut = next_cut;
                                    cur.dnssec = next_dnssec;
                                    cur.last_ds = next_ds;
                                    cur.servers = self.order(next.clone(), prioritize);
                                    cur.index = 0;
                                    cur.referral_limit =
                                        cur.servers.len().min(MAX_NS_TO_QUERY_PER_REFERRAL);
                                    cur.last_response = None;
                                    if s.async_ns_resolution {
                                        queue_ns(&mut async_ns, &next);
                                    }
                                }
                            }
                        }
                        Rcode::NXDOMAIN => {
                            if top {
                                return Ok(finish(resolution(resp), &errors, &async_ns));
                            }
                            Self::pop(&mut stack, &mut cur);
                            skip_ns(&mut cur, &mut errors, &q);
                        }
                        _ => {
                            if top {
                                return Ok(finish(resolution(resp), &errors, &async_ns));
                            }
                            if q.qtype == Rtype::DS {
                                // The DS lookup cannot proceed.
                                return Err(dnssec_error(
                                    format!(
                                        "DNSSEC validation failed due to unable to find DS records for owner name: {}",
                                        q.name.to_lowercase()
                                    ),
                                    errors,
                                ));
                            }
                            Self::pop(&mut stack, &mut cur);
                            skip_ns(&mut cur, &mut errors, &q);
                        }
                    }
                }
            }

            if cur.servers.is_empty() {
                cur.zone_cut = Some(Name::root());
                cur.servers = match self.local_root() {
                    Some(local) => vec![local],
                    None => {
                        self.root_servers(cache.clone(), dnssec, context.clone())
                            .await?
                    }
                };
                cur.index = 0;
                cur.referral_limit = cur.servers.len().min(MAX_NS_TO_QUERY_PER_REFERRAL);
                cur.last_response = None;
            }

            'resolver: loop {
                let zone_cut_now = cur.zone_cut.clone().unwrap_or_else(Name::root);
                if let Some(ds) = &cur.last_ds
                    && ds.first().is_some_and(|d| d.name != zone_cut_now)
                {
                    // Find the DS of the current zone cut first.
                    let qclass = cur.q().qclass;
                    let mut nq = Q::new(
                        &Question::new(zone_cut_now, Rtype::DS),
                        s.qname_minimization,
                    );
                    nq.qclass = qclass;
                    let frame = std::mem::take(&mut cur);
                    stack.push(frame);
                    cur = self.frame(nq, dnssec);
                    continue 'stack;
                }
                while cur.index < cur.referral_limit {
                    let current_index = cur.index;
                    let mut resolved: Vec<NameServerAddress> = cur.servers
                        [cur.index..cur.referral_limit]
                        .iter()
                        .take_while(|n| n.ip_endpoint().is_some())
                        .cloned()
                        .collect();
                    let client = if !resolved.is_empty() {
                        cur.index += resolved.len() - 1;
                        let before = resolved.len();
                        resolved.retain(|n| !n.metadata().is_misconfigured());
                        let removed = before - resolved.len();
                        cur.referral_limit = (cur.referral_limit + removed).min(cur.servers.len());
                        if resolved.is_empty() {
                            cur.index += 1;
                            continue;
                        }
                        self.client(resolved, cur.dnssec)
                    } else {
                        let zone_cut = cur.zone_cut.clone().unwrap_or_else(Name::root);
                        if stack.iter().any(|f| f.zone_cut.as_ref() == Some(&zone_cut)) {
                            // Name servers inside their own zone without glue: a referral loop.
                            for ns in &cur.servers[cur.index..] {
                                if host_name(ns)
                                    .is_some_and(|h| h != zone_cut && h.is_subdomain_of(&zone_cut))
                                {
                                    ns.metadata().mark_misconfigured();
                                }
                            }
                            break;
                        }
                        let current = cur.servers[cur.index].clone();
                        if current.metadata().is_misconfigured() {
                            cur.index += 1;
                            continue;
                        }
                        let Some(host) = host_name(&current) else {
                            cur.index += 1;
                            continue;
                        };
                        let next_type = self.next_address_type(&mut cur, &current, &host);
                        let next_q = Question::new(host, next_type);
                        let qclass = cur.q().qclass;
                        let frame = std::mem::take(&mut cur);
                        stack.push(frame);
                        let mut nq = Q::new(&next_q, s.qname_minimization);
                        nq.qclass = qclass;
                        cur = self.frame(nq, dnssec);
                        continue 'stack;
                    };

                    if !context.take_outbound() {
                        break;
                    }
                    let zone_cut = cur.zone_cut.clone().unwrap_or_else(Name::root);
                    let top = stack.is_empty();
                    let wire_q = cur.q().wire();
                    let mut edns = Edns {
                        udp_payload_size: s.udp_payload_size,
                        dnssec_ok: dnssec,
                        ..Edns::default()
                    };
                    let send_ecs = top && zone_cut.label_count() >= 2;
                    if send_ecs && let Some(c) = &ecs {
                        edns.options.push(EdnsOption::ClientSubnet(c.clone()));
                    }
                    let request = Message {
                        questions: vec![wire_q.clone()],
                        edns: Some(edns),
                        ..Message::default()
                    };
                    let validator_cut = zone_cut.clone();
                    let (frame_dnssec, frame_ds) = (cur.dnssec, cur.last_ds.clone());
                    let (this, vcache, vcontext, vq) =
                        (self.clone(), cache.clone(), context.clone(), wire_q.clone());
                    let validator: netronym_client::client::ResponseValidator =
                        Arc::new(move |m: Message, server: NameServerAddress| {
                            let validator_cut = validator_cut.clone();
                            let (this, vcache, vcontext, vq, frame_ds) = (
                                this.clone(),
                                vcache.clone(),
                                vcontext.clone(),
                                vq.clone(),
                                frame_ds.clone(),
                            );
                            Box::pin(async move {
                                let m = sanitize_answer_for_zone_cut(m, &validator_cut);
                                let m = netronym_client::client::sanitize_answer_for_qname(m);
                                let m = sanitize_authority_for_zone_cut(m, &validator_cut);
                                let mut m = sanitize_additional_for_zone_cut(m, &validator_cut);
                                let mut errs = Vec::new();
                                if frame_dnssec && let Some(last_ds) = frame_ds {
                                    // DNSKEY and DS lookups go to the server that answered.
                                    let v = crate::validate::Validator {
                                        client: this.client(vec![server.clone()], true),
                                        cache: vcache,
                                        udp_payload_size: this.settings.udp_payload_size,
                                        context: vcontext,
                                        root_anchors: this.trust_anchors(),
                                    };
                                    match v.validate_response(&mut m, &last_ds, &mut errs).await {
                                        Ok(()) => m = crate::validate::sanitize_after_validation(m),
                                        Err(crate::validate::ValidationError::Dnssec(mut f)) => {
                                            if f.response.questions.first() != Some(&vq) {
                                                // Failed for another question: report this response.
                                                for e in std::mem::take(&mut f.extended_errors) {
                                                    if !errs.contains(&e) {
                                                        errs.push(e);
                                                    }
                                                }
                                                f.response = m;
                                                f.extended_errors = errs;
                                            }
                                            return Err(Rejection::Dnssec(f));
                                        }
                                        Err(crate::validate::ValidationError::Client(e)) => {
                                            return Err(Rejection::Error(Box::new(e)));
                                        }
                                    }
                                } else if dnssec {
                                    m.set_dnssec_status_all(DnssecStatus::Insecure);
                                } else {
                                    m.set_dnssec_status_all(DnssecStatus::Disabled);
                                }
                                let same_cut_referral = m.rcode == Rcode::NOERROR
                                    && m.answers.is_empty()
                                    && m.authority
                                        .iter()
                                        .any(|r| r.rtype == Rtype::NS && r.name == validator_cut);
                                if same_cut_referral {
                                    // Root and TLD servers are never marked.
                                    if validator_cut.label_count() >= 2 {
                                        server.metadata().mark_misconfigured();
                                    }
                                    return Err(Rejection::NotPreferred(Box::new(m)));
                                }
                                Ok((m, errs))
                            })
                        });
                    let response = match client
                        .internal_resolve_validated(&request, true, Some(validator))
                        .await
                    {
                        Ok(r) => r,
                        Err(ClientError::Dnssec(f)) => {
                            if cur.q().active() {
                                for e in &f.extended_errors {
                                    add_error(&mut errors, e.clone());
                                }
                                // QNAME minimisation can hit NSEC3 with too many iterations.
                                let nsec3 = f.extended_errors.iter().any(|e| {
                                    e.info_code
                                        == netronym_dnssec::ede::UNSUPPORTED_NSEC3_ITERATIONS_VALUE
                                });
                                if nsec3 && cur.q_mut().advance() {
                                    cur.index = current_index;
                                    continue;
                                }
                            }
                            cur.last_error = Some(f.reason.clone());
                            cur.last_dnssec = Some(f);
                            cur.index += 1;
                            continue;
                        }
                        Err(e @ (ClientError::Validation { .. } | ClientError::Spoofed { .. })) => {
                            if cur.q_mut().advance() {
                                cur.index = current_index;
                                continue;
                            }
                            cur.last_error = Some(e.to_string());
                            cur.last_dnssec = None;
                            cur.index += 1;
                            continue;
                        }
                        Err(e) => {
                            cur.last_error = Some(e.to_string());
                            cur.last_dnssec = None;
                            cur.index += 1;
                            continue;
                        }
                    };
                    let mut response_errors = response.extended_errors.clone();
                    let message = response.message;
                    if message.rcode != Rcode::NOERROR {
                        for e in &errors {
                            if !response_errors.contains(e) {
                                response_errors.push(e.clone());
                            }
                        }
                    }
                    cache.cache_response(
                        &message,
                        Some(&zone_cut),
                        response_scope(if send_ecs { ecs.as_ref() } else { None }, &message),
                        &response_errors,
                    );
                    for e in &response.extended_errors {
                        add_error(&mut errors, e.clone());
                    }
                    let result = Resolution {
                        message: message.clone(),
                        extended_errors: response_errors,
                        server: response.server.clone(),
                        upstream: response.upstream.clone(),
                        one_server: false,
                    };
                    cur.last_response = Some(result.clone());

                    match message.rcode {
                        Rcode::NOERROR if !message.answers.is_empty() => {
                            let q = cur.q().clone();
                            let qname_matches = message.answers[0].name == q.name;
                            let found_dname = !qname_matches
                                && message.answers.iter().any(|a| {
                                    a.rtype == Rtype::DNAME
                                        && q.name != a.name
                                        && q.name.is_subdomain_of(&a.name)
                                });
                            if qname_matches || found_dname {
                                if q.qtype != q.minimized_type() && q.active() {
                                    cur.q_mut().set_zone_cut(None);
                                    cur.index = current_index;
                                    continue;
                                }
                            } else if q.active() {
                                cur.q_mut().set_zone_cut(None);
                                cur.index = current_index;
                                continue;
                            } else {
                                cur.index += 1;
                                continue;
                            }
                            if stack.is_empty() {
                                return Ok(finish(result, &errors, &async_ns));
                            }
                            let first = message
                                .answers
                                .iter()
                                .find(|a| matches!(a.rtype, Rtype::A | Rtype::AAAA | Rtype::DS))
                                .map(|a| a.rtype);
                            match first {
                                Some(Rtype::DS) => {
                                    let owner = &request.questions[0].name;
                                    let r = crate::validate::try_get_ds(&message, owner, &context);
                                    if !r.found {
                                        return Err(dnssec_error(
                                            format!(
                                                "DNSSEC validation failed due to unable to find DS records for owner name: {}",
                                                owner.to_lowercase()
                                            ),
                                            errors,
                                        ));
                                    }
                                    for e in r.errors {
                                        add_error(&mut errors, e);
                                    }
                                    Self::pop(&mut stack, &mut cur);
                                    match r.ds {
                                        None => {
                                            cur.dnssec = false;
                                            cur.last_ds = None;
                                        }
                                        Some(ds) if !ds.is_empty() => {
                                            cur.last_ds = Some(Arc::new(ds));
                                        }
                                        Some(_) => {}
                                    }
                                    continue 'resolver;
                                }
                                Some(_) => {
                                    Self::pop(&mut stack, &mut cur);
                                    Self::apply_addresses(&mut cur, &message.answers);
                                    continue 'resolver;
                                }
                                None => {}
                            }
                            cur.index += 1;
                            continue;
                        }
                        Rcode::NOERROR if !message.authority.is_empty() => {
                            let Some(first) = first_authority(&message).cloned() else {
                                cur.index += 1;
                                continue;
                            };
                            if first.rtype == Rtype::SOA {
                                if cur.dnssec && first.dnssec == DnssecStatus::Insecure {
                                    // The zone is unsigned.
                                    cur.dnssec = false;
                                    cur.last_ds = None;
                                }
                                if cur.q_mut().advance() {
                                    cur.index = current_index;
                                    continue;
                                }
                                if stack.is_empty() {
                                    return Ok(finish(result, &errors, &async_ns));
                                }
                                let last_q = request.questions[0].clone();
                                Self::pop(&mut stack, &mut cur);
                                if last_q.qtype == Rtype::DS {
                                    cur.dnssec = false;
                                    cur.last_ds = None;
                                }
                                if matches!(last_q.qtype, Rtype::A | Rtype::AAAA) {
                                    cur.index += 1;
                                    let cut = cur
                                        .zone_cut
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .unwrap_or_default();
                                    add_error(
                                        &mut errors,
                                        ExtendedError::new(
                                            EDE_NO_REACHABLE_AUTHORITY,
                                            format!(
                                                "Failed to resolve name server {} at delegation {cut}.",
                                                last_q.name.to_lowercase()
                                            ),
                                        ),
                                    );
                                }
                                continue 'resolver;
                            }
                            if message
                                .authority
                                .iter()
                                .any(|r| r.rtype == Rtype::NS && r.name == zone_cut)
                            {
                                if stack.is_empty() {
                                    cur.index += 1;
                                    continue;
                                }
                                Self::pop(&mut stack, &mut cur);
                                cur.index += 1;
                                continue 'resolver;
                            }
                            if cur.hop_count >= MAX_DELEGATION_HOPS {
                                if stack.is_empty() {
                                    return Ok(finish(result, &errors, &async_ns));
                                }
                                let last_q = cur.q().plain();
                                Self::pop(&mut stack, &mut cur);
                                cur.index += 1;
                                let cut = cur
                                    .zone_cut
                                    .as_ref()
                                    .map(ToString::to_string)
                                    .unwrap_or_default();
                                add_error(
                                    &mut errors,
                                    ExtendedError::new(
                                        EDE_NO_REACHABLE_AUTHORITY,
                                        format!(
                                            "Failed to resolve name server {} at delegation {cut}.",
                                            last_q.name.to_lowercase()
                                        ),
                                    ),
                                );
                                continue 'resolver;
                            }
                            let next = self.name_servers_from(&message, true);
                            if next.is_empty() {
                                cur.index += 1;
                                continue;
                            }
                            if cur.dnssec {
                                let r =
                                    crate::validate::try_get_ds(&message, &first.name, &context);
                                if r.found {
                                    for e in r.errors {
                                        add_error(&mut errors, e);
                                    }
                                    match r.ds {
                                        None => {
                                            cur.dnssec = false;
                                            cur.last_ds = None;
                                        }
                                        Some(ds) if !ds.is_empty() => {
                                            cur.last_ds = Some(Arc::new(ds));
                                        }
                                        Some(_) => {}
                                    }
                                }
                            }
                            let mut next = self.addresses_from_cache(next, cache.as_ref());
                            fastrand::shuffle(&mut next);
                            let prioritize = s.async_ns_resolution || !stack.is_empty();
                            if cur.q().active() {
                                cur.q_mut().set_zone_cut(Some(first.name.clone()));
                            }
                            cur.zone_cut = Some(first.name.clone());
                            cur.servers = self.order(next.clone(), prioritize);
                            cur.index = 0;
                            cur.referral_limit =
                                cur.servers.len().min(MAX_NS_TO_QUERY_PER_REFERRAL);
                            cur.hop_count += 1;
                            cur.last_response = None;
                            if s.async_ns_resolution {
                                queue_ns(&mut async_ns, &next);
                            }
                            continue 'resolver;
                        }
                        Rcode::NOERROR => {
                            if cur.q_mut().advance() {
                                cur.index = current_index;
                                continue;
                            }
                            cur.index += 1;
                            continue;
                        }
                        Rcode::NXDOMAIN => {
                            let q = cur.q().clone();
                            if q.active()
                                && !(q.name == *q.minimized_name() && q.qtype == q.minimized_type())
                            {
                                // Do not trust NXDOMAIN for an intermediate name (RFC 9156 section 2.3).
                                cur.q_mut().set_zone_cut(None);
                                cur.index = current_index;
                                continue;
                            }
                            if stack.is_empty() {
                                return Ok(finish(result, &errors, &async_ns));
                            }
                            let last_q = request.questions[0].clone();
                            Self::pop(&mut stack, &mut cur);
                            if last_q.qtype == Rtype::DS {
                                cur.dnssec = false;
                                cur.last_ds = None;
                            }
                            if matches!(last_q.qtype, Rtype::A | Rtype::AAAA) {
                                cur.index += 1;
                                let cut = cur
                                    .zone_cut
                                    .as_ref()
                                    .map(ToString::to_string)
                                    .unwrap_or_default();
                                add_error(
                                    &mut errors,
                                    ExtendedError::new(
                                        EDE_NO_REACHABLE_AUTHORITY,
                                        format!(
                                            "Failed to resolve name server {} at delegation {cut}.",
                                            last_q.name.to_lowercase()
                                        ),
                                    ),
                                );
                            }
                            continue 'resolver;
                        }
                        _ => {
                            if cur.q_mut().advance() {
                                cur.index = current_index;
                                continue;
                            }
                            cur.index += 1;
                            continue;
                        }
                    }
                }

                // All name servers for this frame failed (or a loop was found).
                if context.exhausted() {
                    while !stack.is_empty() {
                        Self::pop(&mut stack, &mut cur);
                    }
                    let q = cur.q().plain();
                    let cut = cur
                        .zone_cut
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    add_error(
                        &mut errors,
                        ExtendedError::new(
                            EDE_RESOLVER_LIMIT_REACHED,
                            format!(
                                "Resolver limit reached (MaxOutboundRequests) for {q} at delegation {cut}."
                            ),
                        ),
                    );
                    cache.cache_failure(&q, ecs_subnet, &errors);
                    return Err(ResolveError {
                        kind: ResolveErrorKind::LimitReached,
                        message: format!(
                            "failed to resolve {q}: resolver limit reached (MaxOutboundRequests) at delegation {cut}"
                        ),
                        extended_errors: errors,
                    });
                }
                if stack.is_empty() {
                    let q = cur.q().plain();
                    if let Some(last) = cur.last_response.clone()
                        && last
                            .message
                            .questions
                            .first()
                            .is_some_and(|lq| lq.name == q.name && lq.qtype == q.qtype)
                    {
                        return Ok(finish(last, &errors, &async_ns));
                    }
                    if let Some(mut f) = cur.last_dnssec.take() {
                        // Bogus: cache the response as bad cache (and a failure for the question
                        // when minimisation asked something else).
                        for e in &errors {
                            if !f.extended_errors.contains(e) {
                                f.extended_errors.push(e.clone());
                            }
                        }
                        cache.cache_bad(&f.response, ecs_subnet, &f.extended_errors);
                        if f.response.questions.first() != Some(&q) {
                            cache.cache_failure(&q, ecs_subnet, &f.extended_errors);
                        }
                        return Err(dnssec_error(f.reason, f.extended_errors));
                    }
                    let cut = cur
                        .zone_cut
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    let (code, text) = match &cur.last_error {
                        Some(e)
                            if e.contains("I/O")
                                || e.contains("connection")
                                || e.contains("os error") =>
                        {
                            (EDE_NETWORK_ERROR, format!("Socket error for {q}: {e}"))
                        }
                        Some(e) if !e.contains("timed out") => {
                            (EDE_OTHER, format!("Resolver exception for {q}: {e}"))
                        }
                        _ => (
                            EDE_NO_REACHABLE_AUTHORITY,
                            format!(
                                "No valid response from name servers for {q} at delegation {cut}."
                            ),
                        ),
                    };
                    add_error(&mut errors, ExtendedError::new(code, text));
                    cache.cache_failure(&q, ecs_subnet, &errors);
                    let servers: Vec<String> = {
                        let mut seen = HashSet::new();
                        cur.servers
                            .iter()
                            .take(cur.referral_limit.max(1))
                            .map(ToString::to_string)
                            .filter(|s| seen.insert(s.clone()))
                            .collect()
                    };
                    return Err(ResolveError {
                        kind: ResolveErrorKind::NoResponse,
                        message: format!(
                            "failed to resolve {q}: no valid response from name servers [{}] at delegation {cut}{}",
                            servers.join(", "),
                            cur.last_error
                                .as_ref()
                                .map(|e| format!(" ({e})"))
                                .unwrap_or_default()
                        ),
                        extended_errors: errors,
                    });
                }
                let last_q = cur.q().plain();
                Self::pop(&mut stack, &mut cur);
                if last_q.qtype == Rtype::DS {
                    // Without the DS the chain of trust cannot continue.
                    let q = cur.q().plain();
                    add_error(
                        &mut errors,
                        ExtendedError::new(
                            netronym_dnssec::ede::DNSSEC_INDETERMINATE,
                            format!(
                                "Attack detected! Unable to resolve DS for {}",
                                last_q.name.to_lowercase()
                            ),
                        ),
                    );
                    cache.cache_failure(&q, ecs_subnet, &errors);
                    return Err(dnssec_error(
                        format!(
                            "DNSSEC validation failed due to unable to find DS records for owner name: {}",
                            last_q.name.to_lowercase()
                        ),
                        errors,
                    ));
                }
                if matches!(last_q.qtype, Rtype::A | Rtype::AAAA) {
                    cur.index += 1;
                    let cut = cur
                        .zone_cut
                        .as_ref()
                        .map(ToString::to_string)
                        .unwrap_or_default();
                    add_error(
                        &mut errors,
                        ExtendedError::new(
                            EDE_NO_REACHABLE_AUTHORITY,
                            format!(
                                "Failed to resolve name server {} at delegation {cut}.",
                                last_q.name.to_lowercase()
                            ),
                        ),
                    );
                }
            }
        }
    }

    /// Which address type to look up next for an unresolved name server.
    fn next_address_type(
        &self,
        cur: &mut Frame,
        current: &NameServerAddress,
        host: &Name,
    ) -> Rtype {
        match self.settings.ipv6_mode {
            Ipv6Mode::Disabled => Rtype::A,
            mode => {
                let (mut v4, mut v6) = (false, false);
                for attempted in &cur.servers[..cur.index] {
                    if host_name(attempted).as_ref() == Some(host) {
                        match attempted.ip_endpoint() {
                            None => v6 = true,
                            Some(a) if a.is_ipv4() => v4 = true,
                            Some(_) => v6 = true,
                        }
                    }
                    if v4 && v6 {
                        break;
                    }
                }
                if v6 {
                    return Rtype::A;
                }
                if !v4 {
                    let later = cur.servers[cur.index + 1..]
                        .iter()
                        .any(|n| host_name(n).as_ref() == Some(host));
                    if !later {
                        let at = match mode {
                            Ipv6Mode::Enabled => cur.index + 1,
                            _ => (MAX_NS_TO_QUERY_PER_REFERRAL + cur.index).min(cur.servers.len()),
                        };
                        cur.servers.insert(at, current.clone());
                        cur.referral_limit += 1;
                    }
                }
                Rtype::AAAA
            }
        }
    }

    /// Drop cached name servers already being
    /// resolved further down the stack when some lack glue.
    fn drop_looping(&self, servers: &mut Vec<NameServerAddress>, stack: &[Frame]) {
        if servers.iter().all(|n| !n.is_ip_endpoint_stale()) {
            return;
        }
        if stack
            .iter()
            .any(|f| f.servers.iter().any(|n| servers.contains(n)))
        {
            servers.clear();
        }
    }

    fn trigger_ns_resolution(
        &self,
        names: HashSet<Name>,
        cache: Arc<dyn ResolverCache>,
        dnssec: bool,
    ) {
        let this = self.clone();
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let work = async {
                let context = Arc::new(ResolverContext::default());
                for name in names {
                    let mut types = Vec::new();
                    if this.settings.ipv6_mode != Ipv6Mode::Disabled {
                        types.push(Rtype::AAAA);
                    }
                    types.push(Rtype::A);
                    for t in types {
                        let q = Question::new(name.clone(), t);
                        let _ = this
                            .resolve(&q, cache.clone(), None, dnssec, context.clone())
                            .await;
                    }
                }
            };
            let _ = tokio::time::timeout(NS_RESOLUTION_TIMEOUT, work).await;
        });
    }

    /// Resolves `question`, following CNAMEs across separate resolutions.
    pub async fn resolve_query(
        &self,
        question: &Question,
        cache: Arc<dyn ResolverCache>,
    ) -> Result<Resolution, ResolveError> {
        let context = Arc::new(ResolverContext::default());
        let first = self
            .resolve(question, cache.clone(), None, false, context.clone())
            .await?;
        follow_cnames(question, first, |q| {
            let cache = cache.clone();
            let context = context.clone();
            let this = self.clone();
            async move { this.resolve(&q, cache, None, false, context).await.ok() }
        })
        .await
    }
}

fn queue_ns(set: &mut HashSet<Name>, servers: &[NameServerAddress]) {
    let mut budget = servers.len().min(MAX_ASYNC_NS_RESOLUTIONS_PER_REFERRAL);
    for ns in servers.iter().filter(|n| n.ip_endpoint().is_none()) {
        if budget == 0 {
            break;
        }
        if let Some(h) = host_name(ns)
            && set.insert(h)
        {
            budget -= 1;
        }
    }
}

/// IPv6 first, but the second half of the first
/// `MAX_NS_TO_QUERY_PER_REFERRAL` stays IPv4 so both families get tried.
fn sort_prefer_ipv6(list: &mut [NameServerAddress]) {
    let v6_first = |n: &NameServerAddress| !n.ip_endpoint().is_some_and(|a| a.is_ipv6());
    let v4_first = |n: &NameServerAddress| !n.ip_endpoint().is_some_and(|a| a.is_ipv4());
    list.sort_by_key(v6_first);
    let limit = list.len().min(MAX_NS_TO_QUERY_PER_REFERRAL);
    if list.len() > limit {
        let half = limit.div_ceil(2);
        list[half..].sort_by_key(v4_first);
        list[limit..].sort_by_key(v6_first);
    }
}

/// Follows a CNAME chain by resolving each target separately.
pub async fn follow_cnames<F, Fut>(
    question: &Question,
    first: Resolution,
    mut resolve: F,
) -> Result<Resolution, ResolveError>
where
    F: FnMut(Question) -> Fut,
    Fut: Future<Output = Option<Resolution>>,
{
    let mut response = first;
    let Some(mut last) = response.message.last_answer().cloned() else {
        return Ok(response);
    };
    if !(last.rtype != question.qtype && last.rtype == Rtype::CNAME && question.qtype != Rtype::ANY)
    {
        return Ok(response);
    }
    let mut answers = response.message.answers.clone();
    let mut kept_authority: Vec<ResourceRecord> = response
        .message
        .authority
        .iter()
        .filter(|r| match &r.rdata {
            Rdata::Nsec(_) | Rdata::Nsec3(_) => true,
            Rdata::Rrsig(s) => matches!(s.type_covered, Rtype::NSEC | Rtype::NSEC3),
            _ => false,
        })
        .cloned()
        .collect();
    let mut last_response = response.clone();
    let mut new_response: Option<Resolution> = None;
    let mut loop_detected = false;
    let mut chain_complete = true;
    let mut count = 0;
    while let Rdata::Cname(target) = &last.rdata {
        if last.name == *target {
            loop_detected = true;
            break;
        }
        let next = resolve(Question {
            name: target.clone(),
            qtype: question.qtype,
            qclass: question.qclass,
        })
        .await;
        let Some(next) = next else {
            new_response = None;
            break;
        };
        // A fallback to TCP changes the address but not the upstream.
        let same_server = match (&next.upstream, &response.upstream) {
            (Some(a), Some(b)) => std::sync::Arc::ptr_eq(a, b),
            _ => next.server == response.server,
        };
        if !next.one_server || !same_server {
            chain_complete = false;
        }
        new_response = Some(next.clone());
        let Some(next_last) = next.message.last_answer().cloned() else {
            break;
        };
        if next_last.rtype != Rtype::CNAME {
            answers.extend(next.message.answers.iter().cloned());
            break;
        }
        if answers
            .iter()
            .any(|a| a.rtype == Rtype::CNAME && a.rdata == next_last.rdata)
        {
            loop_detected = true;
            break;
        }
        answers.extend(next.message.answers.iter().cloned());
        last_response = next;
        last = next_last;
        count += 1;
        if count >= MAX_CNAME_HOPS {
            break;
        }
    }
    chain_complete &= new_response.is_some() && !loop_detected && count < MAX_CNAME_HOPS;
    let (rcode, src) = match &new_response {
        None => (Rcode::NOERROR, &last_response),
        Some(n) => (
            if loop_detected || count >= MAX_CNAME_HOPS {
                Rcode::SERVFAIL
            } else {
                n.message.rcode
            },
            n,
        ),
    };
    kept_authority.extend(src.message.authority.iter().cloned());
    response.message = Message {
        header: Header {
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        rcode,
        questions: vec![question.clone()],
        answers,
        authority: kept_authority,
        additional: src.message.additional.clone(),
        edns: None,
    };
    response.extended_errors = src.extended_errors.clone();
    response.one_server = response.one_server && chain_complete;
    Ok(response)
}

/// Resolves forwarder and other name server host names through the recursive resolver.
pub struct RecursiveHostResolver {
    pub resolver: RecursiveResolver,
    pub cache: Arc<dyn ResolverCache>,
}

impl std::fmt::Debug for RecursiveHostResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecursiveHostResolver")
            .finish_non_exhaustive()
    }
}

impl netronym_client::HostResolver for RecursiveHostResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        ipv6: Ipv6Mode,
    ) -> netronym_client::resolve::BoxFuture<'a, Result<(IpAddr, u32), ClientError>> {
        Box::pin(async move {
            let err = |reason: String| ClientError::NameServerLookup {
                host: host.to_string(),
                reason,
            };
            let name =
                Name::from_api_str(host.trim_end_matches('.')).map_err(|e| err(e.to_string()))?;
            let mut types = Vec::new();
            if ipv6 != Ipv6Mode::Disabled {
                types.push(Rtype::AAAA);
            }
            types.push(Rtype::A);
            for t in types {
                let r = self
                    .resolver
                    .resolve_query(&Question::new(name.clone(), t), self.cache.clone())
                    .await
                    .map_err(|e| err(e.to_string()))?;
                let ttl = r
                    .message
                    .answers
                    .iter()
                    .filter(|a| matches!(a.rtype, Rtype::A | Rtype::AAAA))
                    .map(|a| a.ttl)
                    .max()
                    .unwrap_or(0)
                    .max(netronym_client::address::IP_ENDPOINT_DEFAULT_TTL);
                let ip = r.message.answers.iter().find_map(|a| match &a.rdata {
                    Rdata::A(x) if t == Rtype::A => Some(IpAddr::V4(*x)),
                    Rdata::Aaaa(x) if t == Rtype::AAAA => Some(IpAddr::V6(*x)),
                    _ => None,
                });
                if let Some(ip) = ip {
                    return Ok((ip, ttl));
                }
            }
            Err(err("no IP address was found".into()))
        })
    }
}

#[cfg(test)]
mod tests;
