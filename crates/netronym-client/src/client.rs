//! The DNS client: server selection, concurrent querying, failover and fallbacks.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient.cs` (`InternalResolveAsync`,
//! `InternalNoDnssecResolveAsync`, `SanitizeResponseAnswerForQName`, `ResolveAsync`, server
//! ordering). The hedging of the failover strategies (`hedged_worker`) is adapted from TelltaleDNS
//! `crates/telltale-upstream/src/group.rs` (Apache-2.0 OR MIT; used here under the MIT license,
//! see NOTICE). Behavior:
//!
//! - `concurrency` workers walk the server list in parallel (default 2). With more servers than
//!   workers the list is ordered by measured performance, exploring randomly 5% of the time
//!   (epsilon-greedy); [`Ipv6Mode::Preferred`] then moves IPv6 servers first.
//! - A [`Strategy`] other than `Legacy` plans each resolution from the upstreams' circuit
//!   breakers (see `health` and `strategy`): open ones are skipped, backups are asked only while
//!   no member is available, and when nothing is available everyone is asked at once. Outcomes
//!   are recorded in the [`HealthRegistry`] when the settings carry one. The failover
//!   strategies hedge: a candidate slower than its adaptive timeout is not cut off, the next one
//!   is started beside it and the first valid answer wins.
//! - The first NOERROR/NXDOMAIN/YXDOMAIN answer wins and cancels the other workers. Other RCODEs
//!   move on to the next server; if nothing better arrives the last such response is returned.
//! - Each server gets `retries` attempts of `timeout` (defaults 2 × 2 s); the whole resolution is
//!   bounded by `timeout × retries × ⌈servers / concurrency⌉ × 2`.
//! - UDP: random ID (DoH and DoQ use ID 0, RFC 8484/9250), optional 0x20 QNAME case
//!   randomization, TCP fallback on TC or on any validation failure (spoofing defence), and a
//!   retry without EDNS after a timeout. FORMERR to an EDNS query is retried without EDNS; REFUSED
//!   to a query with ECS is retried without ECS (RFC 7871 section 7.1.3). The EDNS fallbacks are
//!   skipped when DNSSEC validation is on.
//! - Through an HTTP proxy (no UDP), UDP servers are queried over TCP.
//! - NXDOMAIN without RA/AA to an RD query is flagged as blocked upstream (Quad9's convention).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::{Header, Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use crate::address::{NameServerAddress, Protocol};
use crate::connection::{ConnectionPool, TransportContext};
use crate::error::ClientError;
use crate::health::{HealthRegistry, Outcome, UpstreamEntry};
use crate::proxy::Proxy;
use crate::quality::{DnssecVerdict, verdict_of};
use crate::random::{fill, random_below, random_u16};
use crate::resolve::{HostResolver, SystemResolver, ensure_address};
use crate::strategy::{
    Plan, Selector, Strategy, Upstream, UpstreamOptions, adaptive_timeout, plan,
};
use crate::tls::TlsSettings;

/// RFC 8914 codes the client attaches to responses.
pub const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;
/// Private "blocked by upstream DNS server" code.
pub const EDE_BLOCKED_BY_UPSTREAM: u16 = 35;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Ipv6Mode {
    #[default]
    Disabled,
    Enabled,
    Preferred,
}

#[derive(Debug, Clone)]
pub struct ClientSettings {
    pub timeout: Duration,
    pub retries: u32,
    pub concurrency: usize,
    pub udp_payload_size: u16,
    /// 0x20 QNAME case randomization on UDP (draft-vixie-dnsext-dns0x20).
    pub randomize_name: bool,
    /// Disables the "retry without EDNS" fallbacks (DNSSEC needs EDNS).
    pub dnssec_validation: bool,
    pub ipv6_mode: Ipv6Mode,
    pub proxy: Option<Arc<Proxy>>,
    /// ECS option added to queries built by [`DnsClient::resolve`].
    pub client_subnet: Option<ClientSubnet>,
    pub tls: Arc<TlsSettings>,
    pub resolver: Arc<dyn HostResolver>,
    pub pool: Arc<ConnectionPool>,
    /// Local addresses to send from.
    pub source: crate::connection::SourceAddresses,
    /// How upstreams are chosen.
    pub strategy: Strategy,
    /// Where upstream outcomes are recorded and breakers kept; `None`: neither.
    pub health: Option<Arc<HealthRegistry>>,
    /// Whose queries these are, for dnstap; `None`: not observed.
    pub role: Option<crate::observe::Role>,
    /// Log a non-2xx DoH status (at most once a minute per upstream). Only for the clients that
    /// carry real traffic: probes, upstream checks and tests leave it off.
    pub log_http_status: bool,
}

impl Default for ClientSettings {
    fn default() -> Self {
        ClientSettings {
            timeout: Duration::from_millis(2000),
            retries: 2,
            concurrency: 2,
            udp_payload_size: netronym_proto::edns::DEFAULT_UDP_PAYLOAD_SIZE,
            randomize_name: false,
            dnssec_validation: false,
            ipv6_mode: Ipv6Mode::Disabled,
            proxy: None,
            client_subnet: None,
            tls: TlsSettings::system(),
            resolver: Arc::new(SystemResolver),
            pool: ConnectionPool::global(),
            source: crate::connection::SourceAddresses::default(),
            strategy: Strategy::default(),
            health: None,
            role: None,
            log_http_status: false,
        }
    }
}

/// A response that failed DNSSEC validation: the response as far as it was processed and the
/// extended errors explaining why.
#[derive(Debug, Clone)]
pub struct DnssecFailure {
    pub reason: String,
    pub response: Message,
    pub extended_errors: Vec<ExtendedError>,
    /// The upstream that sent the response; set by the client (`None` without a health
    /// registry).
    pub upstream: Option<Arc<UpstreamEntry>>,
}

/// Extended DNS Error 10, RRSIGs Missing.
const EDE_RRSIGS_MISSING: u16 = 10;

impl DnssecFailure {
    /// Whether the response failed for lack of RRSIGs, which a resolver may ask again about once.
    /// The client does not count such a failure as the upstream's Bogus verdict when it hands
    /// the failure to the caller, who calls [`DnssecFailure::note_bogus`] for the one it gives up
    /// on; the client itself counts one it does not return.
    pub fn missing_rrsigs(&self) -> bool {
        self.extended_errors
            .iter()
            .any(|e| e.info_code == EDE_RRSIGS_MISSING)
    }

    /// Counts a Bogus verdict on the upstream that sent the response.
    pub fn note_bogus(&self) {
        if let Some(e) = &self.upstream {
            e.quality.note_dnssec(DnssecVerdict::Bogus);
        }
    }

    /// Adds an extended error unless it is already noted.
    pub fn add_error(&mut self, e: ExtendedError) {
        if !self.extended_errors.contains(&e) {
            self.extended_errors.push(e);
        }
    }
}

/// Outcome of a [`ResponseValidator`] rejecting a response.
#[derive(Debug)]
pub enum Rejection {
    /// Try the remaining servers; fall back to this response if none does better.
    NotPreferred(Box<Message>),
    /// DNSSEC validation failed: the server is penalized and the remaining servers are tried; if
    /// none validates, the resolution fails with [`ClientError::Dnssec`].
    Dnssec(Box<DnssecFailure>),
    /// Checking the response failed for another reason (for example the DNSKEY lookup timed out):
    /// handled like that error from the server itself.
    Error(Box<ClientError>),
}

/// What a [`ResponseValidator`] accepted: the (possibly rewritten) response and extended errors
/// noted while checking it.
pub type Validated = (Message, Vec<ExtendedError>);

/// The future a [`ResponseValidator`] returns.
pub type ValidatorFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Validated, Rejection>> + Send>>;

/// Inspects (and may rewrite) each response before it is accepted. Receives the server that
/// answered.
pub type ResponseValidator =
    Arc<dyn Fn(Message, NameServerAddress) -> ValidatorFuture + Send + Sync>;

/// An Extended DNS Error noted by the client, kept apart
/// from the response's own OPT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedError {
    pub info_code: u16,
    pub extra_text: String,
}

impl ExtendedError {
    pub fn new(info_code: u16, extra_text: impl Into<String>) -> Self {
        ExtendedError {
            info_code,
            extra_text: extra_text.into(),
        }
    }

    pub fn option(&self) -> EdnsOption {
        EdnsOption::ExtendedError {
            info_code: self.info_code,
            extra_text: self.extra_text.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientResponse {
    pub message: Message,
    /// The server that answered, as last addressed (a TCP fallback changes its protocol).
    pub server: Option<NameServerAddress>,
    /// The upstream that answered, as registered; `None` without a health registry.
    pub upstream: Option<Arc<UpstreamEntry>>,
    pub rtt: Duration,
    pub extended_errors: Vec<ExtendedError>,
}

impl ClientResponse {
    pub fn add_error(&mut self, info_code: u16, extra_text: String) {
        let e = ExtendedError {
            info_code,
            extra_text,
        };
        if !self.extended_errors.contains(&e) {
            self.extended_errors.push(e);
        }
    }

    pub fn add_errors_from(&mut self, other: &ClientResponse) {
        for e in &other.extended_errors {
            if !self.extended_errors.contains(e) {
                self.extended_errors.push(e.clone());
            }
        }
        if let Some(edns) = &other.message.edns {
            for o in &edns.options {
                if let EdnsOption::ExtendedError {
                    info_code,
                    extra_text,
                } = o
                {
                    self.add_error(*info_code, extra_text.clone());
                }
            }
        }
    }
}

/// A client for a fixed set of name servers (forwarders).
#[derive(Debug, Clone)]
pub struct DnsClient {
    upstreams: Arc<Vec<Upstream>>,
    settings: ClientSettings,
    selector: Arc<Selector>,
}

fn randomize_case(name: &Name) -> Name {
    let wire = name.as_wire();
    let mut random = vec![0u8; wire.len()];
    fill(&mut random);
    let labels: Vec<Vec<u8>> = name
        .labels()
        .enumerate()
        .map(|(i, l)| {
            l.iter()
                .enumerate()
                .map(|(j, &c)| {
                    if c.is_ascii_alphabetic() {
                        if random[(i * 7 + j) % random.len()] & 1 == 1 {
                            c.to_ascii_lowercase()
                        } else {
                            c.to_ascii_uppercase()
                        }
                    } else {
                        c
                    }
                })
                .collect()
        })
        .collect();
    Name::from_labels(labels).unwrap_or_else(|_| name.clone())
}

fn without_edns(m: &Message) -> Message {
    let mut m = m.clone();
    m.edns = None;
    m
}

fn without_ecs(m: &Message) -> Message {
    let mut m = m.clone();
    if let Some(e) = m.edns.as_mut() {
        e.options
            .retain(|o| !matches!(o, EdnsOption::ClientSubnet(_)));
    }
    m
}

fn has_ecs(m: &Message) -> bool {
    m.edns.as_ref().is_some_and(|e| {
        e.options
            .iter()
            .any(|o| matches!(o, EdnsOption::ClientSubnet(_)))
    })
}

/// Keeps only answers on the chain from the QNAME
/// (CNAMEs, DNAMEs and their RRSIGs, then records of the asked type), in chain order.
pub fn sanitize_answer_for_qname(mut m: Message) -> Message {
    if m.answers.is_empty() {
        return m;
    }
    let total = m.answers.len();
    let mut kept: Vec<ResourceRecord> = Vec::with_capacity(total);
    for q in &m.questions {
        let mut qname = Some(q.name.clone());
        while let Some(name) = qname.take() {
            let mut next = None;
            for a in &m.answers {
                if a.name == name {
                    match &a.rdata {
                        Rdata::Cname(target) => {
                            kept.push(a.clone());
                            if *target != name {
                                next = Some(target.clone());
                            }
                        }
                        Rdata::Rrsig(_) => kept.push(a.clone()),
                        _ if a.rtype == q.qtype || q.qtype == Rtype::ANY => kept.push(a.clone()),
                        _ => {}
                    }
                } else if a.rtype == Rtype::DNAME && name.is_subdomain_of(&a.name) {
                    kept.push(a.clone());
                    if let Some(sig) = m.answers.iter().find(|r| {
                        r.name == a.name
                            && matches!(&r.rdata, Rdata::Rrsig(s) if s.type_covered == Rtype::DNAME)
                    }) {
                        kept.push(sig.clone());
                    }
                }
            }
            if kept.len() < total {
                qname = next;
            }
        }
    }
    m.answers = kept;
    m
}

/// One upstream in the order a resolution walks them.
struct Candidate {
    address: NameServerAddress,
    entry: Option<Arc<UpstreamEntry>>,
    /// No candidate follows: it gets the full timeout and retries.
    last: bool,
}

struct Shared {
    servers: Vec<Candidate>,
    next: AtomicUsize,
    request: Message,
    settings: ClientSettings,
    ctx: TransportContext,
    validator: Option<ResponseValidator>,
    /// Candidates but the last are hedged: when one is slower than its adaptive timeout, the
    /// next is started beside it, so failing over stays within the budget.
    adaptive: bool,
}

impl Shared {
    fn next_candidate(&self) -> Option<&Candidate> {
        self.servers.get(self.next.fetch_add(1, Ordering::Relaxed))
    }

    fn server_list(&self) -> String {
        self.servers
            .iter()
            .map(|c| c.address.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// The timeout and retries for one attempt.
#[derive(Clone, Copy)]
struct Budget {
    timeout: Duration,
    retries: u32,
}

/// Gives up on `e`: a failure with missing RRSIGs that is not the one returned to the caller
/// (who counts that one after its retry decision) is counted as Bogus now.
fn settle(e: Option<ClientError>) {
    if let Some(ClientError::Dnssec(f)) = e
        && f.missing_rrsigs()
    {
        f.note_bogus();
    }
}

/// Keeps `e` as the error to return, settling the one it replaces.
fn replace_error(slot: &mut Option<ClientError>, e: ClientError) {
    settle(slot.replace(e));
}

enum WorkerResult {
    /// The response, and the upstream that gave it.
    Response(Box<ClientResponse>, Option<Arc<UpstreamEntry>>),
    Error(ClientError),
}

fn rcode_failure_text(server: &NameServerAddress, rcode: Rcode, q: Option<&Question>) -> String {
    format!(
        "{server} returned RCODE={rcode} for {}",
        q.map(ToString::to_string).unwrap_or_default()
    )
}

/// What an attempt says about the upstream; `None` for failures that are not its fault.
fn outcome_of(r: &Result<Option<ClientResponse>, ClientError>) -> Option<Outcome> {
    match r {
        Ok(Some(_)) | Err(ClientError::NotPreferred(_) | ClientError::Dnssec(_)) => {
            Some(Outcome::Answer { rcode_ok: true })
        }
        Ok(None) => Some(Outcome::Answer { rcode_ok: false }),
        Err(ClientError::NoResponse(_)) => Some(Outcome::Timeout),
        Err(
            ClientError::Malformed { .. }
            | ClientError::Validation { .. }
            | ClientError::Spoofed { .. },
        ) => Some(Outcome::BadResponse),
        Err(
            ClientError::Io(_)
            | ClientError::Tls(_)
            | ClientError::Http(_)
            | ClientError::HttpStatus { .. }
            | ClientError::Quic(_)
            | ClientError::Proxy(_)
            | ClientError::NameServerLookup { .. },
        ) => Some(Outcome::Network),
        Err(_) => None,
    }
}

fn log_status(
    s: &ClientSettings,
    server: &NameServerAddress,
    r: &Result<Option<ClientResponse>, ClientError>,
) {
    if s.log_http_status
        && let Err(ClientError::HttpStatus { status, .. }) = r
    {
        crate::statuslog::not_ok(server, *status);
    }
}

fn record(entry: Option<&Arc<UpstreamEntry>>, outcome: Outcome, latency: Duration) {
    if let Some(e) = entry {
        e.health.record(outcome, latency, Instant::now());
    }
}

/// The server to ask for `candidate` (its address resolved) and the proxy to ask through.
async fn prepare(
    shared: &Shared,
    candidate: &Candidate,
) -> Result<(NameServerAddress, Option<Arc<Proxy>>), ClientError> {
    let s = &shared.settings;
    let mut server = candidate.address.clone();
    let mut proxy = s.proxy.clone();
    if let (Some(p), Some(ep)) = (&proxy, server.endpoint())
        && p.is_bypassed(&ep)
    {
        proxy = None;
    }
    match &proxy {
        None => {
            if server.is_ip_endpoint_stale() {
                ensure_address(&server, s.resolver.as_ref(), s.ipv6_mode).await?;
            }
        }
        Some(p) => {
            if server.protocol() == Protocol::Udp
                && !p.is_udp_available().await?
                && let Ok(tcp) = server.with_protocol(Protocol::Tcp)
            {
                server = tcp;
            }
        }
    }
    Ok((server, proxy))
}

/// The request with an ID fit for `server` (DoH and DoQ use 0).
fn request_for(shared: &Shared, server: &NameServerAddress) -> Message {
    let mut request = shared.request.clone();
    request.header.id = match server.protocol() {
        Protocol::Https | Protocol::Quic => 0,
        _ => random_u16(),
    };
    request
}

/// One worker: walks the shared server list until a usable answer.
async fn worker(shared: Arc<Shared>, mut cancel: watch::Receiver<bool>) -> WorkerResult {
    let s = &shared.settings;
    let mut last_response: Option<ClientResponse> = None;
    let mut last_entry: Option<Arc<UpstreamEntry>> = None;
    let mut last_error: Option<ClientError> = None;

    while let Some(candidate) = shared.next_candidate() {
        let entry = candidate.entry.as_ref();
        if *cancel.borrow() {
            break;
        }
        let budget = Budget {
            timeout: s.timeout,
            retries: s.retries,
        };
        let full_penalty = budget.timeout.as_secs_f64() * 1000.0 * f64::from(budget.retries);
        let (mut server, proxy) = match prepare(&shared, candidate).await {
            Ok(p) => p,
            Err(e) => {
                record(entry, Outcome::Network, Duration::ZERO);
                replace_error(&mut last_error, e);
                continue;
            }
        };
        let mut request = request_for(&shared, &server);
        let started = Instant::now();
        let attempt = query_server(
            &shared,
            &mut server,
            proxy.as_ref(),
            &mut request,
            &mut last_response,
            budget,
            entry,
        );
        let outcome = tokio::select! {
            r = attempt => r,
            _ = cancel.changed() => {
                // Cancelled because another worker answered (or the overall deadline passed):
                // nothing is recorded for the upstream's health.
                let taken = started.elapsed().as_secs_f64() * 1000.0;
                let penalty = if full_penalty > taken { taken + (full_penalty - taken) / 2.0 } else { full_penalty };
                server.metadata().update_failure(penalty);
                break;
            }
        };
        log_status(s, &server, &outcome);
        if let Some(o) = outcome_of(&outcome) {
            record(entry, o, started.elapsed());
        }
        match outcome {
            Ok(Some(resp)) => {
                settle(last_error);
                return WorkerResult::Response(Box::new(resp), entry.cloned());
            }
            Ok(None) => last_entry = entry.cloned(),
            Err(e @ ClientError::NotPreferred(_)) => replace_error(&mut last_error, e),
            Err(e) => {
                server.metadata().update_failure(full_penalty);
                replace_error(&mut last_error, e);
            }
        }
    }
    match (last_response, last_error) {
        (Some(r), e) => {
            settle(e);
            WorkerResult::Response(Box::new(r), last_entry)
        }
        (None, Some(e)) => WorkerResult::Error(e),
        (None, None) => WorkerResult::Error(ClientError::NoResponse(shared.server_list())),
    }
}

/// What one attempt of a hedged resolution came to.
struct Attempt {
    /// Index into [`Shared::servers`].
    index: usize,
    result: Result<Option<ClientResponse>, ClientError>,
    /// The last response with an error RCODE, when the attempt got one.
    fallback: Option<ClientResponse>,
}

/// One attempt against `shared.servers[index]`. It records its own outcome in the upstream's
/// health, so a hedged-over attempt still teaches the breaker and the latency average what the
/// upstream does after the query is done.
async fn hedged_attempt(shared: Arc<Shared>, index: usize, budget: Budget) -> Attempt {
    let candidate = &shared.servers[index];
    let entry = candidate.entry.as_ref();
    let mut fallback = None;
    let (mut server, proxy) = match prepare(&shared, candidate).await {
        Ok(p) => p,
        Err(e) => {
            record(entry, Outcome::Network, Duration::ZERO);
            return Attempt {
                index,
                result: Err(e),
                fallback,
            };
        }
    };
    let mut request = request_for(&shared, &server);
    let started = Instant::now();
    let result = query_server(
        &shared,
        &mut server,
        proxy.as_ref(),
        &mut request,
        &mut fallback,
        budget,
        entry,
    )
    .await;
    log_status(&shared.settings, &server, &result);
    if let Some(o) = outcome_of(&result) {
        match entry {
            // Possibly hedged over: a timeout recorded after the upstream answered other
            // queries is no sign of it being down.
            Some(e) if !candidate.last => {
                e.health
                    .record_hedged(o, started.elapsed(), started, Instant::now());
            }
            _ => record(entry, o, started.elapsed()),
        }
    }
    if matches!(&result, Err(e) if !matches!(e, ClientError::NotPreferred(_))) {
        let full_penalty = budget.timeout.as_secs_f64() * 1000.0 * f64::from(budget.retries);
        server.metadata().update_failure(full_penalty);
    }
    Attempt {
        index,
        result,
        fallback,
    }
}

/// The worker of the failover strategies. A candidate that has not answered within its
/// adaptive timeout is hedged: the next candidate is started beside it and the first valid
/// answer wins. The slow attempt is not cancelled: it runs on until its own timeout (also after
/// the query is answered) and records what it came to, so an upstream that is merely slow is not
/// taken for a dead one, and a dead one is still found out.
async fn hedged_worker(shared: Arc<Shared>, mut cancel: watch::Receiver<bool>) -> WorkerResult {
    let s = &shared.settings;
    let (tx, mut rx) = mpsc::unbounded_channel::<Attempt>();
    let mut last_response: Option<ClientResponse> = None;
    let mut last_entry: Option<Arc<UpstreamEntry>> = None;
    let mut last_error: Option<ClientError> = None;
    let mut answered: Option<WorkerResult> = None;
    let mut running = 0usize;
    let mut more = true;
    // The running attempt has used up its adaptive timeout, or failed: start the next.
    let mut due = false;
    let mut hedge_at = tokio::time::Instant::now();
    loop {
        if more && (running == 0 || due) {
            due = false;
            let index = shared.next.fetch_add(1, Ordering::Relaxed);
            match shared.servers.get(index) {
                None => more = false,
                Some(candidate) => {
                    let budget = if candidate.last {
                        more = false;
                        Budget {
                            timeout: s.timeout,
                            retries: s.retries,
                        }
                    } else {
                        let ewma = candidate.entry.as_ref().and_then(|e| e.health.ewma());
                        hedge_at = tokio::time::Instant::now() + adaptive_timeout(ewma, s.timeout);
                        Budget {
                            timeout: s.timeout,
                            retries: s.retries,
                        }
                    };
                    running += 1;
                    let (shared, tx) = (shared.clone(), tx.clone());
                    tokio::spawn(async move {
                        // Finished after the worker is done: nobody is left to return its error.
                        if let Err(e) = tx.send(hedged_attempt(shared, index, budget).await) {
                            settle(e.0.result.err());
                        }
                    });
                }
            }
            continue;
        }
        if running == 0 {
            break;
        }
        tokio::select! {
            Some(attempt) = rx.recv() => {
                running -= 1;
                let entry = shared.servers[attempt.index].entry.clone();
                match attempt.result {
                    Ok(Some(resp)) => {
                        answered = Some(WorkerResult::Response(Box::new(resp), entry));
                        break;
                    }
                    Ok(None) => last_entry = entry,
                    Err(e) => replace_error(&mut last_error, e),
                }
                if let Some(mut response) = attempt.fallback {
                    if let Some(prev) = &last_response {
                        response.add_errors_from(prev);
                    }
                    last_response = Some(response);
                }
                due = true;
            }
            () = tokio::time::sleep_until(hedge_at), if more => due = true,
            _ = cancel.changed() => break,
        }
    }
    // Attempts that finished but were not read are not returned either.
    rx.close();
    while let Ok(attempt) = rx.try_recv() {
        settle(attempt.result.err());
    }
    if let Some(result) = answered {
        settle(last_error);
        return result;
    }
    match (last_response, last_error) {
        (Some(r), e) => {
            settle(e);
            WorkerResult::Response(Box::new(r), last_entry)
        }
        (None, Some(e)) => WorkerResult::Error(e),
        (None, None) => WorkerResult::Error(ClientError::NoResponse(shared.server_list())),
    }
}

async fn run_worker(shared: Arc<Shared>, cancel: watch::Receiver<bool>) -> WorkerResult {
    if shared.adaptive {
        hedged_worker(shared, cancel).await
    } else {
        worker(shared, cancel).await
    }
}

/// Queries one server with the protocol/EDNS fallbacks. `Ok(Some)` is a final answer; `Ok(None)`
/// means try the next server (with `last_response` possibly updated).
async fn query_server(
    shared: &Shared,
    server: &mut NameServerAddress,
    proxy: Option<&Arc<Proxy>>,
    request: &mut Message,
    last_response: &mut Option<ClientResponse>,
    budget: Budget,
    entry: Option<&Arc<UpstreamEntry>>,
) -> Result<Option<ClientResponse>, ClientError> {
    let s = &shared.settings;
    let timeout_ms = budget.timeout.as_secs_f64() * 1000.0;
    let full_penalty = timeout_ms * f64::from(budget.retries);
    let original_id = shared.request.header.id;
    loop {
        if server.protocol() == Protocol::Udp {
            if request
                .questions
                .first()
                .is_some_and(|q| q.qtype == Rtype::AXFR)
            {
                *server = server
                    .with_protocol(Protocol::Tcp)
                    .map_err(|e| ClientError::Unsupported(e.to_string()))?;
            } else if s.randomize_name {
                for q in &mut request.questions {
                    q.name = randomize_case(&q.name);
                }
            }
        }
        let conn = s.pool.get(server, proxy, &shared.ctx);
        let sent = (crate::observe::enabled() && s.role.is_some()).then(std::time::SystemTime::now);
        let result = conn.query(request, budget.timeout, budget.retries).await;
        let to_tcp =
            |server: &mut NameServerAddress, request: &mut Message| -> Result<(), ClientError> {
                *server = server
                    .with_protocol(Protocol::Tcp)
                    .map_err(|e| ClientError::Unsupported(e.to_string()))?;
                if s.randomize_name {
                    for q in &mut request.questions {
                        q.name = q.name.to_lowercase();
                    }
                }
                Ok(())
            };
        let qr = match result {
            Ok(qr) => qr,
            Err(ClientError::NoResponse(n)) => {
                if server.protocol() == Protocol::Udp
                    && request.edns.is_some()
                    && !s.dnssec_validation
                {
                    server.metadata().update_failure(timeout_ms);
                    *request = without_edns(request);
                    continue;
                }
                return Err(ClientError::NoResponse(n));
            }
            Err(e) if e.is_validation() && server.protocol() == Protocol::Udp => {
                server.metadata().update_failure(timeout_ms);
                to_tcp(server, request)?;
                continue;
            }
            Err(e @ ClientError::Malformed { .. }) => {
                if server.protocol() != Protocol::Udp
                    && request.edns.is_some()
                    && !s.dnssec_validation
                {
                    server.metadata().update_failure(full_penalty);
                    *request = without_edns(request);
                    continue;
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        if let (Some(role), Some(sent)) = (s.role, sent) {
            crate::observe::observe(&crate::observe::Exchange {
                role,
                server: server.ip_endpoint(),
                protocol: server.protocol(),
                query: request,
                response: &qr.message,
                sent,
            });
        }
        let rtt_ms = qr.rtt.as_secs_f64() * 1000.0;
        if qr.message.header.tc && server.protocol() == Protocol::Udp {
            server.metadata().update_success(rtt_ms);
            to_tcp(server, request)?;
            continue;
        }
        let mut resp = ClientResponse {
            message: qr.message,
            server: Some(server.clone()),
            upstream: entry.cloned(),
            rtt: qr.rtt,
            extended_errors: Vec::new(),
        };
        if let Some(e) = entry {
            e.quality.note_ede(&resp.message);
        }
        if let Some(validate) = &shared.validator {
            let message = std::mem::take(&mut resp.message);
            match validate(message, server.clone()).await {
                Ok((m, errors)) => {
                    if let Some(e) = entry
                        && let Some(v) = verdict_of(&m)
                    {
                        e.quality.note_dnssec(v);
                    }
                    resp.message = m;
                    for e in errors {
                        resp.add_error(e.info_code, e.extra_text);
                    }
                }
                Err(Rejection::NotPreferred(m)) => {
                    server.metadata().update_failure(timeout_ms);
                    resp.message = *m;
                    return Err(ClientError::NotPreferred(Box::new(resp)));
                }
                Err(Rejection::Dnssec(mut f)) => {
                    f.upstream = entry.cloned();
                    if !f.missing_rrsigs() {
                        f.note_bogus();
                    }
                    return Err(ClientError::Dnssec(f));
                }
                Err(Rejection::Error(e)) => return Err(*e),
            }
        }
        let question = shared.request.questions.first();
        match resp.message.rcode {
            Rcode::NOERROR | Rcode::YXDOMAIN => {
                server.metadata().update_success(rtt_ms);
                resp.message.header.id = original_id;
                return Ok(Some(resp));
            }
            Rcode::NXDOMAIN => {
                server.metadata().update_success(rtt_ms);
                resp.message.header.id = original_id;
                let h = resp.message.header;
                if shared.request.header.rd && !h.ra && !h.aa {
                    let name = resp
                        .message
                        .questions
                        .first()
                        .map(|q| q.name.to_lowercase().to_string())
                        .unwrap_or_default();
                    resp.add_error(
                        EDE_BLOCKED_BY_UPSTREAM,
                        format!("{name} was blocked by {server}"),
                    );
                }
                return Ok(Some(resp));
            }
            Rcode::FORMERR if request.edns.is_some() && !s.dnssec_validation => {
                server.metadata().update_failure(timeout_ms);
                *request = without_edns(request);
                continue;
            }
            Rcode::REFUSED if has_ecs(request) => {
                server.metadata().update_failure(timeout_ms);
                *request = without_ecs(request);
                continue;
            }
            rcode => {
                server.metadata().update_failure(full_penalty);
                resp.add_error(
                    EDE_NO_REACHABLE_AUTHORITY,
                    rcode_failure_text(server, rcode, question),
                );
                if let Some(prev) = last_response.as_ref() {
                    resp.add_errors_from(prev);
                }
                *last_response = Some(resp);
                return Ok(None);
            }
        }
    }
}

impl DnsClient {
    pub fn new(servers: Vec<NameServerAddress>, settings: ClientSettings) -> Self {
        Self::with_upstreams(
            servers
                .into_iter()
                .map(|s| (s, UpstreamOptions::default()))
                .collect(),
            settings,
        )
    }

    /// A client for servers with options (weight, backup). Health entries come from the
    /// settings' registry, keyed by the configured address.
    pub fn with_upstreams(
        servers: Vec<(NameServerAddress, UpstreamOptions)>,
        settings: ClientSettings,
    ) -> Self {
        let upstreams = servers
            .into_iter()
            .map(|(address, options)| {
                let entry = settings
                    .health
                    .as_ref()
                    .map(|h| h.entry(address.original()));
                Upstream::new(address, options, entry)
            })
            .collect();
        Self::from_upstreams(upstreams, settings)
    }

    /// A client for upstreams that bring their own health entries.
    pub fn from_upstreams(upstreams: Vec<Upstream>, settings: ClientSettings) -> Self {
        DnsClient {
            upstreams: Arc::new(upstreams),
            settings,
            selector: Arc::new(Selector::default()),
        }
    }

    /// The same upstreams (and round robin and weighted state) with other settings.
    pub fn with_settings(&self, settings: ClientSettings) -> DnsClient {
        DnsClient {
            upstreams: self.upstreams.clone(),
            settings,
            selector: self.selector.clone(),
        }
    }

    pub fn servers(&self) -> Vec<NameServerAddress> {
        self.upstreams.iter().map(|u| u.address.clone()).collect()
    }

    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    /// Whether every upstream has a breaker that is not closed.
    pub fn all_benched(&self, now: Instant) -> bool {
        !self.upstreams.is_empty()
            && self
                .upstreams
                .iter()
                .all(|u| u.entry().is_some() && !u.closed(now))
    }

    fn record_win(&self, entry: Option<Arc<UpstreamEntry>>) {
        if let (Some(registry), Some(entry)) = (&self.settings.health, entry) {
            registry.record_win(&entry, Instant::now());
        }
    }

    pub fn settings(&self) -> &ClientSettings {
        &self.settings
    }

    /// Builds the standard query (RD set, EDNS with the configured payload size and ECS).
    pub fn build_query(&self, question: Question) -> Message {
        let mut edns = Edns {
            udp_payload_size: self.settings.udp_payload_size,
            ..Edns::default()
        };
        if let Some(ecs) = &self.settings.client_subnet {
            edns.options.push(EdnsOption::ClientSubnet(ecs.clone()));
        }
        Message {
            header: Header {
                rd: true,
                ..Header::default()
            },
            questions: vec![question],
            edns: Some(edns),
            ..Message::default()
        }
    }

    /// Resolves one question: queries the servers
    /// and keeps only answers relevant to the question.
    pub async fn resolve(&self, question: Question) -> Result<ClientResponse, ClientError> {
        let request = self.build_query(question);
        let mut resp = self.raw_resolve(&request).await?;
        resp.message = sanitize_answer_for_qname(resp.message);
        Ok(resp)
    }

    /// Sends `request` as given. The response carries the request's ID.
    pub async fn raw_resolve(&self, request: &Message) -> Result<ClientResponse, ClientError> {
        self.internal_resolve(request, false).await
    }

    pub async fn internal_resolve(
        &self,
        request: &Message,
        keep_order: bool,
    ) -> Result<ClientResponse, ClientError> {
        self.internal_resolve_validated(request, keep_order, None)
            .await
    }

    /// [`DnsClient::internal_resolve`] with a validator applied to every response.
    pub async fn internal_resolve_validated(
        &self,
        request: &Message,
        keep_order: bool,
        validator: Option<ResponseValidator>,
    ) -> Result<ClientResponse, ClientError> {
        if self.upstreams.is_empty() {
            return Err(ClientError::NoServers);
        }
        let s = &self.settings;
        let count = self.upstreams.len();
        let plan = if keep_order {
            Plan {
                order: (0..count).collect(),
                workers: s.concurrency.max(1).min(count),
                adaptive: false,
            }
        } else {
            plan(
                &self.upstreams,
                s.strategy,
                s.concurrency,
                s.ipv6_mode,
                &self.selector,
                Instant::now(),
                &mut random_below,
            )
        };
        let concurrency = plan.workers.max(1);
        let rounds = plan.order.len().div_ceil(concurrency) as u32;
        let last = plan.order.len().saturating_sub(1);
        let servers = plan
            .order
            .iter()
            .enumerate()
            .map(|(position, &i)| Candidate {
                address: self.upstreams[i].address.clone(),
                entry: self.upstreams[i].entry().cloned(),
                last: position == last,
            })
            .collect();
        let shared = Arc::new(Shared {
            servers,
            next: AtomicUsize::new(0),
            request: request.clone(),
            settings: s.clone(),
            ctx: TransportContext {
                tls: s.tls.clone(),
                resolver: s.resolver.clone(),
                ipv6: s.ipv6_mode,
                source: s.source,
            },
            validator,
            adaptive: plan.adaptive,
        });
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if concurrency == 1 {
            return match run_worker(shared, cancel_rx).await {
                WorkerResult::Response(r, entry) => {
                    self.record_win(entry);
                    Ok(*r)
                }
                WorkerResult::Error(ClientError::NotPreferred(r)) => Ok(*r),
                WorkerResult::Error(e) => Err(e),
            };
        }
        let mut set = JoinSet::new();
        for _ in 0..concurrency {
            set.spawn(run_worker(shared.clone(), cancel_rx.clone()));
        }
        let deadline = tokio::time::Instant::now() + s.timeout * s.retries.max(1) * rounds * 2;
        let mut last_response: Option<(ClientResponse, Option<Arc<UpstreamEntry>>)> = None;
        let mut last_error: Option<ClientError> = None;
        loop {
            let next = tokio::time::timeout_at(deadline, set.join_next()).await;
            let joined = match next {
                Err(_) => {
                    let _ = cancel_tx.send(true);
                    set.abort_all();
                    break;
                }
                Ok(None) => break,
                Ok(Some(j)) => j,
            };
            match joined {
                Ok(WorkerResult::Response(resp, entry)) => {
                    let mut resp = *resp;
                    if matches!(
                        resp.message.rcode,
                        Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
                    ) {
                        let _ = cancel_tx.send(true);
                        // Let the other workers record their cancellation penalty, then stop.
                        settle(last_error);
                        tokio::spawn(async move {
                            while let Some(joined) = set.join_next().await {
                                if let Ok(WorkerResult::Error(e)) = joined {
                                    settle(Some(e));
                                }
                            }
                        });
                        self.record_win(entry);
                        return Ok(resp);
                    }
                    if let Some((prev, _)) = &last_response {
                        resp.add_errors_from(prev);
                    }
                    last_response = Some((resp, entry));
                }
                Ok(WorkerResult::Error(e)) => replace_error(&mut last_error, e),
                Err(join) => replace_error(
                    &mut last_error,
                    ClientError::Io(std::io::Error::other(join.to_string())),
                ),
            }
        }
        if let Some((r, entry)) = last_response {
            settle(last_error);
            self.record_win(entry);
            return Ok(r);
        }
        if let Some(ClientError::NotPreferred(r)) = last_error {
            return Ok(*r);
        }
        Err(last_error.unwrap_or_else(|| ClientError::NoResponse(shared.server_list())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn case_randomization_keeps_the_name() {
        let name = n("www.Example.COM.");
        let mut differed = false;
        for _ in 0..20 {
            let r = randomize_case(&name);
            assert_eq!(r, name, "case-insensitive equal");
            differed |= r.as_wire() != name.as_wire();
        }
        assert!(differed);
        assert_eq!(
            randomize_case(&n("123.-_.")).as_wire(),
            n("123.-_.").as_wire()
        );
    }

    #[test]
    fn sanitize_keeps_the_cname_chain() {
        let rr = |s: &str| ResourceRecord::parse(s, &Name::root(), 60).unwrap();
        let mut m = Message::query(1, Question::new(n("www.example."), Rtype::A));
        m.answers = vec![
            rr("unrelated.example. 60 IN A 192.0.2.9"),
            rr("cdn.example. 60 IN A 192.0.2.1"),
            rr("www.example. 60 IN CNAME cdn.example."),
            rr("www.example. 60 IN TXT \"wrong type\""),
        ];
        let m = sanitize_answer_for_qname(m);
        let shown: Vec<String> = m.answers.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "www.example. 60 IN CNAME cdn.example.",
                "cdn.example. 60 IN A 192.0.2.1"
            ]
        );

        let mut m = Message::query(1, Question::new(n("a.old.example."), Rtype::A));
        m.answers = vec![
            rr("old.example. 60 IN DNAME new.example."),
            rr("a.old.example. 60 IN CNAME a.new.example."),
            rr("a.new.example. 60 IN A 192.0.2.2"),
        ];
        assert_eq!(sanitize_answer_for_qname(m).answers.len(), 3);
    }
}
