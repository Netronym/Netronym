//! The DNS client: server selection, concurrent querying, failover and fallbacks.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/DnsClient.cs` (`InternalResolveAsync`,
//! `InternalNoDnssecResolveAsync`, `SanitizeResponseAnswerForQName`, `ResolveAsync`, server
//! ordering). Behavior:
//!
//! - `concurrency` workers walk the server list in parallel (default 2). With more servers than
//!   workers the list is ordered by measured performance, exploring randomly 5% of the time
//!   (epsilon-greedy); [`Ipv6Mode::Preferred`] then moves IPv6 servers first.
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
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::address::{NameServerAddress, Protocol};
use crate::connection::{ConnectionPool, TransportContext};
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::random::{fill, random_below, random_u16};
use crate::resolve::{HostResolver, SystemResolver, ensure_address};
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
}

impl DnssecFailure {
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
    /// The server that answered.
    pub server: Option<NameServerAddress>,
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
    servers: Vec<NameServerAddress>,
    settings: ClientSettings,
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

/// Orders servers to prefer performance (epsilon-greedy, epsilon = 5%).
fn order_by_performance(servers: &[NameServerAddress], ipv6: Ipv6Mode) -> Vec<NameServerAddress> {
    let mut list = servers.to_vec();
    for i in (1..list.len()).rev() {
        list.swap(i, random_below(i + 1));
    }
    if random_below(100) >= 5 {
        list.sort_by(|a, b| a.metadata().net_rtt().total_cmp(&b.metadata().net_rtt()));
    }
    if ipv6 == Ipv6Mode::Preferred {
        list.sort_by_key(|s| !s.ip_endpoint().is_some_and(|a| a.is_ipv6()));
    }
    list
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

struct Shared {
    servers: Vec<NameServerAddress>,
    next: AtomicUsize,
    request: Message,
    settings: ClientSettings,
    ctx: TransportContext,
    validator: Option<ResponseValidator>,
}

impl Shared {
    fn next_server(&self) -> Option<NameServerAddress> {
        self.servers
            .get(self.next.fetch_add(1, Ordering::Relaxed))
            .cloned()
    }
}

enum WorkerResult {
    Response(Box<ClientResponse>),
    Error(ClientError),
}

fn rcode_failure_text(server: &NameServerAddress, rcode: Rcode, q: Option<&Question>) -> String {
    format!(
        "{server} returned RCODE={rcode} for {}",
        q.map(ToString::to_string).unwrap_or_default()
    )
}

/// One worker: walks the shared server list until a usable answer.
async fn worker(shared: Arc<Shared>, mut cancel: watch::Receiver<bool>) -> WorkerResult {
    let s = &shared.settings;
    let mut last_response: Option<ClientResponse> = None;
    let mut last_error: Option<ClientError> = None;
    let full_penalty = s.timeout.as_secs_f64() * 1000.0 * f64::from(s.retries);

    while let Some(mut server) = shared.next_server() {
        if *cancel.borrow() {
            break;
        }
        let mut proxy = s.proxy.clone();
        if let (Some(p), Some(ep)) = (&proxy, server.endpoint())
            && p.is_bypassed(&ep)
        {
            proxy = None;
        }
        match &proxy {
            None => {
                if server.is_ip_endpoint_stale()
                    && let Err(e) = ensure_address(&server, s.resolver.as_ref(), s.ipv6_mode).await
                {
                    last_error = Some(e);
                    continue;
                }
            }
            Some(p) => {
                if server.protocol() == Protocol::Udp {
                    match p.is_udp_available().await {
                        Ok(false) => {
                            if let Ok(tcp) = server.with_protocol(Protocol::Tcp) {
                                server = tcp;
                            }
                        }
                        Ok(true) => {}
                        Err(e) => {
                            last_error = Some(e);
                            continue;
                        }
                    }
                }
            }
        }

        let mut request = shared.request.clone();
        request.header.id = match server.protocol() {
            Protocol::Https | Protocol::Quic => 0,
            _ => random_u16(),
        };
        let started = Instant::now();
        let attempt = query_server(
            &shared,
            &mut server,
            proxy.as_ref(),
            &mut request,
            &mut last_response,
        );
        let outcome = tokio::select! {
            r = attempt => r,
            _ = cancel.changed() => {
                // Cancelled because another worker answered (or the overall deadline passed).
                let taken = started.elapsed().as_secs_f64() * 1000.0;
                let penalty = if full_penalty > taken { taken + (full_penalty - taken) / 2.0 } else { full_penalty };
                server.metadata().update_failure(penalty);
                break;
            }
        };
        match outcome {
            Ok(Some(resp)) => return WorkerResult::Response(Box::new(resp)),
            Ok(None) => {}
            Err(e @ ClientError::NotPreferred(_)) => last_error = Some(e),
            Err(e) => {
                server.metadata().update_failure(full_penalty);
                last_error = Some(e);
            }
        }
    }
    match (last_response, last_error) {
        (Some(r), _) => WorkerResult::Response(Box::new(r)),
        (None, Some(e)) => WorkerResult::Error(e),
        (None, None) => WorkerResult::Error(ClientError::NoResponse(
            shared
                .servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", "),
        )),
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
) -> Result<Option<ClientResponse>, ClientError> {
    let s = &shared.settings;
    let timeout_ms = s.timeout.as_secs_f64() * 1000.0;
    let full_penalty = timeout_ms * f64::from(s.retries);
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
        let result = conn.query(request, s.timeout, s.retries).await;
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
        let rtt_ms = qr.rtt.as_secs_f64() * 1000.0;
        if qr.message.header.tc && server.protocol() == Protocol::Udp {
            server.metadata().update_success(rtt_ms);
            to_tcp(server, request)?;
            continue;
        }
        let mut resp = ClientResponse {
            message: qr.message,
            server: Some(server.clone()),
            rtt: qr.rtt,
            extended_errors: Vec::new(),
        };
        if let Some(validate) = &shared.validator {
            let message = std::mem::take(&mut resp.message);
            match validate(message, server.clone()).await {
                Ok((m, errors)) => {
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
                Err(Rejection::Dnssec(f)) => return Err(ClientError::Dnssec(f)),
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
        DnsClient { servers, settings }
    }

    pub fn servers(&self) -> &[NameServerAddress] {
        &self.servers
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
        if self.servers.is_empty() {
            return Err(ClientError::NoServers);
        }
        let s = &self.settings;
        let concurrency = s.concurrency.max(1);
        let (servers, concurrency) = if self.servers.len() > concurrency {
            let servers = if keep_order {
                self.servers.clone()
            } else {
                order_by_performance(&self.servers, s.ipv6_mode)
            };
            (servers, concurrency)
        } else {
            (self.servers.clone(), self.servers.len())
        };
        let rounds = servers.len().div_ceil(concurrency) as u32;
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
        });
        let (cancel_tx, cancel_rx) = watch::channel(false);
        if concurrency == 1 {
            return match worker(shared, cancel_rx).await {
                WorkerResult::Response(r) => Ok(*r),
                WorkerResult::Error(ClientError::NotPreferred(r)) => Ok(*r),
                WorkerResult::Error(e) => Err(e),
            };
        }
        let mut set = JoinSet::new();
        for _ in 0..concurrency {
            set.spawn(worker(shared.clone(), cancel_rx.clone()));
        }
        let deadline = tokio::time::Instant::now() + s.timeout * s.retries.max(1) * rounds * 2;
        let mut last_response: Option<ClientResponse> = None;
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
                Ok(WorkerResult::Response(resp)) => {
                    let mut resp = *resp;
                    if matches!(
                        resp.message.rcode,
                        Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
                    ) {
                        let _ = cancel_tx.send(true);
                        // Let the other workers record their cancellation penalty, then stop.
                        tokio::spawn(async move { while set.join_next().await.is_some() {} });
                        return Ok(resp);
                    }
                    if let Some(prev) = &last_response {
                        resp.add_errors_from(prev);
                    }
                    last_response = Some(resp);
                }
                Ok(WorkerResult::Error(e)) => last_error = Some(e),
                Err(join) => {
                    last_error = Some(ClientError::Io(std::io::Error::other(join.to_string())))
                }
            }
        }
        if let Some(r) = last_response {
            return Ok(r);
        }
        if let Some(ClientError::NotPreferred(r)) = last_error {
            return Ok(*r);
        }
        Err(last_error.unwrap_or_else(|| {
            ClientError::NoResponse(
                shared
                    .servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        }))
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

    #[test]
    fn ordering_prefers_fast_servers() {
        let fast = NameServerAddress::parse("192.0.2.1").unwrap();
        let slow = NameServerAddress::parse("192.0.2.2").unwrap();
        let v6 = NameServerAddress::parse("[2001:db8::1]").unwrap();
        fast.metadata().update_success(10.0);
        slow.metadata().update_failure(4000.0);
        v6.metadata().update_success(50.0);
        let mut first_fast = 0;
        for _ in 0..200 {
            let o = order_by_performance(
                &[slow.clone(), fast.clone(), v6.clone()],
                Ipv6Mode::Disabled,
            );
            if o[0] == fast {
                first_fast += 1;
            }
        }
        assert!(first_fast > 150, "{first_fast}");
        let o = order_by_performance(&[fast.clone(), v6.clone()], Ipv6Mode::Preferred);
        assert_eq!(o[0], v6);
    }
}
