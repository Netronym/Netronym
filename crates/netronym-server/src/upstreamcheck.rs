//! Second opinions on forwarded answers (`[upstream_check]`).
//!
//! Adapted from TelltaleDNS `crates/telltale/src/upstream_checks.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the sampled second opinion off the query path, the cap on
//! checks in flight, the comparison classes, the sinkhole rule (an answer whose only addresses are
//! unspecified or loopback says "nothing here") and the history of disagreements.
//!
//! One global-forwarder answer in `sample_every` is asked again of another upstream (another
//! forwarder, or the configured `reference`) in a spawned task, after the client has its answer.
//! The two answers are compared by [`compare`] and the result is counted on the upstream that
//! gave the answer being checked. Nothing here touches the query path beyond one counter: the
//! second query uses its own settings (no health entry, no DNSSEC validation, no ECS), so it never
//! affects breakers, latency or share.

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use netronym_client::health::UpstreamEntry;
use netronym_client::metadata::NameServerMetadata;
use netronym_client::{
    CheckResult, ClientSettings, DnsClient, ExtendedError, NameServerAddress, Strategy,
};
use netronym_proto::{Message, Name, Question, Rcode, Rdata, Rtype};
use netronym_resolver::cache::{EDE_BLOCKED_BY_UPSTREAM, is_blocked_response};
use netronym_resolver::recursive::Resolution;
use netronym_stats::QueryLogConfig;
use tokio::sync::Semaphore;

/// Second opinions running at once; more are skipped (DNS never waits for them).
const MAX_IN_FLIGHT: usize = 8;
/// Disagreements kept.
const KEEP: usize = 50;
/// The second query waits at most this long for each try.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// `[upstream_check]` as the recursor takes it.
#[derive(Debug, Clone)]
pub struct UpstreamCheckSettings {
    pub sample_every: u32,
    /// The upstream to compare against; `None`: another forwarder.
    pub reference: Option<NameServerAddress>,
    /// For `[query_log]`: names to leave alone, and whether examples may be kept.
    pub query_log: QueryLogConfig,
}

/// What an answer says, for comparing: its response code, its A/AAAA addresses and CNAME targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Gist {
    rcode: Rcode,
    addrs: BTreeSet<IpAddr>,
    cnames: BTreeSet<Name>,
    blocked: bool,
}

impl Gist {
    pub(crate) fn of(m: &Message, errors: &[ExtendedError]) -> Self {
        let mut addrs = BTreeSet::new();
        let mut cnames = BTreeSet::new();
        for r in &m.answers {
            match &r.rdata {
                Rdata::A(a) => {
                    addrs.insert(IpAddr::V4(*a));
                }
                Rdata::Aaaa(a) => {
                    addrs.insert(IpAddr::V6(*a));
                }
                Rdata::Cname(n) => {
                    cnames.insert(n.to_lowercase());
                }
                _ => {}
            }
        }
        Gist {
            rcode: m.rcode,
            addrs,
            cnames,
            blocked: is_blocked_response(m, errors)
                || errors
                    .iter()
                    .any(|e| e.info_code == EDE_BLOCKED_BY_UPSTREAM),
        }
    }

    fn real_addrs(&self) -> impl Iterator<Item = &IpAddr> {
        self.addrs
            .iter()
            .filter(|a| !a.is_unspecified() && !a.is_loopback())
    }

    /// At least one real address (not a sinkhole) and not blocked.
    fn resolves(&self) -> bool {
        !self.blocked && self.real_addrs().next().is_some()
    }

    /// `NOERROR 192.0.2.1, 192.0.2.2 +3` (at most 4 addresses), `NXDOMAIN`, `NOERROR (no data)`,
    /// `NOERROR (blocked)`.
    pub(crate) fn text(&self) -> String {
        if self.blocked {
            return format!("{} (blocked)", self.rcode);
        }
        if self.addrs.is_empty() {
            return if self.rcode == Rcode::NOERROR {
                format!("{} (no data)", self.rcode)
            } else {
                self.rcode.to_string()
            };
        }
        let mut shown: Vec<String> = self.addrs.iter().take(4).map(ToString::to_string).collect();
        if self.addrs.len() > 4 {
            shown.push(format!("+{}", self.addrs.len() - 4));
        }
        format!("{} {}", self.rcode, shown.join(", "))
    }
}

/// The network two addresses are treated as "the same place" by: IPv4 /24, IPv6 /48.
fn network(a: &IpAddr) -> (bool, u128) {
    match a {
        IpAddr::V4(v) => (false, u128::from(u32::from(*v) >> 8)),
        IpAddr::V6(v) => (true, u128::from(*v) >> 80),
    }
}

/// How two answers to the same question compare. `first` is the checked upstream's; `second` is
/// the other side's (`None`: it gave no usable answer).
pub(crate) fn compare(first: &Gist, second: Option<&Gist>) -> CheckResult {
    let Some(second) = second else {
        return CheckResult::Unanswered;
    };
    if !matches!(second.rcode, Rcode::NOERROR | Rcode::NXDOMAIN) {
        return CheckResult::Unanswered;
    }
    if first.resolves() != second.resolves() {
        return if first.resolves() {
            CheckResult::ReferenceFiltered
        } else {
            CheckResult::Filtered
        };
    }
    if first.rcode != second.rcode {
        return CheckResult::DifferentRcode;
    }
    if first.resolves() {
        let nets: BTreeSet<_> = first.real_addrs().map(network).collect();
        let shared_net = second.real_addrs().any(|a| nets.contains(&network(a)));
        if !shared_net && first.cnames.is_disjoint(&second.cnames) {
            return CheckResult::DifferentAddresses;
        }
    }
    CheckResult::Same
}

/// One recorded disagreement.
#[derive(Debug, Clone)]
struct Disagreement {
    at: jiff::Timestamp,
    name: String,
    qtype: Rtype,
    result: CheckResult,
    upstream: String,
    answer: String,
    reference: String,
    reference_answer: String,
}

/// A recorded disagreement as the API shows it.
#[derive(Debug, Clone)]
pub struct DisagreementView {
    pub at: jiff::Timestamp,
    pub name: String,
    pub qtype: String,
    pub result: CheckResult,
    pub upstream: String,
    pub answer: String,
    pub reference: String,
    pub reference_answer: String,
}

/// The checker's state for the API.
#[derive(Debug, Clone)]
pub struct CheckView {
    pub sample_every: u32,
    pub reference: Option<String>,
    /// Whether names are kept (`[query_log] enabled`).
    pub examples: bool,
    /// Checks skipped for lack of another upstream or of a free slot, or because the answer was
    /// not one upstream's alone (a CNAME chain across servers or the cache, or cut short).
    pub skipped: u64,
    /// Newest first.
    pub recent: Vec<DisagreementView>,
}

/// Asks a sample of forwarded questions again and compares the answers.
pub struct Checker {
    sample_every: u64,
    seen: AtomicU64,
    in_flight: Arc<Semaphore>,
    reference: Option<(String, NameServerAddress)>,
    check_settings: ClientSettings,
    rotate: AtomicUsize,
    skipped: AtomicU64,
    query_log: RwLock<QueryLogConfig>,
    recent: Mutex<VecDeque<Disagreement>>,
}

impl std::fmt::Debug for Checker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Checker")
            .field("sample_every", &self.sample_every)
            .finish_non_exhaustive()
    }
}

impl Checker {
    pub fn new(s: &UpstreamCheckSettings, plain: &ClientSettings) -> Self {
        Checker {
            sample_every: u64::from(s.sample_every.max(1)),
            seen: AtomicU64::new(0),
            in_flight: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            reference: s
                .reference
                .as_ref()
                .map(|a| (a.original().to_string(), a.clone())),
            check_settings: ClientSettings {
                dnssec_validation: false,
                client_subnet: None,
                retries: 1,
                timeout: plain.timeout.min(CHECK_TIMEOUT),
                health: None,
                strategy: Strategy::Legacy,
                ..plain.clone()
            },
            rotate: AtomicUsize::new(0),
            skipped: AtomicU64::new(0),
            query_log: RwLock::new(s.query_log.clone()),
            recent: Mutex::new(VecDeque::new()),
        }
    }

    /// The query log settings changed: examples are kept only while it is on, and turning it off
    /// forgets them.
    pub fn set_query_log(&self, q: QueryLogConfig) {
        let enabled = q.enabled;
        *self.query_log.write().unwrap_or_else(|e| e.into_inner()) = q;
        if !enabled {
            self.lock_recent().clear();
        }
    }

    fn lock_recent(&self) -> std::sync::MutexGuard<'_, VecDeque<Disagreement>> {
        self.recent.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether this question is to be checked: not on the ignored list, and the turn of one in
    /// `sample_every`. Names on the list do not count as seen.
    fn should_sample(&self, name: &str) -> bool {
        if self
            .query_log
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .ignored(name)
        {
            return false;
        }
        self.seen
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(self.sample_every)
    }

    /// Keeps a disagreement while names may be kept.
    fn keep(&self, d: Disagreement) {
        let enabled = self
            .query_log
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .enabled;
        if !enabled {
            return;
        }
        let mut recent = self.lock_recent();
        recent.push_front(d);
        recent.truncate(KEEP);
    }

    /// The other side of a check: the reference, or another forwarder whose breaker is closed,
    /// rotating. `None` when there is nobody to ask. The address has metadata of its own, so
    /// asking it does not change how the real forwarders are ranked.
    fn other(
        &self,
        client: &DnsClient,
        answered: &Arc<UpstreamEntry>,
    ) -> Option<(String, NameServerAddress)> {
        let detached = |a: &NameServerAddress| {
            a.clone()
                .with_metadata(Arc::new(NameServerMetadata::default()))
        };
        if let Some((key, address)) = &self.reference {
            return (*key != answered.key).then(|| (key.clone(), detached(address)));
        }
        let now = Instant::now();
        let candidates: Vec<_> = client
            .upstreams()
            .iter()
            .filter(|u| {
                !u.entry().is_some_and(|e| Arc::ptr_eq(e, answered))
                    && !u.options.backup
                    && u.available(now)
            })
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let u = candidates[self.rotate.fetch_add(1, Ordering::Relaxed) % candidates.len()];
        Some((u.address.original().to_string(), detached(&u.address)))
    }

    /// Maybe asks another upstream the question a global forwarder has answered, in a task of its
    /// own. Only A and AAAA questions without ECS that an upstream answered (NOERROR or NXDOMAIN)
    /// are considered.
    pub(crate) fn maybe_check(
        self: &Arc<Self>,
        client: &DnsClient,
        q: &Question,
        ecs: bool,
        r: &Resolution,
    ) {
        if !matches!(q.qtype, Rtype::A | Rtype::AAAA)
            || ecs
            || !matches!(r.message.rcode, Rcode::NOERROR | Rcode::NXDOMAIN)
        {
            return;
        }
        if r.server.is_none() {
            return;
        }
        let name = q.name.to_lowercase().to_api_string();
        if !self.should_sample(&name) {
            return;
        }
        // A CNAME chain answered by several servers, or partly from the cache, is no one
        // upstream's answer to blame.
        if !r.one_server {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        // The upstream as registered: the address in `r.server` says how it was last asked (a
        // fallback to TCP changes it).
        let Some(entry) = r.upstream.clone() else {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some((other_key, other_address)) = self.other(client, &entry) else {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Ok(permit) = self.in_flight.clone().try_acquire_owned() else {
            self.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let first = Gist::of(&r.message, &r.extended_errors);
        let other_client = DnsClient::new(vec![other_address], self.check_settings.clone());
        let checker = self.clone();
        let question = q.clone();
        let upstream = entry.key.clone();
        tokio::spawn(async move {
            let second = other_client
                .resolve(question.clone())
                .await
                .ok()
                .map(|c| Gist::of(&c.message, &c.extended_errors));
            let result = compare(&first, second.as_ref());
            entry.quality.note_check(result);
            if !matches!(result, CheckResult::Same | CheckResult::Unanswered) {
                checker.keep(Disagreement {
                    at: jiff::Timestamp::now(),
                    name,
                    qtype: question.qtype,
                    result,
                    upstream,
                    answer: first.text(),
                    reference: other_key,
                    reference_answer: second.as_ref().map(Gist::text).unwrap_or_default(),
                });
            }
            drop(permit);
        });
    }

    pub fn view(&self) -> CheckView {
        let examples = self
            .query_log
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .enabled;
        CheckView {
            sample_every: u32::try_from(self.sample_every).unwrap_or(u32::MAX),
            reference: self.reference.as_ref().map(|(k, _)| k.clone()),
            examples,
            skipped: self.skipped.load(Ordering::Relaxed),
            recent: self
                .lock_recent()
                .iter()
                .map(|d| DisagreementView {
                    at: d.at,
                    name: d.name.clone(),
                    qtype: d.qtype.to_string(),
                    result: d.result,
                    upstream: d.upstream.clone(),
                    answer: d.answer.clone(),
                    reference: d.reference.clone(),
                    reference_answer: d.reference_answer.clone(),
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::ResourceRecord;
    use netronym_proto::edns::{Edns, EdnsOption};

    fn msg(rcode: Rcode, answers: &[Rdata]) -> Message {
        let name = Name::parse("www.example.").unwrap();
        Message {
            header: netronym_proto::Header {
                qr: true,
                rd: true,
                ra: true,
                ..Default::default()
            },
            rcode,
            answers: answers
                .iter()
                .map(|d| ResourceRecord::new(name.clone(), 60, d.clone()))
                .collect(),
            ..Message::default()
        }
    }

    fn a(s: &str) -> Rdata {
        Rdata::A(s.parse().unwrap())
    }

    fn cname(s: &str) -> Rdata {
        Rdata::Cname(Name::parse(s).unwrap())
    }

    fn gist(rcode: Rcode, answers: &[Rdata]) -> Gist {
        Gist::of(&msg(rcode, answers), &[])
    }

    #[test]
    fn comparisons() {
        use CheckResult::*;
        let ok = |d: &[Rdata]| gist(Rcode::NOERROR, d);
        let one = ok(&[a("192.0.2.1"), a("192.0.2.2")]);
        let cases: Vec<(&str, Gist, Option<Gist>, CheckResult)> = vec![
            (
                "same addresses in another order",
                one.clone(),
                Some(ok(&[a("192.0.2.2"), a("192.0.2.1")])),
                Same,
            ),
            (
                "another address in the same /24",
                one.clone(),
                Some(ok(&[a("192.0.2.77")])),
                Same,
            ),
            (
                "disjoint addresses, shared CNAME target",
                ok(&[cname("cdn.example."), a("192.0.2.1")]),
                Some(ok(&[cname("CDN.example."), a("198.51.100.1")])),
                Same,
            ),
            (
                "disjoint addresses",
                one.clone(),
                Some(ok(&[a("198.51.100.1")])),
                DifferentAddresses,
            ),
            (
                "IPv6 in one /48",
                ok(&[Rdata::Aaaa("2001:db8:1:1::1".parse().unwrap())]),
                Some(ok(&[Rdata::Aaaa("2001:db8:1:2::9".parse().unwrap())])),
                Same,
            ),
            (
                "IPv6 in two /48s",
                ok(&[Rdata::Aaaa("2001:db8:1::1".parse().unwrap())]),
                Some(ok(&[Rdata::Aaaa("2001:db8:2::1".parse().unwrap())])),
                DifferentAddresses,
            ),
            (
                "NXDOMAIN here, addresses there",
                gist(Rcode::NXDOMAIN, &[]),
                Some(one.clone()),
                Filtered,
            ),
            (
                "addresses here, 0.0.0.0 there",
                one.clone(),
                Some(ok(&[a("0.0.0.0")])),
                ReferenceFiltered,
            ),
            (
                "loopback here, addresses there",
                ok(&[a("127.0.0.1")]),
                Some(one.clone()),
                Filtered,
            ),
            (
                "NXDOMAIN on both",
                gist(Rcode::NXDOMAIN, &[]),
                Some(gist(Rcode::NXDOMAIN, &[])),
                Same,
            ),
            (
                "NXDOMAIN against no data",
                gist(Rcode::NXDOMAIN, &[]),
                Some(ok(&[])),
                DifferentRcode,
            ),
            (
                "the other side answered SERVFAIL",
                one.clone(),
                Some(gist(Rcode::SERVFAIL, &[])),
                Unanswered,
            ),
            (
                "the other side did not answer",
                one.clone(),
                None,
                Unanswered,
            ),
        ];
        for (what, first, second, want) in cases {
            assert_eq!(compare(&first, second.as_ref()), want, "{what}");
        }
    }

    #[test]
    fn a_blocked_answer_is_filtered() {
        let mut m = msg(Rcode::NOERROR, &[]);
        m.edns = Some(Edns {
            options: vec![EdnsOption::ExtendedError {
                info_code: 15,
                extra_text: String::new(),
            }],
            ..Edns::default()
        });
        let blocked = Gist::of(&m, &[]);
        let other = gist(Rcode::NOERROR, &[a("192.0.2.1")]);
        assert_eq!(compare(&blocked, Some(&other)), CheckResult::Filtered);
        assert_eq!(blocked.text(), "NOERROR (blocked)");
        let by_upstream = Gist::of(
            &msg(Rcode::NXDOMAIN, &[]),
            &[ExtendedError::new(EDE_BLOCKED_BY_UPSTREAM, "blocked")],
        );
        assert!(by_upstream.blocked);
    }

    #[test]
    fn answer_text() {
        assert_eq!(gist(Rcode::NXDOMAIN, &[]).text(), "NXDOMAIN");
        assert_eq!(gist(Rcode::NOERROR, &[]).text(), "NOERROR (no data)");
        assert_eq!(
            gist(Rcode::NOERROR, &[a("192.0.2.1"), a("192.0.2.2")]).text(),
            "NOERROR 192.0.2.1, 192.0.2.2"
        );
        let many: Vec<Rdata> = (1..=7).map(|i| a(&format!("192.0.2.{i}"))).collect();
        assert_eq!(
            gist(Rcode::NOERROR, &many).text(),
            "NOERROR 192.0.2.1, 192.0.2.2, 192.0.2.3, 192.0.2.4, +3"
        );
    }

    fn checker(every: u32, q: QueryLogConfig) -> Checker {
        Checker::new(
            &UpstreamCheckSettings {
                sample_every: every,
                reference: None,
                query_log: q,
            },
            &ClientSettings::default(),
        )
    }

    #[test]
    fn one_in_n_is_sampled_starting_with_the_first() {
        let c = checker(3, QueryLogConfig::default());
        let sampled: Vec<usize> = (0..9).filter(|_| c.should_sample("a.example")).collect();
        assert_eq!(sampled, [0, 3, 6]);
    }

    #[test]
    fn ignored_names_are_never_sampled_or_counted() {
        let c = checker(
            1,
            QueryLogConfig {
                ignored: vec!["secret.example".into()],
                ..QueryLogConfig::default()
            },
        );
        assert!(!c.should_sample("secret.example"));
        assert!(!c.should_sample("www.secret.example"));
        assert_eq!(c.seen.load(Ordering::Relaxed), 0);
        assert!(c.should_sample("www.example"));
        assert_eq!(c.seen.load(Ordering::Relaxed), 1);
    }

    fn example(i: usize) -> Disagreement {
        Disagreement {
            at: jiff::Timestamp::now(),
            name: format!("n{i}.example"),
            qtype: Rtype::A,
            result: CheckResult::Filtered,
            upstream: "a".into(),
            answer: "NXDOMAIN".into(),
            reference: "b".into(),
            reference_answer: "NOERROR 192.0.2.1".into(),
        }
    }

    #[test]
    fn examples_follow_the_query_log() {
        let c = checker(1, QueryLogConfig::default());
        c.keep(example(1));
        assert_eq!(c.view().recent.len(), 1);
        assert!(c.view().examples);
        c.set_query_log(QueryLogConfig {
            enabled: false,
            ..QueryLogConfig::default()
        });
        assert!(c.view().recent.is_empty());
        assert!(!c.view().examples);
        c.keep(example(2));
        assert!(
            c.view().recent.is_empty(),
            "nothing is kept while it is off"
        );
        c.set_query_log(QueryLogConfig::default());
        c.keep(example(3));
        assert_eq!(c.view().recent.len(), 1);
    }

    #[test]
    fn the_history_is_bounded_and_newest_first() {
        let c = checker(1, QueryLogConfig::default());
        for i in 0..(KEEP + 20) {
            c.keep(example(i));
        }
        let v = c.view();
        assert_eq!(v.recent.len(), KEEP);
        assert_eq!(v.recent[0].name, format!("n{}.example", KEEP + 19));
    }

    /// Two forwarders at 127.0.0.1 that answer every question with 192.0.2.1; the first cuts its
    /// UDP answers short (TC), so the client goes on over TCP.
    async fn twin_forwarders() -> (DnsClient, Resolution, Question) {
        use netronym_client::{ConnectionPool, HealthRegistry, UpstreamOptions};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, UdpSocket};

        fn reply(raw: &[u8], truncate: bool) -> Option<Vec<u8>> {
            let req = Message::from_wire(raw).ok()?;
            let mut r = Message::response_to(&req);
            r.header.ra = true;
            if truncate {
                r.header.tc = true;
            } else {
                let name = req.questions.first()?.name.clone();
                r.answers
                    .push(ResourceRecord::new(name, 60, a("192.0.2.1")));
            }
            r.to_wire().ok()
        }
        async fn server(truncate: bool) -> std::net::SocketAddr {
            loop {
                let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = udp.local_addr().unwrap();
                let Ok(tcp) = TcpListener::bind(addr).await else {
                    continue;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                        if let Some(r) = reply(&buf[..n], truncate) {
                            let _ = udp.send_to(&r, from).await;
                        }
                    }
                });
                tokio::spawn(async move {
                    while let Ok((mut s, _)) = tcp.accept().await {
                        tokio::spawn(async move {
                            loop {
                                let mut len = [0u8; 2];
                                if s.read_exact(&mut len).await.is_err() {
                                    return;
                                }
                                let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
                                if s.read_exact(&mut msg).await.is_err() {
                                    return;
                                }
                                let Some(r) = reply(&msg, false) else {
                                    return;
                                };
                                let mut out = (r.len() as u16).to_be_bytes().to_vec();
                                out.extend_from_slice(&r);
                                if s.write_all(&out).await.is_err() {
                                    return;
                                }
                            }
                        });
                    }
                });
                return addr;
            }
        }

        let (first, second) = (server(true).await, server(false).await);
        let client = DnsClient::with_upstreams(
            [first, second]
                .map(|s| {
                    (
                        NameServerAddress::parse(&format!("udp://{s}")).unwrap(),
                        UpstreamOptions::default(),
                    )
                })
                .to_vec(),
            ClientSettings {
                timeout: Duration::from_millis(1000),
                retries: 1,
                strategy: Strategy::Sequential,
                health: Some(Arc::new(HealthRegistry::new())),
                pool: Arc::new(ConnectionPool::default()),
                ..ClientSettings::default()
            },
        );
        let question = Question::new(Name::parse("www.example.").unwrap(), Rtype::A);
        let resp = client
            .raw_resolve(&client.build_query(question.clone()))
            .await
            .unwrap();
        let resolution = Resolution {
            message: resp.message,
            extended_errors: resp.extended_errors,
            server: resp.server,
            upstream: resp.upstream,
            one_server: true,
        };
        (client, resolution, question)
    }

    /// Runs one check of `r` and waits for its result on the first upstream.
    async fn check_once(client: &DnsClient, r: &Resolution, q: &Question) -> Arc<Checker> {
        let c = Arc::new(checker(1, QueryLogConfig::default()));
        c.maybe_check(client, q, false, r);
        let entry = client.upstreams()[0].entry().unwrap();
        for _ in 0..100 {
            if entry.quality.snapshot().checks[CheckResult::Same as usize] > 0 {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the check gave no result: {:?}", c.view());
    }

    #[tokio::test]
    async fn an_answer_got_over_tcp_after_truncation_is_still_checked() {
        let (client, r, q) = twin_forwarders().await;
        let server = r.server.as_ref().unwrap();
        assert_eq!(server.protocol(), netronym_client::Protocol::Tcp);
        let entry = client.upstreams()[0].entry().unwrap();
        assert_ne!(server.original(), entry.key, "the address was rewritten");
        let c = check_once(&client, &r, &q).await;
        assert_eq!(c.view().skipped, 0);
    }

    #[tokio::test]
    async fn an_answer_without_a_registered_upstream_is_skipped() {
        let (client, mut r, q) = twin_forwarders().await;
        r.upstream = None;
        let c = Arc::new(checker(1, QueryLogConfig::default()));
        c.maybe_check(&client, &q, false, &r);
        assert_eq!(c.view().skipped, 1);
    }

    #[tokio::test]
    async fn a_check_leaves_the_forwarders_metadata_alone() {
        let (client, r, q) = twin_forwarders().await;
        let second = &client.upstreams()[1].address;
        assert_eq!(second.metadata().total_queries(), 0);
        check_once(&client, &r, &q).await;
        assert_eq!(
            second.metadata().total_queries(),
            0,
            "the second opinion was asked of the second forwarder"
        );
    }
}
