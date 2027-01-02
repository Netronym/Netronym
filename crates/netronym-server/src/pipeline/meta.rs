//! What the pipeline learns about a request while answering it (the filtering decision, a
//! cache hit), for the query log and the statistics.
//!
//! Each request runs inside [`scope`]; the places that know something [`note`] it, and
//! [`Pipeline::log_query`] reads it back. The server's own lookups get a scope of their own, so
//! they never mix with the request that caused them.

use std::cell::RefCell;
use std::time::Instant;

use netronym_filter::{Reason, Verdict};
use netronym_stats::{Entry, Kind};

use super::*;

/// The request's notes.
#[derive(Debug, Clone, Default)]
pub struct QueryMeta {
    pub reason: Option<Reason>,
    pub rule: Option<String>,
    pub list: Option<u32>,
    /// The deciding rule's other lists in use.
    pub also: Vec<u32>,
    pub service: Option<String>,
    pub cached: bool,
    pub client: Option<String>,
    pub group: Option<String>,
    /// The ids of `client` and `group`.
    pub client_id: Option<Arc<str>>,
    pub group_id: Option<Arc<str>>,
    pub log: Option<bool>,
    pub count: Option<bool>,
    /// The server that answered a recursive query.
    pub upstream: Option<String>,
    /// Whether the recursive answer was validated (AD).
    pub dnssec: Option<bool>,
    /// The trial lists that would have blocked the query.
    pub trial: Vec<u32>,
    /// Rebinding protection does not apply to the query: it is not on the default route, or
    /// a `[/domain/]` upstream of the policy routes the name.
    pub rebinding_exempt: bool,
}

tokio::task_local! {
    static META: RefCell<QueryMeta>;
    static STARTED: Instant;
}

/// Runs `fut` with fresh notes.
pub async fn scope<F: std::future::Future>(fut: F) -> F::Output {
    META.scope(
        RefCell::new(QueryMeta::default()),
        STARTED.scope(Instant::now(), fut),
    )
    .await
}

/// Updates the current request's notes (none outside a request).
pub fn note(f: impl FnOnce(&mut QueryMeta)) {
    let _ = META.try_with(|m| f(&mut m.borrow_mut()));
}

/// Notes a filtering decision.
pub fn note_verdict(v: &Verdict) {
    if v.reason == Reason::NotFiltered {
        return;
    }
    note(|m| {
        m.reason = Some(v.reason);
        m.rule = v.rules.first().map(|r| r.text.clone());
        m.list = v.rules.first().map(|r| r.list);
        m.also = v.rules.first().map(|r| r.also.clone()).unwrap_or_default();
        m.service = v.service.clone();
    });
}

/// Reads the current request's notes (`None` outside a request).
pub fn read<T>(f: impl FnOnce(&QueryMeta) -> T) -> Option<T> {
    META.try_with(|m| f(&m.borrow())).ok()
}

fn taken() -> QueryMeta {
    META.try_with(|m| m.borrow().clone()).unwrap_or_default()
}

fn elapsed_us() -> u32 {
    STARTED
        .try_with(|s| s.elapsed().as_micros().min(u128::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

fn reason_name(r: Reason) -> &'static str {
    match r {
        Reason::NotFiltered => "not_filtered",
        Reason::AllowList => "allow_list",
        Reason::BlockList => "block_list",
        Reason::RewrittenRule => "rewritten_rule",
        Reason::Rewritten => "rewritten",
        Reason::RewrittenHosts => "rewritten_hosts",
        Reason::BlockedService => "blocked_service",
        Reason::SafeSearch => "safe_search",
    }
}

fn protocol_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Https => "https",
        Protocol::Quic => "quic",
    }
}

/// The answer records, shortened for the log.
fn answer_text(response: &Message) -> Option<String> {
    const MAX_RECORDS: usize = 8;
    const MAX_LEN: usize = 512;
    let mut out = String::new();
    for r in response
        .answers
        .iter()
        .filter(|r| r.rtype != Rtype::RRSIG)
        .take(MAX_RECORDS)
    {
        use std::fmt::Write;
        if !out.is_empty() {
            out.push_str(", ");
        }
        let _ = write!(out, "{} {}", r.rtype, r.rdata);
        if out.len() > MAX_LEN {
            let mut cut = MAX_LEN;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push('…');
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// Whether an upstream answer is a block made upstream (Pi-hole's "blocked upstream"):
/// only 0.0.0.0 or :: addresses, or an Extended DNS Error saying Blocked (15) or Filtered (17).
pub(super) fn blocked_upstream(r: &Message) -> bool {
    let ede = r.edns.as_ref().is_some_and(|e| {
        e.options.iter().any(|o| {
            matches!(
                o,
                netronym_proto::edns::EdnsOption::ExtendedError {
                    info_code: 15 | 17,
                    ..
                }
            )
        })
    });
    let null = !r.answers.is_empty()
        && r.answers.iter().all(|a| match &a.rdata {
            Rdata::A(ip) => ip.is_unspecified(),
            Rdata::Aaaa(ip) => ip.is_unspecified(),
            Rdata::Cname(_) => true,
            _ => false,
        })
        && r.answers
            .iter()
            .any(|a| matches!(a.rdata, Rdata::A(_) | Rdata::Aaaa(_)));
    ede || null
}

/// The query log outcome of a request.
fn kind_of(meta: &QueryMeta, response: Option<&Message>) -> Kind {
    if let Some(r) = response
        && meta.reason.is_none()
        && !r.header.aa
        && blocked_upstream(r)
    {
        return Kind::Blocked;
    }
    match response {
        None => Kind::Dropped,
        Some(_)
            if meta
                .reason
                .is_some_and(|r| matches!(r, Reason::BlockList | Reason::BlockedService)) =>
        {
            Kind::Blocked
        }
        Some(_)
            if meta.reason.is_some_and(|r| {
                matches!(
                    r,
                    Reason::Rewritten
                        | Reason::RewrittenRule
                        | Reason::RewrittenHosts
                        | Reason::SafeSearch
                )
            }) =>
        {
            Kind::Rewritten
        }
        Some(r) if r.header.aa => Kind::Authoritative,
        Some(r) if r.rcode == Rcode::REFUSED => Kind::Refused,
        Some(_) if meta.cached => Kind::Cached,
        Some(_) => Kind::Recursive,
    }
}

/// The name as the log and the statistics keep it: lower case, without the trailing dot.
fn log_name(name: &netronym_proto::Name) -> String {
    let mut qname = name.to_string();
    qname.make_ascii_lowercase();
    if qname.len() > 1 && qname.ends_with('.') {
        qname.pop();
    }
    qname
}

impl Pipeline {
    /// The configured client and group a request from `ip` gets (the names in `[filtering]`).
    pub fn describe_client(&self, ip: std::net::IpAddr) -> (Option<String>, Option<String>) {
        let Some(f) = self.filters.get() else {
            return (None, None);
        };
        let filtering = f.current();
        let (mac, name) = self.client_extras(ip, &filtering);
        let eff = filtering.identify(&netronym_filter::ClientInfo {
            ip: Some(ip),
            client_id: None,
            mac: mac.as_ref().map(crate::clients::Mac::as_slice),
            name: name.as_deref(),
        });
        (eff.client.clone(), eff.group.clone())
    }

    /// Feeds the trial list counters and the over-blocking suspects (see `crate::trial`).
    fn observe_trial(&self, ctx: &RequestContext, q: &Question, kind: Kind) {
        use crate::trial::{Observation, Outcome};
        let Some(f) = self.filters.get() else {
            return;
        };
        let Some((trial, outcome, log)) = META
            .try_with(|m| {
                let m = m.borrow();
                let outcome = match kind {
                    Kind::Blocked
                        if m.reason == Some(Reason::BlockList)
                            && m.list.is_some_and(|l| {
                                (1..netronym_filter::filtering::MAX_LIST_ID).contains(&l)
                            }) =>
                    {
                        Outcome::Blocked {
                            list: m.list.unwrap_or_default(),
                        }
                    }
                    Kind::Cached | Kind::Recursive => Outcome::Answered,
                    _ => Outcome::Other,
                };
                // A block after the decision (CNAME cloaking) is a block, not a trial hit.
                let trial = if kind == Kind::Blocked {
                    Vec::new()
                } else {
                    m.trial.clone()
                };
                (trial, outcome, m.log)
            })
            .ok()
        else {
            return;
        };
        if !f.trial().wants(!trial.is_empty(), &outcome) || log == Some(false) {
            return;
        }
        let qname = log_name(&q.name);
        let anonymize = match self.stats.get() {
            Some(s) => match s.trial_privacy(&qname) {
                Some(anonymize) => anonymize,
                None => return,
            },
            None => false,
        };
        let device = netronym_proto::net::canonical_ip(ctx.remote.ip());
        let (group, client) = META
            .try_with(|m| {
                let m = m.borrow();
                (m.group.clone(), m.client.clone())
            })
            .unwrap_or_default();
        f.trial().observe(&Observation {
            now_ms: netronym_stats::now_ms(),
            device,
            anonymize,
            name: &qname,
            group: group.as_deref(),
            client: client.as_deref(),
            trial: &trial,
            outcome,
        });
    }

    /// Records the request for the query log and statistics. `response` is `None` when the
    /// request was dropped.
    pub(super) fn record_query(
        &self,
        ctx: &RequestContext,
        request: &Message,
        response: Option<&Message>,
    ) {
        if request.header.opcode != Opcode::QUERY {
            return;
        }
        let Some(q) = request.question() else {
            return;
        };
        let elapsed = elapsed_us();
        let kind = META
            .try_with(|m| kind_of(&m.borrow(), response))
            .unwrap_or_else(|_| kind_of(&QueryMeta::default(), response));
        self.metrics.record(
            kind,
            response.map(|r| r.rcode),
            protocol_name(ctx.protocol),
            q.qtype,
            elapsed,
        );
        self.clients.saw(ctx.remote.ip());
        self.observe_trial(ctx, q, kind);
        let stats = self.stats.get().filter(|s| s.wanted());
        let export = self.log_export();
        let anomalies = self.anomalies.get().filter(|a| a.enabled());
        let entry_wanted = stats.is_some() || export.is_some();
        if stats.is_none() && export.is_none() && anomalies.is_none() {
            return;
        }
        let meta = taken();
        let client = netronym_proto::net::canonical_ip(ctx.remote.ip());
        let (client_name, group, client_id, group_id, log, count) =
            match (&meta.log, self.filters.get()) {
                (Some(_), _) | (_, None) => (
                    meta.client.clone(),
                    meta.group.clone(),
                    meta.client_id.clone(),
                    meta.group_id.clone(),
                    meta.log.unwrap_or(true),
                    meta.count.unwrap_or(true),
                ),
                (None, Some(f)) => {
                    let filtering = f.current();
                    let (mac, name) = self.client_extras(client, &filtering);
                    let eff = filtering.identify(&netronym_filter::ClientInfo {
                        ip: Some(client),
                        client_id: ctx.client_id.as_ref().map(ClientId::as_str),
                        mac: mac.as_ref().map(crate::clients::Mac::as_slice),
                        name: name.as_deref(),
                    });
                    (
                        eff.client.clone(),
                        eff.group.clone(),
                        eff.client_id.clone(),
                        eff.group_id.clone(),
                        eff.query_log,
                        eff.statistics,
                    )
                }
            };
        let persistent = client_name.is_some();
        // Clients that are not configured are named by what is learned at run time.
        let client_name = client_name.or_else(|| {
            let filtering = self.filters.get().map(|f| f.current());
            self.clients.name(client, filtering.as_deref()).map(|n| n.0)
        });
        let mut qname = log_name(&q.name);
        let time_ms = netronym_stats::now_ms();
        // Only a copy of the name and a queue slot here: the rest happens on the watch's thread.
        if let Some(a) = anomalies
            && log
        {
            a.observe(crate::anomalies::Seen {
                at_ms: time_ms,
                device: client,
                name: if entry_wanted {
                    qname.clone()
                } else {
                    std::mem::take(&mut qname)
                },
                nxdomain: response.is_some_and(|r| r.rcode == Rcode::NXDOMAIN),
            });
        }
        if !entry_wanted {
            return;
        }
        let entry = Entry {
            time_ms,
            client,
            client_name,
            persistent,
            dns_client_id: ctx.client_id.as_ref().map(|c| c.as_str().to_owned()),
            group,
            client_id,
            group_id,
            protocol: protocol_name(ctx.protocol).into(),
            qname,
            qtype: q.qtype.to_string(),
            rcode: response.map_or_else(|| "NONE".into(), |r| r.rcode.to_string()),
            kind,
            reason: match meta.reason {
                Some(r) => Some(reason_name(r).to_string()),
                None if kind == Kind::Blocked => Some("blocked_upstream".to_string()),
                None => None,
            },
            rule: meta.rule,
            list: meta.list,
            also_lists: meta.also,
            service: meta.service,
            answer: response.and_then(answer_text),
            elapsed_us: elapsed,
            upstream: meta.upstream,
            dnssec: meta.dnssec,
            log,
            count,
        };
        if let Some(export) = export
            && entry.log
            && !self
                .stats
                .get()
                .is_some_and(|s| s.settings().ignored(&entry.qname))
        {
            export.send(std::sync::Arc::new(entry.clone()));
        }
        if let Some(stats) = stats {
            stats.record(entry);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use netronym_proto::edns::{Edns, EdnsOption};
    use netronym_proto::{Message, Name, Question, Rdata, ResourceRecord, Rtype};

    use super::{blocked_upstream, note_verdict, scope, taken};

    fn reply(answers: Vec<Rdata>, ede: Option<u16>) -> Message {
        let name: Name = "ads.example.".parse().unwrap();
        let mut m = Message::query(1, Question::new(name.clone(), Rtype::A));
        m.answers = answers
            .into_iter()
            .map(|d| ResourceRecord::new(name.clone(), 60, d))
            .collect();
        m.edns = ede.map(|code| Edns {
            options: vec![EdnsOption::ExtendedError {
                info_code: code,
                extra_text: String::new(),
            }],
            ..Edns::default()
        });
        m
    }

    #[test]
    fn blocks_made_upstream() {
        let zero = Rdata::A("0.0.0.0".parse().unwrap());
        let cname = Rdata::Cname("x.example.".parse().unwrap());
        assert!(blocked_upstream(&reply(vec![zero.clone()], None)));
        assert!(blocked_upstream(&reply(
            vec![Rdata::Aaaa("::".parse().unwrap())],
            None
        )));
        assert!(blocked_upstream(&reply(
            vec![cname.clone(), zero.clone()],
            None
        )));
        assert!(blocked_upstream(&reply(vec![], Some(15))));
        assert!(blocked_upstream(&reply(vec![], Some(17))));

        assert!(!blocked_upstream(&reply(vec![], None)), "NODATA");
        assert!(!blocked_upstream(&reply(vec![cname], None)));
        assert!(!blocked_upstream(&reply(
            vec![zero, Rdata::A("192.0.2.1".parse().unwrap())],
            None
        )));
        assert!(
            !blocked_upstream(&reply(vec![], Some(18))),
            "Prohibited is a refusal, not a block"
        );
    }

    #[tokio::test]
    async fn a_decision_notes_the_rules_other_lists() {
        use netronym_filter::{MatchedRule, Reason, Verdict};
        let meta = scope(async {
            note_verdict(&Verdict {
                reason: Reason::BlockList,
                rules: vec![MatchedRule {
                    list: 2,
                    also: vec![5, 7],
                    text: "||ads.example^".into(),
                    ip: None,
                }],
                ..Verdict::default()
            });
            taken()
        })
        .await;
        assert_eq!((meta.list, meta.also), (Some(2), vec![5, 7]));
        assert_eq!(meta.rule.as_deref(), Some("||ads.example^"));
    }
}
