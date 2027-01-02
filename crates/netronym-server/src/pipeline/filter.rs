//! Filtering in the request pipeline (AdGuard Home `dnsforward/{filter,msg,dnsrewrite,process}.go`),
//! for the queries the server resolves (recursion, forwarders, conditional forwarders,
//! delegations from hosted zones). Hosted zones answer as configured.
//!
//! Derived from AdGuard Home `internal/dnsforward/filter.go`, `internal/dnsforward/msg.go`,
//! `internal/dnsforward/dnsrewrite.go` and `internal/dnsforward/process.go` (GPL-3.0), translated
//! to Rust and modified.
//!
//! 1. The filter decides the question ([`netronym_filter::Filtering::decide`]): a block gets the
//!    client's blocking response; rewrites, hosts files and safe search are answered here (a
//!    CNAME rewrite resolves the target and prepends the CNAME).
//! 2. Otherwise app blocking handlers may answer ([`super::recordtypes::RequestBlockingHandler`]); one
//!    that allows the name skips blocking altogether.
//! 3. The query is resolved, through the client's own upstream servers if it has any.
//! 4. Unless the question was allowlisted or rewritten, the CNAME targets and addresses in the
//!    answer (and HTTPS address hints) are checked against the rules, so a blocked name hidden
//!    behind a CNAME is still blocked ("CNAME cloaking").
//!
//! 5. Rebinding protection removes private addresses from the answer (`builtin.rs`).
//!
//! Every query response then passes the built-in features ([`super::builtin`]) and the app
//! post-processors ([`super::recordtypes`]).

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;

use netronym_filter::check::{HOSTS_LIST, REWRITES_LIST, SERVICES_LIST};
use netronym_filter::features::carried_ipv4;
use netronym_filter::filtering::{CLIENT_RULES, GROUP_RULES};
use netronym_filter::{BlockingMode, ClientInfo, Effective, Filtering, Reason, Verdict};
use netronym_proto::rdata::{Soa, SvcParamValue, Svcb};

use super::*;
use crate::recursion::CustomUpstreams;

/// The future type of pipeline hooks.
pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// RFC 8914 "Blocked".
const EDE_BLOCKED: u16 = 15;

fn ip_record(name: &Name, ttl: u32, ip: IpAddr) -> ResourceRecord {
    let rdata = match ip {
        IpAddr::V4(a) => Rdata::A(a),
        IpAddr::V6(a) => Rdata::Aaaa(a),
    };
    ResourceRecord::new(name.clone(), ttl, rdata)
}

fn family_matches(qtype: Rtype, ip: &IpAddr) -> bool {
    (qtype == Rtype::A && ip.is_ipv4()) || (qtype == Rtype::AAAA && ip.is_ipv6())
}

impl Pipeline {
    /// Turns filtering on with `filters`.
    pub fn set_filters(&self, filters: Arc<crate::filterlists::FilterService>) {
        filters.set_events(self.events.clone());
        let _ = self.filters.set(filters);
    }

    /// Forgets the custom upstreams no group or client uses any more, so that a removed
    /// upstream is no longer reported or probed. Their caches go with them.
    pub(crate) fn prune_custom_upstreams(&self) {
        let Some(filters) = self.filters.get() else {
            return;
        };
        let filtering = filters.current();
        self.custom_upstreams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|servers, _| filtering.upstream_sets().any(|s| s == servers));
    }

    fn custom_upstreams(&self, eff: &Effective) -> Option<Arc<CustomUpstreams>> {
        let servers = eff.upstreams.as_ref()?;
        let mut map = self
            .custom_upstreams
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(u) = map.get(servers) {
            return Some(u.clone());
        }
        match self.recursor.custom_upstreams(servers) {
            Ok(u) => {
                let u = Arc::new(u);
                map.insert(servers.clone(), u.clone());
                Some(u)
            }
            Err(e) => {
                tracing::warn!(error = %e, "custom upstream servers unusable; using the server's resolution");
                None
            }
        }
    }

    /// Recursive query processing with filtering.
    pub(super) async fn process_recursive_query(
        &self,
        ctx: &RequestContext,
        request: &Message,
        route: Route,
    ) -> Option<Message> {
        let Some(filters) = self.filters.get() else {
            if let Some(r) = self.special_answer(request, &route) {
                return Some(r);
            }
            return self.resolve_recursive(ctx, request, route, None).await;
        };
        let filtering = filters.current();
        let question = request.question()?.clone();
        let (mac, name) = self.client_extras(ctx.remote.ip(), &filtering);
        let info = ClientInfo {
            ip: Some(netronym_proto::net::canonical_ip(ctx.remote.ip())),
            client_id: ctx.client_id.as_ref().map(ClientId::as_str),
            mac: mac.as_ref().map(crate::clients::Mac::as_slice),
            name: name.as_deref(),
        };
        let eff = filtering.identify(&info);
        let now = jiff::Timestamp::now();
        let qname = question.name.to_string();
        let verdict = filtering.decide(eff, &info, &qname, question.qtype, now);
        let trial = filtering.trial_hits(eff, &info, &qname, question.qtype, now, &verdict);
        if !trial.is_empty() {
            super::meta::note(|m| m.trial = trial);
        }
        super::meta::note_verdict(&verdict);
        super::meta::note(|m| {
            m.client = eff.client.clone();
            m.group = eff.group.clone();
            m.client_id = eff.client_id.clone();
            m.group_id = eff.group_id.clone();
            m.log = Some(eff.query_log);
            m.count = Some(eff.statistics);
        });
        if verdict.reason != Reason::NotFiltered {
            tracing::debug!(name = %question.name, qtype = %question.qtype, reason = ?verdict.reason, client = ?eff.client, group = ?eff.group, "filtered");
        }
        let custom = match route {
            Route::Default => self.custom_upstreams(eff),
            _ => None,
        };
        let route_default = matches!(route, Route::Default);
        // Forwarded by a conditional forwarder, or by a `[/domain/]` upstream of the policy.
        let rebinding_exempt = !route_default
            || custom
                .as_ref()
                .is_some_and(|c| c.routes_domain(&question.name));
        super::meta::note(|m| m.rebinding_exempt = rebinding_exempt);
        // A blocking app may let the name through the built-in blocking too (asked before any
        // blocking).
        let app_allowed = matches!(
            verdict.reason,
            Reason::BlockList | Reason::BlockedService | Reason::NotFiltered
        ) && self.app_allows(ctx, request).await;
        if app_allowed {
            if let Some(r) = self.special_answer(request, &route) {
                return Some(r);
            }
            let response = self.resolve_recursive(ctx, request, route, custom).await?;
            return Some(self.rebinding_protection(eff, rebinding_exempt, response));
        }
        match verdict.reason {
            Reason::BlockList | Reason::BlockedService => {
                return Some(self.blocked_response(request, eff, &verdict));
            }
            Reason::NotFiltered => {
                if let Some(r) = self.app_blocking(ctx, request).await {
                    return Some(r);
                }
                if let Some(r) = self.special_answer(request, &route) {
                    return Some(r);
                }
            }
            Reason::AllowList => {
                if let Some(r) = self.special_answer(request, &route) {
                    return Some(r);
                }
            }
            Reason::Rewritten
            | Reason::RewrittenRule
            | Reason::RewrittenHosts
            | Reason::SafeSearch => {
                return self
                    .rewritten_response(ctx, request, route, custom, eff, &verdict)
                    .await;
            }
        }
        let response = self.resolve_recursive(ctx, request, route, custom).await?;
        if verdict.reason == Reason::NotFiltered
            && let Some(v) = check_response(&filtering, eff, &info, &response, now)
        {
            tracing::debug!(name = %question.name, rule = ?v.rules.first().map(|r| &r.text), "blocked by a name or address in the answer");
            super::meta::note_verdict(&v);
            return Some(self.blocked_response(request, eff, &v));
        }
        Some(self.rebinding_protection(eff, rebinding_exempt, response))
    }

    /// The special-use zone answer (`special.rs`) for a query on the default route (the name is
    /// not in a zone hosted here, apart from the root).
    fn special_answer(&self, request: &Message, route: &Route) -> Option<Message> {
        if !matches!(route, Route::Default)
            || !self.live().locally_served_zones
            || !request.header.rd
        {
            return None;
        }
        let mut r = self.special.query(request)?;
        r.header.id = request.header.id;
        r.header.rd = request.header.rd;
        r.header.cd = request.header.cd;
        r.header.ra = true;
        r.edns = None;
        Some(r)
    }

    /// Resolves without filtering (the former `process_recursive_query`).
    async fn resolve_recursive(
        &self,
        ctx: &RequestContext,
        request: &Message,
        route: Route,
        custom: Option<Arc<CustomUpstreams>>,
    ) -> Option<Message> {
        let context = Arc::new(ResolverContext::default());
        let qname = &request.question()?.name;
        let response = match &custom {
            Some(up) if up.uses_servers(qname) => {
                self.recursor
                    .resolve_custom(request, ctx.remote.ip(), up)
                    .await?
            }
            _ => {
                self.recursor
                    .recursive_resolve(request, ctx.remote.ip(), route, context.clone())
                    .await?
            }
        };
        let qtype = request.question()?.qtype;
        if let Some(last) = response.last_answer()
            && last.rtype != qtype
            && last.rtype == Rtype::CNAME
            && qtype != Rtype::ANY
        {
            return self
                .process_cname(ctx, request, response, true, context)
                .await;
        }
        Some(response)
    }

    /// A response made here: the request's header and question, `rcode`, `answers`, an SOA in
    /// the authority section with `soa`, and the "Blocked" extended error with `blocked`.
    fn filter_response(
        &self,
        request: &Message,
        eff: &Effective,
        rcode: Rcode,
        answers: Vec<ResourceRecord>,
        soa: bool,
        blocked: bool,
    ) -> Message {
        let ede = (blocked && eff.extended_error).then_some(EDE_BLOCKED);
        let mut r = self.error(request, Opcode::QUERY, rcode, true, ede);
        r.answers = answers;
        if soa && let Some(q) = request.question() {
            let ttl = eff.blocked_response_ttl;
            let server = filters_server_domain(self);
            let rname =
                Name::parse(&format!("hostmaster.{server}")).unwrap_or_else(|_| server.clone());
            let soa = Soa {
                mname: server,
                rname,
                serial: 1,
                refresh: 1800,
                retry: 900,
                expire: 604_800,
                minimum: ttl,
            };
            r.authority = vec![ResourceRecord::new(q.name.clone(), ttl, Rdata::Soa(soa))];
        }
        r
    }

    /// Why `v` blocks, for the blocking report: the service, or the rule and where it came from.
    fn block_reason(&self, v: &Verdict) -> String {
        if let Some(service) = &v.service {
            return format!("blocked service {service}");
        }
        let Some(rule) = v.rules.first() else {
            return "blocked".into();
        };
        let source = match rule.list {
            0 => "custom rules".to_string(),
            SERVICES_LIST => "blocked services".to_string(),
            HOSTS_LIST => "hosts files".to_string(),
            REWRITES_LIST => "DNS rewrites".to_string(),
            id if id >= CLIENT_RULES => "client rules".to_string(),
            id if id >= GROUP_RULES => "group rules".to_string(),
            id => {
                let name = self.filters.get().and_then(|f| {
                    f.store()
                        .lists()
                        .iter()
                        .find(|l| l.id == id)
                        .and_then(|l| l.name.clone())
                });
                match name {
                    Some(n) => format!("list {id} ({n})"),
                    None => format!("list {id}"),
                }
            }
        };
        format!("blocked by rule \"{}\" in {source}", rule.text)
    }

    /// AdGuard Home `genDNSFilterMessage` / `genForBlockingMode`, plus the blocking report.
    fn blocked_response(&self, request: &Message, eff: &Effective, v: &Verdict) -> Message {
        let mut r = self.blocked_answer(request, eff, v);
        if !eff.blocking_report {
            return r;
        }
        let reason = self.block_reason(v);
        if let Some(edns) = &mut r.edns {
            for o in &mut edns.options {
                if let EdnsOption::ExtendedError { extra_text, .. } = o {
                    extra_text.clone_from(&reason);
                }
            }
        }
        // A TXT query learns the reason whatever the blocking mode.
        if let Some(q) = request.question()
            && q.qtype == Rtype::TXT
            && q.qclass == netronym_proto::Rclass::IN
        {
            r.rcode = Rcode::NOERROR;
            r.authority.clear();
            r.answers = vec![ResourceRecord::new(
                q.name.clone(),
                eff.blocked_response_ttl,
                Rdata::Txt(netronym_proto::rdata::Txt::from_text(&reason)),
            )];
        }
        r
    }

    fn blocked_answer(&self, request: &Message, eff: &Effective, v: &Verdict) -> Message {
        let Some(q) = request.question() else {
            return self.error(request, Opcode::QUERY, Rcode::REFUSED, true, None);
        };
        let ttl = eff.blocked_response_ttl;
        let respond =
            |answers, soa| self.filter_response(request, eff, Rcode::NOERROR, answers, soa, true);
        match eff.blocking_mode {
            BlockingMode::Refused => {
                return self.filter_response(request, eff, Rcode::REFUSED, Vec::new(), false, true);
            }
            BlockingMode::Nxdomain => {
                return self.filter_response(request, eff, Rcode::NXDOMAIN, Vec::new(), true, true);
            }
            _ => {}
        }
        if !matches!(q.qtype, Rtype::A | Rtype::AAAA | Rtype::HTTPS) {
            return respond(Vec::new(), eff.blocking_mode != BlockingMode::NullIp);
        }
        let null = match q.qtype {
            Rtype::A => Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
            Rtype::AAAA => Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
            _ => None,
        };
        let ips: Vec<IpAddr> = match eff.blocking_mode {
            BlockingMode::CustomIp { ipv4, ipv6 } => match q.qtype {
                Rtype::A => ipv4.map(IpAddr::V4).into_iter().collect(),
                Rtype::AAAA => ipv6.map(IpAddr::V6).into_iter().collect(),
                _ => Vec::new(),
            },
            BlockingMode::Default => {
                let from_rules: Vec<IpAddr> = v
                    .rules
                    .iter()
                    .filter_map(|r| r.ip)
                    .filter(|ip| family_matches(q.qtype, ip))
                    .collect();
                if from_rules.is_empty() {
                    null.into_iter().collect()
                } else {
                    from_rules
                }
            }
            _ => null.into_iter().collect(),
        };
        let mut seen = Vec::new();
        let answers = ips
            .into_iter()
            .filter(|ip| {
                let new = !seen.contains(ip);
                seen.push(*ip);
                new
            })
            .map(|ip| ip_record(&q.name, ttl, ip))
            .collect();
        respond(answers, false)
    }

    /// AdGuard Home `filterDNSRequest` for rewrites, hosts files and safe search.
    async fn rewritten_response(
        &self,
        ctx: &RequestContext,
        request: &Message,
        route: Route,
        custom: Option<Arc<CustomUpstreams>>,
        eff: &Effective,
        v: &Verdict,
    ) -> Option<Message> {
        let q = request.question()?.clone();
        let ttl = eff.blocked_response_ttl;
        if let Some(rw) = &v.rewrite {
            if rw.rcode != Rcode::NOERROR {
                return Some(self.filter_response(
                    request,
                    eff,
                    rw.rcode,
                    Vec::new(),
                    false,
                    false,
                ));
            }
            let answers = rw
                .records
                .iter()
                .filter(|(t, _)| *t == q.qtype)
                .map(|(_, d)| ResourceRecord::new(q.name.clone(), ttl, d.clone()))
                .collect();
            return Some(self.filter_response(request, eff, Rcode::NOERROR, answers, false, false));
        }
        let cname = v.cname.as_ref().and_then(|c| Name::parse(c).ok());
        if let Some(target) = &cname
            && v.addresses.is_empty()
        {
            // Resolve the target, then answer for the original name with the CNAME first.
            let mut inner = request.clone();
            inner.questions = vec![Question::new(target.clone(), q.qtype)];
            let mut response = self.resolve_recursive(ctx, &inner, route, custom).await?;
            response.questions = request.questions.clone();
            response.answers.insert(
                0,
                ResourceRecord::new(q.name.clone(), ttl, Rdata::Cname(target.clone())),
            );
            return Some(response);
        }
        let mut answers = Vec::new();
        let mut owner = q.name.clone();
        if let Some(target) = cname {
            answers.push(ResourceRecord::new(
                q.name.clone(),
                ttl,
                Rdata::Cname(target.clone()),
            ));
            owner = target;
        }
        answers.extend(
            v.addresses
                .iter()
                .filter(|ip| family_matches(q.qtype, ip))
                .map(|ip| ip_record(&owner, ttl, *ip)),
        );
        if q.qtype == Rtype::PTR {
            answers.extend(
                v.names
                    .iter()
                    .filter_map(|n| Name::parse(n).ok())
                    .map(|n| ResourceRecord::new(q.name.clone(), ttl, Rdata::Ptr(n))),
            );
        }
        Some(self.filter_response(request, eff, Rcode::NOERROR, answers, false, false))
    }
}

/// The server's name for the SOA of blocked answers.
pub(super) fn filters_server_domain(p: &Pipeline) -> Name {
    p.filters
        .get()
        .map(|f| f.server_domain().clone())
        .unwrap_or_else(Name::root)
}

/// AdGuard Home `filterDNSResponse`: the first answer name or address the rules block.
fn check_response(
    filtering: &Filtering,
    eff: &Effective,
    info: &ClientInfo<'_>,
    response: &Message,
    now: jiff::Timestamp,
) -> Option<Verdict> {
    let check = |host: String, qtype: Rtype| {
        let v = filtering.check_rules(eff, info, &host, qtype, now);
        v.is_blocked().then_some(v)
    };
    // An IPv6 address that carries an IPv4 one is also judged as that IPv4 address.
    let check_v6 = |a: std::net::Ipv6Addr, qtype: Rtype| {
        check(a.to_string(), qtype)
            .or_else(|| carried_ipv4(a).and_then(|v4| check(v4.to_string(), Rtype::A)))
    };
    let check_hints = |svcb: &Svcb, qtype: Rtype| {
        svcb.params.iter().find_map(|(_, p)| match p {
            SvcParamValue::Ipv4Hint(ips) => ips.iter().find_map(|ip| check(ip.to_string(), qtype)),
            SvcParamValue::Ipv6Hint(ips) => ips.iter().find_map(|ip| check_v6(*ip, qtype)),
            _ => None,
        })
    };
    for rr in &response.answers {
        let found = match &rr.rdata {
            Rdata::Cname(target) => check(target.to_string(), Rtype::CNAME),
            Rdata::A(a) => check(a.to_string(), Rtype::A),
            Rdata::Aaaa(a) => check_v6(*a, Rtype::AAAA),
            Rdata::Https(svcb) => check_hints(svcb, Rtype::HTTPS),
            Rdata::Svcb(svcb) => check_hints(svcb, Rtype::SVCB),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
    }
    None
}
