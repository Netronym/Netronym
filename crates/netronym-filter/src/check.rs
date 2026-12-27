//! The rule part of the filtering decision (AdGuard Home `internal/filtering/filtering.go`
//! `matchHost` and `dnsrewrite.go`).
//!
//! Allowlists come first: any match there lets the query through. Then the block engine (block
//! lists and custom rules): `$dnsrewrite` rules first, then the deciding rule (an exception lets
//! the query through, anything else blocks it), then hosts rules, whose address answers A or
//! AAAA queries and blocks the other types.

use std::net::IpAddr;

use netronym_proto::{Rcode, Rdata, Rtype};

use crate::engine::{Engine, MatchResult, Request};
use crate::rule::{HostRule, ListId, NetworkRule};

/// Why a query was or wasn't filtered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Reason {
    /// No rule matched.
    #[default]
    NotFiltered,
    /// An allowlist or an exception rule matched.
    AllowList,
    /// A blocking rule or a hosts rule matched.
    BlockList,
    /// A `$dnsrewrite` rule decides the answer.
    RewrittenRule,
    /// The DNS rewrite table decides the answer.
    Rewritten,
    /// A hosts file answers.
    RewrittenHosts,
    /// A blocked service's rule matched.
    BlockedService,
    /// Safe search points the query elsewhere.
    SafeSearch,
}

/// A rule behind a decision, for the query log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedRule {
    /// The list it came from.
    pub list: ListId,
    /// The rule as written.
    pub text: String,
    /// For hosts rules answering an A or AAAA query, the address.
    pub ip: Option<IpAddr>,
}

impl MatchedRule {
    pub(crate) fn text(list: ListId, text: impl Into<String>) -> MatchedRule {
        MatchedRule {
            list,
            text: text.into(),
            ip: None,
        }
    }

    pub(crate) fn network(r: &NetworkRule) -> MatchedRule {
        MatchedRule {
            list: r.list,
            text: r.text.clone(),
            ip: None,
        }
    }

    /// With `answer`, the rule's address answers the query.
    fn host(r: &HostRule, answer: bool) -> MatchedRule {
        MatchedRule {
            list: r.list,
            text: r.text.clone(),
            ip: answer.then_some(r.ip),
        }
    }
}

/// The answer `$dnsrewrite` rules give.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RewriteAnswer {
    /// The response code.
    pub rcode: Rcode,
    /// The records, by type; a query gets those of its type.
    pub records: Vec<(Rtype, Rdata)>,
}

/// The decision for one query.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    /// What decided.
    pub reason: Reason,
    /// The rules behind it.
    pub rules: Vec<MatchedRule>,
    /// A CNAME rewrite: answer as if the query were for this name.
    pub cname: Option<String>,
    /// A `$dnsrewrite` answer.
    pub rewrite: Option<RewriteAnswer>,
    /// Addresses from the rewrite table, a hosts file or safe search (of the query's type).
    pub addresses: Vec<IpAddr>,
    /// Names for a PTR query, from a hosts file.
    pub names: Vec<String>,
    /// The blocked service, for [`Reason::BlockedService`].
    pub service: Option<String>,
}

impl Verdict {
    /// Whether the query is blocked.
    pub fn is_blocked(&self) -> bool {
        matches!(self.reason, Reason::BlockList | Reason::BlockedService)
    }
}

/// The list id of a blocked service's rules.
pub const SERVICES_LIST: ListId = u32::MAX;
/// The list id of hosts-file answers.
pub const HOSTS_LIST: ListId = u32::MAX - 1;
/// The list id of the rewrite table and safe search.
pub const REWRITES_LIST: ListId = u32::MAX - 2;

/// The allow and block engines.
#[derive(Debug, Default)]
pub struct Filter {
    /// Allowlists: any match lets the query through.
    pub allow: Engine,
    /// Block lists and custom rules.
    pub block: Engine,
}

impl Filter {
    /// Decides `req` by rules. With `protection` off only `$dnsrewrite` rules apply.
    pub fn check(&self, req: &Request<'_>, protection: bool) -> Verdict {
        let host = req
            .hostname
            .strip_suffix('.')
            .unwrap_or(req.hostname)
            .to_ascii_lowercase();
        if host.is_empty() {
            return Verdict::default();
        }
        if protection {
            let m = self.allow.matches(req);
            if m.matched() {
                let rules = match (m.basic, m.host_v4.is_empty()) {
                    (Some(b), _) => vec![MatchedRule::network(b)],
                    (None, false) => m
                        .host_v4
                        .iter()
                        .map(|h| MatchedRule::host(h, false))
                        .collect(),
                    (None, true) => m
                        .host_v6
                        .iter()
                        .map(|h| MatchedRule::host(h, false))
                        .collect(),
                };
                return Verdict {
                    reason: Reason::AllowList,
                    rules,
                    ..Default::default()
                };
            }
        }
        let m = self.block.matches(req);
        let rewrites = m.dns_rewrites();
        if !rewrites.is_empty() {
            let v = rewrite_verdict(&rewrites);
            // A CNAME rewrite of a name to itself does nothing.
            if v.cname.as_deref() != Some(host.as_str()) {
                return v;
            }
        }
        if !m.matched() || !protection {
            return Verdict::default();
        }
        block_verdict(req.qtype, &m)
    }
}

/// AdGuard Home `processDNSRewrites`: the first CNAME rewrite or non-NOERROR code decides;
/// otherwise the NOERROR records are collected.
fn rewrite_verdict(rewrites: &[&NetworkRule]) -> Verdict {
    let mut answer = RewriteAnswer::default();
    let mut rules = Vec::new();
    for r in rewrites {
        let Some(rw) = &r.dnsrewrite else { continue };
        if let Some(cname) = &rw.cname {
            return Verdict {
                reason: Reason::RewrittenRule,
                rules: vec![MatchedRule::network(r)],
                cname: Some(cname.clone()),
                ..Default::default()
            };
        }
        if rw.rcode != Rcode::NOERROR {
            return Verdict {
                reason: Reason::RewrittenRule,
                rules: vec![MatchedRule::network(r)],
                rewrite: Some(RewriteAnswer {
                    rcode: rw.rcode,
                    records: Vec::new(),
                }),
                ..Default::default()
            };
        }
        if let (Some(t), Some(v)) = (rw.rtype, &rw.value) {
            answer.records.push((t, v.clone()));
        }
        rules.push(MatchedRule::network(r));
    }
    Verdict {
        reason: Reason::RewrittenRule,
        rules,
        rewrite: Some(answer),
        ..Default::default()
    }
}

/// AdGuard Home `matchHostProcessDNSResult`.
fn block_verdict(qtype: Rtype, m: &MatchResult<'_>) -> Verdict {
    if let Some(b) = m.basic {
        let reason = if b.allow {
            Reason::AllowList
        } else {
            Reason::BlockList
        };
        return Verdict {
            reason,
            rules: vec![MatchedRule::network(b)],
            ..Default::default()
        };
    }
    let hosts = match qtype {
        Rtype::A if !m.host_v4.is_empty() => m
            .host_v4
            .iter()
            .map(|h| MatchedRule::host(h, true))
            .collect(),
        Rtype::AAAA if !m.host_v6.is_empty() => m
            .host_v6
            .iter()
            .map(|h| MatchedRule::host(h, true))
            .collect(),
        _ => match m.host_v4.first().or(m.host_v6.first()) {
            Some(h) => vec![MatchedRule::host(h, false)],
            None => return Verdict::default(),
        },
    };
    Verdict {
        reason: Reason::BlockList,
        rules: hosts,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter(allow: &str, block: &str) -> Filter {
        Filter {
            allow: Engine::new([(100, allow)]),
            block: Engine::new([(1, block)]),
        }
    }

    #[test]
    fn decisions() {
        let f = filter(
            "||allowed.example^",
            "||allowed.example^\n||blocked.example^\n@@||ok.blocked.example^\n1.2.3.4 hosts.example\n\
             ||rw.example^$dnsrewrite=NOERROR;A;9.9.9.9\n||rw.example^$dnsrewrite=NOERROR;AAAA;::9\n\
             ||self.example^$dnsrewrite=self.example\n||self.example^\n||cn.example^$dnsrewrite=other.example\n\
             ||nx.example^$dnsrewrite=NXDOMAIN",
        );
        let v = |host: &str, qtype: Rtype, protection: bool| {
            f.check(&Request::new(host, qtype), protection)
        };
        assert_eq!(
            v("allowed.example", Rtype::A, true).reason,
            Reason::AllowList
        );
        assert_eq!(v("allowed.example", Rtype::A, true).rules[0].list, 100);
        assert_eq!(
            v("allowed.example", Rtype::A, false).reason,
            Reason::NotFiltered
        );
        assert!(v("x.blocked.example", Rtype::A, true).is_blocked());
        assert_eq!(
            v("ok.blocked.example", Rtype::A, true).reason,
            Reason::AllowList
        );
        let h = v("hosts.example", Rtype::A, true);
        assert_eq!(
            (h.reason, h.rules[0].ip),
            (Reason::BlockList, Some("1.2.3.4".parse().unwrap()))
        );
        assert!(v("hosts.example", Rtype::MX, true).is_blocked());
        assert!(v("hosts.example", Rtype::AAAA, true).is_blocked());
        let rw = v("rw.example", Rtype::A, false);
        assert_eq!(rw.reason, Reason::RewrittenRule);
        assert_eq!(rw.rewrite.unwrap().records.len(), 2);
        assert!(v("self.example", Rtype::A, true).is_blocked());
        assert_eq!(
            v("cn.example", Rtype::A, true).cname.as_deref(),
            Some("other.example")
        );
        assert_eq!(
            v("nx.example", Rtype::A, true).rewrite.unwrap().rcode,
            Rcode::NXDOMAIN
        );
        assert_eq!(v("other.example", Rtype::A, true), Verdict::default());
    }
}
