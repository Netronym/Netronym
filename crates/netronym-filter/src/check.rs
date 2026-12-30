//! The rule part of the filtering decision (AdGuard Home `internal/filtering/filtering.go`
//! `matchHost` and `dnsrewrite.go`).
//!
//! Derived from AdGuard Home `internal/filtering/filtering.go` (`matchHost`) and
//! `internal/filtering/dnsrewrite.go` (GPL-3.0), translated to Rust and modified.
//!
//! Allowlists come first: any match there lets the query through. Then the block engine (block
//! lists and custom rules): `$dnsrewrite` rules first, then the deciding rule (an exception lets
//! the query through, anything else blocks it), then hosts rules, whose address answers A or
//! AAAA queries and blocks the other types.

use std::net::IpAddr;

use netronym_proto::{Rcode, Rdata, Rtype};

use crate::engine::{Engine, ListSet, MatchResult, Request};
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
    /// The list it came from: the first of the rule's lists that applies.
    pub list: ListId,
    /// The rule's other lists that apply too (the same rule in several lists).
    pub also: Vec<ListId>,
    /// The rule as written.
    pub text: String,
    /// For hosts rules answering an A or AAAA query, the address.
    pub ip: Option<IpAddr>,
}

impl MatchedRule {
    pub(crate) fn text(list: ListId, text: impl Into<String>) -> MatchedRule {
        MatchedRule {
            list,
            also: Vec::new(),
            text: text.into(),
            ip: None,
        }
    }

    /// `lists` are the request's: the rule reports the first of its lists in use.
    pub(crate) fn network(r: &NetworkRule, lists: Option<&ListSet>) -> MatchedRule {
        let list = r.list_in(lists);
        MatchedRule {
            list,
            also: others_in(r.lists(), list, lists),
            text: r.text.to_string(),
            ip: None,
        }
    }

    /// With `answer`, the rule's address answers the query.
    fn host(r: &HostRule, answer: bool, lists: Option<&ListSet>) -> MatchedRule {
        let list = r.list_in(lists);
        MatchedRule {
            list,
            also: others_in(r.lists(), list, lists),
            text: r.text.to_string(),
            ip: answer.then_some(r.ip),
        }
    }
}

/// The rule's lists other than `first` that `set` uses (all of them without a set).
fn others_in(
    lists: impl Iterator<Item = ListId>,
    first: ListId,
    set: Option<&ListSet>,
) -> Vec<ListId> {
    lists
        .filter(|&l| l != first && set.is_none_or(|s| s.contains(l)))
        .collect()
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
        check_in(&[&self.allow], &[&self.block], req, protection)
    }
}

/// [`Filter::check`] over `base` and the `side` filter beside it (a preview).
pub(crate) fn check_layered(
    base: &Filter,
    side: &Filter,
    req: &Request<'_>,
    protection: bool,
) -> Verdict {
    check_in(
        &[&base.allow, &side.allow],
        &[&base.block, &side.block],
        req,
        protection,
    )
}

fn check_in(allow: &[&Engine], block: &[&Engine], req: &Request<'_>, protection: bool) -> Verdict {
    let host = req
        .hostname
        .strip_suffix('.')
        .unwrap_or(req.hostname)
        .to_ascii_lowercase();
    if host.is_empty() {
        return Verdict::default();
    }
    if protection {
        let m = Engine::matches_in(allow, req);
        if m.matched() {
            let rules = match (m.basic, m.host_v4.is_empty()) {
                (Some(b), _) => vec![MatchedRule::network(b, req.lists)],
                (None, false) => m
                    .host_v4
                    .iter()
                    .map(|h| MatchedRule::host(h, false, req.lists))
                    .collect(),
                (None, true) => m
                    .host_v6
                    .iter()
                    .map(|h| MatchedRule::host(h, false, req.lists))
                    .collect(),
            };
            return Verdict {
                reason: Reason::AllowList,
                rules,
                ..Default::default()
            };
        }
    }
    let m = Engine::matches_in(block, req);
    let rewrites = m.dns_rewrites();
    if !rewrites.is_empty() {
        let v = rewrite_verdict(&rewrites, req.lists);
        // A CNAME rewrite of a name to itself does nothing.
        if v.cname.as_deref() != Some(host.as_str()) {
            return v;
        }
    }
    if !m.matched() || !protection {
        return Verdict::default();
    }
    block_verdict(req.qtype, req.lists, &m)
}

impl Filter {
    /// The blocking rules of the block engine alone for `req` (no allowlists, `$dnsrewrite` and
    /// exceptions don't count): what would block it. Empty when nothing blocks.
    pub fn would_block(&self, req: &Request<'_>) -> Vec<MatchedRule> {
        let m = self.block.matches(req);
        if !m.matched() {
            return Vec::new();
        }
        let v = block_verdict(req.qtype, req.lists, &m);
        if v.reason == Reason::BlockList {
            v.rules
        } else {
            Vec::new()
        }
    }
}

/// AdGuard Home `processDNSRewrites`: the first CNAME rewrite or non-NOERROR code decides;
/// otherwise the NOERROR records are collected.
fn rewrite_verdict(rewrites: &[&NetworkRule], lists: Option<&ListSet>) -> Verdict {
    let mut answer = RewriteAnswer::default();
    let mut rules = Vec::new();
    for r in rewrites {
        let Some(rw) = &r.dnsrewrite else { continue };
        if let Some(cname) = &rw.cname {
            return Verdict {
                reason: Reason::RewrittenRule,
                rules: vec![MatchedRule::network(r, lists)],
                cname: Some(cname.clone()),
                ..Default::default()
            };
        }
        if rw.rcode != Rcode::NOERROR {
            return Verdict {
                reason: Reason::RewrittenRule,
                rules: vec![MatchedRule::network(r, lists)],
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
        rules.push(MatchedRule::network(r, lists));
    }
    Verdict {
        reason: Reason::RewrittenRule,
        rules,
        rewrite: Some(answer),
        ..Default::default()
    }
}

/// AdGuard Home `matchHostProcessDNSResult`.
fn block_verdict(qtype: Rtype, lists: Option<&ListSet>, m: &MatchResult<'_>) -> Verdict {
    if let Some(b) = m.basic {
        let reason = if b.allow {
            Reason::AllowList
        } else {
            Reason::BlockList
        };
        return Verdict {
            reason,
            rules: vec![MatchedRule::network(b, lists)],
            ..Default::default()
        };
    }
    let hosts = match qtype {
        Rtype::A if !m.host_v4.is_empty() => m
            .host_v4
            .iter()
            .map(|h| MatchedRule::host(h, true, lists))
            .collect(),
        Rtype::AAAA if !m.host_v6.is_empty() => m
            .host_v6
            .iter()
            .map(|h| MatchedRule::host(h, true, lists))
            .collect(),
        _ => match m.host_v4.first().or(m.host_v6.first()) {
            Some(h) => vec![MatchedRule::host(h, false, lists)],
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

    #[test]
    fn would_block_counts_only_blocking_rules() {
        let f = filter(
            "||allowed.example^",
            "||blocked.example^\n@@||ok.blocked.example^\n||rw.example^$dnsrewrite=1.2.3.4\n\
             0.0.0.0 hosts.example",
        );
        let wb = |host: &str| f.would_block(&Request::new(host, Rtype::A));
        let rules = wb("x.blocked.example");
        assert_eq!((rules.len(), rules[0].list), (1, 1));
        assert_eq!(wb("hosts.example").len(), 1);
        assert!(wb("ok.blocked.example").is_empty());
        assert!(wb("rw.example").is_empty());
        assert!(wb("allowed.example").is_empty());
        assert!(wb("other.example").is_empty());
    }

    #[test]
    fn rule_in_several_lists_reports_a_list_in_use() {
        let shared = "||a.example^\n0.0.0.0 h.example\n||rw.example^$dnsrewrite=1.2.3.4";
        let f = Filter {
            allow: Engine::new([(100, "||ok.example^"), (101, "||ok.example^")]),
            block: Engine::new([(1, shared), (2, "||b.example^"), (3, shared)]),
        };
        let only3: ListSet = [3].into_iter().collect();
        let only2: ListSet = [2].into_iter().collect();
        let only101: ListSet = [101].into_iter().collect();
        let check = |host: &str, qtype: Rtype, lists: Option<&ListSet>| {
            let req = Request {
                lists,
                ..Request::new(host, qtype)
            };
            f.check(&req, true)
        };
        for (host, qtype) in [
            ("a.example", Rtype::A),
            ("h.example", Rtype::A),
            ("h.example", Rtype::MX),
            ("rw.example", Rtype::A),
        ] {
            let v = check(host, qtype, Some(&only3));
            assert_eq!(v.rules.len(), 1, "{host}");
            assert_eq!(v.rules[0].list, 3, "{host}");
            assert_eq!(check(host, qtype, None).rules[0].list, 1, "{host}");
            assert_eq!(
                check(host, qtype, Some(&only2)),
                Verdict::default(),
                "{host}"
            );
        }
        let v = check("ok.example", Rtype::A, Some(&only101));
        assert_eq!((v.reason, v.rules[0].list), (Reason::AllowList, 101));
    }
}
