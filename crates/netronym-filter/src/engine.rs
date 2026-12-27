//! An index over rule lists that finds the rules matching a request (urlfilter `dnsengine.go`,
//! `dnsresult.go`, `dnsrewrite.go` and `rules/match.go`).
//!
//! Hosts rules are found by exact name, `||domain^` rules by the host's suffixes, and the
//! remaining patterns by the literal each must contain (an Aho-Corasick search over the URL);
//! only regex rules are checked for every request. Each request
//! carries the set of lists that apply to its client, so one engine serves every group.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use netronym_proto::Rtype;

use crate::pattern::{Matcher, domain_candidates};
use crate::rule::{HostRule, ListId, NetworkRule, Rule, RuleError};

/// The lists that apply to a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListSet(HashSet<ListId>);

impl ListSet {
    /// Whether `list` applies.
    pub fn contains(&self, list: ListId) -> bool {
        self.0.contains(&list)
    }
}

impl FromIterator<ListId> for ListSet {
    fn from_iter<I: IntoIterator<Item = ListId>>(iter: I) -> Self {
        ListSet(iter.into_iter().collect())
    }
}

/// What is matched.
#[derive(Debug, Clone, Copy)]
pub struct Request<'a> {
    /// The queried name, without the trailing dot (case doesn't matter).
    pub hostname: &'a str,
    /// The query type, for `$dnstype`.
    pub qtype: Rtype,
    /// The client's address, for `$client` networks.
    pub client_ip: Option<IpAddr>,
    /// The persistent client's name, for `$client` names.
    pub client_name: Option<&'a str>,
    /// The client's tags, for `$ctag`.
    pub client_tags: &'a [String],
    /// The lists to use; `None` uses every list.
    pub lists: Option<&'a ListSet>,
}

impl<'a> Request<'a> {
    /// A request for `hostname` and `qtype` with no client information, using every list.
    pub fn new(hostname: &'a str, qtype: Rtype) -> Request<'a> {
        Request {
            hostname,
            qtype,
            client_ip: None,
            client_name: None,
            client_tags: &[],
            lists: None,
        }
    }

    fn uses(&self, list: ListId) -> bool {
        self.lists.is_none_or(|l| l.contains(list))
    }
}

/// Per-list counts from building an engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListStats {
    /// Rules the engine uses.
    pub rules: usize,
    /// Lines that are not valid rules.
    pub invalid: usize,
    /// Valid rules that don't apply to DNS (browser-only modifiers or `$domain`).
    pub ignored: usize,
    /// The first few invalid lines with the reason.
    pub errors: Vec<(String, RuleError)>,
}

/// Counts for every list of an engine.
#[derive(Debug, Clone, Default)]
pub struct EngineStats {
    /// By list.
    pub lists: BTreeMap<ListId, ListStats>,
}

const MAX_ERRORS_KEPT: usize = 10;

/// The rule index.
#[derive(Debug, Default)]
pub struct Engine {
    host_rules: Vec<HostRule>,
    host_index: HashMap<Box<str>, Vec<u32>>,
    net_rules: Vec<NetworkRule>,
    domain_index: HashMap<Box<str>, Vec<u32>>,
    /// Other rules by the literal they need: `literals` finds pattern `i`, whose rules are
    /// `by_literal[i]`.
    literals: Option<AhoCorasick>,
    by_literal: Vec<Vec<u32>>,
    /// Rules without such a literal (regexes, `*$client=...`).
    other: Vec<u32>,
    stats: EngineStats,
}

/// The rules matching a request.
#[derive(Debug, Default)]
pub struct MatchResult<'e> {
    /// The deciding adblock-style rule (not a `$dnsrewrite` rule), if any.
    pub basic: Option<&'e NetworkRule>,
    /// Matching hosts rules with IPv4 addresses (only looked at without a basic rule).
    pub host_v4: Vec<&'e HostRule>,
    /// Matching hosts rules with IPv6 addresses.
    pub host_v6: Vec<&'e HostRule>,
    /// Every matching adblock-style rule, `$badfilter` applied: `||domain^` rules from the
    /// longest domain down, then the others in list order.
    pub network: Vec<&'e NetworkRule>,
}

impl<'e> MatchResult<'e> {
    /// Whether a basic rule or a hosts rule matched.
    pub fn matched(&self) -> bool {
        self.basic.is_some() || !self.host_v4.is_empty() || !self.host_v6.is_empty()
    }

    /// The `$dnsrewrite` rules that apply, `$dnsrewrite` exceptions applied (urlfilter
    /// `DNSResult.DNSRewrites`).
    pub fn dns_rewrites(&self) -> Vec<&'e NetworkRule> {
        let (exceptions, mut rewrites): (Vec<_>, Vec<_>) = self
            .network
            .iter()
            .copied()
            .filter(|r| r.dnsrewrite.is_some())
            .partition(|r| r.allow);
        for exc in exceptions {
            let Some(e) = &exc.dnsrewrite else { continue };
            let exc_important = exc.is_important();
            rewrites.retain(|r| {
                if !exc_important && r.is_important() {
                    return true;
                }
                if e.is_empty() {
                    return false;
                }
                let Some(rw) = &r.dnsrewrite else { return true };
                let cancelled = if e.cname.is_some() {
                    rw.cname == e.cname
                } else {
                    rw.rcode == e.rcode
                        && (e.rcode != netronym_proto::Rcode::NOERROR
                            || (rw.rtype == e.rtype && rw.value == e.value && rw.cname.is_none()))
                };
                !cancelled
            });
        }
        rewrites
    }
}

impl Engine {
    /// Builds the index from `(list, text)` pairs; invalid lines are counted and skipped.
    pub fn new<'t>(lists: impl IntoIterator<Item = (ListId, &'t str)>) -> Engine {
        let mut e = Engine::default();
        let mut literal_ids: HashMap<String, usize> = HashMap::new();
        for (list, text) in lists {
            let stats = e.stats.lists.entry(list).or_default();
            for line in text.lines() {
                match Rule::parse(line, list) {
                    Ok(None) => {}
                    Ok(Some(Rule::Host(h))) => {
                        let id = e.host_rules.len() as u32;
                        for name in &h.hostnames {
                            e.host_index
                                .entry(name.as_str().into())
                                .or_default()
                                .push(id);
                        }
                        e.host_rules.push(h);
                        stats.rules += 1;
                    }
                    Ok(Some(Rule::Network(r))) if r.is_host_level() => {
                        let id = e.net_rules.len() as u32;
                        match &r.matcher {
                            Matcher::Domain(d) => e
                                .domain_index
                                .entry(d.as_str().into())
                                .or_default()
                                .push(id),
                            Matcher::Regex {
                                shortcut: Some(s), ..
                            } => {
                                let next = e.by_literal.len();
                                let i = *literal_ids.entry(s.clone()).or_insert(next);
                                if i == next {
                                    e.by_literal.push(Vec::new());
                                }
                                e.by_literal[i].push(id);
                            }
                            _ => e.other.push(id),
                        }
                        e.net_rules.push(*r);
                        stats.rules += 1;
                    }
                    Ok(Some(Rule::Network(_))) => stats.ignored += 1,
                    Err(err) => {
                        stats.invalid += 1;
                        if stats.errors.len() < MAX_ERRORS_KEPT {
                            stats.errors.push((line.trim().to_string(), err));
                        }
                    }
                }
            }
        }
        e.host_index.shrink_to_fit();
        e.domain_index.shrink_to_fit();
        if !literal_ids.is_empty() {
            let mut patterns = vec![String::new(); literal_ids.len()];
            for (lit, i) in literal_ids {
                patterns[i] = lit;
            }
            e.literals = AhoCorasick::new(&patterns).ok();
        }
        e
    }

    /// Counts by list.
    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// Number of rules in use.
    pub fn rule_count(&self) -> usize {
        self.host_rules.len() + self.net_rules.len()
    }

    /// Finds the rules matching `req` (urlfilter `DNSEngine.MatchRequest`).
    pub fn matches(&self, req: &Request<'_>) -> MatchResult<'_> {
        let host = req
            .hostname
            .strip_suffix('.')
            .unwrap_or(req.hostname)
            .to_ascii_lowercase();
        if host.is_empty() {
            return MatchResult::default();
        }
        let url = format!("http://{host}");
        let mut ids: Vec<u32> = Vec::new();
        let applies = |r: &NetworkRule| req.uses(r.list) && r.matches_modifiers(req, &host);
        for key in domain_candidates(&host) {
            if let Some(found) = self.domain_index.get(key) {
                ids.extend(
                    found
                        .iter()
                        .filter(|&&i| applies(&self.net_rules[i as usize])),
                );
            }
        }
        let mut others: Vec<u32> = self.other.clone();
        if let Some(ac) = &self.literals {
            for m in ac.find_overlapping_iter(&url) {
                others.extend(&self.by_literal[m.pattern().as_usize()]);
            }
        }
        others.sort_unstable();
        others.dedup();
        ids.extend(others.into_iter().filter(|&i| {
            let r = &self.net_rules[i as usize];
            req.uses(r.list) && r.matcher.matches(&host, &url) && r.matches_modifiers(req, &host)
        }));
        // Ties go to the earlier rule: the longest matching `||domain^`, then list order.
        let mut seen = HashSet::new();
        ids.retain(|&i| seen.insert(i));
        let mut network: Vec<&NetworkRule> =
            ids.iter().map(|&i| &self.net_rules[i as usize]).collect();

        let badfilters: Vec<&NetworkRule> = network
            .iter()
            .copied()
            .filter(|r| r.is_badfilter())
            .collect();
        if !badfilters.is_empty() {
            network.retain(|r| !r.is_badfilter() && !badfilters.iter().any(|b| b.negates(r)));
        }

        let mut basic: Option<&NetworkRule> = None;
        for &r in network.iter().filter(|r| r.dnsrewrite.is_none()) {
            if basic.is_none_or(|b| r.outranks(b)) {
                basic = Some(r);
            }
        }
        let mut res = MatchResult {
            basic,
            network,
            ..Default::default()
        };
        if res.basic.is_none()
            && let Some(found) = self.host_index.get(host.as_str())
        {
            for &i in found {
                let h = &self.host_rules[i as usize];
                if req.uses(h.list) {
                    if h.ip.is_ipv4() {
                        res.host_v4.push(h);
                    } else {
                        res.host_v6.push(h);
                    }
                }
            }
        }
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts<'a>(rules: impl IntoIterator<Item = &'a NetworkRule>) -> Vec<&'a str> {
        rules.into_iter().map(|r| r.text.as_str()).collect()
    }

    #[test]
    fn basic_rule_and_hosts() {
        let e = Engine::new([
            (
                1,
                "||ads.example^\n0.0.0.0 tracker.example\n::1 tracker.example\n@@||good.ads.example^\nbad line$unknown\n||x.org^$domain=a.com",
            ),
            (2, "||ads.example^$important\n/^banner\\d+\\./"),
        ]);
        assert_eq!(e.stats().lists[&1].rules, 4);
        assert_eq!(
            (e.stats().lists[&1].invalid, e.stats().lists[&1].ignored),
            (1, 1)
        );
        let r = e.matches(&Request::new("Sub.Ads.Example.", Rtype::A));
        assert_eq!(r.basic.unwrap().text, "||ads.example^$important");
        let r = e.matches(&Request::new("good.ads.example", Rtype::A));
        assert_eq!(r.basic.unwrap().text, "||ads.example^$important");
        let only1: ListSet = [1].into_iter().collect();
        let req = Request {
            lists: Some(&only1),
            ..Request::new("good.ads.example", Rtype::A)
        };
        assert_eq!(e.matches(&req).basic.unwrap().text, "@@||good.ads.example^");
        let r = e.matches(&Request::new("tracker.example", Rtype::A));
        assert!(r.basic.is_none());
        assert_eq!((r.host_v4.len(), r.host_v6.len()), (1, 1));
        assert!(
            e.matches(&Request::new("banner12.example", Rtype::A))
                .matched()
        );
        assert!(
            !e.matches(&Request::new("x.banner12.example", Rtype::A))
                .matched()
        );
        assert!(!e.matches(&Request::new("", Rtype::A)).matched());
    }

    #[test]
    fn modifiers_and_badfilter() {
        let e = Engine::new([(
            1,
            "||a.example^$dnstype=AAAA\n||b.example^$client=192.168.1.0/24|Kid\n||c.example^$ctag=device_tv\n\
             ||d.example^$denyallow=ok.d.example\n||e.example^\n||e.example^$badfilter\n*$client=10.9.9.9",
        )]);
        let m =
            |host: &str, qtype: Rtype, ip: Option<&str>, name: Option<&str>, tags: &[String]| {
                let req = Request {
                    client_ip: ip.map(|i| i.parse().unwrap()),
                    client_name: name,
                    client_tags: tags,
                    ..Request::new(host, qtype)
                };
                e.matches(&req).matched()
            };
        assert!(
            m("a.example", Rtype::AAAA, None, None, &[])
                && !m("a.example", Rtype::A, None, None, &[])
        );
        assert!(m("b.example", Rtype::A, Some("192.168.1.7"), None, &[]));
        assert!(m("b.example", Rtype::A, None, Some("Kid"), &[]));
        assert!(!m(
            "b.example",
            Rtype::A,
            Some("192.168.2.7"),
            Some("kid"),
            &[]
        ));
        assert!(m("c.example", Rtype::A, None, None, &["device_tv".into()]));
        assert!(!m("c.example", Rtype::A, None, None, &["device_pc".into()]));
        assert!(
            m("x.d.example", Rtype::A, None, None, &[])
                && !m("a.ok.d.example", Rtype::A, None, None, &[])
        );
        assert!(!m("e.example", Rtype::A, None, None, &[]));
        assert!(m("anything.example", Rtype::A, Some("10.9.9.9"), None, &[]));
    }

    #[test]
    fn rewrites_and_exceptions() {
        let e = Engine::new([(
            1,
            "||r.example^$dnsrewrite=1.2.3.4\n||r.example^$dnsrewrite=NOERROR;A;5.6.7.8\n\
             ||r.example^$dnsrewrite=NOERROR;MX;10 mx.example\n@@||r.example^$dnsrewrite=1.2.3.4\n\
             @@||r.example^$dnsrewrite=NOERROR;MX;10 MX.example.\n\
             ||s.example^$dnsrewrite=REFUSED,important\n||s.example^$dnsrewrite=1.1.1.1\n@@||s.example^$dnsrewrite\n\
             @@||s.example^",
        )]);
        let r = e.matches(&Request::new("r.example", Rtype::A));
        assert!(r.basic.is_none());
        assert_eq!(
            texts(r.dns_rewrites()),
            ["||r.example^$dnsrewrite=NOERROR;A;5.6.7.8"]
        );
        let r = e.matches(&Request::new("s.example", Rtype::A));
        assert_eq!(
            texts(r.dns_rewrites()),
            ["||s.example^$dnsrewrite=REFUSED,important"]
        );
        assert_eq!(r.basic.unwrap().text, "@@||s.example^");
    }
}
