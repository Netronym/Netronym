//! An index over rule lists that finds the rules matching a request (urlfilter `dnsengine.go`,
//! `dnsresult.go`, `dnsrewrite.go` and `rules/match.go`).
//!
//! Derived from urlfilter v0.23.4 `dnsengine.go`, `dnsresult.go`, `dnsrewrite.go` and
//! `rules/match.go` (GPL-3.0), translated to Rust and modified.
//!
//! Hosts rules are found by exact name, `||domain^` rules by the host's suffixes, and the
//! remaining patterns by the literal each must contain (an Aho-Corasick search over the URL);
//! only regex rules are checked for every request. Each request
//! carries the set of lists that apply to its client, so one engine serves every group.
//!
//! A rule in several lists is kept once and knows all of them. The name indexes hold only
//! rule ids, found by the name's hash and confirmed against the rule's own name.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::BuildHasher;
use std::net::IpAddr;

use aho_corasick::AhoCorasick;
use hashbrown::{DefaultHashBuilder, HashTable};
use netronym_proto::Rtype;

use crate::pattern::{Matcher, domain_candidates};
use crate::rule::{HostRule, ListId, NetworkRule, Rule, RuleError, add_list};

/// The lists that apply to a request.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListSet(HashSet<ListId>);

impl ListSet {
    /// Whether `list` applies.
    pub fn contains(&self, list: ListId) -> bool {
        self.0.contains(&list)
    }

    /// The lists, lowest id first.
    pub fn ids(&self) -> Vec<ListId> {
        let mut v: Vec<ListId> = self.0.iter().copied().collect();
        v.sort_unstable();
        v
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

    /// Whether any of `lists` applies.
    fn uses_any(&self, mut lists: impl Iterator<Item = ListId>) -> bool {
        self.lists
            .is_none_or(|l| lists.any(|list| l.contains(list)))
    }
}

/// Per-list counts from building an engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListStats {
    /// Rules the engine uses.
    pub rules: usize,
    /// Distinct rules this list holds; a rule written twice counts once.
    pub held: usize,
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
    /// Rules both lists hold, with `a < b`; rules held by more than `MAX_PAIRED_HOLDERS`
    /// lists aren't paired.
    pub shared: BTreeMap<(ListId, ListId), usize>,
}

const MAX_ERRORS_KEPT: usize = 10;
const MAX_PAIRED_HOLDERS: usize = 32;

/// The rule index.
#[derive(Debug, Default)]
pub struct Engine {
    host_rules: Vec<HostRule>,
    /// Hosts rules by name: `(i, n)` is the `n`th name of rule `i`.
    host_index: HashTable<(u32, u32)>,
    net_rules: Vec<NetworkRule>,
    /// `||domain^` rules by domain.
    domain_index: HashTable<u32>,
    /// Other rules by the literal they need: `literals` finds pattern `i`, whose rules are
    /// `by_literal[i]`.
    literals: Option<AhoCorasick>,
    by_literal: Vec<Vec<u32>>,
    /// Rules without such a literal (regexes, `*$client=...`).
    other: Vec<u32>,
    stats: EngineStats,
    hasher: NameHasher,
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

/// Hashes names and rule texts for the indexes, which hold only rule ids and compare the
/// rules' own names on lookup.
#[derive(Debug, Default)]
struct NameHasher {
    state: DefaultHashBuilder,
    /// Every name hashes alike (to test that collisions are told apart).
    #[cfg(test)]
    collide: bool,
}

impl NameHasher {
    fn hash(&self, s: &str) -> u64 {
        #[cfg(test)]
        if self.collide {
            return 0;
        }
        self.state.hash_one(s)
    }
}

/// While building: a rule by its text is host rule `i` (`i`) or network rule `i` (`i | NET`).
const NET: u32 = 1 << 31;

fn rule_text<'a>(hosts: &'a [HostRule], nets: &'a [NetworkRule], key: u32) -> &'a str {
    if key & NET == 0 {
        &hosts[key as usize].text
    } else {
        &nets[(key & !NET) as usize].text
    }
}

fn host_name(hosts: &[HostRule], (rule, n): (u32, u32)) -> &str {
    hosts[rule as usize]
        .hostnames()
        .nth(n as usize)
        .unwrap_or_default()
}

impl Engine {
    /// Builds the index from `(list, text)` pairs; invalid lines are counted and skipped. A rule
    /// in several lists (the same text) is kept once, with all its lists.
    pub fn new<'t>(lists: impl IntoIterator<Item = (ListId, &'t str)>) -> Engine {
        Engine::build(lists, NameHasher::default())
    }

    fn build<'t>(lists: impl IntoIterator<Item = (ListId, &'t str)>, hasher: NameHasher) -> Engine {
        let mut host_rules: Vec<HostRule> = Vec::new();
        let mut host_index: HashTable<(u32, u32)> = HashTable::new();
        let mut net_rules: Vec<NetworkRule> = Vec::new();
        let mut domain_index: HashTable<u32> = HashTable::new();
        let mut by_literal: Vec<Vec<u32>> = Vec::new();
        let mut other = Vec::new();
        let mut stats = EngineStats::default();
        let mut literal_ids: HashMap<String, usize> = HashMap::new();
        let mut by_text: HashTable<u32> = HashTable::new();
        for (list, text) in lists {
            let stats = stats.lists.entry(list).or_default();
            for line in text.lines() {
                let line = line.trim();
                let text_hash = hasher.hash(line);
                if let Some(&key) = by_text.find(text_hash, |&k| {
                    rule_text(&host_rules, &net_rules, k) == line
                }) {
                    if key & NET == 0 {
                        let r = &mut host_rules[key as usize];
                        add_list(r.list, &mut r.also, list);
                    } else {
                        let r = &mut net_rules[(key & !NET) as usize];
                        add_list(r.list, &mut r.also, list);
                    }
                    stats.rules += 1;
                    continue;
                }
                let key = match Rule::parse(line, list) {
                    Ok(None) => continue,
                    Ok(Some(Rule::Host(h))) => {
                        let id = host_rules.len() as u32;
                        host_rules.push(h);
                        for (n, name) in host_rules[id as usize].hostnames().enumerate() {
                            host_index.insert_unique(hasher.hash(name), (id, n as u32), |&e| {
                                hasher.hash(host_name(&host_rules, e))
                            });
                        }
                        id
                    }
                    Ok(Some(Rule::Network(r))) if r.is_host_level() => {
                        let id = net_rules.len() as u32;
                        match &r.matcher {
                            Matcher::Regex(m) if m.shortcut.is_some() => {
                                let s = m.shortcut.as_deref().unwrap_or_default();
                                let next = by_literal.len();
                                let i = *literal_ids.entry(s.to_string()).or_insert(next);
                                if i == next {
                                    by_literal.push(Vec::new());
                                }
                                by_literal[i].push(id);
                            }
                            Matcher::DomainAt { .. } | Matcher::Domain(_) => {}
                            _ => other.push(id),
                        }
                        net_rules.push(*r);
                        if let Some(d) = net_rules[id as usize].domain() {
                            domain_index.insert_unique(hasher.hash(d), id, |&i| {
                                hasher.hash(net_rules[i as usize].domain().unwrap_or_default())
                            });
                        }
                        id | NET
                    }
                    Ok(Some(Rule::Network(_))) => {
                        stats.ignored += 1;
                        continue;
                    }
                    Err(err) => {
                        stats.invalid += 1;
                        if stats.errors.len() < MAX_ERRORS_KEPT {
                            stats.errors.push((line.to_string(), err));
                        }
                        continue;
                    }
                };
                stats.rules += 1;
                by_text.insert_unique(text_hash, key, |&k| {
                    hasher.hash(rule_text(&host_rules, &net_rules, k))
                });
            }
        }
        drop(by_text);
        let mut pairs: HashMap<(ListId, ListId), usize> = HashMap::new();
        let mut holders: Vec<ListId> = Vec::new();
        let host_lists = host_rules.iter().map(|r| (r.list, &r.also));
        let net_lists = net_rules.iter().map(|r| (r.list, &r.also));
        for (first, also) in host_lists.chain(net_lists) {
            holders.clear();
            holders.push(first);
            holders.extend(also.iter().copied());
            for &l in &holders {
                let s = stats.lists.entry(l).or_default();
                s.held += 1;
            }
            if (2..=MAX_PAIRED_HOLDERS).contains(&holders.len()) {
                holders.sort_unstable();
                for i in 0..holders.len() {
                    for j in i + 1..holders.len() {
                        *pairs.entry((holders[i], holders[j])).or_default() += 1;
                    }
                }
            }
        }
        stats.shared = pairs.into_iter().collect();
        host_rules.shrink_to_fit();
        net_rules.shrink_to_fit();
        host_index.shrink_to_fit(|&e| hasher.hash(host_name(&host_rules, e)));
        domain_index
            .shrink_to_fit(|&i| hasher.hash(net_rules[i as usize].domain().unwrap_or_default()));
        let literals = if literal_ids.is_empty() {
            None
        } else {
            let mut patterns = vec![String::new(); literal_ids.len()];
            for (lit, i) in literal_ids {
                patterns[i] = lit;
            }
            AhoCorasick::new(&patterns).ok()
        };
        Engine {
            host_rules,
            host_index,
            net_rules,
            domain_index,
            literals,
            by_literal,
            other,
            stats,
            hasher,
        }
    }

    /// Counts by list.
    pub fn stats(&self) -> &EngineStats {
        &self.stats
    }

    /// For each text (same order), every list holding a rule with exactly that text, lowest id
    /// first, or none. Linear in the rules; for reports, not the query path.
    pub fn holders(&self, texts: &[&str]) -> Vec<Vec<ListId>> {
        let wanted: HashMap<&str, usize> = texts.iter().enumerate().map(|(i, t)| (*t, i)).collect();
        let mut out = vec![Vec::new(); texts.len()];
        let host = self.host_rules.iter().map(|r| (&*r.text, r.list, &r.also));
        let net = self.net_rules.iter().map(|r| (&*r.text, r.list, &r.also));
        for (text, first, also) in host.chain(net) {
            if let Some(&i) = wanted.get(text) {
                out[i].push(first);
                out[i].extend(also.iter().copied());
                out[i].sort_unstable();
            }
        }
        out
    }

    /// For each list, the rules no other list outside `trial` holds (a custom rule counts as
    /// another list): a rule counts for its lone holder, or for every holder when `trial`
    /// holds all of them. Linear in the rules; for reports, not the query path.
    pub fn unique_rules(&self, trial: &HashSet<ListId>) -> BTreeMap<ListId, usize> {
        let mut out: BTreeMap<ListId, usize> = BTreeMap::new();
        let host = self.host_rules.iter().map(|r| (r.list, &r.also));
        let net = self.net_rules.iter().map(|r| (r.list, &r.also));
        for (first, also) in host.chain(net) {
            let holders = std::iter::once(first).chain(also.iter().copied());
            let mut enforced = holders.clone().filter(|l| !trial.contains(l));
            match (enforced.next(), enforced.next()) {
                (None, _) => holders.for_each(|l| *out.entry(l).or_default() += 1),
                (Some(only), None) => *out.entry(only).or_default() += 1,
                _ => {}
            }
        }
        out
    }

    /// Number of rules in use (a rule in several lists counts once).
    pub fn rule_count(&self) -> usize {
        self.host_rules.len() + self.net_rules.len()
    }

    /// Finds the rules matching `req` (urlfilter `DNSEngine.MatchRequest`).
    pub fn matches(&self, req: &Request<'_>) -> MatchResult<'_> {
        Engine::matches_in(&[self], req)
    }

    /// The rules of several engines matching `req`, as if they were one engine (a preview
    /// searches the serving engine and a small one beside it). `$badfilter` and precedence work
    /// across them; ties between engines go to the earlier engine.
    pub fn matches_in<'e>(engines: &[&'e Engine], req: &Request<'_>) -> MatchResult<'e> {
        let host = req
            .hostname
            .strip_suffix('.')
            .unwrap_or(req.hostname)
            .to_ascii_lowercase();
        if host.is_empty() {
            return MatchResult::default();
        }
        let url = format!("http://{host}");
        let mut network: Vec<&'e NetworkRule> = Vec::new();
        let applies = |r: &NetworkRule| req.uses_any(r.lists()) && r.matches_modifiers(req, &host);
        let mut found: Vec<u32> = Vec::new();
        for key in domain_candidates(&host) {
            for e in engines {
                found.clear();
                found.extend(
                    e.domain_index
                        .iter_hash(e.hasher.hash(key))
                        .copied()
                        .filter(|&i| e.net_rules[i as usize].domain() == Some(key)),
                );
                found.sort_unstable();
                network.extend(
                    found
                        .iter()
                        .map(|&i| &e.net_rules[i as usize])
                        .filter(|r| applies(r)),
                );
            }
        }
        for e in engines {
            let mut others: Vec<u32> = e.other.clone();
            if let Some(ac) = &e.literals {
                for m in ac.find_overlapping_iter(&url) {
                    others.extend(&e.by_literal[m.pattern().as_usize()]);
                }
            }
            others.sort_unstable();
            others.dedup();
            network.extend(
                others
                    .into_iter()
                    .map(|i| &e.net_rules[i as usize])
                    .filter(|r| {
                        req.uses_any(r.lists())
                            && r.matcher.matches(&r.text, &host, &url)
                            && r.matches_modifiers(req, &host)
                    }),
            );
        }
        // Ties go to the earlier rule: the longest matching `||domain^`, then list order.
        let mut seen = HashSet::new();
        network.retain(|&r| seen.insert(std::ptr::from_ref(r)));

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
        if res.basic.is_none() {
            for e in engines {
                for h in e.host_rules_for(&host) {
                    if req.uses_any(h.lists()) {
                        if h.ip.is_ipv4() {
                            res.host_v4.push(h);
                        } else {
                            res.host_v6.push(h);
                        }
                    }
                }
            }
        }
        res
    }

    /// The hosts rules for `host` (lowercase, no trailing dot) in every list; a name given
    /// twice on a hosts line counts twice, in the rule's order.
    fn host_rules_for(&self, host: &str) -> Vec<&HostRule> {
        let mut found: Vec<(u32, u32)> = self
            .host_index
            .iter_hash(self.hasher.hash(host))
            .copied()
            .filter(|&e| host_name(&self.host_rules, e) == host)
            .collect();
        found.sort_unstable();
        found
            .into_iter()
            .map(|(i, _)| &self.host_rules[i as usize])
            .collect()
    }

    /// Every rule that matches `hostname` in any list, whatever the clients and their lists
    /// (`$client` and `$ctag` rules only match with that client information): for finding
    /// which lists hold rules for a name.
    pub fn rules_for(&self, hostname: &str, qtype: Rtype) -> Vec<TracedRule> {
        let host = hostname
            .strip_suffix('.')
            .unwrap_or(hostname)
            .to_ascii_lowercase();
        let mut out: Vec<TracedRule> = self
            .matches(&Request::new(&host, qtype))
            .network
            .into_iter()
            .map(|r| TracedRule {
                text: r.text.to_string(),
                lists: r.lists().collect(),
                allow: r.allow,
            })
            .collect();
        let mut seen = HashSet::new();
        for h in self.host_rules_for(&host) {
            if seen.insert(std::ptr::from_ref(h)) {
                out.push(TracedRule {
                    text: h.text.to_string(),
                    lists: h.lists().collect(),
                    allow: false,
                });
            }
        }
        out
    }
}

/// A rule found by [`Engine::rules_for`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TracedRule {
    /// The rule as written.
    pub text: String,
    /// Every list holding it.
    pub lists: Vec<ListId>,
    /// An exception (`@@`).
    pub allow: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_for_lists_every_rule_and_all_its_lists() {
        let e = Engine::new([
            (1, "||ads.example^\n0.0.0.0 x.ads.example"),
            (2, "||ads.example^\n@@||x.ads.example^"),
            (3, "x.ads.example\n||other.example^"),
        ]);
        let mut found = e.rules_for("X.Ads.Example.", Rtype::A);
        found.sort_by(|a, b| a.text.cmp(&b.text));
        let summary: Vec<(&str, Vec<ListId>, bool)> = found
            .iter()
            .map(|r| (r.text.as_str(), r.lists.clone(), r.allow))
            .collect();
        assert_eq!(
            summary,
            [
                ("0.0.0.0 x.ads.example", vec![1], false),
                ("@@||x.ads.example^", vec![2], true),
                ("x.ads.example", vec![3], false),
                ("||ads.example^", vec![1, 2], false),
            ]
        );
        assert!(e.rules_for("nothing.example", Rtype::A).is_empty());
    }

    fn texts<'a>(rules: impl IntoIterator<Item = &'a NetworkRule>) -> Vec<&'a str> {
        rules.into_iter().map(|r| &*r.text).collect()
    }

    #[test]
    fn overlap_and_holders() {
        let e = Engine::new([
            (1, "||a^\n||s^\n||t^\n||a^"),
            (2, "||s^\n||t^"),
            (3, "||t^\n||c^"),
        ]);
        let held = |l: ListId| e.stats().lists[&l].held;
        assert_eq!((held(1), held(2), held(3)), (3, 2, 2));
        let unique = e.unique_rules(&HashSet::new());
        assert_eq!(unique, BTreeMap::from([(1, 1), (3, 1)]));
        // List 3 is a trial: ||t^ is still shared by 1 and 2, ||c^ is now only held by the
        // trial, so it is unique to it; ||s^ is held by both enforced lists.
        let unique = e.unique_rules(&HashSet::from([3]));
        assert_eq!(unique, BTreeMap::from([(1, 1), (3, 1)]));
        // Lists 2 and 3 are trials: ||s^ and ||t^ are held by 1 alone.
        let unique = e.unique_rules(&HashSet::from([2, 3]));
        assert_eq!(unique, BTreeMap::from([(1, 3), (3, 1)]));
        let shared: Vec<_> = e.stats().shared.iter().map(|(k, v)| (*k, *v)).collect();
        assert_eq!(shared, [((1, 2), 2), ((1, 3), 1), ((2, 3), 1)]);
        assert_eq!(
            e.holders(&["||t^", "||nope^", "||c^"]),
            [vec![1, 2, 3], vec![], vec![3]]
        );
    }

    #[test]
    fn rules_in_many_lists_are_held_but_not_paired() {
        let e = Engine::new((1..=33).map(|l| (l, "||wide^")));
        assert!(e.stats().shared.is_empty());
        assert_eq!(e.stats().lists[&7].held, 1);
        assert!(e.unique_rules(&HashSet::new()).is_empty());
        let e = Engine::new((1..=32).map(|l| (l, "||wide^")));
        assert_eq!(e.stats().shared.len(), 32 * 31 / 2);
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
        assert_eq!(r.basic.unwrap().text.as_ref(), "||ads.example^$important");
        let r = e.matches(&Request::new("good.ads.example", Rtype::A));
        assert_eq!(r.basic.unwrap().text.as_ref(), "||ads.example^$important");
        let only1: ListSet = [1].into_iter().collect();
        let req = Request {
            lists: Some(&only1),
            ..Request::new("good.ads.example", Rtype::A)
        };
        assert_eq!(
            e.matches(&req).basic.unwrap().text.as_ref(),
            "@@||good.ads.example^"
        );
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
    fn duplicates_across_lists() {
        let lists = [
            (
                1,
                "||a.example^\n||a.example^\nbad$unknown\n||x.org^$domain=a.com\n0.0.0.0 h.example",
            ),
            (
                2,
                "  ||a.example^ \nbad$unknown\n||x.org^$domain=a.com\n0.0.0.0 h.example\n||b.example^",
            ),
        ];
        let e = Engine::new(lists);
        let stats = |l: ListId| {
            let s = &e.stats().lists[&l];
            (s.rules, s.invalid, s.ignored, s.errors.len())
        };
        assert_eq!((stats(1), stats(2)), ((3, 1, 1, 1), (3, 1, 1, 1)));
        assert_eq!(e.rule_count(), 3);
        let r = e.matches(&Request::new("a.example", Rtype::A));
        assert_eq!(r.network.len(), 1);
        assert_eq!(r.basic.unwrap().lists().collect::<Vec<_>>(), [1, 2]);
        let only2: ListSet = [2].into_iter().collect();
        assert_eq!(r.basic.unwrap().list_in(Some(&only2)), 2);
        assert_eq!(r.basic.unwrap().list_in(None), 1);
        let h = e.matches(&Request::new("h.example", Rtype::A));
        assert_eq!(h.host_v4.len(), 1);
        assert_eq!(h.host_v4[0].lists().collect::<Vec<_>>(), [1, 2]);
        let only3: ListSet = [3].into_iter().collect();
        let req = Request {
            lists: Some(&only3),
            ..Request::new("a.example", Rtype::A)
        };
        assert!(!e.matches(&req).matched());
    }

    #[test]
    fn colliding_hashes_are_told_apart() {
        let lists = [
            (
                1,
                "||a.example^\n||b.example^$important\n0.0.0.0 h.example h2.example h.example\n\
                 ||a.example^$dnstype=AAAA\n::1 h2.example\nX.example",
            ),
            (
                2,
                "||b.example^$important\n0.0.0.0 h.example h2.example h.example\n@@||a.example^",
            ),
        ];
        let normal = Engine::new(lists);
        let colliding = Engine::build(
            lists,
            NameHasher {
                collide: true,
                ..Default::default()
            },
        );
        assert_eq!(colliding.rule_count(), normal.rule_count());
        let only1: ListSet = [1].into_iter().collect();
        for host in [
            "a.example",
            "x.a.example",
            "b.example",
            "h.example",
            "h2.example",
            "x.example",
            "c.example",
            "example",
        ] {
            for (qtype, lists) in [(Rtype::A, None), (Rtype::AAAA, Some(&only1))] {
                let req = Request {
                    lists,
                    ..Request::new(host, qtype)
                };
                let (n, c) = (normal.matches(&req), colliding.matches(&req));
                fn hosts(r: &MatchResult<'_>) -> Vec<String> {
                    r.host_v4
                        .iter()
                        .chain(&r.host_v6)
                        .map(|h| h.text.to_string())
                        .collect()
                }
                assert_eq!(texts(n.network.clone()), texts(c.network.clone()), "{host}");
                assert_eq!(n.basic.map(|r| &*r.text), c.basic.map(|r| &*r.text));
                assert_eq!(hosts(&n), hosts(&c), "{host}");
            }
        }
        let r = colliding.matches(&Request::new("h.example", Rtype::A));
        assert_eq!(r.host_v4.len(), 2);
        let r = colliding.matches(&Request::new("x.example", Rtype::A));
        assert_eq!(r.host_v4[0].text.as_ref(), "X.example");
        let r = colliding.matches(&Request::new("a.example", Rtype::AAAA));
        assert_eq!(r.network.len(), 3);
    }

    #[test]
    fn badfilter_across_lists() {
        let e = Engine::new([
            (1, "||e.example/*\n@@||f.example^$important\n||g.example^"),
            (
                2,
                "||e.example^$badfilter\n@@||f.example^$important,badfilter\n||g.example^$dnstype=A,badfilter",
            ),
        ]);
        assert!(!e.matches(&Request::new("e.example", Rtype::A)).matched());
        assert!(
            e.matches(&Request::new("f.example", Rtype::A))
                .network
                .is_empty()
        );
        assert!(e.matches(&Request::new("g.example", Rtype::A)).matched());
    }

    #[test]
    fn matches_in_equals_one_engine() {
        let a = "||ads.test^\n0.0.0.0 h.test\n||imp.test^$important\n@@||ok.ads.test^";
        let b = "||b.test^\n@@||imp.test^\n||ads.test^$badfilter\n||ok.ads.test^$important";
        let ea = Engine::new([(1, a)]);
        let eb = Engine::new([(2, b)]);
        let both = Engine::new([(1, a), (2, b)]);
        for name in [
            "ads.test",
            "x.ads.test",
            "ok.ads.test",
            "h.test",
            "imp.test",
            "b.test",
            "none.test",
        ] {
            let req = Request::new(name, Rtype::A);
            let layered = Engine::matches_in(&[&ea, &eb], &req);
            let one = both.matches(&req);
            assert_eq!(
                layered.basic.map(|r| (&*r.text, r.allow)),
                one.basic.map(|r| (&*r.text, r.allow)),
                "{name}"
            );
            let hosts = |m: &MatchResult<'_>| -> Vec<String> {
                m.host_v4
                    .iter()
                    .chain(&m.host_v6)
                    .map(|h| h.text.to_string())
                    .collect()
            };
            assert_eq!(hosts(&layered), hosts(&one), "{name}");
        }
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
        assert_eq!(r.basic.unwrap().text.as_ref(), "@@||s.example^");
    }
}
