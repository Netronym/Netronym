//! The whole filtering decision for a query (AdGuard Home `DNSFilter.CheckHost` with
//! `ApplyAdditionalFiltering` and `Storage.ApplyClientFiltering`).
//!
//! [`Filtering::identify`] finds the client's effective settings; [`Filtering::decide`] then
//! applies, in AdGuard Home's order:
//!
//! 1. the DNS rewrite table, then hosts files, then the rules (allowlists, block lists and
//!    custom rules), when filtering is on;
//! 2. blocked services, then safe search, when protection is on and no pause covers the client
//!    (a pause for everyone, for the client's group or for the client; see [`crate::pause`]).
//!
//! Effective settings are resolved once per client and group when the configuration loads.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use jiff::Timestamp;
use netronym_proto::Rtype;
use serde::{Deserialize, Serialize};

use crate::check::{
    Filter, HOSTS_LIST, MatchedRule, REWRITES_LIST, Reason, SERVICES_LIST, Verdict,
};
use crate::clients::{ClientConfig, ClientIndex, ClientInfo, GroupConfig, validate_tag};
use crate::engine::{Engine, ListSet, Request};
use crate::features::{Dns64, FilterAaaa, NxdomainOverride, Rebinding};
use crate::hosts::{HostsAnswer, HostsTable};
use crate::pause::{Pause, PauseTable, PauseTarget};
use crate::policy::{BlockingMode, DEFAULT_BLOCKED_TTL, Policy};
use crate::rewrites::Rewrites;
use crate::rule::ListId;
use crate::safesearch::SafeSearch;
use crate::schedule::Schedule;
use crate::services::{Service, catalog};

/// The list id of the global custom rules.
pub const GLOBAL_RULES: ListId = 0;
/// Group `i`'s custom rules have list id `GROUP_RULES + i`.
pub const GROUP_RULES: ListId = 0x4000_0000;
/// Client `i`'s custom rules have list id `CLIENT_RULES + i`.
pub const CLIENT_RULES: ListId = 0x6000_0000;
/// Filter list ids must lie in `1..MAX_LIST_ID`.
pub const MAX_LIST_ID: ListId = GROUP_RULES;

/// Whether a filter list allows or blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Allow,
    Block,
}

/// A filter list's content, as the list manager (7c) provides it.
#[derive(Debug, Clone)]
pub struct ListContent<'a> {
    pub id: ListId,
    pub kind: ListKind,
    /// Disabled lists keep their id valid in settings but are not loaded.
    pub enabled: bool,
    pub text: &'a str,
}

/// Clients, groups and the global settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilteringConfig {
    /// The global protection switch: off, only `$dnsrewrite` rules, the rewrite table and
    /// hosts files apply. Default on.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub protection: bool,
    /// The global settings.
    #[serde(flatten)]
    pub global: Policy,
    #[serde(default, rename = "group", skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<GroupConfig>,
    #[serde(default, rename = "client", skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<ClientConfig>,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

impl Default for FilteringConfig {
    fn default() -> FilteringConfig {
        FilteringConfig {
            protection: true,
            global: Policy::default(),
            groups: Vec::new(),
            clients: Vec::new(),
        }
    }
}

/// A client's settings after inheritance.
#[derive(Debug)]
pub struct Effective {
    /// The persistent client's name.
    pub client: Option<String>,
    /// The group's name.
    pub group: Option<String>,
    pub filtering: bool,
    pub tags: Vec<String>,
    pub safe_search: SafeSearch,
    pub blocking_mode: BlockingMode,
    pub blocked_response_ttl: u32,
    pub extended_error: bool,
    pub blocking_report: bool,
    pub upstreams: Option<Vec<String>>,
    pub query_log: bool,
    pub statistics: bool,
    /// `None` when off.
    pub dns64: Option<Dns64>,
    pub rebinding: Option<Rebinding>,
    pub filter_aaaa: Option<FilterAaaa>,
    pub nxdomain_override: Option<NxdomainOverride>,
    lists: ListSet,
    /// Most specific level first.
    rewrites: Vec<Rewrites>,
    services: Vec<&'static Service>,
    services_pause: Option<Schedule>,
}

impl Effective {
    /// Whether the rules of list `id` (a filter list, or the custom rules of a level) apply.
    pub fn uses_list(&self, id: ListId) -> bool {
        self.lists.contains(id)
    }

    /// The filter lists that apply (not the levels' custom rules), lowest id first.
    pub fn filter_lists(&self) -> Vec<ListId> {
        self.lists
            .ids()
            .into_iter()
            .filter(|&id| id != GLOBAL_RULES && id < MAX_LIST_ID)
            .collect()
    }

    /// The blocked services' ids.
    pub fn blocked_services(&self) -> Vec<String> {
        self.services.iter().map(|s| s.id.clone()).collect()
    }
}

/// The loaded filtering state; rebuilt when the configuration or a list changes.
#[derive(Debug)]
pub struct Filtering {
    filter: Filter,
    hosts: HostsTable,
    index: ClientIndex,
    global: Effective,
    groups: Vec<Effective>,
    clients: Vec<Effective>,
    /// For clients without a group of their own: their settings in each group (by group
    /// index), used when the request comes from that group's networks. Empty otherwise.
    client_in_group: Vec<Vec<Effective>>,
    protection: bool,
    /// Timed pauses; the server shares one table across rebuilds.
    pauses: Arc<PauseTable>,
}

impl Filtering {
    /// Loads `config` with the given lists and hosts files.
    pub fn new(
        config: &FilteringConfig,
        lists: &[ListContent<'_>],
        hosts: HostsTable,
    ) -> Result<Filtering, String> {
        let mut known = HashSet::new();
        for l in lists {
            if l.id == GLOBAL_RULES || l.id >= MAX_LIST_ID {
                return Err(format!("list id {} is out of range 1..{MAX_LIST_ID}", l.id));
            }
            if !known.insert(l.id) {
                return Err(format!("list id {} is used twice", l.id));
            }
        }
        unique("group", config.groups.iter().map(|g| &g.name))?;
        unique("client", config.clients.iter().map(|c| &c.name))?;
        let active = Self::without_disabled(config);
        let config = &active;
        let index = ClientIndex::new(&config.clients, &config.groups)?;

        let mut block: Vec<(ListId, String)> = vec![(GLOBAL_RULES, config.global.rules.join("\n"))];
        for (i, g) in config.groups.iter().enumerate() {
            block.push((GROUP_RULES + i as u32, g.policy.rules.join("\n")));
        }
        for (i, c) in config.clients.iter().enumerate() {
            block.push((CLIENT_RULES + i as u32, c.policy.rules.join("\n")));
        }
        let enabled = |kind| lists.iter().filter(move |l| l.enabled && l.kind == kind);
        let block_engine = Engine::new(
            block
                .iter()
                .map(|(id, t)| (*id, t.as_str()))
                .chain(enabled(ListKind::Block).map(|l| (l.id, l.text))),
        );
        for (id, stats) in &block_engine.stats().lists {
            if (*id == GLOBAL_RULES || *id >= MAX_LIST_ID)
                && let Some((line, err)) = stats.errors.first()
            {
                return Err(format!("custom rule {line:?}: {err}"));
            }
        }
        let filter = Filter {
            allow: Engine::new(enabled(ListKind::Allow).map(|l| (l.id, l.text))),
            block: block_engine,
        };

        let all_enabled: Vec<ListId> = lists.iter().filter(|l| l.enabled).map(|l| l.id).collect();
        let resolve = |levels: &[(&Policy, ListId)],
                       client: Option<&str>,
                       group: Option<&str>,
                       tags: Vec<String>| {
            resolve(levels, client, group, tags, &known, &all_enabled)
        };
        let global = resolve(&[(&config.global, GLOBAL_RULES)], None, None, Vec::new())?;
        let mut groups = Vec::new();
        for (i, g) in config.groups.iter().enumerate() {
            let tags = merged_tags(&[&g.tags])?;
            let levels = [
                (&g.policy, GROUP_RULES + i as u32),
                (&config.global, GLOBAL_RULES),
            ];
            groups.push(
                resolve(&levels, None, Some(&g.name), tags)
                    .map_err(|e| format!("group {:?}: {e}", g.name))?,
            );
        }
        let mut clients = Vec::new();
        let mut client_in_group = Vec::new();
        for (i, c) in config.clients.iter().enumerate() {
            let own = (&c.policy, CLIENT_RULES + i as u32);
            let in_group = |gi: usize| -> Result<Effective, String> {
                let g = &config.groups[gi];
                let levels = [
                    own,
                    (&g.policy, GROUP_RULES + gi as u32),
                    (&config.global, GLOBAL_RULES),
                ];
                resolve(
                    &levels,
                    Some(&c.name),
                    Some(&g.name),
                    merged_tags(&[&g.tags, &c.tags])?,
                )
            };
            let (eff, variants) = match &c.group {
                Some(name) => {
                    let gi = config
                        .groups
                        .iter()
                        .position(|g| &g.name == name)
                        .ok_or_else(|| format!("client {:?}: no group {name:?}", c.name))?;
                    (in_group(gi), Vec::new())
                }
                None => (
                    resolve(
                        &[own, (&config.global, GLOBAL_RULES)],
                        Some(&c.name),
                        None,
                        merged_tags(&[&c.tags])?,
                    ),
                    (0..config.groups.len())
                        .map(in_group)
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| format!("client {:?}: {e}", c.name))?,
                ),
            };
            clients.push(eff.map_err(|e| format!("client {:?}: {e}", c.name))?);
            client_in_group.push(variants);
        }
        Ok(Filtering {
            filter,
            hosts,
            index,
            global,
            groups,
            clients,
            client_in_group,
            protection: config.protection,
            pauses: Arc::new(PauseTable::default()),
        })
    }

    /// The settings of a configured level: client `client` (in `group` when it has no group of
    /// its own and its requests come from that group's networks), group `group`, or with
    /// neither, the global settings. `None` for an unknown or disabled name.
    pub fn level(&self, client: Option<&str>, group: Option<&str>) -> Option<&Effective> {
        let gi = match group {
            Some(g) => Some(self.groups.iter().position(|e| {
                e.group
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(g))
            })?),
            None => None,
        };
        match client {
            Some(c) => {
                let ci = self.clients.iter().position(|e| {
                    e.client
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case(c))
                })?;
                Some(
                    gi.and_then(|g| self.client_in_group[ci].get(g))
                        .unwrap_or(&self.clients[ci]),
                )
            }
            None => Some(gi.map_or(&self.global, |g| &self.groups[g])),
        }
    }

    /// The effective settings for a client.
    /// A persistent client without a group of its own takes the group of the network the
    /// request comes from, like an unknown client.
    pub fn identify(&self, info: &ClientInfo<'_>) -> &Effective {
        let group = info.ip.and_then(|ip| self.index.group_by_ip(ip));
        if let Some(i) = self.index.client(info) {
            return group
                .and_then(|g| self.client_in_group[i].get(g))
                .unwrap_or(&self.clients[i]);
        }
        match group {
            Some(i) => &self.groups[i],
            None => &self.global,
        }
    }

    /// `config` without disabled groups and clients; clients of a disabled group lose it.
    fn without_disabled(config: &FilteringConfig) -> FilteringConfig {
        let mut c = config.clone();
        let off: HashSet<String> = c
            .groups
            .iter()
            .filter(|g| !g.enabled)
            .map(|g| g.name.clone())
            .collect();
        c.groups.retain(|g| g.enabled);
        c.clients.retain(|cl| cl.enabled);
        for cl in &mut c.clients {
            if cl.group.as_ref().is_some_and(|g| off.contains(g)) {
                cl.group = None;
            }
        }
        c
    }

    /// Whether a client is identified by MAC address, so requests need their MAC.
    pub fn uses_mac(&self) -> bool {
        self.index.uses_mac()
    }

    /// Whether a client is identified by host name, so requests need their runtime name.
    pub fn uses_host_names(&self) -> bool {
        self.index.uses_host_names()
    }

    /// The first name the hosts files give `ip`.
    pub fn hosts_name(&self, ip: IpAddr) -> Option<&str> {
        self.hosts.name_of(ip)
    }

    /// Uses `pauses` (shared by every rebuild of the service) instead of an empty table.
    pub fn with_pauses(mut self, pauses: Arc<PauseTable>) -> Filtering {
        self.pauses = pauses;
        self
    }

    /// The timed pauses.
    pub fn pauses(&self) -> &PauseTable {
        &self.pauses
    }

    /// Pauses protection for everyone until `until` (`None` resumes it). In memory only (tests,
    /// in-process tools); the server saves pauses through `FilterService::set_pause`.
    pub fn pause_protection(&self, until: Option<Timestamp>) {
        self.pauses.update(|p| {
            p.set(
                PauseTarget::Global,
                until.and_then(|t| Timestamp::from_second(t.as_second().max(1)).ok()),
            )
        });
    }

    /// Until when protection is paused for everyone.
    pub fn paused_until(&self) -> Option<Timestamp> {
        self.pauses.get().global
    }

    /// Whether protection applies at `now` (the global switch and the pause for everyone).
    pub fn protection_at(&self, now: Timestamp) -> bool {
        self.protection && self.pauses.pause_of(None, None, now).is_none()
    }

    /// The pause that stops blocking for the client with settings `eff` at `now`: its own, its
    /// group's or everyone's, whichever ends last.
    pub fn pause_of(&self, eff: &Effective, now: Timestamp) -> Option<Pause> {
        self.pauses
            .pause_of(eff.client.as_deref(), eff.group.as_deref(), now)
    }

    /// Whether protection applies to the client with settings `eff` at `now`.
    pub fn protection_for(&self, eff: &Effective, now: Timestamp) -> bool {
        self.protection && self.pause_of(eff, now).is_none()
    }

    /// The rule engines (for statistics and checks).
    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    /// Decides a query from `client` (with settings `eff`) for `host`.
    pub fn decide(
        &self,
        eff: &Effective,
        client: &ClientInfo<'_>,
        host: &str,
        qtype: Rtype,
        now: Timestamp,
    ) -> Verdict {
        self.decide_with(eff, client, host, qtype, now, self.protection_for(eff, now))
    }

    /// [`Filtering::decide`] as if no pause were running (what a pause lets through).
    pub fn decide_unpaused(
        &self,
        eff: &Effective,
        client: &ClientInfo<'_>,
        host: &str,
        qtype: Rtype,
        now: Timestamp,
    ) -> Verdict {
        self.decide_with(eff, client, host, qtype, now, self.protection)
    }

    fn decide_with(
        &self,
        eff: &Effective,
        client: &ClientInfo<'_>,
        host: &str,
        qtype: Rtype,
        now: Timestamp,
        protection: bool,
    ) -> Verdict {
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if host.is_empty() {
            return Verdict::default();
        }
        if eff.filtering {
            if let Some(v) = rewrite_table(eff, &host, qtype) {
                return v;
            }
            if let Some(v) = self.hosts_file(&host, qtype) {
                return v;
            }
            let req = Request {
                hostname: &host,
                qtype,
                client_ip: client.ip,
                client_name: eff.client.as_deref(),
                client_tags: &eff.tags,
                lists: Some(&eff.lists),
            };
            let v = self.filter.check(&req, protection);
            if v.reason != Reason::NotFiltered {
                return v;
            }
        }
        if !protection {
            return Verdict::default();
        }
        if eff.services_pause.as_ref().is_none_or(|p| !p.contains(now)) {
            let req = Request {
                client_ip: client.ip,
                client_name: eff.client.as_deref(),
                client_tags: &eff.tags,
                ..Request::new(&host, qtype)
            };
            for s in &eff.services {
                if let Some(rule) = s.matching_rule(&req) {
                    return Verdict {
                        reason: Reason::BlockedService,
                        rules: vec![MatchedRule::text(SERVICES_LIST, rule)],
                        service: Some(s.id.clone()),
                        ..Default::default()
                    };
                }
            }
        }
        let safe_search_type = matches!(qtype, Rtype::A | Rtype::AAAA | Rtype::HTTPS);
        if let Some((rw, rule)) = eff.safe_search.check(&host).filter(|_| safe_search_type) {
            let mut v = Verdict {
                reason: Reason::SafeSearch,
                rules: vec![MatchedRule::text(REWRITES_LIST, rule)],
                cname: rw.cname.clone(),
                ..Default::default()
            };
            if rw.rtype == Some(qtype)
                && let Some(ip) = rw.value.as_ref().and_then(rdata_ip)
            {
                v.addresses.push(ip);
            }
            return v;
        }
        Verdict::default()
    }

    /// The rules alone for a name or address in a response (AdGuard Home `CheckHostRules`, used
    /// against CNAME cloaking): nothing when filtering or protection is off.
    /// Every rule for `host` in every list (block and allow), with the lists holding each.
    pub fn trace(&self, host: &str, qtype: Rtype) -> Vec<crate::engine::TracedRule> {
        let mut out = self.filter.block.rules_for(host, qtype);
        out.extend(
            self.filter
                .allow
                .rules_for(host, qtype)
                .into_iter()
                .map(|mut r| {
                    r.allow = true;
                    r
                }),
        );
        out
    }

    pub fn check_rules(
        &self,
        eff: &Effective,
        client: &ClientInfo<'_>,
        host: &str,
        qtype: Rtype,
        now: Timestamp,
    ) -> Verdict {
        if !eff.filtering || !self.protection_for(eff, now) {
            return Verdict::default();
        }
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let req = Request {
            hostname: &host,
            qtype,
            client_ip: client.ip,
            client_name: eff.client.as_deref(),
            client_tags: &eff.tags,
            lists: Some(&eff.lists),
        };
        self.filter.check(&req, true)
    }

    fn hosts_file(&self, host: &str, qtype: Rtype) -> Option<Verdict> {
        let answer = self.hosts.check(host, qtype)?;
        let mut v = Verdict {
            reason: Reason::RewrittenHosts,
            ..Default::default()
        };
        match answer {
            HostsAnswer::Addresses(a) => {
                v.rules = a
                    .iter()
                    .map(|ip| MatchedRule::text(HOSTS_LIST, format!("{ip} {host}")))
                    .collect();
                v.addresses = a;
            }
            HostsAnswer::Names(n) => {
                v.rules = n
                    .iter()
                    .map(|name| MatchedRule::text(HOSTS_LIST, format!("{host} {name}")))
                    .collect();
                v.names = n;
            }
        }
        Some(v)
    }
}

fn rewrite_table(eff: &Effective, host: &str, qtype: Rtype) -> Option<Verdict> {
    if qtype == Rtype::PTR {
        // Exact rewrites to an address answer its reverse name (Pi-hole local DNS records).
        let ip = crate::hosts::reverse_to_ip(host)?;
        let found = eff
            .rewrites
            .iter()
            .map(|t| t.names_of(ip))
            .find(|n| !n.is_empty())?;
        return Some(Verdict {
            reason: Reason::Rewritten,
            rules: found
                .iter()
                .map(|(_, text)| MatchedRule::text(REWRITES_LIST, text.clone()))
                .collect(),
            names: found.into_iter().map(|(name, _)| name).collect(),
            ..Default::default()
        });
    }
    let r = eff.rewrites.iter().find_map(|t| t.check(host, qtype))?;
    Some(Verdict {
        reason: Reason::Rewritten,
        rules: r
            .rules
            .iter()
            .map(|t| MatchedRule::text(REWRITES_LIST, t.clone()))
            .collect(),
        cname: r.cname,
        addresses: r.addresses,
        ..Default::default()
    })
}

fn rdata_ip(d: &netronym_proto::Rdata) -> Option<IpAddr> {
    match d {
        netronym_proto::Rdata::A(a) => Some(IpAddr::V4(*a)),
        netronym_proto::Rdata::Aaaa(a) => Some(IpAddr::V6(*a)),
        _ => None,
    }
}

fn unique<'a>(what: &str, names: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let mut seen = HashSet::new();
    for n in names {
        if n.is_empty() {
            return Err(format!("a {what} has an empty name"));
        }
        if !seen.insert(n) {
            return Err(format!("two {what}s are named {n:?}"));
        }
    }
    Ok(())
}

fn merged_tags(sets: &[&Vec<String>]) -> Result<Vec<String>, String> {
    let mut tags: Vec<String> = Vec::new();
    for t in sets.iter().flat_map(|s| s.iter()) {
        validate_tag(t)?;
        if !tags.contains(t) {
            tags.push(t.clone());
        }
    }
    tags.sort();
    Ok(tags)
}

/// Resolves `levels` (most specific first, each with its custom rules' list id).
fn resolve(
    levels: &[(&Policy, ListId)],
    client: Option<&str>,
    group: Option<&str>,
    tags: Vec<String>,
    known: &HashSet<ListId>,
    all_enabled: &[ListId],
) -> Result<Effective, String> {
    fn first<T: Clone>(
        levels: &[(&Policy, ListId)],
        f: impl Fn(&Policy) -> Option<&T>,
    ) -> Option<T> {
        levels.iter().find_map(|(p, _)| f(p)).cloned()
    }
    let lists: Vec<ListId> =
        first(levels, |p| p.lists.as_ref()).unwrap_or_else(|| all_enabled.to_vec());
    if let Some(bad) = lists.iter().find(|id| !known.contains(id)) {
        return Err(format!("no filter list with id {bad}"));
    }
    let lists: ListSet = lists
        .into_iter()
        .chain(levels.iter().map(|(_, id)| *id))
        .collect();
    let rewrites = levels
        .iter()
        .filter(|(p, _)| !p.rewrites.is_empty())
        .map(|(p, _)| Rewrites::new(&p.rewrites))
        .collect::<Result<Vec<_>, _>>()?;
    let blocked = first(levels, |p| p.blocked_services.as_ref()).unwrap_or_default();
    let mut services = Vec::new();
    for id in &blocked.ids {
        services.push(
            catalog()
                .get(id)
                .ok_or_else(|| format!("unknown blocked service {id:?}"))?,
        );
    }
    Ok(Effective {
        client: client.map(String::from),
        group: group.map(String::from),
        filtering: first(levels, |p| p.filtering.as_ref()).unwrap_or(true),
        tags,
        safe_search: first(levels, |p| p.safe_search.as_ref()).unwrap_or_default(),
        blocking_mode: first(levels, |p| p.blocking_mode.as_ref()).unwrap_or_default(),
        blocked_response_ttl: first(levels, |p| p.blocked_response_ttl.as_ref())
            .unwrap_or(DEFAULT_BLOCKED_TTL),
        extended_error: first(levels, |p| p.extended_error.as_ref()).unwrap_or(true),
        blocking_report: first(levels, |p| p.blocking_report.as_ref()).unwrap_or(true),
        upstreams: first(levels, |p| p.upstreams.as_ref()),
        query_log: first(levels, |p| p.query_log.as_ref()).unwrap_or(true),
        statistics: first(levels, |p| p.statistics.as_ref()).unwrap_or(true),
        dns64: first(levels, |p| p.dns64.as_ref())
            .filter(|c| c.enabled)
            .map(|c| Dns64::new(&c))
            .transpose()?,
        rebinding: first(levels, |p| p.rebinding_protection.as_ref())
            .filter(|c| c.enabled)
            .map(|c| Rebinding::new(&c))
            .transpose()?,
        filter_aaaa: first(levels, |p| p.filter_aaaa.as_ref())
            .filter(|c| c.enabled)
            .map(|c| FilterAaaa::new(&c)),
        nxdomain_override: first(levels, |p| p.nxdomain_override.as_ref())
            .filter(|c| c.enabled)
            .map(|c| NxdomainOverride::new(&c))
            .transpose()?,
        lists,
        rewrites,
        services,
        services_pause: blocked.pause,
    })
}

#[cfg(test)]
mod tests;
