//! The whole filtering decision for a query (AdGuard Home `DNSFilter.CheckHost` with
//! `ApplyAdditionalFiltering` and `Storage.ApplyClientFiltering`).
//!
//! Derived from AdGuard Home `internal/filtering/filtering.go` (`CheckHost`,
//! `ApplyAdditionalFiltering`) and `internal/client/storage.go` (`ApplyClientFiltering`) (GPL-3.0),
//! translated to Rust and modified.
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
//!
//! A block list in [`ListMode::Trial`] never blocks: it is loaded in the block engine, but kept
//! out of every client's enforced lists. A trial list is selected like any other (a client's
//! `lists`, by default every enabled list). [`Filtering::trial_hits`] tells which trial lists
//! would have blocked a query the real decision let through (filtering and protection on, no
//! allowlist, rewrite or block applies): with no trial list it returns before any matching,
//! otherwise it is one more block-engine lookup over the enforced and trial lists. A rule held
//! by an enforced list blocks and isn't counted; a rule held by several trial lists counts for
//! each. A trial list's own `$dnsrewrite` and exception rules are ignored, and CNAME cloaking
//! checks never use trial lists.
//!
//! [`Filtering::preview`] builds the state a changed configuration would have without compiling
//! the lists again: the candidate shares the serving [`Filter`] and adds a small *side* filter
//! with the custom rules of the candidate and the lists that changed. Ids compiled into the side
//! filter carry [`PREVIEW_ALIAS`], and the candidate's list sets use the aliased ids, so the
//! serving engines' rules under the old ids are simply not selected. The two filters are searched
//! as one (`Engine::matches_in`): `$badfilter`, `$important`, exceptions and hosts rules work
//! across them. Known difference from a full build: between equally ranked rules from different
//! engines the reported rule may differ, and two conflicting `$dnsrewrite` rules from different
//! engines may pick the other one; the decisions are otherwise equal. A preview `Filtering` is
//! for `identify*` and `decide*` only.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use jiff::Timestamp;
use netronym_proto::Rtype;
use serde::{Deserialize, Serialize};

use crate::check::{
    Filter, HOSTS_LIST, MatchedRule, REWRITES_LIST, Reason, SERVICES_LIST, Verdict, check_layered,
};
use crate::clients::{
    ClientConfig, ClientIndex, ClientInfo, DeviceClass, GroupConfig, validate_tag,
};
use crate::engine::{Engine, ListSet, Request};
use crate::features::{Dns64, FilterAaaa, NxdomainOverride, Rebinding};
use crate::hosts::{HostsAnswer, HostsTable};
use crate::pause::{Pause, PauseTable, PauseTarget};
use crate::policy::{BlockingMode, DEFAULT_BLOCKED_TTL, Policy};
use crate::rewrites::Rewrites;
use crate::rule::ListId;
use crate::safesearch::SafeSearch;
use crate::schedule::Schedule;
use crate::services::{CustomService, Service, ServiceCatalog, with_custom};

/// The list id of the global custom rules.
pub const GLOBAL_RULES: ListId = 0;
/// Group `i`'s custom rules have list id `GROUP_RULES + i`.
pub const GROUP_RULES: ListId = 0x4000_0000;
/// Client `i`'s custom rules have list id `CLIENT_RULES + i`.
pub const CLIENT_RULES: ListId = 0x6000_0000;
/// Filter list ids must lie in `1..MAX_LIST_ID`.
pub const MAX_LIST_ID: ListId = GROUP_RULES;
/// Ids compiled into a preview's side engine carry this bit (see [`Filtering::preview`]).
pub const PREVIEW_ALIAS: ListId = 0x8000_0000;

/// `id` without the preview alias (the special ids SERVICES/HOSTS/REWRITES_LIST unchanged).
pub fn unalias(id: ListId) -> ListId {
    if id >= REWRITES_LIST {
        id
    } else {
        id & !PREVIEW_ALIAS
    }
}

/// Whether a filter list allows or blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Allow,
    Block,
}

/// Whether a filter list blocks or only counts what it would block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ListMode {
    #[default]
    Enforce,
    Trial,
}

/// A filter list's content, as the list manager (7c) provides it.
#[derive(Debug, Clone)]
pub struct ListContent<'a> {
    pub id: ListId,
    pub kind: ListKind,
    /// A trial list is loaded but never blocks (block lists only).
    pub mode: ListMode,
    /// Disabled lists keep their id valid in settings but are not loaded.
    pub enabled: bool,
    pub text: &'a str,
}

/// Where a preview gets a list's rules: the serving engine (same id, kind and content), or text
/// compiled beside it.
pub enum PreviewSource<'a> {
    Base,
    Text(&'a str),
}

/// A list of a preview's candidate configuration.
pub struct PreviewList<'a> {
    pub id: ListId,
    pub kind: ListKind,
    pub mode: ListMode,
    pub enabled: bool,
    pub source: PreviewSource<'a>,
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
    /// Blocked services of your own, or domains added to a catalog service.
    #[serde(default, rename = "service", skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<CustomService>,
}

impl FilteringConfig {
    /// The ids of every blocked service the configuration names (global, groups, clients).
    pub fn referenced_services(&self) -> BTreeSet<String> {
        std::iter::once(&self.global)
            .chain(self.groups.iter().map(|g| &g.policy))
            .chain(self.clients.iter().map(|c| &c.policy))
            .filter_map(|p| p.blocked_services.as_ref())
            .flat_map(|b| b.ids.iter().cloned())
            .collect()
    }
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
            services: Vec::new(),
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
    /// The persistent client's id; none before ids are assigned.
    pub client_id: Option<Arc<str>>,
    /// The group's id; none before ids are assigned.
    pub group_id: Option<Arc<str>>,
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
    /// The enforced lists and the levels' custom rules.
    lists: ListSet,
    /// The selected trial lists.
    trial: ListSet,
    /// `lists` plus `trial`, when there are trial lists.
    with_trial: Option<ListSet>,
    /// Most specific level first.
    rewrites: Vec<Rewrites>,
    services: Vec<Arc<Service>>,
    services_pause: Option<Schedule>,
}

impl Effective {
    /// Whether the rules of list `id` (a filter list, or the custom rules of a level) apply.
    pub fn uses_list(&self, id: ListId) -> bool {
        self.lists.contains(id)
    }

    /// The enforced filter lists that apply (not the levels' custom rules, not trial lists),
    /// lowest id first.
    pub fn filter_lists(&self) -> Vec<ListId> {
        self.lists
            .ids()
            .into_iter()
            .filter(|&id| id != GLOBAL_RULES && id < MAX_LIST_ID)
            .collect()
    }

    /// Whether trial list `id` is selected (it counts, it never blocks).
    pub fn uses_trial(&self, id: ListId) -> bool {
        self.trial.contains(id)
    }

    /// The selected trial lists, lowest id first.
    pub fn trial_lists(&self) -> Vec<ListId> {
        self.trial.ids()
    }

    /// The blocked services' ids.
    pub fn blocked_services(&self) -> Vec<String> {
        self.services.iter().map(|s| s.id.clone()).collect()
    }
}

/// The loaded filtering state; rebuilt when the configuration or a list changes.
#[derive(Debug)]
pub struct Filtering {
    filter: Arc<Filter>,
    /// A preview's own rules, searched together with `filter`.
    side: Option<Filter>,
    hosts: Arc<HostsTable>,
    /// The enabled lists and their kinds.
    loaded: HashMap<ListId, ListKind>,
    index: ClientIndex,
    global: Effective,
    groups: Vec<Effective>,
    clients: Vec<Effective>,
    /// For clients without a group of their own: their settings in each group (by group
    /// index), used when the request comes from that group's networks. Empty otherwise.
    client_in_group: Vec<Vec<Effective>>,
    protection: bool,
    /// The enabled block lists in trial mode.
    trial_ids: HashSet<ListId>,
    /// Timed pauses; the server shares one table across rebuilds.
    pauses: Arc<PauseTable>,
    /// Blocked services the configuration names that the service catalog doesn't have, sorted.
    missing_services: Vec<String>,
    /// The service catalog with the configuration's own services.
    services: Arc<ServiceCatalog>,
}

impl Filtering {
    /// Loads `config` with the given lists and hosts files.
    pub fn new(
        config: &FilteringConfig,
        lists: &[ListContent<'_>],
        hosts: HostsTable,
    ) -> Result<Filtering, String> {
        validate_lists(config, lists)?;
        let active = Self::without_disabled(config);
        let config = &active;
        let index = ClientIndex::new(&config.clients, &config.groups)?;

        let ids = IdMap::default();
        let enabled = |kind| lists.iter().filter(move |l| l.enabled && l.kind == kind);
        let block = custom_rules(config, &ids);
        let block_engine = Engine::new(
            block
                .iter()
                .map(|(id, t)| (*id, t.as_str()))
                .chain(enabled(ListKind::Block).map(|l| (l.id, l.text))),
        );
        check_custom_rules(&block_engine)?;
        let filter = Filter {
            allow: Engine::new(enabled(ListKind::Allow).map(|l| (l.id, l.text))),
            block: block_engine,
        };
        Filtering::assemble(
            config,
            index,
            lists,
            &ids,
            Arc::new(filter),
            None,
            Arc::new(hosts),
        )
    }

    /// The state `config` would have, reusing `base`'s engines (decision 6 of the preview). Custom
    /// rules and the `Text` lists are compiled into a side engine under aliased ids; `Base` lists
    /// must be enabled lists of `base` with the same kind. `hosts`: `None` shares `base`'s. No
    /// pauses apply.
    pub fn preview(
        base: &Filtering,
        config: &FilteringConfig,
        lists: &[PreviewList<'_>],
        hosts: Option<HostsTable>,
    ) -> Result<Filtering, String> {
        if base.side.is_some() {
            return Err("a preview cannot build on a preview".into());
        }
        let contents: Vec<ListContent<'_>> = lists
            .iter()
            .map(|l| ListContent {
                id: l.id,
                kind: l.kind,
                mode: l.mode,
                enabled: l.enabled,
                text: "",
            })
            .collect();
        validate_lists(config, &contents)?;
        let active = Self::without_disabled(config);
        let config = &active;
        let index = ClientIndex::new(&config.clients, &config.groups)?;

        let mut ids = IdMap {
            side_lists: HashSet::new(),
            alias_custom: true,
        };
        let mut texts: Vec<(ListId, &str, ListKind)> = Vec::new();
        for l in lists.iter().filter(|l| l.enabled) {
            match l.source {
                PreviewSource::Base => {
                    if base.loaded.get(&l.id) != Some(&l.kind) {
                        return Err(format!(
                            "list {} is not loaded as a {:?} list",
                            l.id, l.kind
                        ));
                    }
                }
                PreviewSource::Text(t) => {
                    ids.side_lists.insert(l.id);
                    texts.push((l.id | PREVIEW_ALIAS, t, l.kind));
                }
            }
        }
        let block = custom_rules(config, &ids);
        let side_of = |kind| {
            texts
                .iter()
                .filter(move |t| t.2 == kind)
                .map(|&(id, t, _)| (id, t))
        };
        let block_engine = Engine::new(
            block
                .iter()
                .map(|(id, t)| (*id, t.as_str()))
                .chain(side_of(ListKind::Block)),
        );
        check_custom_rules(&block_engine)?;
        let side = Filter {
            allow: Engine::new(side_of(ListKind::Allow)),
            block: block_engine,
        };
        let hosts = match hosts {
            Some(h) => Arc::new(h),
            None => Arc::clone(&base.hosts),
        };
        Filtering::assemble(
            config,
            index,
            &contents,
            &ids,
            Arc::clone(&base.filter),
            Some(side),
            hosts,
        )
    }

    /// Resolves the clients and groups of `config` (already without disabled ones) over the
    /// engines. `lists` supplies ids, kinds, modes and whether they are enabled, not text.
    fn assemble(
        config: &FilteringConfig,
        index: ClientIndex,
        lists: &[ListContent<'_>],
        ids: &IdMap,
        filter: Arc<Filter>,
        side: Option<Filter>,
        hosts: Arc<HostsTable>,
    ) -> Result<Filtering, String> {
        let known: HashSet<ListId> = lists.iter().map(|l| l.id).collect();
        let enabled = |kind| lists.iter().filter(move |l| l.enabled && l.kind == kind);
        let loaded: HashMap<ListId, ListKind> = lists
            .iter()
            .filter(|l| l.enabled)
            .map(|l| (l.id, l.kind))
            .collect();
        let all_enabled: Vec<ListId> = lists.iter().filter(|l| l.enabled).map(|l| l.id).collect();
        let trial_ids: HashSet<ListId> = enabled(ListKind::Block)
            .filter(|l| l.mode == ListMode::Trial)
            .map(|l| l.id)
            .collect();
        let services = Arc::new(with_custom(&crate::services::catalog(), &config.services)?);
        let resolve = |levels: &[(&Policy, ListId)],
                       client: Option<(&str, &str)>,
                       group: Option<(&str, &str)>,
                       tags: Vec<String>| {
            resolve(
                levels,
                client,
                group,
                tags,
                &ListSetup {
                    known: &known,
                    all_enabled: &all_enabled,
                    trial_ids: &trial_ids,
                    map_list: &|id| ids.list(id),
                    services: &services,
                },
            )
        };
        let global_id = ids.custom(GLOBAL_RULES);
        let global = resolve(&[(&config.global, global_id)], None, None, Vec::new())?;
        let mut groups = Vec::new();
        for (i, g) in config.groups.iter().enumerate() {
            let tags = merged_tags(&[&g.tags])?;
            let levels = [
                (&g.policy, ids.custom(GROUP_RULES + i as u32)),
                (&config.global, global_id),
            ];
            groups.push(
                resolve(&levels, None, Some((&g.name, &g.id)), tags)
                    .map_err(|e| format!("group {:?}: {e}", g.name))?,
            );
        }
        let mut clients = Vec::new();
        let mut client_in_group = Vec::new();
        for (i, c) in config.clients.iter().enumerate() {
            let own = (&c.policy, ids.custom(CLIENT_RULES + i as u32));
            let in_group = |gi: usize| -> Result<Effective, String> {
                let g = &config.groups[gi];
                let levels = [
                    own,
                    (&g.policy, ids.custom(GROUP_RULES + gi as u32)),
                    (&config.global, global_id),
                ];
                resolve(
                    &levels,
                    Some((&c.name, &c.id)),
                    Some((&g.name, &g.id)),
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
                        &[own, (&config.global, global_id)],
                        Some((&c.name, &c.id)),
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
            side,
            hosts,
            loaded,
            index,
            global,
            groups,
            clients,
            client_in_group,
            protection: config.protection,
            trial_ids,
            pauses: Arc::new(PauseTable::default()),
            missing_services: config
                .referenced_services()
                .into_iter()
                .filter(|id| !services.contains_key(id))
                .collect(),
            services,
        })
    }

    /// The blocked services in use: the catalog's plus the configuration's own.
    pub fn services(&self) -> &ServiceCatalog {
        &self.services
    }

    /// The blocked services the configuration names that are not in the service catalog (they
    /// block nothing), sorted.
    pub fn missing_services(&self) -> &[String] {
        &self.missing_services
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

    /// Every custom upstream list of the configuration (global, groups, clients).
    pub fn upstream_sets(&self) -> impl Iterator<Item = &Vec<String>> {
        std::iter::once(&self.global)
            .chain(&self.groups)
            .chain(&self.clients)
            .chain(self.client_in_group.iter().flatten())
            .filter_map(|e| e.upstreams.as_ref())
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

    /// Whether `id` is an enabled block list in trial mode.
    pub fn is_trial(&self, id: ListId) -> bool {
        self.trial_ids.contains(&id)
    }

    /// Whether any enabled list is a trial list.
    pub fn has_trial(&self) -> bool {
        !self.trial_ids.is_empty()
    }

    /// The trial lists that would have blocked this query, given its real `verdict` (empty
    /// unless the verdict is `NotFiltered`, filtering and protection apply, and a trial list's
    /// blocking rule matches). Lowest id first, no duplicates.
    pub fn trial_hits(
        &self,
        eff: &Effective,
        client: &ClientInfo<'_>,
        host: &str,
        qtype: Rtype,
        now: Timestamp,
        verdict: &Verdict,
    ) -> Vec<ListId> {
        let Some(with_trial) = &eff.with_trial else {
            return Vec::new();
        };
        if verdict.reason != Reason::NotFiltered || !eff.filtering || !self.protection_for(eff, now)
        {
            return Vec::new();
        }
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        if host.is_empty() {
            return Vec::new();
        }
        let req = Request {
            hostname: &host,
            qtype,
            client_ip: client.ip,
            client_name: eff.client.as_deref(),
            client_tags: &eff.tags,
            lists: Some(with_trial),
        };
        let mut hits: Vec<ListId> = self
            .filter
            .would_block(&req)
            .iter()
            .flat_map(|r| std::iter::once(r.list).chain(r.also.iter().copied()))
            .filter(|&l| eff.trial.contains(l))
            .collect();
        hits.sort_unstable();
        hits.dedup();
        hits
    }

    /// The rule engines (for statistics and checks); for a preview, the serving ones it shares.
    pub fn filter(&self) -> &Filter {
        &self.filter
    }

    fn check(&self, req: &Request<'_>, protection: bool) -> Verdict {
        match &self.side {
            Some(side) => check_layered(&self.filter, side, req, protection),
            None => self.filter.check(req, protection),
        }
    }

    /// [`Filtering::identify`] for a logged query (decision 5 of the preview): when the request
    /// identifies no persistent client, the enabled client named `logged` (any case), in the
    /// group of the request's network when it has no group of its own.
    pub fn identify_logged(&self, info: &ClientInfo<'_>, logged: Option<&str>) -> &Effective {
        if self.index.client(info).is_none()
            && let Some(name) = logged
            && let Some(ci) = self.clients.iter().position(|e| {
                e.client
                    .as_deref()
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
        {
            let group = info.ip.and_then(|ip| self.index.group_by_ip(ip));
            return group
                .and_then(|g| self.client_in_group[ci].get(g))
                .unwrap_or(&self.clients[ci]);
        }
        self.identify(info)
    }

    /// Whether the blocked services of `eff` are paused by their schedule at `at`.
    pub fn services_paused_at(&self, eff: &Effective, at: Timestamp) -> bool {
        eff.services_pause.as_ref().is_some_and(|p| p.contains(at))
    }

    /// The group or client whose custom rules have id `id` (aliased or not): ("group", name) or
    /// ("client", name); `None` for other ids.
    pub fn rules_owner(&self, id: ListId) -> Option<(&'static str, &str)> {
        let id = unalias(id);
        if (GROUP_RULES..CLIENT_RULES).contains(&id) {
            let e = self.groups.get((id - GROUP_RULES) as usize)?;
            Some(("group", e.group.as_deref()?))
        } else if (CLIENT_RULES..REWRITES_LIST).contains(&id) {
            let e = self.clients.get((id - CLIENT_RULES) as usize)?;
            Some(("client", e.client.as_deref()?))
        } else {
            None
        }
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
            let v = self.check(&req, protection);
            if v.reason != Reason::NotFiltered {
                return v;
            }
        }
        if !protection {
            return Verdict::default();
        }
        if !self.services_paused_at(eff, now) {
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
        self.check(&req, true)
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

/// Which ids a build uses for list ids and custom-rule ids (identity outside previews).
#[derive(Default)]
struct IdMap {
    /// Lists compiled into the side engine.
    side_lists: HashSet<ListId>,
    /// Custom rules live in the side engine.
    alias_custom: bool,
}

impl IdMap {
    fn list(&self, id: ListId) -> ListId {
        if self.side_lists.contains(&id) {
            id | PREVIEW_ALIAS
        } else {
            id
        }
    }

    fn custom(&self, id: ListId) -> ListId {
        if self.alias_custom {
            id | PREVIEW_ALIAS
        } else {
            id
        }
    }
}

/// The ids, kinds and modes of `lists` and the names of `config`.
fn validate_lists(config: &FilteringConfig, lists: &[ListContent<'_>]) -> Result<(), String> {
    let mut known = HashSet::new();
    for l in lists {
        if l.id == GLOBAL_RULES || l.id >= MAX_LIST_ID {
            return Err(format!("list id {} is out of range 1..{MAX_LIST_ID}", l.id));
        }
        if !known.insert(l.id) {
            return Err(format!("list id {} is used twice", l.id));
        }
        if l.kind == ListKind::Allow && l.mode == ListMode::Trial {
            return Err(format!(
                "list {}: an allowlist cannot be a trial list",
                l.id
            ));
        }
    }
    unique("group", config.groups.iter().map(|g| &g.name))?;
    unique("client", config.clients.iter().map(|c| &c.name))?;
    device_classes(config)
}

/// `unknown` is not a class a group can claim, and an enabled group has each class alone.
fn device_classes(config: &FilteringConfig) -> Result<(), String> {
    let mut claimed: HashMap<DeviceClass, &str> = HashMap::new();
    for g in &config.groups {
        if g.device_classes.contains(&DeviceClass::Unknown) {
            return Err(format!(
                "group {:?}: `unknown` is not a device class a group can claim",
                g.name
            ));
        }
        if !g.enabled {
            continue;
        }
        for c in &g.device_classes {
            if let Some(other) = claimed.insert(*c, &g.name)
                && other != g.name
            {
                return Err(format!(
                    "device class {:?} is claimed by groups {other:?} and {:?}",
                    c.as_str(),
                    g.name
                ));
            }
        }
    }
    Ok(())
}

/// The custom rules of every level, by list id.
fn custom_rules(config: &FilteringConfig, ids: &IdMap) -> Vec<(ListId, String)> {
    let mut rules = vec![(ids.custom(GLOBAL_RULES), config.global.rules.join("\n"))];
    for (i, g) in config.groups.iter().enumerate() {
        rules.push((
            ids.custom(GROUP_RULES + i as u32),
            g.policy.rules.join("\n"),
        ));
    }
    for (i, c) in config.clients.iter().enumerate() {
        rules.push((
            ids.custom(CLIENT_RULES + i as u32),
            c.policy.rules.join("\n"),
        ));
    }
    rules
}

/// An error in a custom rule (the lists' errors are only counted).
fn check_custom_rules(engine: &Engine) -> Result<(), String> {
    for (id, stats) in &engine.stats().lists {
        let id = unalias(*id);
        if (id == GLOBAL_RULES || id >= MAX_LIST_ID)
            && let Some((line, err)) = stats.errors.first()
        {
            return Err(format!("custom rule {line:?}: {err}"));
        }
    }
    Ok(())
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

/// What `resolve` needs to know about the lists.
struct ListSetup<'a> {
    /// Every configured list id.
    known: &'a HashSet<ListId>,
    /// The enabled lists, for levels that don't choose.
    all_enabled: &'a [ListId],
    trial_ids: &'a HashSet<ListId>,
    /// The id a list has in the engines (see [`IdMap`]).
    map_list: &'a dyn Fn(ListId) -> ListId,
    /// The service catalog, one snapshot for the whole build.
    services: &'a ServiceCatalog,
}

/// Resolves `levels` (most specific first, each with its custom rules' list id).
fn resolve(
    levels: &[(&Policy, ListId)],
    client: Option<(&str, &str)>,
    group: Option<(&str, &str)>,
    tags: Vec<String>,
    set: &ListSetup<'_>,
) -> Result<Effective, String> {
    let ListSetup {
        known,
        all_enabled,
        trial_ids,
        map_list,
        ..
    } = set;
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
    let (trial, enforced): (Vec<ListId>, Vec<ListId>) =
        lists.into_iter().partition(|id| trial_ids.contains(id));
    let lists: ListSet = enforced
        .into_iter()
        .map(map_list)
        .chain(levels.iter().map(|(_, id)| *id))
        .collect();
    let trial: Vec<ListId> = trial.into_iter().map(map_list).collect();
    let with_trial = (!trial.is_empty()).then(|| {
        lists
            .ids()
            .into_iter()
            .chain(trial.iter().copied())
            .collect()
    });
    let trial: ListSet = trial.into_iter().collect();
    let rewrites = levels
        .iter()
        .filter(|(p, _)| !p.rewrites.is_empty())
        .map(|(p, _)| Rewrites::new(&p.rewrites))
        .collect::<Result<Vec<_>, _>>()?;
    let blocked = first(levels, |p| p.blocked_services.as_ref()).unwrap_or_default();
    // A service the catalog doesn't have blocks nothing (see `Filtering::missing_services`).
    let services = blocked
        .ids
        .iter()
        .filter_map(|id| set.services.get(id).cloned())
        .collect();
    Ok(Effective {
        client: client.map(|(n, _)| n.to_string()),
        group: group.map(|(n, _)| n.to_string()),
        client_id: client.and_then(|(_, id)| (!id.is_empty()).then(|| Arc::from(id))),
        group_id: group.and_then(|(_, id)| (!id.is_empty()).then(|| Arc::from(id))),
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
        trial,
        with_trial,
        rewrites,
        services,
        services_pause: blocked.pause,
    })
}

#[cfg(test)]
mod tests;
