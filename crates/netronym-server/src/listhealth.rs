//! Filter list health: hits, overlap between lists, lists that never match, and stale lists.
//!
//! Hits come from the hourly statistics (`netronym_stats::Stats::list_hits`), rules, overlap and
//! "only here" counts from the engines (`netronym_filter::EngineStats`), and staleness from the
//! list store's metadata.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/api_backend.rs` (`stale_days` and the list
//! listing with its overlap and unique counts) and `crates/telltale/src/lists.rs` (the
//! served-from state) (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): when a
//! list is stale, how overlap between lists is counted and ordered, and which address a list's
//! copy comes from.

use std::collections::{BTreeMap, HashSet};

use jiff::Timestamp;
use netronym_filter::filtering::MAX_LIST_ID;
use netronym_filter::{Filter, ListKind, ListMode};
use netronym_stats::{ListHits, RuleHits};
use serde::{Deserialize, Serialize};

use crate::filterlists::{FilterListConfig, FilteringSection, ListMeta, ListStore, is_remote};

/// The window when none is asked for.
pub const DEFAULT_DAYS: u32 = 7;
/// The longest window.
pub const MAX_DAYS: u32 = 90;
/// A list is covered by another that holds at least this percent of its rules.
pub const COVERED_PERCENT: u64 = 90;
pub const TOP_RULES_DEFAULT: usize = 20;
pub const TOP_RULES_MAX: usize = 100;
/// Logged rules read to find a list's top rules.
pub const RULE_SCAN: u32 = 5000;

const DAY_MS: i64 = 86_400_000;
const DAY_SECS: u64 = 86_400;

/// The health of every filter list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListsHealth {
    /// The window in days.
    pub days: u32,
    /// The start of the window.
    #[cfg_attr(feature = "openapi", schema(value_type = String, format = DateTime))]
    pub since: Timestamp,
    /// Hits are counted from then on; absent when statistics are off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub counted_since: Option<Timestamp>,
    /// `[filtering] stale_after_days`.
    pub stale_after_days: u32,
    /// In configuration order.
    pub lists: Vec<ListHealth>,
    /// For the cluster view: nodes that did not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

/// One list's health.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListHealth {
    pub list_id: u32,
    /// Enabled, and its rules are in the serving engine. The numbers below are 0 otherwise.
    pub loaded: bool,
    /// Distinct rules the list holds.
    pub rules: u64,
    /// Rules no other enforced list holds (a custom rule counts as another list; a trial list
    /// does not).
    pub unique_rules: u64,
    /// Every other list sharing rules with this one, most shared first.
    pub overlaps: Vec<ListOverlap>,
    /// An enabled, enforced list of the same kind that holds at least 90% of this list's rules.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub covered_by: Option<ListCover>,
    /// Queries decided by a rule this list holds, in the window (every holder is credited).
    pub hits: u64,
    /// The hits where this was the only list of the client holding the rule.
    pub sole_hits: u64,
    /// Enforced, loaded and counted for the whole window, and no hits.
    pub idle: bool,
    /// When the list's rules came into use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub loaded_since: Option<Timestamp>,
    /// Days of unchanged content before the list is stale (0: not checked).
    pub stale_after_days: u32,
    /// Set when the list is stale: when its content last changed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub stale_since: Option<Timestamp>,
    /// The host of the mirror the copy comes from, while the list's own address does not give it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub served_from: Option<String>,
    /// Since when the copy has come from a mirror.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>, format = DateTime))]
    pub served_since: Option<Timestamp>,
    /// Why the list's own address did not give it the last time a mirror answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_error: Option<String>,
}

/// Rules two lists share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListOverlap {
    pub list_id: u32,
    /// Rules both lists hold.
    pub rules: u64,
}

/// The list that holds most of another's rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListCover {
    pub list_id: u32,
    /// The percent of the list's rules that this list holds (rounded down).
    pub percent: u64,
}

/// The rules that decided the most logged queries of a list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListTopRules {
    pub list_id: u32,
    pub days: u32,
    /// Whether the query log is on (the rules are read from it).
    pub query_log: bool,
    pub rules: Vec<RuleCount>,
    /// For the cluster view: nodes that did not answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

/// A rule and the logged queries it decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RuleCount {
    pub rule: String,
    pub count: u64,
}

/// Days of unchanged content before `l` is stale: 0 unless it is downloaded and checked.
pub fn stale_days(section: &FilteringSection, l: &FilterListConfig) -> u32 {
    if is_remote(&l.url) {
        l.stale_after_days.unwrap_or(section.stale_after_days)
    } else {
        0
    }
}

/// When the content of `l` last changed (Unix seconds), if it is stale: enabled, downloaded
/// from the current URL without a failure at the last attempt, and unchanged for the threshold
/// at the last check.
pub fn stale_since(
    section: &FilteringSection,
    l: &FilterListConfig,
    meta: Option<&ListMeta>,
) -> Option<u64> {
    let days = u64::from(stale_days(section, l));
    let m = meta?;
    (l.enabled
        && days > 0
        && m.source == l.url
        && m.error.is_none()
        && m.updated > 0
        && m.checked.saturating_sub(m.updated) >= days * DAY_SECS)
        .then_some(m.updated)
}

/// The stale lists as `(name, content last changed)`, for the server messages.
pub fn stale_lists(section: &FilteringSection, store: &ListStore) -> Vec<(String, u64)> {
    section
        .lists
        .iter()
        .filter_map(|l| {
            let since = stale_since(section, l, store.meta(l.id).as_ref())?;
            Some((crate::filterlists::list_label(l), since))
        })
        .collect()
}

fn timestamp_ms(ms: i64) -> Option<Timestamp> {
    Timestamp::from_millisecond(ms).ok()
}

fn timestamp_secs(s: u64) -> Option<Timestamp> {
    Timestamp::from_second(i64::try_from(s).ok()?).ok()
}

/// The health of the configured lists. `statistics`: whether hits are counted at all.
pub fn compute(
    section: &FilteringSection,
    store: &ListStore,
    filter: &Filter,
    hits: &ListHits,
    statistics: bool,
    days: u32,
    now_ms: i64,
) -> ListsHealth {
    let window_start = now_ms - i64::from(days) * DAY_MS;
    let counted_since = hits.counted_since_ms.filter(|_| statistics);
    // Trial lists never decide a query, so they neither cover another list nor take its
    // unique rules.
    let trial: HashSet<u32> = section
        .lists
        .iter()
        .filter(|l| l.mode == ListMode::Trial)
        .map(|l| l.id)
        .collect();
    let can_cover = |other: u32, kind: ListKind| {
        section
            .lists
            .iter()
            .any(|o| o.id == other && o.enabled && o.kind == kind && o.mode == ListMode::Enforce)
    };
    let unique_allow = filter.allow.unique_rules(&trial);
    let unique_block = filter.block.unique_rules(&trial);
    let lists = section
        .lists
        .iter()
        .map(|l| {
            let (engine, unique) = match l.kind {
                ListKind::Allow => (&filter.allow, &unique_allow),
                ListKind::Block => (&filter.block, &unique_block),
            };
            let stats = engine.stats();
            let meta = store.meta(l.id);
            let stale_since = stale_since(section, l, meta.as_ref());
            let loaded_since = meta
                .as_ref()
                .map(|m| {
                    if m.loaded_since > 0 {
                        m.loaded_since
                    } else {
                        m.updated
                    }
                })
                .filter(|&s| s > 0);
            let mut health = ListHealth {
                list_id: l.id,
                loaded: false,
                rules: 0,
                unique_rules: 0,
                overlaps: Vec::new(),
                covered_by: None,
                hits: 0,
                sole_hits: 0,
                idle: false,
                loaded_since: loaded_since.and_then(timestamp_secs),
                stale_after_days: stale_days(section, l),
                stale_since: stale_since.and_then(timestamp_secs),
                served_from: meta
                    .as_ref()
                    .and_then(|m| m.served_from.as_deref())
                    .map(|a| crate::filterlists::mirrors::host_of(a).to_owned()),
                served_since: meta
                    .as_ref()
                    .filter(|m| m.served_from.is_some())
                    .and_then(|m| {
                        timestamp_secs(m.fallback_since).filter(|_| m.fallback_since > 0)
                    }),
                url_error: meta
                    .as_ref()
                    .filter(|m| m.served_from.is_some())
                    .and_then(|m| m.url_error.clone()),
            };
            let Some(own) = stats.lists.get(&l.id).filter(|_| l.enabled) else {
                return health;
            };
            health.loaded = true;
            health.rules = own.held as u64;
            health.unique_rules = unique.get(&l.id).copied().unwrap_or(0) as u64;
            let mut overlaps: Vec<ListOverlap> = stats
                .shared
                .iter()
                .filter_map(|(&(a, b), &n)| {
                    let other = if a == l.id {
                        b
                    } else if b == l.id {
                        a
                    } else {
                        return None;
                    };
                    (1..MAX_LIST_ID).contains(&other).then_some(ListOverlap {
                        list_id: other,
                        rules: n as u64,
                    })
                })
                .collect();
            overlaps.sort_by(|a, b| b.rules.cmp(&a.rules).then(a.list_id.cmp(&b.list_id)));
            if health.rules > 0 {
                health.covered_by = overlaps
                    .iter()
                    .filter(|o| can_cover(o.list_id, l.kind))
                    .map(|o| ListCover {
                        list_id: o.list_id,
                        percent: o.rules * 100 / health.rules,
                    })
                    .find(|c| c.percent >= COVERED_PERCENT);
            }
            health.overlaps = overlaps;
            let count = hits.lists.get(&l.id).copied().unwrap_or_default();
            health.hits = count.hits;
            health.sole_hits = count.sole;
            health.idle = l.mode == ListMode::Enforce
                && count.hits == 0
                && counted_since.is_some_and(|c| c <= window_start)
                && loaded_since.is_some_and(|s| (s as i64).saturating_mul(1000) <= window_start);
            health
        })
        .collect();
    ListsHealth {
        days,
        since: timestamp_ms(window_start).unwrap_or(Timestamp::UNIX_EPOCH),
        counted_since: counted_since.and_then(timestamp_ms),
        stale_after_days: section.stale_after_days,
        lists,
        unreachable_nodes: Vec::new(),
    }
}

/// Adds other nodes' hits to this node's health: hits are summed, a list is idle when it is on
/// every node, and counting began at the latest start. The rest is this node's.
pub fn merge(mut local: ListsHealth, others: Vec<ListsHealth>) -> ListsHealth {
    for other in &others {
        for l in &mut local.lists {
            match other.lists.iter().find(|o| o.list_id == l.list_id) {
                Some(o) => {
                    l.hits += o.hits;
                    l.sole_hits += o.sole_hits;
                    l.idle &= o.idle;
                }
                None => l.idle = false,
            }
        }
        local.counted_since = match (local.counted_since, other.counted_since) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
    }
    local
}

/// The rules of list `l` among the logged `rows`, most decisions first, at most `limit`. A rule
/// counts for every list that holds it; a rule the lists no longer hold counts for the list
/// that was logged.
pub fn top_rules(
    filter: &Filter,
    l: &FilterListConfig,
    rows: Vec<RuleHits>,
    limit: usize,
) -> Vec<RuleCount> {
    let engine = match l.kind {
        ListKind::Allow => &filter.allow,
        ListKind::Block => &filter.block,
    };
    let texts: Vec<&str> = rows.iter().map(|r| r.rule.as_str()).collect();
    let holders = engine.holders(&texts);
    let kept: Vec<bool> = rows
        .iter()
        .zip(&holders)
        .map(|(row, h)| h.contains(&l.id) || (h.is_empty() && row.list == l.id))
        .collect();
    rows.into_iter()
        .zip(kept)
        .filter(|(_, keep)| *keep)
        .take(limit)
        .map(|(r, _)| RuleCount {
            rule: r.rule,
            count: r.count,
        })
        .collect()
}

/// Sums the nodes' top rules.
pub fn merge_top(parts: Vec<Vec<RuleCount>>, limit: usize) -> Vec<RuleCount> {
    let mut sum: BTreeMap<String, u64> = BTreeMap::new();
    for r in parts.into_iter().flatten() {
        *sum.entry(r.rule).or_default() += r.count;
    }
    let mut out: Vec<RuleCount> = sum
        .into_iter()
        .map(|(rule, count)| RuleCount { rule, count })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.rule.cmp(&b.rule)));
    out.truncate(limit);
    out
}

#[cfg(test)]
mod tests;
