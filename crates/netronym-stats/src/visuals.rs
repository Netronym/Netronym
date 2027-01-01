//! The data behind the dashboard visuals: the rhythm heatmap, the query flow and a device's
//! timeline.

use serde::{Deserialize, Serialize};

use crate::counts::{KEEP, parse_flow};
use crate::{Counts, HOUR_MS, Kind, Span, Stats, Tally, floor, now_ms, span_range, store};

/// At most this many flow tuples are reported; the rest are summed into `other`.
pub const FLOWS_SHOWN: usize = 2_000;

/// What a heatmap counts.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum HeatScope {
    /// All queries.
    #[default]
    Network,
    /// One client (a persistent client's name, or an address).
    Client,
    /// One name.
    Name,
}

/// Queries per UTC hour over the last days.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Heatmap {
    /// What is counted.
    pub scope: HeatScope,
    /// The client or name counted (an address is anonymized when `[query_log]
    /// anonymize_client_ip` is on); none for the network.
    pub key: Option<String>,
    /// Whether `key` is the anonymized form of what was asked for.
    pub anonymized: bool,
    /// Whether statistics are on (off: nothing is counted).
    pub enabled: bool,
    /// The start of the first hour, Unix milliseconds.
    pub start_ms: i64,
    /// The number of hours (days × 24).
    pub hours: u32,
    /// Queries per hour, oldest first; null when unknown (the hour's stored list was cut before
    /// the key) or nothing was recorded.
    pub queries: Vec<Option<u64>>,
    /// The blocked queries per hour, like `queries`.
    pub blocked: Vec<Option<u64>>,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

/// Queries of one group, kind, upstream and response code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowCount {
    /// The client group, none when the client has none.
    pub group: Option<String>,
    /// How the queries were answered.
    pub kind: Kind,
    /// The server that answered (recursive queries only); `*` for the servers cut from the list.
    pub upstream: Option<String>,
    /// The response code, none for dropped queries.
    pub rcode: Option<String>,
    /// The queries.
    pub count: u64,
}

/// Where queries went over a span.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FlowReport {
    /// The span.
    pub span: Span,
    /// Whether statistics are on (off: nothing is counted).
    pub enabled: bool,
    /// All counted queries.
    pub total: u64,
    /// The tuples with the most queries first, at most 2000.
    pub flows: Vec<FlowCount>,
    /// The queries not in `flows`: the tuples beyond the 2000, and queries counted before flows
    /// were.
    pub other: u64,
    /// For the whole cluster: the nodes that could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreachable_nodes: Vec<String>,
}

/// What a device did, per name and time bin, as read from the query log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimelineRows {
    /// Name, bin (from the start), queries, blocked, slow.
    pub rows: Vec<store::ClientBin>,
    /// The queries read.
    pub read: u64,
    /// When the read stopped at the row limit: the time of the oldest row read (Unix ms).
    pub covered_from_ms: Option<i64>,
    /// The time of the oldest logged query (Unix ms).
    pub oldest_ms: Option<i64>,
}

/// A stored top list is cut at this length; a key missing from a list that long may just have
/// been cut (the hour in progress is cut back to `KEEP` when it outgrows its limit).
fn cell(t: &Tally, key: &str, cut_at: usize) -> Option<u64> {
    match t.get(key) {
        Some(n) => Some(*n),
        None if t.len() >= cut_at => None,
        None => Some(0),
    }
}

impl Stats {
    /// The counters of all intervals of `span`, summed; blocking.
    pub fn span_counts(&self, span: Span) -> Result<Counts, String> {
        let (unit, start, points, source_hours) = span_range(span);
        let mut total = Counts::default();
        for (_, c) in self.buckets(unit, start, points, source_hours)? {
            total.merge(&c);
        }
        Ok(total)
    }

    /// Queries per hour over `days` (1 to 31) days, for the network, one client or one name
    /// (`key`, as counted: lower case for names); blocking.
    pub fn heatmap(
        &self,
        scope: HeatScope,
        key: Option<&str>,
        days: u32,
    ) -> Result<Heatmap, String> {
        let hours = days.clamp(1, 31) * 24;
        let end = floor(now_ms(), HOUR_MS);
        let start = end - (i64::from(hours) - 1) * HOUR_MS;
        let mut queries = vec![None; hours as usize];
        let mut blocked = vec![None; hours as usize];
        for (h, c) in self.buckets(HOUR_MS, start, i64::from(hours), true)? {
            let Some(i) = usize::try_from((h - start) / HOUR_MS)
                .ok()
                .filter(|i| h >= start && *i < hours as usize)
            else {
                continue;
            };
            let cut_at = if h == end { KEEP } else { store::HOUR_KEEP };
            let (q, b) = match (scope, key) {
                (HeatScope::Client, Some(k)) => (
                    cell(&c.clients, k, cut_at),
                    cell(&c.blocked_clients, k, cut_at),
                ),
                (HeatScope::Name, Some(k)) => (
                    cell(&c.domains, k, cut_at),
                    cell(&c.blocked_domains, k, cut_at),
                ),
                _ => (Some(c.total), Some(c.blocked)),
            };
            queries[i] = q;
            blocked[i] = b;
        }
        Ok(Heatmap {
            scope,
            key: key.map(str::to_string),
            anonymized: false,
            enabled: self.settings().statistics.enabled,
            start_ms: start,
            hours,
            queries,
            blocked,
            unreachable_nodes: Vec::new(),
        })
    }

    /// Where the queries of `span` went (group, kind, upstream, response code); blocking.
    pub fn flows(&self, span: Span) -> Result<FlowReport, String> {
        let c = self.span_counts(span)?;
        let mut all: Vec<(&String, u64)> = c.flows.iter().map(|(k, n)| (k, *n)).collect();
        all.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let mut flows = Vec::new();
        for (k, n) in all {
            let parsed = parse_flow(k).and_then(|(g, kind, u, r)| {
                let some = |s: &str| (!s.is_empty()).then(|| s.to_string());
                Some(FlowCount {
                    group: some(g),
                    kind: Kind::parse(kind)?,
                    upstream: some(u),
                    rcode: some(r),
                    count: n,
                })
            });
            if let Some(f) = parsed
                && flows.len() < FLOWS_SHOWN
            {
                flows.push(f);
            }
        }
        // What is not listed: the tuples beyond the limit, and queries no tuple was kept for.
        let total = c.total;
        let other = total.saturating_sub(flows.iter().map(|f| f.count).sum());
        Ok(FlowReport {
            span,
            enabled: self.settings().statistics.enabled,
            total,
            flows,
            other,
            unreachable_nodes: Vec::new(),
        })
    }

    /// What `client` (an address as logged) asked for since `since` (Unix ms), per name and bin
    /// of `bin_ms`, from its `max_rows` latest logged queries; on a connection of its own
    /// (searches aren't held up); blocking.
    pub fn timeline_rows(
        &self,
        client: &str,
        since: i64,
        bin_ms: i64,
        max_rows: u32,
    ) -> Result<TimelineRows, String> {
        self.flush();
        let conn = store::open_read_only(&self.path)?;
        let oldest_ms = store::oldest_time(&conn)?;
        let Some(min_id) = store::first_id_since(&conn, since)? else {
            return Ok(TimelineRows {
                oldest_ms,
                ..TimelineRows::default()
            });
        };
        let (rows, read, covered_from_ms) =
            store::client_bins(&conn, client, since, min_id, max_rows, bin_ms)?;
        Ok(TimelineRows {
            rows,
            read,
            covered_from_ms,
            oldest_ms,
        })
    }
}
