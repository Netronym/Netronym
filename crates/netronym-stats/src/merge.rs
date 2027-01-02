//! Merging the statistics and query logs of several nodes (the cluster-wide dashboard and
//! query log).

use std::collections::{BTreeMap, HashMap};

use crate::{LogRow, Page, Point, Summary, Top, UpstreamTop};

fn add_point(to: &mut Point, p: &Point) {
    to.total += p.total;
    to.blocked += p.blocked;
    to.cached += p.cached;
    to.authoritative += p.authoritative;
    to.recursive += p.recursive;
    to.rewritten += p.rewritten;
    to.dropped += p.dropped;
    to.refused += p.refused;
    to.server_failure += p.server_failure;
    to.nx_domain += p.nx_domain;
}

fn merge_tops<'a>(lists: impl Iterator<Item = &'a Vec<Top>>, limit: usize) -> Vec<Top> {
    let mut sum: HashMap<&str, u64> = HashMap::new();
    for l in lists {
        for t in l {
            *sum.entry(&t.name).or_default() += t.count;
        }
    }
    let mut v: Vec<Top> = sum
        .into_iter()
        .map(|(name, count)| Top {
            name: name.to_string(),
            count,
        })
        .collect();
    v.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    v.truncate(limit);
    v
}

/// The nodes' summaries as one: counters and series points (by time) added up, top lists
/// summed by name, averages weighted by their counts. A client asking several nodes is counted
/// once in `clients` only as far as the top lists show it, so `clients` is a lower bound.
pub fn summaries(parts: &[Summary], limit: usize) -> Summary {
    let mut out = Summary::default();
    let mut answered_ms = 0.0;
    let mut answered = 0u64;
    let mut series: BTreeMap<i64, Point> = BTreeMap::new();
    for s in parts {
        add_point(&mut out.totals, &s.totals);
        let n = s.totals.total - s.totals.dropped;
        answered_ms += s.average_ms * n as f64;
        answered += n;
        for p in &s.series {
            let e = series.entry(p.time_ms).or_insert_with(|| Point {
                time_ms: p.time_ms,
                ..Point::default()
            });
            add_point(e, p);
        }
    }
    out.average_ms = if answered == 0 {
        0.0
    } else {
        answered_ms / answered as f64
    };
    out.series = series.into_values().collect();
    out.top_clients = merge_tops(parts.iter().map(|s| &s.top_clients), limit);
    out.top_domains = merge_tops(parts.iter().map(|s| &s.top_domains), limit);
    out.top_blocked = merge_tops(parts.iter().map(|s| &s.top_blocked), limit);
    out.query_types = merge_tops(parts.iter().map(|s| &s.query_types), limit);
    out.protocols = merge_tops(parts.iter().map(|s| &s.protocols), limit);
    out.top_blocked_clients = merge_tops(parts.iter().map(|s| &s.top_blocked_clients), limit);
    let distinct: std::collections::HashSet<&str> = parts
        .iter()
        .flat_map(|s| s.top_clients.iter().map(|t| t.name.as_str()))
        .collect();
    out.clients = parts
        .iter()
        .map(|s| s.clients)
        .max()
        .unwrap_or(0)
        .max(distinct.len() as u64);
    let mut up: HashMap<&str, (u64, f64)> = HashMap::new();
    for s in parts {
        for u in &s.top_upstreams {
            let e = up.entry(&u.name).or_default();
            e.0 += u.count;
            e.1 += u.average_ms * u.count as f64;
        }
    }
    let mut ups: Vec<UpstreamTop> = up
        .into_iter()
        .map(|(name, (count, ms))| UpstreamTop {
            name: name.to_string(),
            count,
            average_ms: if count == 0 { 0.0 } else { ms / count as f64 },
        })
        .collect();
    ups.sort_unstable_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    ups.truncate(limit);
    out.top_upstreams = ups;
    out
}

/// Where each node's log continues: `before` ids by node id, or `None` once a node is
/// exhausted. Written as `id:before` pairs (`id:end` when done), comma separated.
pub type Cursor = BTreeMap<u32, Option<i64>>;

pub fn parse_cursor(s: &str) -> Result<Cursor, String> {
    let mut c = Cursor::new();
    for part in s.split(',').filter(|p| !p.is_empty()) {
        let (node, before) = part
            .split_once(':')
            .ok_or_else(|| format!("invalid cursor {s:?}"))?;
        let node: u32 = node.parse().map_err(|_| format!("invalid cursor {s:?}"))?;
        let before = match before {
            "end" => None,
            b => Some(b.parse().map_err(|_| format!("invalid cursor {s:?}"))?),
        };
        c.insert(node, before);
    }
    Ok(c)
}

pub fn format_cursor(c: &Cursor) -> String {
    c.iter()
        .map(|(n, b)| match b {
            Some(b) => format!("{n}:{b}"),
            None => format!("{n}:end"),
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// One node's page, asked for with `before` (none: from the newest).
pub struct NodePage {
    pub id: u32,
    pub name: String,
    pub before: Option<i64>,
    pub page: Page,
}

/// The newest `limit` entries of the nodes' pages, each marked with its node, and the cursor
/// that continues exactly after them (`None` when every node is exhausted). Nodes in `cursor`
/// but not in `pages` (unreachable) keep their place.
pub fn pages(
    mut cursor: Cursor,
    parts: Vec<NodePage>,
    limit: usize,
) -> (Vec<LogRow>, Option<String>) {
    let mut all: Vec<(u32, usize, LogRow)> = Vec::new();
    let mut lens = HashMap::new();
    let mut nexts = HashMap::new();
    for p in parts {
        lens.insert(p.id, p.page.entries.len());
        nexts.insert(p.id, p.page.next);
        cursor.insert(p.id, p.before.or(Some(i64::MAX)));
        for (i, mut e) in p.page.entries.into_iter().enumerate() {
            e.node = Some(p.name.clone());
            all.push((p.id, i, e));
        }
    }
    all.sort_by(|a, b| {
        b.2.time_ms
            .cmp(&a.2.time_ms)
            .then_with(|| a.0.cmp(&b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    all.truncate(limit);
    let mut used: HashMap<u32, (usize, i64)> = HashMap::new();
    for (node, i, e) in &all {
        let u = used.entry(*node).or_insert((0, e.id));
        u.0 = u.0.max(i + 1);
        u.1 = e.id.min(u.1);
    }
    for (node, len) in &lens {
        match used.get(node) {
            // Every entry it gave was shown: continue where its own page said.
            Some((n, _)) if n == len => {
                cursor.insert(*node, nexts.get(node).copied().flatten());
            }
            Some((_, last_id)) => {
                cursor.insert(*node, Some(*last_id));
            }
            // None shown and none left.
            None if *len == 0 => {
                cursor.insert(*node, None);
            }
            None => {}
        }
    }
    let rows = all.into_iter().map(|(_, _, e)| e).collect();
    let done = cursor.values().all(Option::is_none);
    (rows, (!done).then(|| format_cursor(&cursor)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::Kind;

    fn top(v: &[(&str, u64)]) -> Vec<Top> {
        v.iter()
            .map(|(n, c)| Top {
                name: n.to_string(),
                count: *c,
            })
            .collect()
    }

    #[test]
    fn summaries_add_up() {
        let a = Summary {
            totals: Point {
                total: 10,
                blocked: 2,
                ..Point::default()
            },
            average_ms: 2.0,
            clients: 3,
            series: vec![
                Point {
                    time_ms: 0,
                    total: 4,
                    ..Point::default()
                },
                Point {
                    time_ms: 60,
                    total: 6,
                    ..Point::default()
                },
            ],
            top_clients: top(&[("10.0.0.1", 7), ("10.0.0.2", 3)]),
            top_domains: top(&[("a.test", 5)]),
            top_upstreams: vec![UpstreamTop {
                name: "1.1.1.1".into(),
                count: 4,
                average_ms: 10.0,
            }],
            ..Summary::default()
        };
        let b = Summary {
            totals: Point {
                total: 30,
                blocked: 1,
                ..Point::default()
            },
            average_ms: 6.0,
            clients: 2,
            series: vec![
                Point {
                    time_ms: 60,
                    total: 10,
                    ..Point::default()
                },
                Point {
                    time_ms: 120,
                    total: 20,
                    ..Point::default()
                },
            ],
            top_clients: top(&[("10.0.0.2", 20), ("10.0.0.9", 10)]),
            top_domains: top(&[("a.test", 1), ("b.test", 9)]),
            top_upstreams: vec![UpstreamTop {
                name: "1.1.1.1".into(),
                count: 4,
                average_ms: 20.0,
            }],
            ..Summary::default()
        };
        let m = summaries(&[a, b], 2);
        assert_eq!((m.totals.total, m.totals.blocked), (40, 3));
        assert_eq!(m.average_ms, 5.0);
        assert_eq!(
            m.series
                .iter()
                .map(|p| (p.time_ms, p.total))
                .collect::<Vec<_>>(),
            [(0, 4), (60, 16), (120, 20)]
        );
        assert_eq!(m.top_clients, top(&[("10.0.0.2", 23), ("10.0.0.9", 10)]));
        assert_eq!(m.top_domains, top(&[("b.test", 9), ("a.test", 6)]));
        assert_eq!(m.clients, 3, "the distinct addresses the top lists show");
        assert_eq!(
            (m.top_upstreams[0].count, m.top_upstreams[0].average_ms),
            (8, 15.0)
        );
    }

    fn row(id: i64, time_ms: i64) -> LogRow {
        LogRow {
            id,
            time_ms,
            client: "c".into(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: None,
            protocol: "udp".into(),
            qname: format!("q{id}.test"),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Recursive,
            reason: None,
            rule: None,
            list: None,
            service: None,
            answer: None,
            elapsed_us: 0,
            upstream: None,
            dnssec: None,
            node: None,
        }
    }

    /// A node's log: ids 1..=n at times `times`, newest first, paged as the store does.
    fn page(times: &[i64], before: Option<i64>, limit: usize) -> Page {
        let mut rows: Vec<LogRow> = times
            .iter()
            .enumerate()
            .map(|(i, t)| row(i as i64 + 1, *t))
            .filter(|r| before.is_none_or(|b| r.id < b))
            .collect();
        rows.reverse();
        let more = rows.len() > limit;
        rows.truncate(limit);
        Page {
            next: more.then(|| rows.last().unwrap().id),
            entries: rows,
            ..Page::default()
        }
    }

    #[test]
    fn pages_continue_exactly() {
        let a = [10, 20, 30, 40, 50];
        let b = [15, 25, 35];
        let mut cursor = Cursor::new();
        let mut seen = Vec::new();
        for _ in 0..10 {
            let parts: Vec<NodePage> = [(1u32, "a", &a[..]), (2, "b", &b[..])]
                .into_iter()
                .filter_map(|(id, name, times)| {
                    let before = match cursor.get(&id) {
                        Some(None) => return None,
                        Some(Some(b)) => Some(*b),
                        None => None,
                    };
                    Some(NodePage {
                        id,
                        name: name.into(),
                        before,
                        page: page(times, before, 3),
                    })
                })
                .collect();
            let (rows, next) = pages(cursor.clone(), parts, 3);
            seen.extend(rows.iter().map(|r| (r.node.clone().unwrap(), r.time_ms)));
            match next {
                Some(c) => cursor = parse_cursor(&c).unwrap(),
                None => break,
            }
        }
        let times: Vec<i64> = seen.iter().map(|s| s.1).collect();
        assert_eq!(times, [50, 40, 35, 30, 25, 20, 15, 10], "{seen:?}");
        assert_eq!(seen[2].0, "b");
        assert!(parse_cursor("x").is_err());
        assert_eq!(
            format_cursor(&parse_cursor("1:5,2:end").unwrap()),
            "1:5,2:end"
        );
    }
}
