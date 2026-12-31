//! The change history: who changed what and when, with the difference.

use std::sync::Arc;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::{Query, RawQuery, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use netronym_server::audit::{self, AuditLog, Entry, Query as Search, Via};
use netronym_stats::merge::{Cursor, format_cursor, parse_cursor};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use super::stats::{csv_field, parse_time};
use crate::ApiState;
use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list_changes))
        .routes(routes!(export_changes))
}

/// The most entries one export returns.
const EXPORT_MAX: usize = 100_000;
const EXPORT_PAGE: u32 = 1000;

#[derive(Deserialize, IntoParams, Clone, Default)]
#[into_params(parameter_in = Query)]
pub struct AuditQuery {
    /// A pattern on the actor's name or the API token's name (`*` and `?`; without them, a
    /// part of the name).
    #[serde(default)]
    actor: Option<String>,
    /// Comma-separated actions: an item ending in `.` is a prefix (`zones.`), else an exact
    /// action or a pattern (`zones.records.*`).
    #[serde(default)]
    action: Option<String>,
    /// A pattern on what was changed (a zone, a user, a client).
    #[serde(default)]
    target: Option<String>,
    /// How it was changed: `web`, `api`, `mcp`, `cli`, `cluster`, `dns`, `file` or `startup`.
    #[serde(default)]
    via: Option<String>,
    /// Only changes since this time (RFC 3339 or Unix milliseconds).
    #[serde(default)]
    since: Option<String>,
    /// Only changes before this time.
    #[serde(default)]
    until: Option<String>,
    /// At most this many (default 100, at most 1000).
    #[serde(default)]
    limit: Option<u32>,
    /// Entries older than the one with this id (the previous page's `next`).
    #[serde(default)]
    before: Option<i64>,
    /// Entries a secondary writes when it applies the primary's changes (`cluster.sync`):
    /// default true, but false with `node=cluster`, where the primary's entry says it.
    #[serde(default)]
    include_sync: Option<bool>,
    /// In a cluster: another node's name, or `cluster` for every node's entries merged (newest
    /// first, each naming its node; page with `cursor`).
    #[serde(default)]
    node: Option<String>,
    /// With `node=cluster`: the previous page's `cursor`.
    #[serde(default)]
    cursor: Option<String>,
}

/// A page of the change history, newest first.
#[derive(Serialize, Deserialize, ToSchema, Default)]
pub struct AuditPage {
    pub entries: Vec<Entry>,
    /// Continue with `before=<next>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<i64>,
    /// With `node=cluster`: continue with `cursor=<cursor>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cursor: Option<String>,
    /// Nodes that did not answer.
    #[serde(default)]
    pub unreachable_nodes: Vec<String>,
}

fn history(s: &ApiState) -> ApiResult<&Arc<AuditLog>> {
    s.audit().ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "the change history is not running",
        )
    })
}

impl AuditQuery {
    fn search(&self, include_sync: bool) -> ApiResult<Search> {
        let time = |t: &Option<String>| -> ApiResult<Option<i64>> {
            t.as_deref()
                .filter(|s| !s.is_empty())
                .map(parse_time)
                .transpose()
        };
        let via = match self.via.as_deref().filter(|v| !v.is_empty()) {
            Some(v) => Some(
                serde_json::from_value::<Via>(serde_json::Value::String(v.to_string()))
                    .map_err(|_| ApiError::bad_request(format!("via {v:?} is not a way")))?,
            ),
            None => None,
        };
        Ok(Search {
            actor: self.actor.clone(),
            action: self.action.clone(),
            target: self.target.clone(),
            via,
            since_ms: time(&self.since)?,
            until_ms: time(&self.until)?,
            limit: self.limit.unwrap_or(100).clamp(1, 1000) as usize,
            before: self.before,
            include_sync,
        })
    }
}

/// This node's name in the cluster, or the server's name.
fn local_name(s: &ApiState) -> String {
    if let Some(n) = s
        .cluster
        .state()
        .and_then(|c| c.self_node().map(|n| n.name.clone()))
    {
        return n;
    }
    s.server()
        .map(|sv| {
            let name = sv.reloader.config().server_domain().to_string();
            name.trim_end_matches('.').to_string()
        })
        .unwrap_or_default()
}

async fn local_page(s: &ApiState, q: &AuditQuery, include_sync: bool) -> ApiResult<AuditPage> {
    let log = history(s)?.clone();
    let search = q.search(include_sync)?;
    let name = local_name(s);
    let page = audit::spawn_blocking(move || log.query(&search))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?;
    let mut entries = page.entries;
    entries.iter_mut().for_each(|e| e.node = Some(name.clone()));
    Ok(AuditPage {
        entries,
        next: page.next,
        ..AuditPage::default()
    })
}

/// Output order of merged entries: newest first, then by node, then newest id.
type SortKey = (std::cmp::Reverse<i64>, u32, std::cmp::Reverse<i64>);

fn sort_key(node: u32, e: &Entry) -> SortKey {
    (std::cmp::Reverse(e.time_ms), node, std::cmp::Reverse(e.id))
}

/// One node's answer to a merged search, asked for with `before`.
pub(crate) struct NodeEntries {
    pub id: u32,
    pub name: String,
    pub before: Option<i64>,
    pub page: AuditPage,
}

/// The newest `limit` entries of the nodes' pages, and the cursor that continues exactly after
/// them (`None` when every node is exhausted). Nodes in `cursor` but not in `parts`
/// (unreachable) keep their place. A node that has more beyond its page (`next`) may hold
/// matches older than its last entry, so nothing older than that entry is taken from the other
/// nodes (and, when its page is empty, nothing at all): the next page asks it again.
pub(crate) fn merge_pages(
    mut cursor: Cursor,
    parts: Vec<NodeEntries>,
    limit: usize,
) -> (Vec<Entry>, Option<String>) {
    use std::collections::{HashMap, VecDeque};
    let mut queues: Vec<(u32, VecDeque<Entry>)> = Vec::new();
    let (mut lens, mut nexts) = (HashMap::new(), HashMap::new());
    // The earliest place (in output order) where a node with more to give stopped, and whether
    // one of them gave nothing (then nothing is safe to take).
    let (mut barrier, mut blocked) = (None::<SortKey>, false);
    for p in parts {
        lens.insert(p.id, p.page.entries.len());
        nexts.insert(p.id, p.page.next);
        if p.page.next.is_some() {
            match p.page.entries.last().map(|e| sort_key(p.id, e)) {
                Some(k) => barrier = Some(barrier.map_or(k, |b| b.min(k))),
                None => blocked = true,
            }
        }
        cursor.insert(p.id, p.before.or(Some(i64::MAX)));
        let name = p.name;
        let entries = p.page.entries.into_iter().map(|mut e| {
            e.node = Some(name.clone());
            e
        });
        queues.push((p.id, entries.collect()));
    }
    // Each node gives its entries from its newest on, so what it still has is what comes after
    // the last one taken.
    let mut taken: HashMap<u32, (usize, i64)> = HashMap::new();
    let mut out = Vec::new();
    while out.len() < limit {
        let next = queues
            .iter()
            .enumerate()
            .filter_map(|(k, (n, q))| q.front().map(|e| (k, *n, sort_key(*n, e))))
            .min_by_key(|(_, _, key)| *key)
            .filter(|(_, _, key)| !blocked && barrier.is_none_or(|b| *key <= b))
            .map(|(k, n, _)| (k, n));
        let Some((k, node)) = next else { break };
        let Some(e) = queues[k].1.pop_front() else {
            break;
        };
        let t = taken.entry(node).or_insert((0, e.id));
        t.0 += 1;
        t.1 = e.id;
        out.push(e);
    }
    for (node, len) in &lens {
        match taken.get(node) {
            // Everything it gave was shown: continue where its own page said.
            Some((n, _)) if n == len => {
                cursor.insert(*node, nexts.get(node).copied().flatten());
            }
            Some((_, last_id)) => {
                cursor.insert(*node, Some(*last_id));
            }
            // None shown and none given: it goes on where its own page said (`None` when it has
            // nothing left; otherwise a sparse search that ran out of scan budget).
            None if *len == 0 => {
                cursor.insert(*node, nexts.get(node).copied().flatten());
            }
            None => {}
        }
    }
    let done = cursor.values().all(Option::is_none);
    (out, (!done).then(|| format_cursor(&cursor)))
}

async fn search(
    s: &Arc<ApiState>,
    user: &str,
    q: &AuditQuery,
    raw: Option<&str>,
) -> ApiResult<AuditPage> {
    use crate::clusterview::{self, Target};
    let base = clusterview::local_query(raw);
    match clusterview::target(s, q.node.as_deref())? {
        Target::Local => local_page(s, q, q.include_sync.unwrap_or(true)).await,
        Target::Node(cs, node) => {
            let before = q.before.map(|b| format!("&before={b}")).unwrap_or_default();
            let path = format!("audit?{base}{before}");
            clusterview::get_one(&cs, &node, &path, user).await
        }
        Target::Cluster(cs) => {
            // The primary's entry says it; the secondaries' `cluster.sync` repeat it.
            let include_sync = q.include_sync.unwrap_or(false);
            let cursor = match q.cursor.as_deref().filter(|c| !c.is_empty()) {
                Some(c) => parse_cursor(c).map_err(ApiError::bad_request)?,
                None => Cursor::new(),
            };
            let limit = q.limit.unwrap_or(100).clamp(1, 1000) as usize;
            let remote_base = base
                .split('&')
                .filter(|p| !p.starts_with("include_sync="))
                .collect::<Vec<_>>()
                .join("&");
            let mut asks = Vec::new();
            let mut befores = std::collections::HashMap::new();
            let mut answers: Vec<(netronym_cluster::Node, Result<AuditPage, String>)> = Vec::new();
            for n in &cs.nodes {
                let before = match cursor.get(&n.id) {
                    Some(None) => continue,
                    Some(Some(b)) => Some(*b),
                    None => None,
                };
                befores.insert(n.id, before);
                if n.id == cs.self_id {
                    let mut local = q.clone();
                    local.before = before;
                    local.limit = Some(limit as u32);
                    answers.push((
                        n.clone(),
                        local_page(s, &local, include_sync)
                            .await
                            .map_err(|e| e.message),
                    ));
                } else {
                    let b = before.map(|b| format!("&before={b}")).unwrap_or_default();
                    asks.push((
                        n.clone(),
                        format!("audit?{remote_base}{b}&include_sync={include_sync}"),
                    ));
                }
            }
            answers.extend(clusterview::get_all::<AuditPage>(&cs, asks, user).await);
            let mut parts = Vec::new();
            let mut unreachable = Vec::new();
            for (n, page) in answers {
                match page {
                    Ok(page) => parts.push(NodeEntries {
                        id: n.id,
                        name: n.name.clone(),
                        before: befores.get(&n.id).copied().flatten(),
                        page,
                    }),
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster change history");
                        unreachable.push(n.name.clone());
                    }
                }
            }
            let (entries, cursor) = merge_pages(cursor, parts, limit);
            Ok(AuditPage {
                entries,
                next: None,
                cursor,
                unreachable_nodes: unreachable,
            })
        }
    }
}

/// Searches the change history, newest first.
#[utoipa::path(get, path = "/audit", tag = "audit", params(AuditQuery),
    responses((status = 200, body = AuditPage), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_changes(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<AuditQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<AuditPage>> {
    auth.require(Section::Administration, Access::View)?;
    Ok(Json(
        search(&s, &auth.0.username, &q, raw.as_deref()).await?,
    ))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ExportQuery {
    /// `csv` (default) or `jsonl` (one JSON object per line).
    #[serde(default)]
    format: Option<String>,
}

const CSV_HEADER: &str =
    "time,node,actor_kind,actor,token,via,address,origin_node,action,target,changes,details\n";

fn csv_rows(entries: &[Entry]) -> String {
    let mut out = String::new();
    fn text<T: Serialize>(v: &T) -> String {
        match serde_json::to_value(v) {
            Ok(serde_json::Value::String(s)) => s,
            _ => String::new(),
        }
    }
    for e in entries {
        let time = jiff::Timestamp::from_millisecond(e.time_ms)
            .map(|t| t.to_string())
            .unwrap_or_default();
        let fields = [
            time,
            csv_field(e.node.as_deref().unwrap_or_default()),
            text(&e.actor.kind),
            csv_field(&e.actor.name),
            csv_field(e.actor.token.as_deref().unwrap_or_default()),
            text(&e.actor.via),
            e.actor.address.map(|a| a.to_string()).unwrap_or_default(),
            csv_field(e.actor.origin_node.as_deref().unwrap_or_default()),
            csv_field(&e.action),
            csv_field(&e.target),
            csv_field(&serde_json::to_string(&e.changes).unwrap_or_default()),
            csv_field(&serde_json::to_string(&e.details).unwrap_or_default()),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

fn jsonl_rows(entries: &[Entry]) -> String {
    let mut out = String::new();
    for e in entries {
        out.push_str(&serde_json::to_string(e).unwrap_or_default());
        out.push('\n');
    }
    out
}

/// A response body fed page by page, so an export is never held in memory whole.
struct Chunks(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);

impl hyper::body::Body for Chunks {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|chunk| chunk.map(|c| c.map(hyper::body::Frame::data)))
    }
}

/// Moves `paging` to the page after the current one; false when there is none, or when asking
/// again would get the same page (a node that stopped answering keeps its place in a cluster
/// cursor, so the cursor stops moving). A page may be empty and still have more after it: a
/// sparse search gives up after scanning a while.
fn advance(paging: &mut AuditQuery, next: Option<i64>, cursor: Option<String>) -> bool {
    match (next, cursor) {
        (_, Some(c)) => {
            if paging.cursor.as_deref() == Some(c.as_str()) {
                return false;
            }
            paging.cursor = Some(c);
            paging.before = None;
            true
        }
        (Some(n), None) => {
            if paging.before == Some(n) {
                return false;
            }
            paging.before = Some(n);
            true
        }
        (None, None) => false,
    }
}

/// Downloads the changes matching the filters (newest first, at most 100,000) as CSV or JSON
/// Lines. `node` is another node or `cluster`.
#[utoipa::path(get, path = "/audit/export", tag = "audit", params(AuditQuery, ExportQuery),
    responses((status = 200, content_type = "text/csv", body = String),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 502, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn export_changes(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<AuditQuery>,
    Query(f): Query<ExportQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Response> {
    auth.require(Section::Administration, Access::View)?;
    let jsonl = match f.format.as_deref() {
        None | Some("") | Some("csv") => false,
        Some("jsonl") => true,
        Some(other) => {
            return Err(ApiError::bad_request(format!(
                "format must be csv or jsonl, not {other:?}"
            )));
        }
    };
    // The same search, a page at a time.
    let base = crate::clusterview::local_query(raw.as_deref())
        .split('&')
        .filter(|p| {
            let k = p.split('=').next().unwrap_or_default();
            k != "format" && k != "limit"
        })
        .collect::<Vec<_>>()
        .join("&");
    let mut paging = q.clone();
    paging.limit = Some(EXPORT_PAGE);
    paging.before = None;
    paging.cursor = None;
    let user = auth.0.username.clone();
    // The first page answers for errors (a bad filter); later ones are streamed.
    let first = search(&s, &user, &paging, Some(&base_with(&base, &paging))).await?;
    // An export missing a node's entries must not pass for a complete one.
    if !first.unreachable_nodes.is_empty() {
        return Err(incomplete_export(&first.unreachable_nodes));
    }
    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let mut page = first;
        let mut sent = 0usize;
        loop {
            let AuditPage {
                mut entries,
                next,
                cursor,
                ..
            } = page;
            entries.truncate(EXPORT_MAX - sent);
            let mut chunk = String::new();
            if sent == 0 && !jsonl {
                chunk.push_str(CSV_HEADER);
            }
            chunk.push_str(&if jsonl {
                jsonl_rows(&entries)
            } else {
                csv_rows(&entries)
            });
            sent += entries.len();
            if !chunk.is_empty() && tx.send(Ok(Bytes::from(chunk))).await.is_err() {
                return;
            }
            if sent >= EXPORT_MAX || !advance(&mut paging, next, cursor) {
                return;
            }
            match search(&s, &user, &paging, Some(&base_with(&base, &paging))).await {
                Ok(p) if p.unreachable_nodes.is_empty() => page = p,
                Ok(p) => {
                    // Ending the body with an error leaves the download visibly incomplete.
                    let e = incomplete_export(&p.unreachable_nodes);
                    let _ = tx.send(Err(std::io::Error::other(e.message))).await;
                    return;
                }
                Err(e) => {
                    let _ = tx.send(Err(std::io::Error::other(e.message))).await;
                    return;
                }
            }
        }
    });
    let (kind, ext) = if jsonl {
        ("application/jsonl; charset=utf-8", "jsonl")
    } else {
        ("text/csv; charset=utf-8", "csv")
    };
    Ok((
        [
            (header::CONTENT_TYPE, kind.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"netronym-changes.{ext}\""),
            ),
        ],
        Body::new(Chunks(rx)),
    )
        .into_response())
}

fn incomplete_export(nodes: &[String]) -> ApiError {
    ApiError::new(
        StatusCode::BAD_GATEWAY,
        "bad_gateway",
        format!(
            "the export would be missing the changes of nodes that did not answer: {}",
            nodes.join(", ")
        ),
    )
}

/// `base` (the filters) with the paging of `q` and a page's size.
fn base_with(base: &str, q: &AuditQuery) -> String {
    let mut s = base.to_string();
    let mut add = |k: &str, v: String| {
        if !s.is_empty() {
            s.push('&');
        }
        s.push_str(&format!("{k}={v}"));
    };
    add("limit", EXPORT_PAGE.to_string());
    if let Some(b) = q.before {
        add("before", b.to_string());
    }
    if let Some(c) = &q.cursor {
        add("cursor", c.clone());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_server::audit::{Actor, ActorKind, Change};

    fn entry(id: i64, time_ms: i64) -> Entry {
        Entry {
            id,
            uid: format!("u{id}-{time_ms}"),
            time_ms,
            actor: Actor::new(ActorKind::User, "a", Via::Api),
            action: "x".into(),
            target: String::new(),
            changes: vec![Change::Note {
                text: String::new(),
            }],
            details: Default::default(),
            node: None,
        }
    }

    fn part(
        id: u32,
        name: &str,
        before: Option<i64>,
        entries: Vec<Entry>,
        next: Option<i64>,
    ) -> NodeEntries {
        NodeEntries {
            id,
            name: name.into(),
            before,
            page: AuditPage {
                entries,
                next,
                ..AuditPage::default()
            },
        }
    }

    #[test]
    fn nodes_are_merged_newest_first_and_continue_where_each_stopped() {
        // Node 1 has entries 5..=1 at times 50..=10, node 2 has 9..=7 at times 45, 35, 5.
        let one = |ids: &[i64]| ids.iter().map(|i| entry(*i, i * 10)).collect::<Vec<_>>();
        let a = one(&[5, 4, 3]);
        let b = vec![entry(9, 45), entry(8, 35), entry(7, 5)];
        let (rows, cursor) = merge_pages(
            Cursor::new(),
            vec![
                part(1, "ns1", None, a, Some(3)),
                part(2, "ns2", None, b, None),
            ],
            4,
        );
        let got: Vec<(String, i64)> = rows
            .iter()
            .map(|e| (e.node.clone().unwrap(), e.id))
            .collect();
        assert_eq!(
            got,
            [
                ("ns1".into(), 5),
                ("ns2".into(), 9),
                ("ns1".into(), 4),
                ("ns2".into(), 8)
            ]
        );
        let cursor = parse_cursor(&cursor.unwrap()).unwrap();
        // ns1 stopped after id 4 of its three, ns2 after id 8 of its three.
        assert_eq!(cursor[&1], Some(4));
        assert_eq!(cursor[&2], Some(8));

        // The next page asks each node `before` its cursor: node 1 answers 3, 2, 1; node 2 answers 7.
        let (rows, cursor) = merge_pages(
            cursor.clone(),
            vec![
                part(1, "ns1", cursor[&1], one(&[3, 2, 1]), None),
                part(2, "ns2", cursor[&2], vec![entry(7, 5)], None),
            ],
            10,
        );
        let ids: Vec<i64> = rows.iter().map(|e| e.id).collect();
        assert_eq!(ids, [3, 2, 1, 7]);
        assert_eq!(cursor, None, "every node is done");
    }

    #[test]
    fn an_unreachable_node_keeps_its_place() {
        let mut cursor = Cursor::new();
        cursor.insert(2, Some(40));
        let (rows, next) = merge_pages(
            cursor,
            vec![part(1, "ns1", None, vec![entry(2, 20), entry(1, 10)], None)],
            10,
        );
        assert_eq!(rows.len(), 2);
        assert_eq!(parse_cursor(&next.unwrap()).unwrap()[&2], Some(40));
    }

    #[test]
    fn nodes_whose_ids_do_not_follow_time_merge_by_time() {
        // Restored entries have the newest ids but the oldest times.
        let a = vec![entry(7, 100), entry(8, 90), entry(2, 50), entry(1, 40)];
        let b = vec![entry(5, 95), entry(6, 60), entry(4, 30)];
        let (rows, cursor) = merge_pages(
            Cursor::new(),
            vec![part(1, "ns1", None, a, None), part(2, "ns2", None, b, None)],
            4,
        );
        let got: Vec<(String, i64)> = rows
            .iter()
            .map(|e| (e.node.clone().unwrap(), e.id))
            .collect();
        assert_eq!(
            got,
            [
                ("ns1".into(), 7),
                ("ns2".into(), 5),
                ("ns1".into(), 8),
                ("ns2".into(), 6)
            ]
        );
        let cursor = parse_cursor(&cursor.unwrap()).unwrap();
        assert_eq!((cursor[&1], cursor[&2]), (Some(8), Some(6)));
    }

    #[test]
    fn an_export_stops_when_paging_cannot_advance() {
        let at = |before: Option<i64>, cursor: Option<&str>| AuditQuery {
            before,
            cursor: cursor.map(str::to_string),
            ..AuditQuery::default()
        };
        // A node that stopped answering: the cursor comes back unchanged.
        let mut p = at(None, Some("1:5"));
        assert!(!advance(&mut p, None, Some("1:5".into())));
        // A merged page without entries may still have more after it (sparse searches).
        assert!(advance(&mut p, None, Some("1:4".into())));
        // Progress continues, and clears `before`.
        let mut p = at(Some(9), None);
        assert!(advance(&mut p, None, Some("1:3".into())));
        assert_eq!((p.before, p.cursor.as_deref()), (None, Some("1:3")));
        assert!(advance(&mut p, None, Some("1:2".into())));
        // Local paging: the same `next` twice is a stop; no `next` is the end.
        let mut p = at(None, None);
        assert!(advance(&mut p, Some(7), None));
        assert!(!advance(&mut p, Some(7), None));
        assert!(advance(&mut p, Some(3), None));
        assert!(!advance(&mut p, None, None));
    }

    #[test]
    fn a_node_with_an_empty_sparse_page_keeps_being_paged() {
        // Node 1's search ran out of scan budget before a match; node 2 has entries.
        let (rows, cursor) = merge_pages(
            Cursor::new(),
            vec![
                part(1, "ns1", None, vec![], Some(77)),
                part(2, "ns2", None, vec![entry(9, 90)], None),
            ],
            10,
        );
        assert!(rows.is_empty(), "node 2's entries wait for node 1's scan");
        let cursor = parse_cursor(&cursor.unwrap()).unwrap();
        assert_eq!(cursor[&1], Some(77), "node 1 is not done");
        assert_eq!(cursor[&2], Some(i64::MAX), "node 2 has not been taken from");
        // Only when node 1 truly has nothing left is it done.
        let (rows, cursor) = merge_pages(
            cursor.clone(),
            vec![
                part(1, "ns1", cursor[&1], vec![], None),
                part(2, "ns2", cursor[&2], vec![entry(9, 90)], None),
            ],
            10,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(cursor, None);
    }

    /// Pages through `nodes` (id, time-ordered entries) the way an export does, each node
    /// scanning at most `scan` entries per page.
    fn export_all(
        nodes: &[(u32, Vec<Entry>)],
        matching: fn(&Entry) -> bool,
        scan: usize,
        limit: usize,
    ) -> Vec<i64> {
        let mut paging = AuditQuery::default();
        let mut cursor = Cursor::new();
        let mut all = Vec::new();
        for _ in 0..1000 {
            let parts = nodes
                .iter()
                .filter(|(n, _)| cursor.get(n) != Some(&None))
                .map(|(n, entries)| {
                    let before = cursor.get(n).copied().flatten().filter(|b| *b != i64::MAX);
                    // The node's rows older than `before`, scanned `scan` at a time.
                    let start = before
                        .and_then(|b| entries.iter().position(|e| e.id == b))
                        .map_or(0, |i| i + 1);
                    let (mut got, mut next) = (Vec::new(), None);
                    for (i, e) in entries.iter().enumerate().skip(start) {
                        if i - start == scan {
                            next = Some(entries[i - 1].id);
                            break;
                        }
                        if matching(e) {
                            if got.len() == limit {
                                next = got.last().map(|l: &Entry| l.id);
                                break;
                            }
                            got.push(e.clone());
                        }
                    }
                    part(*n, &format!("ns{n}"), before, got, next)
                })
                .collect();
            let (rows, next) = merge_pages(cursor.clone(), parts, limit);
            all.extend(rows.iter().map(|e| e.id));
            if !advance(&mut paging, None, next.clone()) {
                break;
            }
            cursor = parse_cursor(&next.unwrap()).unwrap();
        }
        all
    }

    #[test]
    fn an_export_across_sparse_rounds_returns_every_match_in_order() {
        // Node 1 matches only deep down; node 2 has matches throughout.
        let n1: Vec<Entry> = (1..=60).rev().map(|i| entry(i, i * 10)).collect();
        let n2: Vec<Entry> = (1..=60).rev().map(|i| entry(100 + i, i * 10 + 5)).collect();
        let only_old = |e: &Entry| e.time_ms < 150 || e.id > 100 && e.time_ms % 20 == 5;
        let nodes = [(1, n1.clone()), (2, n2.clone())];
        let mut want: Vec<&Entry> = n1.iter().chain(&n2).filter(|e| only_old(e)).collect();
        want.sort_by_key(|e| std::cmp::Reverse(e.time_ms));
        let got = export_all(&nodes, only_old, 7, 5);
        assert_eq!(got, want.iter().map(|e| e.id).collect::<Vec<_>>());
    }

    #[test]
    fn ordering_holds_across_a_sparse_partial_page() {
        // Node 1 found one match (time 50) and then ran out of scan budget; node 2 has entries
        // at times 90 and 20. Node 1 may still hold a match between 50 and 20.
        let (rows, cursor) = merge_pages(
            Cursor::new(),
            vec![
                part(1, "ns1", None, vec![entry(5, 50)], Some(3)),
                part(2, "ns2", None, vec![entry(9, 90), entry(8, 20)], None),
            ],
            10,
        );
        assert_eq!(rows.iter().map(|e| e.id).collect::<Vec<_>>(), [9, 5]);
        let cursor = parse_cursor(&cursor.unwrap()).unwrap();
        assert_eq!(cursor[&1], Some(3));
        assert_eq!(cursor[&2], Some(9), "node 2's entry at time 20 waits");
    }
}
