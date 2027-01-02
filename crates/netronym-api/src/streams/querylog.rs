//! `GET /querylog/stream`: the rows the stats writer stores, as they are stored.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::response::sse::Event;
use netronym_server::events::QueryLogMsg;
use netronym_stats::{LogMatcher, LogRow, Search, Stats};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;
use utoipa::{IntoParams, ToSchema};

use super::{
    Check, RECHECK, RETRY, StreamGuard, end_frame, frame, last_event_id, recheck, sse_response,
};
use crate::ApiState;
use crate::auth::{Access, Auth, Principal, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};

/// Rows sent at once when resuming or catching up.
const BACKFILL: u32 = 1000;
/// How long a count of skipped rows waits for a frame to ride on.
const REPORT_AFTER: Duration = Duration::from_secs(1);

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct StreamQuery {
    /// Rows per second at most (1-1000, default 100), for live rows (not for the rows sent when
    /// resuming); the oldest of a frame that goes over it are counted in `skipped`.
    #[serde(default)]
    rate: Option<u32>,
    /// Only this node's name: the stream is per node.
    #[serde(default)]
    node: Option<String>,
}

/// The first frame of `GET /querylog/stream`.
#[derive(Serialize, ToSchema)]
pub struct QueryStreamReady {
    /// `ready`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
    /// `[query_log] enabled`: nothing is stored, so nothing is sent, when it is off.
    pub enabled: bool,
    /// The id the stream resumes after.
    pub after: Option<i64>,
    /// Rows per second at most.
    pub rate: u32,
}

/// A `queries` frame: stored rows that match the filters, oldest first.
#[derive(Serialize, ToSchema)]
pub struct QueryStreamBatch {
    /// `queries`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
    pub entries: Vec<LogRow>,
    /// Rows the rate cap dropped since the last frame (the older ones of a live batch).
    pub skipped: u64,
    /// Older matching rows were not sent: the rate cap dropped some, or a resume or catch-up is
    /// cut at 1000. Browse `GET /querylog` for them.
    pub gap: bool,
}

/// The `cleared` frame: the query log was cleared, so rows shown so far are gone; ids continue
/// above the old ones.
#[derive(Serialize, ToSchema)]
pub struct QueryStreamCleared {
    /// `cleared`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
}

/// The last frame: the server closes the stream.
#[derive(Serialize, ToSchema)]
pub struct StreamEnd {
    /// `end`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
    /// `unauthorized`, `forbidden` or `shutdown`.
    pub reason: String,
}

/// A rows-per-second limit with a one second burst.
struct Bucket {
    rate: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u32, now: Instant) -> Bucket {
        Bucket {
            rate: f64::from(rate),
            tokens: f64::from(rate),
            last: now,
        }
    }

    /// How many of `n` rows pass at `now`.
    fn take(&mut self, n: usize, now: Instant) -> usize {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.rate);
        let ok = (self.tokens.floor() as usize).min(n);
        self.tokens -= ok as f64;
        ok
    }
}

/// The rows of `rows` (oldest first) past `last_id` that match. With a `limit` (live rows only)
/// as many as its rate allows, the newest; the older ones that match are added to `skipped`.
/// `last_id` moves to the newest row seen.
fn admit(
    rows: &[LogRow],
    matcher: &LogMatcher,
    limit: Option<(&mut Bucket, Instant)>,
    last_id: &mut i64,
    skipped: &mut u64,
) -> Vec<LogRow> {
    let fresh: Vec<&LogRow> = rows
        .iter()
        .filter(|r| r.id > *last_id && matcher.matches(r))
        .collect();
    if let Some(newest) = rows.iter().map(|r| r.id).max() {
        *last_id = (*last_id).max(newest);
    }
    let pass = match limit {
        Some((bucket, now)) => bucket.take(fresh.len(), now),
        None => fresh.len(),
    };
    let dropped = fresh.len() - pass;
    *skipped += dropped as u64;
    fresh.into_iter().skip(dropped).cloned().collect()
}

/// Stored rows that match, oldest first, after `after` (at most [`BACKFILL`], the newest), and
/// whether older ones were left out.
async fn stored_after(
    stats: &Arc<Stats>,
    q: &Search,
    after: i64,
) -> ApiResult<(Vec<LogRow>, bool)> {
    let st = stats.clone();
    let q = Search {
        after: Some(after),
        before: None,
        limit: Some(BACKFILL),
        ..q.clone()
    };
    let page = netronym_server::audit::spawn_blocking(move || st.search(&q))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?;
    let mut rows = page.entries;
    rows.reverse();
    Ok((rows, page.next.is_some()))
}

struct Live {
    app: Arc<ApiState>,
    stats: Arc<Stats>,
    filters: Search,
    matcher: LogMatcher,
    rx: broadcast::Receiver<QueryLogMsg>,
    bucket: Bucket,
    last_id: i64,
    skipped: u64,
    gap: bool,
    /// When a pending `skipped` or `gap` is reported on its own.
    report_at: Option<Instant>,
    pending: VecDeque<Event>,
    closing: watch::Receiver<bool>,
    recheck: tokio::time::Interval,
    principal: Principal,
    done: bool,
    _guard: StreamGuard,
}

impl Live {
    fn batch_frame(&mut self, entries: Vec<LogRow>) -> Event {
        let batch = QueryStreamBatch {
            r#type: "queries",
            time: netronym_server::events::rfc3339(netronym_stats::now_ms()),
            entries,
            skipped: std::mem::take(&mut self.skipped),
            gap: std::mem::take(&mut self.gap),
        };
        self.report_at = None;
        frame(
            "queries",
            u64::try_from(self.last_id).ok(),
            serde_json::to_string(&batch).unwrap_or_default(),
        )
    }

    /// Queues a frame for `entries`, or arranges for the pending counts to be reported.
    fn offer(&mut self, entries: Vec<LogRow>) {
        if entries.is_empty() {
            if (self.skipped > 0 || self.gap) && self.report_at.is_none() {
                self.report_at = Some(Instant::now() + REPORT_AFTER);
            }
            return;
        }
        let ev = self.batch_frame(entries);
        self.pending.push_back(ev);
    }

    fn finish(&mut self, reason: &str) {
        self.pending.push_back(end_frame(reason));
        self.done = true;
    }

    /// Live rows, as far as the rate allows; what is dropped leaves a gap before the newest.
    fn on_batch(&mut self, rows: &[LogRow]) {
        let before = self.skipped;
        let entries = admit(
            rows,
            &self.matcher,
            Some((&mut self.bucket, Instant::now())),
            &mut self.last_id,
            &mut self.skipped,
        );
        self.gap |= self.skipped > before;
        self.offer(entries);
    }

    /// The log was cleared: nothing sent before is in it any more, and new rows start over the
    /// old ids.
    fn on_cleared(&mut self) {
        self.last_id = 0;
        self.skipped = 0;
        self.gap = false;
        self.report_at = None;
        let body = QueryStreamCleared {
            r#type: "cleared",
            time: netronym_server::events::rfc3339(netronym_stats::now_ms()),
        };
        self.pending.push_back(frame(
            "cleared",
            Some(0),
            serde_json::to_string(&body).unwrap_or_default(),
        ));
    }

    /// After a lag: what was missed is in the database.
    async fn catch_up(&mut self) {
        match stored_after(&self.stats, &self.filters, self.last_id).await {
            Ok((rows, more)) => {
                self.gap |= more;
                let entries = admit(
                    &rows,
                    &self.matcher,
                    None,
                    &mut self.last_id,
                    &mut self.skipped,
                );
                self.offer(entries);
            }
            Err(e) => {
                tracing::warn!(error = %e.message, "live query log could not catch up");
                self.gap = true;
                self.offer(Vec::new());
            }
        }
    }
}

async fn step(mut st: Live) -> Option<(Result<Event, Infallible>, Live)> {
    loop {
        if let Some(ev) = st.pending.pop_front() {
            return Some((Ok(ev), st));
        }
        if st.done {
            return None;
        }
        if *st.closing.borrow() {
            st.finish("shutdown");
            continue;
        }
        let report = st.report_at;
        tokio::select! {
            r = st.rx.recv() => match r {
                Ok(QueryLogMsg::Rows(batch)) => st.on_batch(&batch),
                Ok(QueryLogMsg::Cleared) => st.on_cleared(),
                Err(broadcast::error::RecvError::Lagged(_)) => st.catch_up().await,
                Err(broadcast::error::RecvError::Closed) => st.finish("shutdown"),
            },
            _ = st.closing.changed() => st.finish("shutdown"),
            _ = st.recheck.tick() => match recheck(&st.app, &st.principal) {
                Check::End(reason) => st.finish(reason),
                Check::Keep(perms) => {
                    if !crate::auth::permissions::allows(&perms, Section::Logs, Access::View) {
                        st.finish("forbidden");
                    }
                }
            },
            () = async {
                match report {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => {
                let ev = st.batch_frame(Vec::new());
                st.pending.push_back(ev);
            }
        }
    }
}

/// The query log as it is written: the rows the stats writer stores (every `/querylog`
/// filter applies), this node only. `after` or `Last-Event-ID` resumes from the stored log.
#[utoipa::path(get, path = "/querylog/stream", tag = "stats", operation_id = "stream_query_log", params(Search, StreamQuery),
    responses((status = 200, content_type = "text/event-stream", body = String,
        description = "Server-sent events: `ready` (QueryStreamReady), `queries` (QueryStreamBatch), `cleared` (QueryStreamCleared) and `end` (StreamEnd); see CONFIGURATION.md"),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 429, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn stream(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    headers: HeaderMap,
    Query(q): Query<Search>,
    Query(sq): Query<StreamQuery>,
) -> ApiResult<Response> {
    use crate::clusterview::{self, Target};
    auth.require(Section::Logs, Access::View)?;
    let only_here = || {
        ApiError::bad_request(
            "the live stream shows this node only; poll GET /querylog?node=... instead",
        )
    };
    if sq
        .node
        .as_deref()
        .is_some_and(|n| n.trim().eq_ignore_ascii_case("cluster"))
    {
        return Err(only_here());
    }
    if !matches!(clusterview::target(&s, sq.node.as_deref())?, Target::Local) {
        return Err(only_here());
    }
    let matcher = q.matcher().map_err(ApiError::bad_request)?;
    let rate = sq.rate.unwrap_or(100).clamp(1, 1000);
    let after = match last_event_id(&headers) {
        Some(Some(id)) => Some(i64::try_from(id).unwrap_or(i64::MAX)),
        Some(None) => return Err(ApiError::bad_request("Last-Event-ID is not a row id")),
        None => q.after,
    };
    let server = s.server()?;
    let stats = server.pipeline.stats().cloned().ok_or_else(|| {
        ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "unavailable",
            "statistics are not running",
        )
    })?;
    let guard = s.streams.acquire(&auth.0.username)?;
    // Subscribed before the stored rows are read, so none falls in between.
    let rx = server.pipeline.events().subscribe_querylog();
    let enabled = stats.settings().query_log.enabled;

    let bucket = Bucket::new(rate, Instant::now());
    let mut skipped = 0;
    let mut gap = false;
    let (last_id, backfill) = match after {
        Some(a) => {
            let (rows, more) = stored_after(&stats, &q, a).await?;
            gap = more;
            let mut last_id = a;
            let shown = admit(&rows, &matcher, None, &mut last_id, &mut skipped);
            (last_id, shown)
        }
        None => {
            // From now on: the newest stored row is where "now" is.
            let st = stats.clone();
            let newest = netronym_server::audit::spawn_blocking(move || {
                st.search(&Search {
                    limit: Some(1),
                    ..Search::default()
                })
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(ApiError::internal)?;
            (newest.entries.first().map_or(0, |r| r.id), Vec::new())
        }
    };

    let ready = QueryStreamReady {
        r#type: "ready",
        time: netronym_server::events::rfc3339(netronym_stats::now_ms()),
        enabled,
        after,
        rate,
    };
    let mut pending = VecDeque::new();
    pending.push_back(
        frame(
            "ready",
            None,
            serde_json::to_string(&ready).unwrap_or_default(),
        )
        .retry(RETRY),
    );
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK, RECHECK);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut st = Live {
        app: s.clone(),
        stats,
        filters: q,
        matcher,
        rx,
        bucket,
        last_id,
        skipped,
        gap,
        report_at: None,
        pending,
        closing: s.streams.closing(),
        recheck,
        principal: auth.0,
        done: false,
        _guard: guard,
    };
    st.offer(backfill);
    Ok(sse_response(futures_util::stream::unfold(st, step)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_stats::Kind;

    fn row(id: i64, qname: &str) -> LogRow {
        LogRow {
            id,
            time_ms: 0,
            client: "192.0.2.1".into(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: None,
            protocol: "udp".into(),
            qname: qname.into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Recursive,
            reason: None,
            rule: None,
            list: None,
            service: None,
            answer: None,
            elapsed_us: 1,
            upstream: None,
            dnssec: None,
            node: None,
        }
    }

    fn matching(name: &str) -> LogMatcher {
        Search {
            name: Some(name.into()),
            ..Search::default()
        }
        .matcher()
        .unwrap()
    }

    #[test]
    fn the_bucket_refills_with_time() {
        let t0 = Instant::now();
        let mut b = Bucket::new(2, t0);
        assert_eq!(b.take(5, t0), 2);
        assert_eq!(b.take(5, t0), 0);
        assert_eq!(b.take(5, t0 + Duration::from_millis(500)), 1);
        assert_eq!(
            b.take(5, t0 + Duration::from_secs(10)),
            2,
            "one second at most"
        );
    }

    #[test]
    fn admit_filters_limits_and_tracks_the_newest_row() {
        let t0 = Instant::now();
        let rows = [
            row(5, "a.test"),
            row(6, "b.test"),
            row(7, "a.test"),
            row(8, "a.test"),
        ];
        let (mut last, mut skipped) = (5, 0);
        let mut bucket = Bucket::new(1, t0);
        let out = admit(
            &rows,
            &matching("a.test"),
            Some((&mut bucket, t0)),
            &mut last,
            &mut skipped,
        );
        assert_eq!(
            out.iter().map(|r| r.id).collect::<Vec<_>>(),
            [8],
            "5 is not newer; over the rate the newest rows are kept"
        );
        assert_eq!(skipped, 1, "7 went over the rate");
        assert_eq!(last, 8, "the newest row was considered, sent or not");
        let again = admit(
            &rows,
            &matching("a.test"),
            Some((&mut bucket, t0)),
            &mut last,
            &mut skipped,
        );
        assert!(
            again.is_empty(),
            "rows at or before last_id are not repeated"
        );
        assert_eq!(skipped, 1);
    }

    #[test]
    fn stored_rows_are_not_rate_limited() {
        let rows: Vec<LogRow> = (1..=50).map(|i| row(i, "a.test")).collect();
        let (mut last, mut skipped) = (0, 0);
        let out = admit(&rows, &matching("a.test"), None, &mut last, &mut skipped);
        assert_eq!(out.len(), 50, "a backfill or catch-up is sent whole");
        assert_eq!((skipped, last), (0, 50));
    }

    /// Forwards stored rows into a small channel, as the event hub does.
    struct Forward(broadcast::Sender<QueryLogMsg>);

    impl netronym_stats::LiveSink for Forward {
        fn wanted(&self) -> bool {
            true
        }
        fn publish(&self, rows: Vec<LogRow>) {
            let _ = self.0.send(QueryLogMsg::Rows(Arc::from(rows)));
        }
        fn cleared(&self) {
            let _ = self.0.send(QueryLogMsg::Cleared);
        }
    }

    fn entry(t: i64, qname: &str) -> netronym_stats::Entry {
        netronym_stats::Entry {
            time_ms: t,
            client: "192.0.2.1".parse().unwrap(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: None,
            client_id: None,
            group_id: None,
            protocol: "udp".into(),
            qname: qname.into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Recursive,
            reason: None,
            rule: None,
            list: None,
            also_lists: Vec::new(),
            service: None,
            answer: None,
            elapsed_us: 1,
            upstream: None,
            dnssec: None,
            log: true,
            count: true,
        }
    }

    #[tokio::test]
    async fn a_lagging_receiver_catches_up_from_the_database() {
        let dir = tempfile::tempdir().unwrap();
        let stats = Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
        let (tx, mut rx) = broadcast::channel::<QueryLogMsg>(2);
        stats.set_live_sink(Arc::new(Forward(tx)));
        // Five flushes into a channel that holds two: the receiver lags.
        for i in 0..5 {
            stats.record(entry(i, &format!("n{i}.test")));
            stats.flush();
        }
        let search = Search::default();
        let matcher = search.matcher().unwrap();
        let t0 = Instant::now();
        let mut bucket = Bucket::new(1000, t0);
        let (mut last_id, mut skipped) = (0, 0);
        assert!(matches!(
            rx.recv().await,
            Err(broadcast::error::RecvError::Lagged(3))
        ));
        let (rows, more) = stored_after(&stats, &search, last_id).await.unwrap();
        assert!(!more);
        let caught = admit(&rows, &matcher, None, &mut last_id, &mut skipped);
        assert_eq!(caught.len(), 5, "nothing was lost");
        assert!(caught.windows(2).all(|w| w[0].id < w[1].id), "oldest first");
        // The two batches still in the channel are repeats.
        while let Ok(batch) = rx.try_recv() {
            assert!({
                let QueryLogMsg::Rows(batch) = batch else {
                    panic!("rows")
                };
                admit(
                    &batch,
                    &matcher,
                    Some((&mut bucket, t0)),
                    &mut last_id,
                    &mut skipped,
                )
                .is_empty()
            });
        }
    }

    #[tokio::test]
    async fn a_catch_up_over_a_thousand_rows_reports_a_gap() {
        let dir = tempfile::tempdir().unwrap();
        let stats = Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
        for i in 0..1005 {
            stats.record(entry(i, "a.test"));
        }
        stats.flush();
        let (rows, more) = stored_after(&stats, &Search::default(), 0).await.unwrap();
        assert_eq!(rows.len(), 1000);
        assert!(more, "older rows were left out");
        assert!(rows[0].id < rows[999].id && rows[999].id == 1005);
    }
}
