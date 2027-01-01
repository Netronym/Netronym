//! Live streams (server-sent events): the query log as it is written
//! (`GET /querylog/stream`) and what happens on this node (`GET /events`). Both authenticate
//! when they connect and again every [`RECHECK`] for as long as they stay open; the wire
//! formats are described in `docs/CONFIGURATION.md`.

pub mod messages;

mod events;
mod querylog;

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use tokio::sync::watch;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::ApiState;
use crate::auth::permissions::Permissions;
use crate::auth::{Principal, Section};
use crate::error::ApiError;

pub use events::{EventsReady, EventsResync};
pub use querylog::{QueryStreamBatch, QueryStreamCleared, QueryStreamReady, StreamEnd};

/// Open streams per user, and in all.
const PER_USER: usize = 8;
const TOTAL: usize = 64;
/// How often an open stream asks whether its session and permissions still hold.
const RECHECK: Duration = Duration::from_secs(30);
/// Keep-alive comments keep proxies from closing an idle stream.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
/// What a browser waits before reconnecting.
const RETRY: Duration = Duration::from_secs(5);

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(querylog::stream))
        .routes(routes!(events::stream))
}

/// The open streams and the signal that ends them all.
pub(crate) struct Streams {
    per_user: Mutex<HashMap<String, usize>>,
    total: AtomicUsize,
    closing: watch::Sender<bool>,
}

impl Default for Streams {
    fn default() -> Streams {
        Streams {
            per_user: Mutex::new(HashMap::new()),
            total: AtomicUsize::new(0),
            closing: watch::channel(false).0,
        }
    }
}

/// A slot of the stream limits, given back on drop.
pub(crate) struct StreamGuard {
    streams: Arc<Streams>,
    user: String,
}

impl Drop for StreamGuard {
    fn drop(&mut self) {
        let mut m = self
            .streams
            .per_user
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.user) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.user);
            }
        }
        self.streams.total.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Streams {
    pub(crate) fn acquire(self: &Arc<Self>, user: &str) -> Result<StreamGuard, ApiError> {
        let too_many = |what: &str| {
            ApiError::new(
                axum::http::StatusCode::TOO_MANY_REQUESTS,
                "too_many_streams",
                format!("too many open streams {what}; close one first"),
            )
        };
        let mut m = self.per_user.lock().unwrap_or_else(|e| e.into_inner());
        if self.total.load(Ordering::SeqCst) >= TOTAL {
            return Err(too_many("on this server"));
        }
        let n = m.entry(user.to_string()).or_insert(0);
        if *n >= PER_USER {
            return Err(too_many("for this user"));
        }
        *n += 1;
        self.total.fetch_add(1, Ordering::SeqCst);
        Ok(StreamGuard {
            streams: self.clone(),
            user: user.to_string(),
        })
    }

    pub(crate) fn closing(&self) -> watch::Receiver<bool> {
        self.closing.subscribe()
    }

    pub(crate) fn close(&self) {
        let _ = self.closing.send(true);
    }
}

/// `stream` as an SSE response that proxies pass through at once.
fn sse_response<S>(stream: S) -> Response
where
    S: futures_util::Stream<Item = Result<Event, std::convert::Infallible>> + Send + 'static,
{
    let mut resp = Sse::new(stream)
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert("x-accel-buffering", HeaderValue::from_static("no"));
    resp
}

/// One SSE frame; `id` is the event id (or the newest row id).
fn frame(name: &str, id: Option<u64>, json: String) -> Event {
    let mut e = Event::default().event(name).data(json);
    if let Some(id) = id {
        e = e.id(id.to_string());
    }
    e
}

fn end_frame(reason: &str) -> Event {
    let body = serde_json::json!({
        "type": "end",
        "time": netronym_server::events::rfc3339(netronym_stats::now_ms()),
        "reason": reason,
    });
    frame("end", None, body.to_string())
}

/// What the periodic check found.
enum Check {
    Keep(Permissions),
    End(&'static str),
}

fn recheck(state: &ApiState, p: &Principal) -> Check {
    if p.session_id.is_empty() {
        return Check::Keep(p.permissions.clone());
    }
    match state.auth.session_permissions(&p.session_id) {
        Some(perms) => Check::Keep(perms),
        None => Check::End("unauthorized"),
    }
}

/// The `Last-Event-ID` header: none without it, `Some(None)` when it is not a number.
fn last_event_id(headers: &HeaderMap) -> Option<Option<u64>> {
    let v = headers.get("last-event-id")?;
    Some(v.to_str().ok().and_then(|s| s.trim().parse().ok()))
}

/// The permission area of an event type.
fn section_of(area: netronym_server::events::EventSection) -> Section {
    use netronym_server::events::EventSection;
    match area {
        EventSection::Filtering => Section::Filtering,
        EventSection::Dashboard => Section::Dashboard,
        EventSection::Dhcp => Section::Dhcp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_stream_limits_count_per_user_and_in_all() {
        let streams = Arc::new(Streams::default());
        let mut held = Vec::new();
        for _ in 0..PER_USER {
            held.push(streams.acquire("a").unwrap());
        }
        let err = streams.acquire("a").err().unwrap();
        assert_eq!(err.status.as_u16(), 429);
        assert_eq!(err.code, "too_many_streams");
        let b = streams.acquire("b").unwrap();
        held.pop();
        held.push(streams.acquire("a").unwrap());
        drop(held);
        assert!(streams.acquire("a").is_ok(), "dropping frees the slots");
        assert_eq!(streams.per_user.lock().unwrap().len(), 1, "and forgets a");
        drop(b);
        assert_eq!(streams.total.load(Ordering::SeqCst), 0);

        let mut all = Vec::new();
        for i in 0..TOTAL {
            all.push(streams.acquire(&format!("u{}", i / PER_USER)).unwrap());
        }
        assert!(streams.acquire("other").is_err(), "the server-wide limit");
        all.pop();
        assert!(streams.acquire("other").is_ok());
    }

    #[test]
    fn last_event_id_is_read() {
        let mut h = HeaderMap::new();
        assert_eq!(last_event_id(&h), None);
        h.insert("last-event-id", HeaderValue::from_static("123"));
        assert_eq!(last_event_id(&h), Some(Some(123)));
        h.insert("last-event-id", HeaderValue::from_static("x"));
        assert_eq!(last_event_id(&h), Some(None));
    }
}
