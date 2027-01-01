//! `GET /events`: what happens on this node, pushed.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::Response;
use axum::response::sse::Event;
use netronym_server::events::{EVENT_TYPES, Replay, ServerEvent, section_of as event_section};
use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};
use tokio::time::Instant;
use utoipa::{IntoParams, ToSchema};

use super::{
    Check, RECHECK, RETRY, StreamGuard, end_frame, frame, last_event_id, recheck, section_of,
    sse_response,
};
use crate::ApiState;
use crate::auth::permissions::{Permissions, allows};
use crate::auth::{Access, Auth, Principal};
use crate::error::{ApiError, ApiResult, ErrorBody};

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct EventsQuery {
    /// Comma-separated: protection, pause, filtering, message, client, dhcp_lease. Default:
    /// every type you may see.
    #[serde(default)]
    types: Option<String>,
}

/// The first frame of `GET /events`.
#[derive(Serialize, ToSchema)]
pub struct EventsReady {
    /// `ready`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
    /// This installation's id.
    pub instance_id: String,
    /// This node's name in a cluster; null otherwise.
    pub node: Option<String>,
    /// `GET /filtering`'s `revision` now.
    pub revision: u64,
    /// The newest event id so far; null before the first event.
    pub last_event_id: Option<u64>,
    /// The types this stream carries.
    pub types: Vec<String>,
    /// `Last-Event-ID` was replayed: nothing was missed.
    pub resumed: bool,
}

/// Tells the client to refetch what it caches.
#[derive(Serialize, ToSchema)]
pub struct EventsResync {
    /// `resync`.
    pub r#type: &'static str,
    /// RFC 3339.
    pub time: String,
    /// `lagged` (the client read too slowly) or `unknown_last_event_id`.
    pub reason: String,
}

/// The types of `requested` that `perms` let through.
fn permitted(requested: &[&'static str], perms: &Permissions) -> Vec<&'static str> {
    requested
        .iter()
        .copied()
        .filter(|t| event_section(t).is_some_and(|a| allows(perms, section_of(a), Access::View)))
        .collect()
}

struct Live {
    app: Arc<ApiState>,
    rx: broadcast::Receiver<Arc<ServerEvent>>,
    hub: Arc<netronym_server::events::EventHub>,
    requested: Vec<&'static str>,
    active: Vec<&'static str>,
    pending: VecDeque<Event>,
    closing: watch::Receiver<bool>,
    recheck: tokio::time::Interval,
    principal: Principal,
    done: bool,
    _guard: StreamGuard,
}

fn event_frame(ev: &ServerEvent) -> Event {
    frame(ev.kind.name(), Some(ev.id), ev.json())
}

fn resync_frame(hub: &netronym_server::events::EventHub, reason: &str) -> Event {
    let body = EventsResync {
        r#type: "resync",
        time: netronym_server::events::rfc3339(netronym_stats::now_ms()),
        reason: reason.into(),
    };
    frame(
        "resync",
        hub.newest_id(),
        serde_json::to_string(&body).unwrap_or_default(),
    )
}

impl Live {
    fn finish(&mut self, reason: &str) {
        self.pending.push_back(end_frame(reason));
        self.done = true;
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
        tokio::select! {
            r = st.rx.recv() => match r {
                Ok(ev) => {
                    if st.active.contains(&ev.kind.name()) {
                        st.pending.push_back(event_frame(&ev));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let f = resync_frame(&st.hub, "lagged");
                    st.pending.push_back(f);
                }
                Err(broadcast::error::RecvError::Closed) => st.finish("shutdown"),
            },
            _ = st.closing.changed() => st.finish("shutdown"),
            _ = st.recheck.tick() => match recheck(&st.app, &st.principal) {
                Check::End(reason) => st.finish(reason),
                Check::Keep(perms) => {
                    st.active = permitted(&st.requested, &perms);
                    if st.active.is_empty() {
                        st.finish("forbidden");
                    }
                }
            },
        }
    }
}

/// What happens on this node: protection and pauses, filtering changes, server messages, new
/// clients and DHCP leases. `Last-Event-ID` replays what a reconnecting client missed.
#[utoipa::path(get, path = "/events", tag = "system", operation_id = "stream_events", params(EventsQuery),
    responses((status = 200, content_type = "text/event-stream", body = String,
        description = "Server-sent events: `ready` (EventsReady), `resync` (EventsResync), `end` (StreamEnd) and the types of EventKind; see CONFIGURATION.md"),
        (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 429, body = ErrorBody),
        (status = 503, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn stream(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    headers: HeaderMap,
    Query(q): Query<EventsQuery>,
) -> ApiResult<Response> {
    let explicit: Option<Vec<&'static str>> = match q.types.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(list) => {
            let mut out = Vec::new();
            for t in list.split(',').map(str::trim).filter(|t| !t.is_empty()) {
                let known = EVENT_TYPES
                    .iter()
                    .find(|k| **k == t)
                    .ok_or_else(|| ApiError::bad_request(format!("unknown event type {t:?}")))?;
                if !out.contains(known) {
                    out.push(*known);
                }
            }
            Some(out)
        }
    };
    let all: Vec<&'static str> = EVENT_TYPES.to_vec();
    let requested = explicit.clone().unwrap_or(all);
    let active = permitted(&requested, &auth.0.permissions);
    if explicit.is_some() {
        let denied: Vec<&str> = requested
            .iter()
            .copied()
            .filter(|t| !active.contains(t))
            .collect();
        if !denied.is_empty() {
            return Err(ApiError::forbidden(format!(
                "View access is needed for the event types {}",
                denied.join(", ")
            )));
        }
    } else if active.is_empty() {
        return Err(ApiError::forbidden("no event type is permitted"));
    }
    let server = s.server()?;
    let guard = s.streams.acquire(&auth.0.username)?;
    let hub = server.pipeline.events().clone();
    // A malformed id is one that cannot be in the ring: it gets a resync.
    let last = last_event_id(&headers).map(|id| id.unwrap_or(0));
    let (rx, replay) = hub.subscribe_events(last);
    let resumed = last.is_some() && matches!(replay, Replay::Events(_));
    let node = s
        .cluster
        .state()
        .and_then(|cs| cs.self_node().map(|n| n.name.clone()));
    let ready = EventsReady {
        r#type: "ready",
        time: netronym_server::events::rfc3339(netronym_stats::now_ms()),
        instance_id: s.instance_id.clone(),
        node,
        revision: server.filters.revision(),
        last_event_id: hub.newest_id(),
        types: active.iter().map(|t| (*t).to_string()).collect(),
        resumed,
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
    match replay {
        Replay::Resync => pending.push_back(resync_frame(&hub, "unknown_last_event_id")),
        Replay::Events(missed) => {
            for ev in missed.iter().filter(|e| active.contains(&e.kind.name())) {
                pending.push_back(event_frame(ev));
            }
        }
    }
    let mut recheck = tokio::time::interval_at(Instant::now() + RECHECK, RECHECK);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let st = Live {
        app: s.clone(),
        rx,
        hub,
        requested,
        active,
        pending,
        closing: s.streams.closing(),
        recheck,
        principal: auth.0,
        done: false,
        _guard: guard,
    };
    Ok(sse_response(futures_util::stream::unfold(st, step)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Section;

    #[test]
    fn permitted_types_follow_the_sections() {
        let mut perms = Permissions::new();
        perms.insert(Section::Dashboard, vec![Access::View]);
        assert_eq!(permitted(&EVENT_TYPES, &perms), ["message"]);
        perms.insert(Section::Filtering, vec![Access::View]);
        assert_eq!(
            permitted(&EVENT_TYPES, &perms),
            ["protection", "pause", "filtering", "message", "client"]
        );
        perms.insert(Section::Dhcp, vec![Access::Modify]);
        assert!(!permitted(&EVENT_TYPES, &perms).contains(&"dhcp_lease"));
        assert!(permitted(&["dhcp_lease"], &Permissions::new()).is_empty());
    }
}
