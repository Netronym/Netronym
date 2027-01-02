//! The push stream's source: what happened on this node, in order, for `GET /events`, and the
//! query log rows the stats writer stored, for `GET /querylog/stream`.
//!
//! Events get ids from one counter per process that starts at the startup time in
//! milliseconds times 1000, so an id from an earlier process is never inside the ring of
//! this one. The last [`EVENT_CAPACITY`] events are kept so a client that reconnects with
//! `Last-Event-ID` gets what it missed.

use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, Weak};

use jiff::Timestamp;
use netronym_filter::{PauseTarget, Pauses};
use netronym_stats::LogRow;
use serde::Serialize;
use tokio::sync::broadcast;

/// Events held by the broadcast channel and by the replay ring.
pub const EVENT_CAPACITY: usize = 256;
/// Query log batches held by the broadcast channel.
pub const QUERYLOG_CAPACITY: usize = 64;

/// Why a protection event happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProtectionCause {
    Switch,
    Pause,
    Resume,
    Expired,
}

/// Why a pause event happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PauseCause {
    Pause,
    Resume,
    Expired,
}

impl From<PauseCause> for ProtectionCause {
    fn from(c: PauseCause) -> ProtectionCause {
        match c {
            PauseCause::Pause => ProtectionCause::Pause,
            PauseCause::Resume => ProtectionCause::Resume,
            PauseCause::Expired => ProtectionCause::Expired,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum PauseLevel {
    Group,
    Client,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum MessageAction {
    Raised,
    Cleared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum ClientAction {
    Appeared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum LeaseAction {
    Leased,
    Released,
}

/// The global protection switch or the pause for everyone changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProtectionEvent {
    /// The switch as configured.
    pub protection: bool,
    /// Whether blocking applies now (on and not paused).
    pub active: bool,
    /// RFC 3339; null when not paused.
    pub paused_until: Option<String>,
    /// `GET /filtering`'s `revision` after the change.
    pub revision: u64,
    pub cause: ProtectionCause,
}

/// The pause of a group or client started or ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PauseEvent {
    pub level: PauseLevel,
    pub name: String,
    /// RFC 3339; null when the pause ended.
    pub paused_until: Option<String>,
    pub revision: u64,
    pub cause: PauseCause,
}

/// The filtering configuration changed: refetch groups, clients and global settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct FilteringEvent {
    pub revision: u64,
}

/// A server message (`GET /messages`) appeared or went away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct MessageEvent {
    pub action: MessageAction,
    /// `error`, `warning` or `info`.
    pub level: String,
    pub code: String,
    pub text: String,
    pub link: Option<String>,
}

/// An address queried that this node had not seen recently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ClientEvent {
    pub action: ClientAction,
    pub ip: String,
    /// Unix milliseconds.
    pub first_seen_ms: u64,
}

/// A DHCP lease was given to a new address, or ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DhcpLeaseEvent {
    pub action: LeaseAction,
    pub scope: String,
    pub address: String,
    /// `AA-BB-CC-DD-EE-FF`, as in `GET /dhcp/leases`.
    pub hardware_address: String,
    pub host_name: Option<String>,
    /// Unix seconds.
    pub obtained: u64,
    /// Unix seconds.
    pub expires: u64,
    pub reserved: bool,
    /// Leased: the scope never leased to this device before. Released: false.
    pub new_device: bool,
}

/// One kind of event, with its payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    Protection(ProtectionEvent),
    Pause(PauseEvent),
    Filtering(FilteringEvent),
    Message(MessageEvent),
    Client(ClientEvent),
    DhcpLease(DhcpLeaseEvent),
}

/// The permission area an event kind belongs to (the API maps it to its own section).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSection {
    Filtering,
    Dashboard,
    Dhcp,
}

/// Every event name, as `types=` spells them.
pub const EVENT_TYPES: [&str; 6] = [
    "protection",
    "pause",
    "filtering",
    "message",
    "client",
    "dhcp_lease",
];

/// The permission area of an event name, if it is one.
pub fn section_of(name: &str) -> Option<EventSection> {
    Some(match name {
        "protection" | "pause" | "filtering" | "client" => EventSection::Filtering,
        "message" => EventSection::Dashboard,
        "dhcp_lease" => EventSection::Dhcp,
        _ => return None,
    })
}

impl EventKind {
    /// The SSE event name (and the `type` in the data).
    pub fn name(&self) -> &'static str {
        match self {
            EventKind::Protection(_) => "protection",
            EventKind::Pause(_) => "pause",
            EventKind::Filtering(_) => "filtering",
            EventKind::Message(_) => "message",
            EventKind::Client(_) => "client",
            EventKind::DhcpLease(_) => "dhcp_lease",
        }
    }

    pub fn section(&self) -> EventSection {
        section_of(self.name()).unwrap_or(EventSection::Filtering)
    }
}

/// An event with its id and time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerEvent {
    pub id: u64,
    pub time_ms: i64,
    pub kind: EventKind,
}

/// `t` (Unix milliseconds) as RFC 3339 UTC.
pub fn rfc3339(t: i64) -> String {
    Timestamp::from_millisecond(t)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_string()
}

impl ServerEvent {
    /// The SSE data: the payload on one line, with `type` and `time`.
    pub fn json(&self) -> String {
        let mut v = serde_json::to_value(&self.kind).unwrap_or_default();
        if let Some(o) = v.as_object_mut() {
            o.insert("time".into(), rfc3339(self.time_ms).into());
        }
        v.to_string()
    }
}

/// What a client that reconnects with `Last-Event-ID` gets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Replay {
    /// The events it missed, oldest first (none when it missed nothing or sent no id).
    Events(Vec<Arc<ServerEvent>>),
    /// The id is not in the ring: it has to refetch what it caches.
    Resync,
}

#[derive(Debug)]
struct HubInner {
    next_id: u64,
    ring: VecDeque<Arc<ServerEvent>>,
}

/// What the stats writer publishes about the stored query log.
#[derive(Debug, Clone)]
pub enum QueryLogMsg {
    /// Rows just stored, in id order.
    Rows(Arc<[LogRow]>),
    /// The log was cleared; ids continue above the old ones.
    Cleared,
}

/// Where this node's events and stored query log rows are published.
#[derive(Debug)]
pub struct EventHub {
    inner: Mutex<HubInner>,
    events: broadcast::Sender<Arc<ServerEvent>>,
    querylog: broadcast::Sender<QueryLogMsg>,
    capacity: usize,
}

impl Default for EventHub {
    fn default() -> EventHub {
        EventHub::new()
    }
}

impl EventHub {
    pub fn new() -> EventHub {
        EventHub::build(EVENT_CAPACITY, QUERYLOG_CAPACITY)
    }

    #[cfg(test)]
    pub(crate) fn with_capacity(events: usize, querylog: usize) -> EventHub {
        EventHub::build(events, querylog)
    }

    fn build(events: usize, querylog: usize) -> EventHub {
        let seed = u64::try_from(netronym_stats::now_ms()).unwrap_or(0) * 1000;
        EventHub {
            inner: Mutex::new(HubInner {
                next_id: seed,
                ring: VecDeque::new(),
            }),
            events: broadcast::channel(events).0,
            querylog: broadcast::channel(querylog).0,
            capacity: events,
        }
    }

    /// Records and broadcasts an event; never blocks.
    pub fn publish(&self, kind: EventKind) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ev = Arc::new(ServerEvent {
            id: g.next_id,
            time_ms: netronym_stats::now_ms(),
            kind,
        });
        g.next_id += 1;
        g.ring.push_back(ev.clone());
        while g.ring.len() > self.capacity {
            g.ring.pop_front();
        }
        let _ = self.events.send(ev);
    }

    /// A receiver for new events and what `last` missed. Both are taken under one lock, so
    /// nothing is missed or repeated between them.
    pub fn subscribe_events(
        &self,
        last: Option<u64>,
    ) -> (broadcast::Receiver<Arc<ServerEvent>>, Replay) {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.events.subscribe();
        let Some(last) = last else {
            return (rx, Replay::Events(Vec::new()));
        };
        let newest = g.next_id - 1;
        let oldest = g.ring.front().map_or(g.next_id, |e| e.id);
        let replay = if last == newest {
            Replay::Events(Vec::new())
        } else if last >= oldest.saturating_sub(1) && last < newest {
            Replay::Events(g.ring.iter().filter(|e| e.id > last).cloned().collect())
        } else {
            Replay::Resync
        };
        (rx, replay)
    }

    /// The id of the newest event; none before the first.
    pub fn newest_id(&self) -> Option<u64> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        (!g.ring.is_empty()).then(|| g.next_id - 1)
    }

    /// Whether anyone is subscribed to events.
    pub fn has_event_listeners(&self) -> bool {
        self.events.receiver_count() > 0
    }

    pub fn subscribe_querylog(&self) -> broadcast::Receiver<QueryLogMsg> {
        self.querylog.subscribe()
    }

    /// What the stats writer publishes stored rows to.
    pub fn querylog_sink(self: &Arc<Self>) -> Arc<dyn netronym_stats::LiveSink> {
        Arc::new(QuerylogSink(Arc::downgrade(self)))
    }
}

struct QuerylogSink(Weak<EventHub>);

impl netronym_stats::LiveSink for QuerylogSink {
    fn wanted(&self) -> bool {
        self.0
            .upgrade()
            .is_some_and(|h| h.querylog.receiver_count() > 0)
    }

    fn publish(&self, rows: Vec<LogRow>) {
        if let Some(h) = self.0.upgrade() {
            let _ = h.querylog.send(QueryLogMsg::Rows(Arc::from(rows)));
        }
    }

    fn cleared(&self) {
        if let Some(h) = self.0.upgrade() {
            let _ = h.querylog.send(QueryLogMsg::Cleared);
        }
    }
}

/// The events for the pauses that started or ended between `old` (at `old_now`) and `new` (at
/// `new_now`): one per target whose running pause changed. `revision` goes into each.
/// `cause_override` replaces the cause that the change implies (the expiry watcher says
/// `Expired`).
pub fn pause_events_at(
    old: &Pauses,
    old_now: Timestamp,
    new: &Pauses,
    new_now: Timestamp,
    protection: bool,
    revision: u64,
    cause_override: Option<PauseCause>,
) -> Vec<EventKind> {
    let mut out = Vec::new();
    let cause = |now_until: &Option<Timestamp>| {
        cause_override.unwrap_or(if now_until.is_some() {
            PauseCause::Pause
        } else {
            PauseCause::Resume
        })
    };
    let (o, n) = (
        old.active(PauseTarget::Global, old_now),
        new.active(PauseTarget::Global, new_now),
    );
    if o != n {
        out.push(EventKind::Protection(ProtectionEvent {
            protection,
            active: protection && n.is_none(),
            paused_until: n.map(|t| t.to_string()),
            revision,
            cause: cause(&n).into(),
        }));
    }
    let names = |level: PauseLevel| -> BTreeSet<String> {
        let (a, b) = match level {
            PauseLevel::Group => (&new.groups, &old.groups),
            PauseLevel::Client => (&new.clients, &old.clients),
        };
        let mut seen = BTreeSet::new();
        let mut out = BTreeSet::new();
        for k in a.keys().chain(b.keys()) {
            if seen.insert(k.to_ascii_lowercase()) {
                out.insert(k.clone());
            }
        }
        out
    };
    for level in [PauseLevel::Group, PauseLevel::Client] {
        for name in names(level) {
            let target = match level {
                PauseLevel::Group => PauseTarget::Group(&name),
                PauseLevel::Client => PauseTarget::Client(&name),
            };
            let (o, n) = (old.active(target, old_now), new.active(target, new_now));
            if o != n {
                out.push(EventKind::Pause(PauseEvent {
                    level,
                    name: name.clone(),
                    paused_until: n.map(|t| t.to_string()),
                    revision,
                    cause: cause(&n),
                }));
            }
        }
    }
    out
}

/// [`pause_events_at`] for a change made at `now`.
pub fn pause_events(
    old: &Pauses,
    new: &Pauses,
    now: Timestamp,
    protection: bool,
    revision: u64,
    cause_override: Option<PauseCause>,
) -> Vec<EventKind> {
    pause_events_at(old, now, new, now, protection, revision, cause_override)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filtering(revision: u64) -> EventKind {
        EventKind::Filtering(FilteringEvent { revision })
    }

    fn ts(s: i64) -> Timestamp {
        Timestamp::from_second(s).unwrap()
    }

    #[test]
    fn ids_increase_from_the_seed() {
        let hub = EventHub::new();
        assert_eq!(hub.newest_id(), None);
        hub.publish(filtering(1));
        hub.publish(filtering(2));
        let newest = hub.newest_id().unwrap();
        let (_rx, Replay::Events(all)) = hub.subscribe_events(Some(newest - 2)) else {
            panic!("seed-1 is inside the ring")
        };
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].id, newest);
        assert_eq!(all[0].id + 1, newest);
        assert!(all[0].id >= u64::try_from(netronym_stats::now_ms() - 5_000).unwrap() * 1000);
    }

    #[test]
    fn replays_inside_the_ring_and_resyncs_outside() {
        let hub = EventHub::with_capacity(3, 2);
        for i in 0..5 {
            hub.publish(filtering(i));
        }
        let newest = hub.newest_id().unwrap();
        let replay = |last| hub.subscribe_events(last).1;
        assert_eq!(replay(None), Replay::Events(vec![]));
        assert_eq!(replay(Some(newest)), Replay::Events(vec![]));
        let Replay::Events(two) = replay(Some(newest - 2)) else {
            panic!("inside the ring")
        };
        assert_eq!(
            two.iter().map(|e| e.id).collect::<Vec<_>>(),
            [newest - 1, newest]
        );
        let Replay::Events(three) = replay(Some(newest - 3)) else {
            panic!("the event before the oldest held")
        };
        assert_eq!(three.len(), 3);
        assert_eq!(replay(Some(newest - 4)), Replay::Resync);
        assert_eq!(replay(Some(0)), Replay::Resync);
        assert_eq!(replay(Some(newest + 1)), Replay::Resync);
    }

    #[test]
    fn an_empty_hub_resyncs_unknown_ids() {
        let hub = EventHub::new();
        assert_eq!(hub.subscribe_events(Some(5)).1, Replay::Resync);
    }

    #[tokio::test]
    async fn a_slow_receiver_lags() {
        let hub = EventHub::with_capacity(2, 2);
        let (mut rx, _) = hub.subscribe_events(None);
        for i in 0..5 {
            hub.publish(filtering(i));
        }
        assert!(matches!(
            rx.recv().await,
            Err(broadcast::error::RecvError::Lagged(3))
        ));
        assert!(rx.recv().await.is_ok());
    }

    #[test]
    fn json_has_type_and_time() {
        let ev = ServerEvent {
            id: 1,
            time_ms: 1_700_000_000_123,
            kind: EventKind::Message(MessageEvent {
                action: MessageAction::Raised,
                level: "warning".into(),
                code: "c".into(),
                text: "t".into(),
                link: None,
            }),
        };
        let v: serde_json::Value = serde_json::from_str(&ev.json()).unwrap();
        assert_eq!(v["type"], "message");
        assert_eq!(v["time"], "2023-11-14T22:13:20.123Z");
        assert_eq!(v["action"], "raised");
        assert!(v["link"].is_null());
        assert!(!ev.json().contains('\n'));
        let dhcp = EventKind::DhcpLease(DhcpLeaseEvent {
            action: LeaseAction::Leased,
            scope: "s".into(),
            address: "192.0.2.1".into(),
            hardware_address: "AA-BB-CC-DD-EE-FF".into(),
            host_name: None,
            obtained: 1,
            expires: 2,
            reserved: false,
            new_device: true,
        });
        assert_eq!(dhcp.name(), "dhcp_lease");
        assert_eq!(serde_json::to_value(&dhcp).unwrap()["type"], "dhcp_lease");
    }

    #[tokio::test]
    async fn the_sink_feeds_the_querylog_channel() {
        let hub = Arc::new(EventHub::new());
        let sink = hub.querylog_sink();
        assert!(!sink.wanted());
        let mut rx = hub.subscribe_querylog();
        assert!(sink.wanted());
        let row = LogRow {
            id: 7,
            time_ms: 0,
            client: "192.0.2.1".into(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: None,
            protocol: "udp".into(),
            qname: "a.test".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: netronym_stats::Kind::Cached,
            reason: None,
            rule: None,
            list: None,
            service: None,
            answer: None,
            elapsed_us: 1,
            upstream: None,
            dnssec: None,
            node: None,
        };
        sink.publish(vec![row]);
        let QueryLogMsg::Rows(rows) = rx.recv().await.unwrap() else {
            panic!("rows")
        };
        assert_eq!(rows[0].id, 7);
        sink.cleared();
        assert!(matches!(rx.recv().await.unwrap(), QueryLogMsg::Cleared));
    }

    #[test]
    fn pause_events_compare_the_running_pauses() {
        let now = ts(1_000);
        let none = Pauses::default();
        let mut with = Pauses::default();
        with.set(PauseTarget::Global, Some(ts(2_000)));
        with.set(PauseTarget::Group("Kids"), Some(ts(3_000)));
        with.set(PauseTarget::Client("tv"), Some(ts(4_000)));
        let evs = pause_events(&none, &with, now, true, 9, None);
        assert_eq!(evs.len(), 3);
        let EventKind::Protection(p) = &evs[0] else {
            panic!("global first")
        };
        assert!(p.protection && !p.active && p.cause == ProtectionCause::Pause);
        assert_eq!(p.paused_until.as_deref(), Some("1970-01-01T00:33:20Z"));
        assert_eq!(p.revision, 9);
        let EventKind::Pause(g) = &evs[1] else {
            panic!("group")
        };
        assert_eq!((g.level, g.name.as_str()), (PauseLevel::Group, "Kids"));
        let EventKind::Pause(c) = &evs[2] else {
            panic!("client")
        };
        assert_eq!((c.level, c.cause), (PauseLevel::Client, PauseCause::Pause));

        let back = pause_events(&with, &none, now, true, 10, None);
        assert_eq!(back.len(), 3);
        let EventKind::Protection(p) = &back[0] else {
            panic!()
        };
        assert!(p.active && p.paused_until.is_none() && p.cause == ProtectionCause::Resume);
        let EventKind::Pause(c) = &back[2] else {
            panic!()
        };
        assert!(c.paused_until.is_none() && c.cause == PauseCause::Resume);

        assert!(pause_events(&with, &with.clone(), now, true, 1, None).is_empty());
        let mut later = with.clone();
        later.set(PauseTarget::Client("tv"), Some(ts(4_000)));
        later.set(PauseTarget::Group("kids"), Some(ts(3_000)));
        assert!(pause_events(&with, &later, now, true, 1, None).is_empty());

        let off = pause_events(&none, &with, now, false, 1, None);
        let EventKind::Protection(p) = &off[0] else {
            panic!()
        };
        assert!(!p.protection && !p.active);
    }

    #[test]
    fn expiry_is_found_by_comparing_times_and_can_override_the_cause() {
        let mut pauses = Pauses::default();
        pauses.set(PauseTarget::Global, Some(ts(2_000)));
        pauses.set(PauseTarget::Client("tv"), Some(ts(5_000)));
        let evs = pause_events_at(
            &pauses,
            ts(1_999),
            &pauses,
            ts(2_000),
            true,
            3,
            Some(PauseCause::Expired),
        );
        assert_eq!(evs.len(), 1);
        let EventKind::Protection(p) = &evs[0] else {
            panic!()
        };
        assert_eq!(p.cause, ProtectionCause::Expired);
        assert!(p.active && p.paused_until.is_none());
    }
}
