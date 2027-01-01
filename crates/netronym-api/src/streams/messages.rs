//! Turns the server messages (`GET /messages`) into `message` events: every [`EVERY`] the
//! messages are collected, and those that appeared or went away since the last time are
//! published. Nothing is collected while nobody listens to events; the first round after
//! someone subscribes only records the starting point (the client reads `GET /messages` when
//! its stream is ready).

use std::time::Duration;

use netronym_server::events::{EventKind, MessageAction, MessageEvent};

use crate::Server;
use crate::routes::system::{collect, level_name};

const EVERY: Duration = Duration::from_secs(15);

/// A message as compared: code, text, level, link. Messages are the same when code and text are.
pub(crate) type Snapshot = Vec<(String, String, String, Option<String>)>;

/// The events that turn `prev` into `cur`: raised ones first, then cleared ones.
pub(crate) fn diff(prev: &Snapshot, cur: &Snapshot) -> Vec<MessageEvent> {
    let same =
        |a: &(String, String, String, Option<String>),
         b: &(String, String, String, Option<String>)| { a.0 == b.0 && a.1 == b.1 };
    let event = |m: &(String, String, String, Option<String>), action| MessageEvent {
        action,
        level: m.2.clone(),
        code: m.0.clone(),
        text: m.1.clone(),
        link: m.3.clone(),
    };
    let raised = cur
        .iter()
        .filter(|c| !prev.iter().any(|p| same(p, c)))
        .map(|m| event(m, MessageAction::Raised));
    let cleared = prev
        .iter()
        .filter(|p| !cur.iter().any(|c| same(p, c)))
        .map(|m| event(m, MessageAction::Cleared));
    raised.chain(cleared).collect()
}

/// Publishes the changes of the server messages of `server` as events.
pub fn spawn(server: Server) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut baseline: Option<Snapshot> = None;
        loop {
            tick.tick().await;
            let hub = server.pipeline.events().clone();
            if !hub.has_event_listeners() {
                baseline = None;
                continue;
            }
            let s = server.clone();
            let Ok(messages) = netronym_server::audit::spawn_blocking(move || collect(&s)).await
            else {
                continue;
            };
            let current: Snapshot = messages
                .iter()
                .map(|m| {
                    (
                        m.code.clone(),
                        m.text.clone(),
                        level_name(m.level).into(),
                        m.link.clone(),
                    )
                })
                .collect();
            if let Some(prev) = &baseline {
                for m in diff(prev, &current) {
                    hub.publish(EventKind::Message(m));
                }
            }
            baseline = Some(current);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(code: &str, text: &str) -> (String, String, String, Option<String>) {
        (
            code.into(),
            text.into(),
            "warning".into(),
            Some("/x".into()),
        )
    }

    #[test]
    fn new_messages_are_raised_and_missing_ones_cleared() {
        let prev = vec![m("a", "one"), m("b", "two")];
        let cur = vec![m("b", "two"), m("c", "three"), m("a", "one changed")];
        let evs = diff(&prev, &cur);
        let shown: Vec<(MessageAction, &str, &str)> = evs
            .iter()
            .map(|e| (e.action, e.code.as_str(), e.text.as_str()))
            .collect();
        assert_eq!(
            shown,
            [
                (MessageAction::Raised, "c", "three"),
                (MessageAction::Raised, "a", "one changed"),
                (MessageAction::Cleared, "a", "one"),
            ]
        );
        assert_eq!(evs[0].level, "warning");
        assert_eq!(evs[0].link.as_deref(), Some("/x"));
        assert!(diff(&cur, &cur).is_empty());
    }
}
