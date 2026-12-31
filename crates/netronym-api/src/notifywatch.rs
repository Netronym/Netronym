//! Server message notifications: every minute the server messages (`GET /messages`) are
//! collected, and those that appeared since the last check send a notification when
//! `[notifications.events]` enables their code. The set of messages is kept in
//! `<data_dir>/notified-messages.json`, so a restart doesn't announce them again; without that
//! file the first check only records them.

use std::time::Duration;

use netronym_server::notifications::EventWatch;

use crate::Server;
use crate::routes::system::{Level, collect};

const EVERY: Duration = Duration::from_secs(60);
const STATE_FILE: &str = "notified-messages.json";

fn level_name(l: Level) -> &'static str {
    match l {
        Level::Error => "error",
        Level::Warning => "warning",
        Level::Info => "info",
    }
}

/// Watches the server messages of `server`.
pub fn spawn(server: Server) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let path = server.data_dir.join(STATE_FILE);
        let mut watch = EventWatch::load(&path);
        let mut tick = tokio::time::interval(EVERY);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let s = server.clone();
            let Ok(messages) = netronym_server::audit::spawn_blocking(move || collect(&s)).await
            else {
                continue;
            };
            let current: Vec<(String, String)> = messages
                .iter()
                .map(|m| (m.code.clone(), m.text.clone()))
                .collect();
            let notifier = server.reloader.notifier();
            for i in watch.check(&current) {
                let m = &messages[i];
                notifier.server_event(&m.code, level_name(m.level), &m.text);
            }
            if let Err(e) = watch.save(&path) {
                tracing::debug!(error = %e, "server message state not saved");
            }
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    /// Every message code `collect` can give is one `[notifications.events]` accepts.
    #[test]
    fn every_message_code_is_an_event() {
        let src = include_str!("routes/system.rs");
        let start = src.find("pub fn collect(").unwrap();
        let end = start + src[start..].find("out.sort_by_key").unwrap();
        let codes: Vec<&str> = src[start..end]
            .lines()
            .map(str::trim)
            .filter_map(|l| l.strip_prefix('"')?.strip_suffix("\","))
            .filter(|c| c.contains('_') && c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
            .collect();
        assert!(codes.len() >= 10, "{codes:?}");
        let events: Vec<&str> = netronym_server::notifications::EVENTS
            .iter()
            .map(|e| e.0)
            .collect();
        for c in &codes {
            assert!(
                events.contains(c),
                "{c} is missing from notifications::EVENTS"
            );
        }
        // Health checks and device anomalies send their notifications themselves, not as server
        // messages.
        for e in events
            .iter()
            .filter(|e| !e.starts_with("health_check_") && **e != "device_anomaly")
        {
            assert!(codes.contains(e), "{e} is not a message code");
        }
    }
}
