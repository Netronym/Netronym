//! A hook that sees every answered exchange with an upstream (used for dnstap's forwarder and
//! resolver messages).
//!
//! Adapted from TelltaleDNS `crates/telltale-upstream/src/upstream.rs` (`Exchange`,
//! `set_exchange_observer`; Apache-2.0 OR MIT; used here under the MIT license, see NOTICE). The
//! observer here can be replaced and removed, and gets the parsed messages instead of bytes: it
//! runs on the query path, so it should only copy what it needs and return.
//!
//! Only clients whose [`ClientSettings::role`](crate::ClientSettings::role) is set are
//! observed. Timeouts and errors are not: an exchange is observed once a response has arrived.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use netronym_proto::Message;

use crate::address::Protocol;

/// Whose queries a client sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Queries to forwarders and custom upstreams.
    Forwarder,
    /// Queries of the iterative resolver to authoritative servers.
    Resolver,
}

/// One answered exchange with an upstream.
#[derive(Debug)]
pub struct Exchange<'a> {
    pub role: Role,
    /// The server's address, when it has one.
    pub server: Option<SocketAddr>,
    pub protocol: Protocol,
    /// The request as sent (its ID is final).
    pub query: &'a Message,
    pub response: &'a Message,
    pub sent: SystemTime,
}

/// What is called for every observed exchange.
pub type Observer = Arc<dyn Fn(&Exchange<'_>) + Send + Sync>;

static ON: AtomicBool = AtomicBool::new(false);
static OBSERVER: RwLock<Option<Observer>> = RwLock::new(None);

/// Sets or removes the observer.
pub fn set_exchange_observer(observer: Option<Observer>) {
    let mut cur = OBSERVER.write().unwrap_or_else(|e| e.into_inner());
    ON.store(observer.is_some(), Ordering::Relaxed);
    *cur = observer;
}

/// Whether an observer is set (one relaxed load).
pub fn enabled() -> bool {
    ON.load(Ordering::Relaxed)
}

pub(crate) fn observe(e: &Exchange<'_>) {
    let observer = OBSERVER.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(o) = observer {
        o(e);
    }
}
