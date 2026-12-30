//! Netronym's DHCP server.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/*` (GPL-3.0), translated to Rust and
//! modified.
//!
//! - [`message`]: the message format (RFC 2131) and option overload;
//! - [`options`]: options (RFC 2132, 3396, 3397, 3442, 4702, 5417, 5859);
//! - [`config`]: scope settings;
//! - [`scope`]: allocation, offers, leases and replies, without sockets or clocks;
//! - [`store`]: the lease file.

pub mod config;
pub mod message;
pub mod options;
pub mod scope;
pub mod store;

pub use config::{ScopeConfig, ScopeSettings};
pub use message::Message;
pub use options::{ClientFqdn, DhcpOption, MessageType, Options, Route};
pub use scope::{Event, Lease, Processed, Scope};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DhcpError {
    #[error("truncated DHCP message: {0}")]
    Truncated(String),
    #[error("invalid DHCP message: {0}")]
    Invalid(String),
    #[error("invalid DHCP option: {0}")]
    Option(String),
}

#[doc(hidden)]
pub mod fuzz {
    /// Parses `data`; anything that parses re-encodes and parses back the same.
    pub fn message_roundtrip(data: &[u8]) {
        if let Ok(m) = crate::Message::parse(data)
            && let Ok(wire) = m.encode(1500)
        {
            let Ok(again) = crate::Message::parse(&wire) else {
                panic!("a re-encoded message does not parse");
            };
            // The message type moves first; option order carries no meaning.
            let sorted = |o: &crate::Options| {
                let mut v: Vec<(u8, Vec<u8>)> = o.iter().map(|(c, v)| (c, v.to_vec())).collect();
                v.sort();
                v
            };
            assert_eq!(sorted(&again.options), sorted(&m.options));
            assert_eq!(again.chaddr, m.chaddr);
        }
    }
}
