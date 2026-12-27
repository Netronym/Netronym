//! netronym-proto: DNS wire protocol, records and presentation format.
//!
//! Derived from the protocol layer of TechnitiumLibrary (`TechnitiumLibrary.Net/Dns`).

pub mod cookie;
pub mod edns;
pub mod json;
pub mod message;
pub mod name;
pub mod net;
pub mod rdata;
pub mod record;
pub mod serial;
pub mod text;
pub mod tsig;
pub mod types;
pub mod wire;

pub use edns::{ClientSubnet, Edns, EdnsOption};
pub use json::{DnssecStatus, ZoneRecordOptions, format_ttl_string};
pub use message::{HEADER_LEN, Header, MIN_UDP_PAYLOAD_SIZE, Message, MessageError, WireInfo};
pub use name::{Name, NameError};
pub use rdata::Rdata;
pub use record::{Question, ResourceRecord};
pub use serial::Serial;
pub use text::ParseError;
pub use types::{Opcode, Rclass, Rcode, Rtype};
pub use wire::{Reader, WireError, Writer};
