//! netronym-zone: zone tree, authoritative zones, zone management and persistence, and zone
//! file I/O.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/Zones/*` and
//! `DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs`, and TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ZoneFile.cs` (GPL-3.0), translated to Rust and modified: each module
//! names the files it comes from.

pub mod auth;
pub mod options;
pub mod record;
pub mod store;
pub mod tree;
pub mod zone_file;
