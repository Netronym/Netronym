//! The code behind Netronym's built-in APP record types and zone aliases (Technitium-compatible
//! app names and class paths), each behind a cargo feature. [`FEATURES`] lists the features of
//! this build for [`netronym_server::recordtypes::RecordTypes`]; they always run, with the
//! settings sections of `netronym.toml`.
//!
//! Derived from Technitium DNS Server `Apps/*` (GPL-3.0), translated to Rust and modified: each
//! built-in record type's module names the app it comes from.
//!
//! Behavior Netronym builds in instead of apps (DNS64, rebinding protection, AAAA filtering,
//! request dropping, query logs, log export) is not here; see `docs/DIFFERENCES.md`.

use netronym_proto::{Message, ResourceRecord};
use netronym_server::recordtypes::Feature;

#[cfg(feature = "dns-block-list")]
pub mod dns_block_list;
#[cfg(feature = "failover")]
pub mod failover;
#[cfg(feature = "geo")]
pub mod geo;
#[cfg(feature = "no-data")]
pub mod no_data;
pub mod util;
#[cfg(feature = "weighted-round-robin")]
pub mod weighted_round_robin;
#[cfg(feature = "what-is-my-dns")]
pub mod what_is_my_dns;
#[cfg(feature = "wild-ip")]
pub mod wild_ip;
#[cfg(feature = "zone-alias")]
pub mod zone_alias;

/// The features of this build.
pub static FEATURES: &[Feature] = &[
    #[cfg(feature = "dns-block-list")]
    dns_block_list::DESCRIPTOR,
    #[cfg(feature = "failover")]
    failover::DESCRIPTOR,
    #[cfg(feature = "geo")]
    geo::CONTINENT,
    #[cfg(feature = "geo")]
    geo::COUNTRY,
    #[cfg(feature = "geo")]
    geo::DISTANCE,
    #[cfg(feature = "no-data")]
    no_data::DESCRIPTOR,
    #[cfg(feature = "weighted-round-robin")]
    weighted_round_robin::DESCRIPTOR,
    #[cfg(feature = "what-is-my-dns")]
    what_is_my_dns::DESCRIPTOR,
    #[cfg(feature = "wild-ip")]
    wild_ip::DESCRIPTOR,
    #[cfg(feature = "zone-alias")]
    zone_alias::DESCRIPTOR,
];

/// The usual answer: authoritative, echoing RD, with RA as given.
pub(crate) fn answer(request: &Message, ra: bool, answers: Vec<ResourceRecord>) -> Message {
    util::answer(request, ra, answers)
}
