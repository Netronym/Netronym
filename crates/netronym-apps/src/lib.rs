//! Netronym's compiled-in DNS apps, with the names, class paths and `dnsApp.config` formats of
//! Technitium DNS Server's apps, each behind a cargo feature. [`CATALOG`] lists the apps
//! of this build for [`netronym_server::apps::AppManager`]. Every app of the build is always
//! available and runs with its `dnsApp.config`, or its default without one.
//!
//! Features Netronym builds in instead of apps (DNS64, rebinding protection, AAAA filtering,
//! request dropping, query logs, log export) are not here; see `docs/DIFFERENCES.md`.

use netronym_proto::{Message, ResourceRecord};
use netronym_server::apps::AppDescriptor;

#[cfg(feature = "auto-ptr")]
pub mod auto_ptr;
#[cfg(feature = "dns-block-list")]
pub mod dns_block_list;
#[cfg(feature = "failover")]
pub mod failover;
#[cfg(feature = "geo")]
pub mod geo;
#[cfg(feature = "no-data")]
pub mod no_data;
#[cfg(feature = "split-horizon")]
pub mod split_horizon;
pub mod util;
#[cfg(feature = "weighted-round-robin")]
pub mod weighted_round_robin;
#[cfg(feature = "what-is-my-dns")]
pub mod what_is_my_dns;
#[cfg(feature = "wild-ip")]
pub mod wild_ip;
#[cfg(feature = "zone-alias")]
pub mod zone_alias;

/// The apps of this build.
pub static CATALOG: &[AppDescriptor] = &[
    #[cfg(feature = "auto-ptr")]
    auto_ptr::DESCRIPTOR,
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
    #[cfg(feature = "split-horizon")]
    split_horizon::DESCRIPTOR,
    #[cfg(feature = "weighted-round-robin")]
    weighted_round_robin::DESCRIPTOR,
    #[cfg(feature = "what-is-my-dns")]
    what_is_my_dns::DESCRIPTOR,
    #[cfg(feature = "wild-ip")]
    wild_ip::DESCRIPTOR,
    #[cfg(feature = "zone-alias")]
    zone_alias::DESCRIPTOR,
];

/// The usual app answer: authoritative, echoing RD, with RA as given.
pub(crate) fn answer(request: &Message, ra: bool, answers: Vec<ResourceRecord>) -> Message {
    util::answer(request, ra, answers)
}
