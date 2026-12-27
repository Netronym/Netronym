//! Filtering settings, set globally, per group and per client .
//!
//! Every field is optional at every level: a client's own value wins, then its group's, then
//! the global one, then the built-in default. Custom `rules` and `rewrites` add up instead:
//! a group's or client's entries come on top of the inherited ones, and for rewrites the most
//! specific level that names a domain decides it.

use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::features::{Dns64Config, FilterAaaaConfig, NxdomainOverrideConfig, RebindingConfig};
use crate::rewrites::Rewrite;
use crate::rule::ListId;
use crate::safesearch::SafeSearch;
use crate::schedule::Schedule;

/// Settings at one level.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Rule filtering (lists, custom rules, rewrites, hosts files) on or off. Default on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filtering: Option<bool>,
    /// The filter lists (allow and block) that apply, by id. Default: every enabled list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists: Option<Vec<ListId>>,
    /// Custom rules, added to the inherited ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<String>,
    /// DNS rewrites, added to the inherited ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrites: Vec<Rewrite>,
    /// Blocked services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_services: Option<BlockedServices>,
    /// Safe search.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_search: Option<SafeSearch>,
    /// How blocked queries are answered. Default [`BlockingMode::Default`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_mode: Option<BlockingMode>,
    /// TTL of blocked answers, seconds. Default 10 (AdGuard Home's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_response_ttl: Option<u32>,
    /// Whether blocked answers carry the Extended DNS Error "Blocked" (RFC 8914). Default yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_error: Option<bool>,
    /// Whether blocked answers say why: a TXT query gets the reason as a TXT record, and the
    /// Extended DNS Error carries it as extra text. Default yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocking_report: Option<bool>,
    /// Upstream servers used instead of the server's own resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstreams: Option<Vec<String>>,
    /// Whether queries are written to the query log. Default yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query_log: Option<bool>,
    /// Whether queries count in the statistics. Default yes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statistics: Option<bool>,
    /// DNS64 for IPv6-only clients. Default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns64: Option<Dns64Config>,
    /// DNS rebinding protection. Default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebinding_protection: Option<RebindingConfig>,
    /// AAAA filtering. Default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter_aaaa: Option<FilterAaaaConfig>,
    /// NXDOMAIN override. Default off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nxdomain_override: Option<NxdomainOverrideConfig>,
}

/// Blocked services and when they are paused.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct BlockedServices {
    /// Service ids (see `netronymd filter services`).
    #[serde(default)]
    pub ids: Vec<String>,
    /// While this schedule covers the current time, the services are not blocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<crate::schedule::ScheduleConfig>))]
    pub pause: Option<Schedule>,
}

/// How blocked queries are answered (AdGuard Home `blocking_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum BlockingMode {
    /// Adblock-style rules: 0.0.0.0 or ::, other types empty; hosts rules: the rule's address.
    #[default]
    Default,
    /// REFUSED.
    Refused,
    /// NXDOMAIN.
    Nxdomain,
    /// 0.0.0.0 or ::, other types empty, for every rule.
    NullIp,
    /// These addresses, other types empty.
    CustomIp {
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        ipv4: Option<Ipv4Addr>,
        #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
        ipv6: Option<Ipv6Addr>,
    },
}

/// Default TTL of blocked answers.
pub const DEFAULT_BLOCKED_TTL: u32 = 10;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toml_form() {
        let p: Policy = toml::from_str(
            r#"filtering = true
               lists = [1, 2]
               rules = ["||ads.example^"]
               rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]
               blocking_mode = { mode = "custom_ip", ipv4 = "192.168.1.1" }
               blocked_services = { ids = ["tiktok"], pause = { time_zone = "UTC", sat = ["10:00-12:00"] } }
               safe_search = { enabled = true, bing = false }"#,
        )
        .unwrap();
        assert_eq!(
            p.blocking_mode,
            Some(BlockingMode::CustomIp {
                ipv4: Some(Ipv4Addr::new(192, 168, 1, 1)),
                ipv6: None
            })
        );
        let ss = p.safe_search.unwrap();
        assert!(ss.enabled && !ss.bing && ss.google);
        assert!(p.rewrites[0].enabled);
        assert!(toml::from_str::<Policy>("unknown = 1").is_err());
        assert_eq!(
            toml::from_str::<Policy>(r#"blocking_mode = { mode = "refused" }"#)
                .unwrap()
                .blocking_mode,
            Some(BlockingMode::Refused)
        );
    }
}
