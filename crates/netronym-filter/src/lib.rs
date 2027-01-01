//! Netronym's filtering engine.
//!
//! Rules follow AdGuard's DNS filtering syntax: hosts-file lines, plain domains, adblock-style
//! patterns (`||example.org^`, `@@` exceptions, `/regex/`) and the DNS modifiers `$client`,
//! `$ctag`, `$dnstype`, `$dnsrewrite`, `$denyallow`, `$important` and `$badfilter`.
//!
//! Derived from urlfilter v0.23.4 `rules/*.go`, `dnsengine.go`, `dnsresult.go` and `dnsrewrite.go`
//! and AdGuard Home `internal/filtering/filtering.go` and `internal/filtering/dnsrewrite.go`
//! (GPL-3.0), translated to Rust and modified.
//!
//! Differences from them are listed in `docs/DIFFERENCES.md` ("Filtering").
//!
//! - [`rule`]: parsing one rule line.
//! - [`engine`]: an index over many rule lists, matching one request.
//! - [`check`]: the allow/block/rewrite decision of the rules.
//! - [`clients`], [`policy`]: clients, groups and their settings.
//! - [`filtering`]: the whole decision for a query: rewrite table, hosts files, rules, blocked
//!   services ([`services`], with [`schedule`]d pauses) and [`safesearch`].
//! - [`rewrites`], [`hosts`]: the DNS rewrite table and hosts files.
//! - [`listfile`]: cleaning a downloaded filter list.
//! - [`catalog`]: the list and service catalogs (parsing, validation, merging).

pub mod catalog;
pub mod check;
pub mod clients;
pub mod engine;
pub mod features;
pub mod filtering;
pub mod hosts;
pub mod listfile;
mod pattern;
pub mod pause;
pub mod policy;
pub mod rewrite;
pub mod rewrites;
pub mod rule;
pub mod safesearch;
pub mod schedule;
pub mod services;

/// For the fuzz targets only.
#[doc(hidden)]
pub mod fuzz {
    /// The first of `hosts` (lowercase) on which the `||domain^` fast path and the regular
    /// expression it stands for disagree; `None` when they agree or `pattern` doesn't take the
    /// fast path.
    pub fn domain_fast_path_disagrees<'h>(pattern: &str, hosts: &[&'h str]) -> Option<&'h str> {
        let m = crate::pattern::Matcher::new(pattern);
        let crate::pattern::Matcher::Domain(_) = m else {
            return None;
        };
        let re = regex::Regex::new(&format!("(?i){}", crate::pattern::to_regex(pattern))).ok()?;
        hosts.iter().copied().find(|h| {
            let url = format!("http://{h}");
            m.matches(pattern, h, &url) != re.is_match(&url)
        })
    }
}

pub use check::{Filter, MatchedRule, Reason, RewriteAnswer, Verdict};
pub use clients::{
    ClientConfig, ClientInfo, DeviceClass, GroupConfig, RuntimeClients, RuntimeSource,
    is_object_id, parse_mac,
};
pub use engine::{Engine, EngineStats, ListSet, MatchResult, Request, TracedRule};
pub use filtering::{
    Effective, Filtering, FilteringConfig, ListContent, ListKind, ListMode, PreviewList,
    PreviewSource,
};
pub use hosts::HostsTable;
pub use pause::{Pause, PauseTable, PauseTarget, PausedBy, Pauses};
pub use policy::{BlockedServices, BlockingMode, Policy};
pub use rewrite::DnsRewrite;
pub use rule::{HostRule, ListId, NetworkRule, Rule, RuleError};
