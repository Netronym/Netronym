//! netronym-resolver: the resolver cache, iterative resolution from the root, and forwarding.
//!
//! Derived from TechnitiumLibrary `Dns/DnsClient.cs` (`RecursiveResolveAsync` and the cached
//! `ResolveAsync`), `Dns/DnsCache.cs`, `named.root`, and the server's `CacheZoneManager.cs`,
//! `CacheZone.cs` and `ResolverPrefetchDnsCache.cs`. The request-level orchestration (request
//! coalescing, serve-stale timing, prefetch triggers, forwarder selection) lives in
//! `netronym-server`.

pub mod anchors;
pub mod cache;
pub mod forward;
pub mod recursive;
pub mod roothints;
pub mod validate;

pub use cache::{CacheSettings, DnsCache, ExtendedError, QueryOptions};
pub use forward::{forward_resolve, forward_resolve_within};
pub use recursive::{
    LocalRoot, PrefetchCache, RecursiveHostResolver, RecursiveResolver, RecursiveSettings,
    Resolution, ResolveError, ResolveErrorKind, ResolverCache, ResolverContext, ValidationStep,
};
