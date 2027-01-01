//! The resolver cache.
//!
//! Derived from TechnitiumLibrary `Dns/DnsCache.cs` (`CacheResponse`, record expiry, special cache
//! records) and Technitium DNS Server `DnsServerCore/Dns/ZoneManagers/CacheZoneManager.cs` and
//! `DnsServerCore/Dns/Zones/CacheZone.cs` (ECS-aware entries, serve-stale, eviction,
//! `Query` and `QueryClosestDelegation`). Behavior kept:
//!
//! - TTLs are clamped to `[minimum_ttl, maximum_ttl]` when cached. A record past its TTL is
//!   *stale*; with serve-stale on it is kept for `serve_stale_ttl` more and answered with
//!   `serve_stale_answer_ttl` (RFC 8767), and a stale answer whose refresh failed has its expiry
//!   pushed out by `serve_stale_reset_ttl`.
//! - Negative answers (NXDOMAIN/NODATA) are cached for `min(SOA minimum, SOA TTL)` (RFC 2308),
//!   or `negative_ttl` without an SOA. Failures (SERVFAIL, timeouts, other RCODEs) are cached for
//!   `failure_ttl` (RFC 9520) but never replace a still-valid useful entry. Answers an upstream
//!   flagged as blocked (EDE 15–18) are cached as blocked.
//! - Answer-side NS (`CHILD_NS`) and referral-side NS are kept apart; referrals are cached only
//!   for in-bailiwick NS records with their glue, and glue and answers never loop back to
//!   loopback addresses.
//! - Responses carrying ECS are cached per client network (RFC 7871 section 7.3).
//! - Over `maximum_entries`, stale entries go first, then least recently used ones. A sampled
//!   ghost list of the entries evicted that way estimates what a bigger cache would have hit (see
//!   `cache/sizing.rs`).
//!
//! - Records keep the DNSSEC status the resolver gave them. RRSIGs are kept with the records they
//!   cover, wildcard answers keep the NSEC/NSEC3 proving the expansion, and referrals keep the
//!   NSEC/NSEC3 proving a missing DS. Responses that failed validation are cached as "bad cache"
//!   entries for `failure_ttl`: SERVFAIL, or the original response for requests with CD.
//! - With validation on and DO set, answers carry their RRSIGs and AD is set when every answer
//!   (or, for negative answers, authority) record is secure; records cached while validation was
//!   off are not used.

use std::collections::HashMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::net::Subnet;
use netronym_proto::{
    DnssecStatus, Header, Message, Name, Opcode, Question, Rcode, Rdata, ResourceRecord, Rtype,
};

const MAX_CNAME_HOPS: usize = 16;

/// RFC 8914 info codes used by the cache.
pub const EDE_OTHER: u16 = 0;
pub const EDE_STALE_ANSWER: u16 = 3;
pub const EDE_CACHED_ERROR: u16 = 13;
pub const EDE_BLOCKED: u16 = 15;
pub const EDE_CENSORED: u16 = 16;
pub const EDE_FILTERED: u16 = 17;
pub const EDE_PROHIBITED: u16 = 18;
pub const EDE_STALE_NXDOMAIN_ANSWER: u16 = 19;
pub const EDE_NO_REACHABLE_AUTHORITY: u16 = 22;
pub const EDE_NETWORK_ERROR: u16 = 23;
/// Private code for "blocked by the upstream server".
pub const EDE_BLOCKED_BY_UPSTREAM: u16 = 35;
/// Private code for resolver limits (stack depth, outbound requests).
pub const EDE_RESOLVER_LIMIT_REACHED: u16 = 49153;

/// Cache tuning.
#[derive(Debug, Clone, Copy)]
pub struct CacheSettings {
    pub failure_ttl: u32,
    pub negative_ttl: u32,
    pub minimum_ttl: u32,
    pub maximum_ttl: u32,
    pub serve_stale: bool,
    pub serve_stale_ttl: u32,
    pub serve_stale_answer_ttl: u32,
    pub serve_stale_reset_ttl: u32,
    /// 0 disables the limit.
    pub maximum_entries: u64,
    /// Keep loopback glue.
    pub allow_loopback_glue: bool,
    /// The server validates DNSSEC: DO requests then get
    /// DNSSEC records and AD.
    pub dnssec_validation: bool,
    /// Answer NXDOMAIN/NODATA from validated NSEC/NSEC3 records already cached (RFC 8198).
    pub aggressive_nsec: bool,
    /// Estimate whether a larger or smaller cache would help ([`DnsCache::sizing`]). Fixed when
    /// the cache is built.
    pub sizing_advice: bool,
}

impl Default for CacheSettings {
    fn default() -> Self {
        CacheSettings {
            failure_ttl: 10,
            negative_ttl: 300,
            minimum_ttl: 10,
            maximum_ttl: 7 * 24 * 3600,
            serve_stale: true,
            serve_stale_ttl: 3 * 24 * 3600,
            serve_stale_answer_ttl: 30,
            serve_stale_reset_ttl: 30,
            maximum_entries: 10_000,
            allow_loopback_glue: false,
            dnssec_validation: false,
            aggressive_nsec: true,
            sizing_advice: true,
        }
    }
}

pub use netronym_client::ExtendedError;

#[derive(Debug, Clone, Copy)]
struct Expiry {
    expires: Instant,
    stale_expires: Instant,
    reset: bool,
}

impl Expiry {
    fn new(ttl: u32, s: &CacheSettings, now: Instant) -> Self {
        let expires = now + Duration::from_secs(u64::from(ttl));
        Expiry {
            expires,
            stale_expires: expires + Duration::from_secs(u64::from(s.serve_stale_ttl)),
            reset: false,
        }
    }

    fn is_stale(&self, now: Instant) -> bool {
        now > self.expires
    }

    fn is_expired(&self, serve_stale: bool, now: Instant) -> bool {
        if serve_stale {
            now > self.stale_expires
        } else {
            self.is_stale(now)
        }
    }

    /// The remaining TTL.
    fn remaining(&self, now: Instant, stale_answer_ttl: u32) -> u32 {
        if now > self.stale_expires {
            0
        } else if now > self.expires {
            stale_answer_ttl
        } else {
            let secs = (self.expires - now).as_secs_f64().round();
            secs.min(f64::from(u32::MAX)) as u32
        }
    }

    fn reset(&mut self, secs: u32, now: Instant) {
        self.reset = true;
        self.expires = now + Duration::from_secs(u64::from(secs));
    }
}

#[derive(Debug, Clone)]
struct CachedRecord {
    rr: ResourceRecord,
    exp: Expiry,
    glue: Vec<CachedRecord>,
    /// RRSIGs covering this record's RRset.
    rrsigs: Vec<CachedRecord>,
    /// NSEC/NSEC3 proving a wildcard expansion, or for a referral NS the missing DS, each
    /// with its RRSIGs.
    nsecs: Vec<CachedRecord>,
}

impl CachedRecord {
    fn new(rr: &ResourceRecord, s: &CacheSettings, now: Instant) -> Self {
        let mut rr = rr.clone();
        rr.ttl = rr
            .ttl
            .clamp(s.minimum_ttl, s.maximum_ttl.max(s.minimum_ttl));
        let exp = Expiry::new(rr.ttl, s, now);
        CachedRecord {
            rr,
            exp,
            glue: Vec::new(),
            rrsigs: Vec::new(),
            nsecs: Vec::new(),
        }
    }

    /// This record followed by its RRSIGs (when `dnssec_ok`).
    fn with_rrsigs(&self, dnssec_ok: bool) -> Vec<CachedRecord> {
        let mut v = vec![self.clone()];
        if dnssec_ok {
            v.extend(self.rrsigs.iter().cloned());
        }
        v
    }

    fn output(&self, now: Instant, stale_answer_ttl: u32) -> ResourceRecord {
        let mut rr = self.rr.clone();
        rr.ttl = self.exp.remaining(now, stale_answer_ttl);
        rr
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialKind {
    Negative,
    Failure,
    Blocked,
    /// A response that failed DNSSEC validation.
    Bad,
}

#[derive(Debug, Clone)]
struct Special {
    kind: SpecialKind,
    rcode: Rcode,
    answer: Vec<CachedRecord>,
    authority: Vec<CachedRecord>,
    additional: Vec<CachedRecord>,
    options: Vec<EdnsOption>,
}

impl Special {
    fn is_failure(&self) -> bool {
        matches!(self.kind, SpecialKind::Failure | SpecialKind::Bad)
    }

    fn rcode(&self) -> Rcode {
        match self.kind {
            SpecialKind::Failure | SpecialKind::Bad => Rcode::SERVFAIL,
            _ if matches!(
                self.rcode,
                Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
            ) =>
            {
                self.rcode
            }
            _ => Rcode::SERVFAIL,
        }
    }
}

#[derive(Debug, Clone)]
enum Data {
    Records(Vec<CachedRecord>),
    Special(Box<Special>, Expiry),
}

#[derive(Debug, Clone)]
struct RRset {
    data: Data,
    ecs: Option<Subnet>,
    last_used: LastUsed,
}

/// When an entry last answered, for evicting the least recently used. Atomic, so lookups can
/// update it under the cache's read lock.
#[derive(Debug, Default)]
struct LastUsed(std::sync::atomic::AtomicU64);

fn epoch() -> Instant {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

impl LastUsed {
    fn new(t: Instant) -> Self {
        let l = LastUsed::default();
        l.set(t);
        l
    }

    fn set(&self, t: Instant) {
        let ns = u64::try_from(t.saturating_duration_since(epoch()).as_nanos()).unwrap_or(u64::MAX);
        self.0.store(ns, std::sync::atomic::Ordering::Relaxed);
    }

    fn get(&self) -> Instant {
        epoch() + Duration::from_nanos(self.0.load(std::sync::atomic::Ordering::Relaxed))
    }
}

impl Clone for LastUsed {
    fn clone(&self) -> Self {
        LastUsed::new(self.get())
    }
}

impl RRset {
    fn is_special(&self) -> bool {
        matches!(self.data, Data::Special(..))
    }

    fn is_expired(&self, serve_stale: bool, now: Instant) -> bool {
        match &self.data {
            Data::Records(r) => r.iter().any(|c| c.exp.is_expired(serve_stale, now)),
            Data::Special(_, e) => e.is_expired(serve_stale, now),
        }
    }

    fn is_stale(&self, now: Instant) -> bool {
        match &self.data {
            Data::Records(r) => r.iter().any(|c| c.exp.is_stale(now)),
            Data::Special(_, e) => e.is_stale(now),
        }
    }

    /// Until when the entry is fresh: the earliest record's expiry. Serve-stale is left out
    /// because only an unexpired record counts as a hit for a client.
    fn servable_until(&self) -> Instant {
        match &self.data {
            Data::Records(r) => r.iter().map(|c| c.exp.expires).min().unwrap_or_else(epoch),
            Data::Special(_, e) => e.expires,
        }
    }

    fn records(&self) -> Option<&[CachedRecord]> {
        match &self.data {
            Data::Records(r) => Some(r),
            Data::Special(..) => None,
        }
    }

    fn first_rdata_is(&self, f: impl Fn(&Rdata) -> bool) -> bool {
        self.records()
            .and_then(|r| r.first())
            .is_some_and(|c| f(&c.rr.rdata))
    }
}

type Entries = HashMap<Rtype, RRset>;

/// Told about each entry `remove_where` drops: its zone, ECS network, type and data.
type OnRemoved<'a> = dyn FnMut(&Name, Option<Subnet>, Rtype, &RRset) + 'a;

#[derive(Debug, Default, Clone)]
struct CacheZone {
    entries: Entries,
    ecs_entries: HashMap<Subnet, Entries>,
}

impl CacheZone {
    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.ecs_entries.is_empty()
    }

    fn total(&self) -> usize {
        self.entries.len() + self.ecs_entries.values().map(HashMap::len).sum::<usize>()
    }

    /// Picks the entry set for a request subnet: among cached networks containing the client, the
    /// one with the shortest prefix.
    fn entries_for(&self, ecs: Option<Subnet>) -> Option<&Entries> {
        let Some(req) = ecs else {
            return Some(&self.entries);
        };
        let key = self.ecs_key(req)?;
        self.ecs_entries.get(&key)
    }

    fn entries_for_mut(&mut self, ecs: Option<Subnet>) -> Option<&mut Entries> {
        let Some(req) = ecs else {
            return Some(&mut self.entries);
        };
        let key = self.ecs_key(req)?;
        self.ecs_entries.get_mut(&key)
    }

    fn ecs_key(&self, req: Subnet) -> Option<Subnet> {
        self.ecs_entries
            .keys()
            .filter(|k| k.prefix() <= req.prefix() && (**k == req || k.contains(req.address())))
            .min_by_key(|k| k.prefix())
            .copied()
    }
}

/// What a lookup found for one type.
#[derive(Debug, Clone)]
enum Found {
    Records(Vec<CachedRecord>, Option<Subnet>),
    Special(Box<Special>, Expiry, Option<Subnet>),
}

struct Inner {
    zones: HashMap<Name, CacheZone>,
    total: i64,
    /// The highest `total` since start.
    peak: i64,
    denial: aggressive::DenialIndex,
}

/// A lookup's hold on the cache: lookups only read (many at once); resetting stale entries'
/// expiry (after a failed refresh) writes.
enum Access<'a> {
    Read(&'a Inner),
    Write(&'a mut Inner),
}

impl Access<'_> {
    fn r(&self) -> &Inner {
        match self {
            Access::Read(g) => g,
            Access::Write(g) => g,
        }
    }

    fn w(&mut self) -> Option<&mut Inner> {
        match self {
            Access::Write(g) => Some(g),
            Access::Read(_) => None,
        }
    }
}

/// The cache shared by the resolver and the server.
pub struct DnsCache {
    inner: RwLock<Inner>,
    settings: RwLock<CacheSettings>,
    udp_payload_size: u16,
    sizing: Option<Box<Sizing>>,
}

/// What the size estimate keeps ([`DnsCache::note_lookup`], [`DnsCache::sizing`]).
struct Sizing {
    hits: AtomicU64,
    misses: AtomicU64,
    ghosts: Mutex<sizing::Ghosts>,
    hasher: std::hash::RandomState,
}

impl Sizing {
    /// Fingerprint of an entry's key. `Name` hashes case-insensitively.
    fn fp(&self, name: &Name, rtype: Rtype) -> u64 {
        self.hasher.hash_one((name, rtype))
    }

    fn ghosts(&self) -> std::sync::MutexGuard<'_, sizing::Ghosts> {
        self.ghosts.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Seconds since the cache epoch, saturating.
fn secs_since_epoch(t: Instant) -> u32 {
    u32::try_from(t.saturating_duration_since(epoch()).as_secs()).unwrap_or(u32::MAX)
}

impl std::fmt::Debug for DnsCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsCache")
            .field("entries", &self.total_entries())
            .finish()
    }
}

/// Options for [`DnsCache::query`].
#[derive(Debug, Clone, Copy, Default)]
pub struct QueryOptions {
    /// Answer from stale records too (RFC 8767).
    pub serve_stale: bool,
    /// Without an answer, return the closest cached delegation as a referral.
    pub find_closest_name_servers: bool,
    /// Push stale records' expiry out by `serve_stale_reset_ttl` (after a failed refresh).
    pub reset_expiry: bool,
}

fn widest(a: Option<Subnet>, b: Option<Subnet>) -> Option<Subnet> {
    match (a, b) {
        (Some(x), Some(y)) => Some(if y.prefix() > x.prefix() { y } else { x }),
        (x, y) => x.or(y),
    }
}

fn lower(name: &Name) -> Name {
    name.to_lowercase()
}

fn filter_answer_dnssec(r: &[CachedRecord]) -> impl Iterator<Item = &CachedRecord> {
    r.iter().filter(|c| c.rr.rtype != Rtype::RRSIG)
}

fn filter_authority_dnssec(r: &[CachedRecord]) -> impl Iterator<Item = &CachedRecord> {
    r.iter().filter(|c| {
        !matches!(
            c.rr.rtype,
            Rtype::DS | Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3
        )
    })
}

/// The ECS subnet a response applies to, given the request's: the response's option, or the
/// shadow option the client set when the response had none.
pub fn response_scope(request_ecs: Option<&ClientSubnet>, response: &Message) -> Option<Subnet> {
    let req = request_ecs?;
    let resp_ecs = response.edns.as_ref().and_then(|e| {
        e.options.iter().find_map(|o| match o {
            EdnsOption::ClientSubnet(c) => Some(c),
            _ => None,
        })
    });
    Some(match resp_ecs {
        Some(c)
            if c.family() == req.family()
                && c.source_prefix == req.source_prefix
                && c.address == req.address =>
        {
            Subnet::new(c.address, c.source_prefix.min(c.scope_prefix))
        }
        // Missing or mismatched ECS: treat as scope 0 (RFC 7871 section 7.3.1).
        _ => Subnet::new(req.address, 0),
    })
}

pub fn is_blocked_response(m: &Message, client_errors: &[ExtendedError]) -> bool {
    if !m.header.rd || m.header.aa {
        return false;
    }
    let edns_blocked = m.edns.as_ref().is_some_and(|e| {
        e.options.iter().any(|o| {
            matches!(o, EdnsOption::ExtendedError { info_code, .. }
                if matches!(*info_code, EDE_BLOCKED | EDE_CENSORED | EDE_FILTERED | EDE_PROHIBITED))
        })
    });
    edns_blocked || client_errors.iter().any(|e| e.info_code == EDE_BLOCKED)
}

/// The first authority record that is not a DNSSEC record.
pub fn first_authority(m: &Message) -> Option<&ResourceRecord> {
    m.authority
        .iter()
        .find(|r| {
            !matches!(
                r.rtype,
                Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3 | Rtype::DS
            )
        })
        .or(m.authority.first())
}

impl DnsCache {
    pub fn new(settings: CacheSettings, udp_payload_size: u16) -> Self {
        DnsCache {
            inner: RwLock::new(Inner {
                zones: HashMap::new(),
                total: 0,
                peak: 0,
                denial: aggressive::DenialIndex::default(),
            }),
            sizing: settings.sizing_advice.then(|| {
                Box::new(Sizing {
                    hits: AtomicU64::new(0),
                    misses: AtomicU64::new(0),
                    ghosts: Mutex::new(sizing::Ghosts::default()),
                    hasher: std::hash::RandomState::new(),
                })
            }),
            settings: RwLock::new(settings),
            udp_payload_size,
        }
    }

    /// The outcome of a client-path lookup, for the size estimate: a miss for a key that was
    /// evicted for capacity and would still have been servable counts as a hit a larger cache
    /// would have had. One relaxed increment on a hit; nothing when sizing is off.
    pub fn note_lookup(&self, q: &Question, ecs: bool, hit: bool) {
        let Some(sz) = &self.sizing else {
            return;
        };
        if hit {
            sz.hits.fetch_add(1, Ordering::Relaxed);
            return;
        }
        sz.misses.fetch_add(1, Ordering::Relaxed);
        // ECS entries are keyed by the response scope, never by the client's subnet.
        if ecs {
            return;
        }
        let max = self.settings().maximum_entries;
        if max == 0 {
            return;
        }
        let now_s = secs_since_epoch(Instant::now());
        // A cached CNAME answers any type.
        let cname = (q.qtype != Rtype::CNAME).then_some(Rtype::CNAME);
        for t in std::iter::once(q.qtype).chain(cname) {
            let fp = sz.fp(&q.name, t);
            if sizing::sampled(fp) {
                sz.ghosts().missed(fp, now_s, max);
            }
        }
    }

    /// The counters behind the size advice; `None` when sizing is off.
    pub fn sizing(&self) -> Option<SizingStats> {
        let sz = self.sizing.as_ref()?;
        let (entries, peak) = {
            let g = self.read();
            (g.total.max(0) as u64, g.peak.max(0) as u64)
        };
        let (evictions, sampled_hits) = {
            let g = sz.ghosts();
            (g.evictions(), g.hits())
        };
        let mut extra_hits = [0; 3];
        let mut sum = 0;
        for (out, h) in extra_hits.iter_mut().zip(sampled_hits) {
            sum += h << sizing::SAMPLE_SHIFT;
            *out = sum;
        }
        Some(SizingStats {
            hits: sz.hits.load(Ordering::Relaxed),
            misses: sz.misses.load(Ordering::Relaxed),
            evictions,
            extra_hits,
            entries,
            peak_entries: peak,
            maximum_entries: self.settings().maximum_entries,
        })
    }

    pub fn settings(&self) -> CacheSettings {
        *self.settings.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_settings(&self, s: CacheSettings) {
        *self.settings.write().unwrap_or_else(|e| e.into_inner()) = s;
    }

    fn lock(&self) -> std::sync::RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Inner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `f` under the read lock, or the write lock when it must change entries.
    fn with_access<R>(&self, write: bool, f: impl FnOnce(&mut Access<'_>) -> R) -> R {
        if write {
            f(&mut Access::Write(&mut self.lock()))
        } else {
            f(&mut Access::Read(&self.read()))
        }
    }

    pub fn total_entries(&self) -> u64 {
        self.read().total.max(0) as u64
    }

    pub fn flush(&self) {
        let mut g = self.lock();
        g.zones.clear();
        g.total = 0;
        g.denial.clear();
        if let Some(sz) = &self.sizing {
            sz.ghosts().clear();
        }
    }

    /// Removes the entries for one name and type (all client networks).
    pub fn delete_rrset(&self, name: &Name, rtype: Rtype) -> bool {
        let mut g = self.lock();
        let Some(z) = g.zones.get_mut(&lower(name)) else {
            return false;
        };
        let mut removed = i64::from(z.entries.remove(&rtype).is_some());
        for e in z.ecs_entries.values_mut() {
            removed += i64::from(e.remove(&rtype).is_some());
        }
        z.ecs_entries.retain(|_, e| !e.is_empty());
        if z.is_empty() {
            g.zones.remove(&lower(name));
        }
        g.total = (g.total - removed).max(0);
        removed > 0
    }

    /// Removes a name and everything below it.
    pub fn delete_zone(&self, name: &Name) -> bool {
        let mut g = self.lock();
        let keys: Vec<Name> = g
            .zones
            .keys()
            .filter(|k| k.is_subdomain_of(name))
            .cloned()
            .collect();
        let mut removed = 0;
        for k in &keys {
            if let Some(z) = g.zones.remove(k) {
                removed += z.total() as i64;
            }
        }
        g.total = (g.total - removed).max(0);
        g.denial.delete_zone(name);
        !keys.is_empty()
    }

    // ---- storing ----

    fn set_rrset(
        &self,
        g: &mut Inner,
        name: &Name,
        rtype: Rtype,
        rrset: RRset,
        s: &CacheSettings,
        now: Instant,
    ) {
        let zone = g.zones.entry(lower(name)).or_default();
        let entries = match rrset.ecs {
            None => &mut zone.entries,
            Some(net) => zone.ecs_entries.entry(net).or_default(),
        };
        if let Data::Special(spl, _) = &rrset.data {
            if spl.is_failure()
                && let Some(existing) = entries.get(&rtype)
                && !existing.is_expired(s.serve_stale, now)
            {
                match &existing.data {
                    Data::Special(old, _) if old.is_failure() => {}
                    // Never overwrite a useful record with a failure.
                    _ => return,
                }
            } else if !spl.is_failure()
                && s.serve_stale
                && !matches!(rtype, Rtype::CNAME | Rtype::SOA | Rtype::NS | Rtype::DS)
                && entries.get(&Rtype::CNAME).is_some_and(|c| {
                    c.first_rdata_is(|r| matches!(r, Rdata::Cname(_))) && c.is_stale(now)
                })
            {
                // A stale CNAME would shadow the new entry under serve-stale.
                entries.remove(&Rtype::CNAME);
            }
            if rtype == Rtype::NS
                && entries.get(&Rtype::CHILD_NS).is_some_and(|c| {
                    c.first_rdata_is(|r| matches!(r, Rdata::Ns(_))) && c.is_stale(now)
                })
            {
                entries.remove(&Rtype::CHILD_NS);
            }
        }
        if entries.insert(rtype, rrset).is_none() {
            g.total += 1;
            g.peak = g.peak.max(g.total);
        }
    }

    fn special_rrset(
        kind: SpecialKind,
        ttl: u32,
        response: &Message,
        client_errors: &[ExtendedError],
        ecs: Option<Subnet>,
        s: &CacheSettings,
        now: Instant,
    ) -> RRset {
        let conv = |rrs: &[ResourceRecord]| {
            rrs.iter()
                .map(|r| CachedRecord::new(r, s, now))
                .collect::<Vec<_>>()
        };
        let mut options: Vec<EdnsOption> = response
            .edns
            .as_ref()
            .map(|e| {
                e.options
                    .iter()
                    .filter(|o| matches!(o, EdnsOption::ExtendedError { .. }))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        for e in client_errors {
            let o = e.option();
            if !options.contains(&o) {
                options.push(o);
            }
        }
        if !matches!(
            response.rcode,
            Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
        ) {
            options.push(EdnsOption::ExtendedError {
                info_code: EDE_CACHED_ERROR,
                extra_text: response
                    .questions
                    .first()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
            });
        }
        let ttl = ttl.clamp(s.minimum_ttl, s.maximum_ttl.max(s.minimum_ttl));
        RRset {
            data: Data::Special(
                Box::new(Special {
                    kind,
                    rcode: response.rcode,
                    answer: conv(&response.answers),
                    authority: conv(&response.authority),
                    additional: conv(&response.additional),
                    options,
                }),
                Expiry::new(ttl, s, now),
            ),
            ecs,
            last_used: LastUsed::new(now),
        }
    }

    /// Caches a special entry for every question of `response`.
    #[allow(clippy::too_many_arguments)]
    fn cache_special(
        &self,
        g: &mut Inner,
        kind: SpecialKind,
        ttl: u32,
        response: &Message,
        client_errors: &[ExtendedError],
        ecs: Option<Subnet>,
        s: &CacheSettings,
        now: Instant,
    ) {
        for q in &response.questions {
            let rrset = Self::special_rrset(kind, ttl, response, client_errors, ecs, s, now);
            if matches!(kind, SpecialKind::Failure | SpecialKind::Bad)
                && let Some(Data::Special(spl, _)) = g
                    .zones
                    .get(&lower(&q.name))
                    .and_then(|z| match ecs {
                        None => z.entries.get(&q.qtype),
                        Some(n) => z.ecs_entries.get(&n).and_then(|e| e.get(&q.qtype)),
                    })
                    .map(|r| &r.data)
                && spl.is_failure()
            {
                // Keep earlier extended errors.
                let mut rrset = rrset;
                if let Data::Special(new, _) = &mut rrset.data {
                    for o in &spl.options {
                        if !new.options.contains(o) {
                            new.options.push(o.clone());
                        }
                    }
                }
                self.set_rrset(g, &q.name, q.qtype, rrset, s, now);
                continue;
            }
            self.set_rrset(g, &q.name, q.qtype, rrset, s, now);
        }
    }

    /// Caches a response. `zone_cut` is the delegation the
    /// response came from during recursion; `None` for responses from forwarders. `ecs` is the
    /// network the response applies to (see [`response_scope`]). `client_errors` are extended
    /// errors noted while resolving.
    pub fn cache_response(
        &self,
        response: &Message,
        zone_cut: Option<&Name>,
        ecs: Option<Subnet>,
        client_errors: &[ExtendedError],
    ) {
        if !response.header.qr || response.header.tc || response.questions.is_empty() {
            return;
        }
        let s = self.settings();
        let now = Instant::now();
        let mut g = self.lock();

        if is_blocked_response(response, client_errors) {
            let ttl = response
                .answers
                .iter()
                .map(|r| r.ttl)
                .min()
                .unwrap_or(s.negative_ttl);
            let mut errors = client_errors.to_vec();
            for q in &response.questions {
                errors.push(ExtendedError::new(
                    EDE_BLOCKED_BY_UPSTREAM,
                    format!("{} was blocked by upstream server", q.name.to_lowercase()),
                ));
            }
            self.cache_special(
                &mut g,
                SpecialKind::Blocked,
                ttl,
                response,
                &errors,
                ecs,
                &s,
                now,
            );
            return;
        }
        if !matches!(
            response.rcode,
            Rcode::NOERROR | Rcode::NXDOMAIN | Rcode::YXDOMAIN
        ) {
            self.cache_special(
                &mut g,
                SpecialKind::Failure,
                s.failure_ttl,
                response,
                client_errors,
                ecs,
                &s,
                now,
            );
            return;
        }

        let mut cachable: Vec<CachedRecord> = Vec::new();
        // Each RRSIG is attached to the first record of the RRset it covers.
        let with_sigs = |r: &ResourceRecord, section: &[ResourceRecord]| -> CachedRecord {
            let mut c = CachedRecord::new(r, &s, now);
            let first = section
                .iter()
                .find(|x| x.rtype == r.rtype && x.name == r.name)
                .is_some_and(|x| std::ptr::eq(x, r));
            if first {
                c.rrsigs = section
                    .iter()
                    .filter(|x| {
                        x.name == r.name
                            && matches!(&x.rdata, Rdata::Rrsig(sig) if sig.type_covered == r.rtype)
                    })
                    .map(|x| CachedRecord::new(x, &s, now))
                    .collect();
            }
            c
        };
        let proofs: Vec<CachedRecord> = response
            .authority
            .iter()
            .filter(|r| matches!(r.rtype, Rtype::NSEC | Rtype::NSEC3))
            .map(|r| with_sigs(r, &response.authority))
            .collect();
        let answer_record = |r: &ResourceRecord| -> CachedRecord {
            let mut c = with_sigs(r, &response.answers);
            let wildcard = c.rrsigs.iter().any(|sig| match &sig.rr.rdata {
                Rdata::Rrsig(x) => netronym_dnssec::rrsig::label_count(&sig.rr.name) > x.labels,
                _ => false,
            });
            if wildcard {
                c.nsecs = proofs.clone();
            }
            c
        };
        // Glue without a status (records cached outside the resolver) is usable.
        let usable_glue = |a: &ResourceRecord, indeterminate_ok: bool| match a.dnssec {
            DnssecStatus::Unknown
            | DnssecStatus::Disabled
            | DnssecStatus::Secure
            | DnssecStatus::Insecure => true,
            DnssecStatus::Indeterminate => indeterminate_ok,
            _ => false,
        };
        let glue_for = |target: &Name,
                        types: &[Rtype],
                        skip_loopback: bool,
                        statuses: Option<bool>|
         -> Vec<CachedRecord> {
            response
                .additional
                .iter()
                .filter(|a| a.name == *target && types.contains(&a.rtype))
                .filter(|a| statuses.is_none_or(|ind| usable_glue(a, ind)))
                .filter(|a| {
                    !skip_loopback
                        || s.allow_loopback_glue
                        || match &a.rdata {
                            Rdata::A(ip) => !ip.is_loopback(),
                            Rdata::Aaaa(ip) => !ip.is_loopback(),
                            _ => true,
                        }
                })
                .map(|a| with_sigs(a, &response.additional))
                .collect()
        };
        let mut dname_owners: Vec<Name> = Vec::new();
        for q in &response.questions {
            let mut qname = q.name.clone();
            for a in &response.answers {
                if a.name == qname {
                    let wanted = q.qtype == a.rtype || q.qtype == Rtype::ANY;
                    match &a.rdata {
                        Rdata::Cname(target) => {
                            cachable.push(answer_record(a));
                            qname = target.clone();
                        }
                        Rdata::Ns(target) if wanted => {
                            // Answer-side NS is stored as CHILD_NS.
                            let mut c = answer_record(a);
                            c.glue = glue_for(target, &[Rtype::A, Rtype::AAAA], true, Some(true));
                            c.rr.rtype = Rtype::CHILD_NS;
                            cachable.push(c);
                        }
                        Rdata::Mx(mx) if wanted => {
                            let mut c = answer_record(a);
                            c.glue = glue_for(
                                &mx.exchange,
                                &[Rtype::A, Rtype::AAAA],
                                false,
                                Some(false),
                            );
                            cachable.push(c);
                        }
                        Rdata::Srv(srv) if wanted => {
                            let mut c = answer_record(a);
                            c.glue =
                                glue_for(&srv.target, &[Rtype::A, Rtype::AAAA], false, Some(false));
                            cachable.push(c);
                        }
                        Rdata::Svcb(svcb) | Rdata::Https(svcb)
                            if wanted || (q.qtype == Rtype::SVCB || q.qtype == Rtype::HTTPS) =>
                        {
                            let mut c = answer_record(a);
                            let target = if svcb.priority == 0 {
                                (!svcb.target.is_root() && svcb.target != a.name)
                                    .then(|| svcb.target.clone())
                            } else if svcb.target.is_root() {
                                Some(a.name.clone())
                            } else {
                                Some(svcb.target.clone())
                            };
                            if let Some(t) = target {
                                c.glue = glue_for(
                                    &t,
                                    &[Rtype::A, Rtype::AAAA, Rtype::SVCB, Rtype::HTTPS],
                                    false,
                                    Some(false),
                                );
                            }
                            cachable.push(c);
                        }
                        _ if wanted => cachable.push(answer_record(a)),
                        _ => {}
                    }
                } else if a.rtype == Rtype::DNAME && qname.is_subdomain_of(&a.name) {
                    dname_owners.push(a.name.clone());
                    cachable.push(answer_record(a));
                }
            }
        }

        if let Some(first) = first_authority(response) {
            match &first.rdata {
                Rdata::Soa(soa) => {
                    if response.answers.is_empty() {
                        let ttl = soa.minimum.min(first.ttl);
                        if s.dnssec_validation && s.aggressive_nsec {
                            g.denial.add_negative(&response.authority, &s, now);
                        }
                        self.cache_special(
                            &mut g,
                            SpecialKind::Negative,
                            ttl,
                            response,
                            client_errors,
                            ecs,
                            &s,
                            now,
                        );
                    } else if zone_cut.is_none()
                        && let Some(Rdata::Cname(target)) = response.last_answer().map(|r| &r.rdata)
                        && target.is_subdomain_of(&first.name)
                    {
                        // From a forwarder: the CNAME target's negative answer is in this response.
                        for q in &response.questions {
                            let mut synth = response.clone();
                            synth.questions = vec![Question {
                                name: target.clone(),
                                qtype: q.qtype,
                                qclass: q.qclass,
                            }];
                            synth = netronym_client::client::sanitize_answer_for_qname(synth);
                            let ttl = soa.minimum.min(first.ttl);
                            self.cache_special(
                                &mut g,
                                SpecialKind::Negative,
                                ttl,
                                &synth,
                                client_errors,
                                ecs,
                                &s,
                                now,
                            );
                        }
                    }
                }
                Rdata::Ns(_) if response.answers.is_empty() => {
                    let mut referral = true;
                    if let Some(cut) = zone_cut {
                        'outer: for q in &response.questions {
                            for a in response.authority.iter().filter(|a| a.rtype == Rtype::NS) {
                                if a.name == *cut {
                                    // A "referral" to the zone we asked: cache as negative, not as NS.
                                    let mut empty = response.clone();
                                    empty.answers.clear();
                                    empty.authority.clear();
                                    empty.additional.clear();
                                    empty.questions = vec![q.clone()];
                                    self.cache_special(
                                        &mut g,
                                        SpecialKind::Negative,
                                        s.negative_ttl,
                                        &empty,
                                        client_errors,
                                        ecs,
                                        &s,
                                        now,
                                    );
                                    referral = false;
                                    break 'outer;
                                }
                                if !cut.is_root() && !a.name.is_subdomain_of(cut) {
                                    // Out of bailiwick: do not cache.
                                    referral = false;
                                    break 'outer;
                                }
                            }
                        }
                    } else {
                        referral = false;
                    }
                    if referral {
                        let first_ns = response.authority.iter().position(|r| r.rtype == Rtype::NS);
                        for (i, a) in response.authority.iter().enumerate() {
                            match &a.rdata {
                                Rdata::Ns(target)
                                    if response
                                        .questions
                                        .iter()
                                        .any(|q| q.name.is_subdomain_of(&a.name)) =>
                                {
                                    let mut c = with_sigs(a, &response.authority);
                                    c.glue = glue_for(target, &[Rtype::A, Rtype::AAAA], true, None);
                                    if Some(i) == first_ns {
                                        // Proof that the delegation has no DS.
                                        c.nsecs = proofs.clone();
                                    }
                                    cachable.push(c);
                                }
                                Rdata::Ds(_) => cachable.push(with_sigs(a, &response.authority)),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if response.answers.is_empty() {
            self.cache_special(
                &mut g,
                SpecialKind::Negative,
                s.negative_ttl,
                response,
                client_errors,
                ecs,
                &s,
                now,
            );
        }

        // Group by owner and type; synthesized CNAMEs under a DNAME are not cached.
        let mut groups: Vec<((Name, Rtype), Vec<CachedRecord>)> = Vec::new();
        for c in cachable {
            if c.rr.rtype == Rtype::CNAME
                && dname_owners
                    .iter()
                    .any(|d| c.rr.name != *d && c.rr.name.is_subdomain_of(d))
            {
                continue;
            }
            let key = (lower(&c.rr.name), c.rr.rtype);
            let mut c = c;
            if c.rr.rtype == Rtype::CHILD_NS {
                c.rr.rtype = Rtype::NS;
            }
            match groups.iter_mut().find(|(k, _)| *k == key) {
                Some((_, v)) => {
                    if !v.iter().any(|x| x.rr.rdata == c.rr.rdata) {
                        v.push(c);
                    }
                }
                None => groups.push((key, vec![c])),
            }
        }
        for ((name, rtype), records) in groups {
            let rrset = RRset {
                data: Data::Records(records),
                ecs,
                last_used: LastUsed::new(now),
            };
            self.set_rrset(&mut g, &name, rtype, rrset, &s, now);
        }
    }

    /// Caches a SERVFAIL failure entry for `question` with the given extended errors.
    pub fn cache_failure(
        &self,
        question: &Question,
        ecs: Option<Subnet>,
        errors: &[ExtendedError],
    ) {
        let mut m = Message {
            header: Header {
                qr: true,
                ..Header::default()
            },
            rcode: Rcode::SERVFAIL,
            questions: vec![question.clone()],
            ..Message::default()
        };
        m.header.rd = false;
        self.cache_response(&m, None, ecs, errors);
    }

    /// Caches `response`, which failed DNSSEC validation, as a bad cache entry for its questions.
    pub fn cache_bad_response(
        &self,
        response: &Message,
        ecs: Option<Subnet>,
        client_errors: &[ExtendedError],
    ) {
        if response.questions.is_empty() {
            return;
        }
        let s = self.settings();
        let now = Instant::now();
        let mut g = self.lock();
        self.cache_special(
            &mut g,
            SpecialKind::Bad,
            s.failure_ttl,
            response,
            client_errors,
            ecs,
            &s,
            now,
        );
    }

    // ---- maintenance ----

    /// Drops expired entries, then enforces `maximum_entries`
    /// (stale entries first, then least recently used). Returns how many were removed.
    pub fn remove_expired(&self) -> usize {
        let s = self.settings();
        let now = Instant::now();
        let mut g = self.lock();
        g.denial.remove_stale(now);
        let mut removed = Self::remove_where(
            &mut g,
            usize::MAX,
            |r| r.is_expired(s.serve_stale, now),
            &mut |_, _, _, _| {},
        );
        if s.maximum_entries == 0 {
            return removed;
        }
        let mut excess = g.total - s.maximum_entries as i64;
        if excess < 1 {
            return removed;
        }
        if s.serve_stale {
            let n = Self::remove_where(
                &mut g,
                excess as usize,
                |r| r.is_expired(false, now),
                &mut |_, _, _, _| {},
            );
            removed += n;
            excess -= n as i64;
        }
        // Capacity evictions feed the size estimate. ECS entries count as evictions but are
        // never sampled.
        let sz = self.sizing.as_deref();
        let mut ghosts = sz.map(Sizing::ghosts);
        let mut evicted = |name: &Name, ecs: Option<Subnet>, t: Rtype, r: &RRset| {
            if let (Some(sz), Some(gh)) = (sz, ghosts.as_mut()) {
                let fp = if ecs.is_none() {
                    sz.fp(name, t)
                } else {
                    sizing::UNSAMPLED
                };
                let until = secs_since_epoch(r.servable_until());
                gh.evicted(fp, until, s.maximum_entries);
            }
        };
        let mut secs = 86_400u64;
        while excess > 0 && secs > 0 {
            let cutoff = now.checked_sub(Duration::from_secs(secs)).unwrap_or(now);
            let n = Self::remove_where(
                &mut g,
                excess as usize,
                |r| r.last_used.get() < cutoff,
                &mut evicted,
            );
            removed += n;
            excess -= n as i64;
            secs /= 2;
        }
        if excess > 0 {
            // Everything was used within the last second; drop the oldest-used entries.
            let mut all: Vec<(Instant, Name, Option<Subnet>, Rtype)> = Vec::new();
            for (name, z) in &g.zones {
                for (t, r) in &z.entries {
                    all.push((r.last_used.get(), name.clone(), None, *t));
                }
                for (net, e) in &z.ecs_entries {
                    for (t, r) in e {
                        all.push((r.last_used.get(), name.clone(), Some(*net), *t));
                    }
                }
            }
            all.sort_by_key(|x| x.0);
            for (_, name, net, t) in all.into_iter().take(excess as usize) {
                let mut gone = None;
                let mut empty = false;
                if let Some(z) = g.zones.get_mut(&name) {
                    gone = match net {
                        None => z.entries.remove(&t),
                        Some(n) => z.ecs_entries.get_mut(&n).and_then(|e| e.remove(&t)),
                    };
                    empty = z.is_empty();
                }
                if let Some(r) = gone {
                    evicted(&name, net, t, &r);
                    removed += 1;
                    g.total -= 1;
                }
                if empty {
                    g.zones.remove(&name);
                }
            }
        }
        removed
    }

    /// Removes the entries `pred` picks, from zones until `limit` are gone, telling `on_removed`
    /// about each.
    fn remove_where(
        g: &mut Inner,
        limit: usize,
        pred: impl Fn(&RRset) -> bool,
        on_removed: &mut OnRemoved,
    ) -> usize {
        let mut removed = 0;
        g.zones.retain(|name, z| {
            if removed >= limit {
                return true;
            }
            let before = z.total();
            z.entries.retain(|t, r| {
                let gone = pred(r);
                if gone {
                    on_removed(name, None, *t, r);
                }
                !gone
            });
            z.ecs_entries.retain(|net, e| {
                e.retain(|t, r| {
                    let gone = pred(r);
                    if gone {
                        on_removed(name, Some(*net), *t, r);
                    }
                    !gone
                });
                !e.is_empty()
            });
            removed += before - z.total();
            !z.is_empty()
        });
        g.total = (g.total - removed as i64).max(0);
        removed
    }

    // ---- lookups ----

    /// The cached records of a name and type, with their RRset validated.
    fn query_records(
        g: &Inner,
        name: &Name,
        qtype: Rtype,
        serve_stale: bool,
        skip_special: bool,
        ecs: Option<Subnet>,
        now: Instant,
    ) -> Option<Found> {
        let zone = g.zones.get(&lower(name))?;
        let entries = zone.entries_for(ecs)?;
        let keys: Vec<Rtype> = entries.keys().copied().collect();
        let parent_special = entries.get(&Rtype::NS).is_some_and(RRset::is_special);
        let validate = |t: Rtype, skip: bool| -> Option<Found> {
            let rrset = entries.get(&t)?;
            if rrset.is_expired(serve_stale, now) || (skip && rrset.is_special()) {
                return None;
            }
            rrset.last_used.set(now);
            Some(match &rrset.data {
                Data::Records(r) => {
                    let mut r = r.clone();
                    if r.len() > 1 && matches!(r[0].rr.rtype, Rtype::A | Rtype::AAAA) {
                        fastrand::shuffle(&mut r);
                    }
                    Found::Records(r, rrset.ecs)
                }
                Data::Special(s, e) => Found::Special(s.clone(), *e, rrset.ecs),
            })
        };
        match qtype {
            Rtype::DS => validate(Rtype::DS, skip_special),
            Rtype::ANY => {
                let types: Vec<Rtype> = keys
                    .into_iter()
                    .filter(|t| !matches!(*t, Rtype::DS | Rtype::NS))
                    .collect();
                let mut all = Vec::new();
                let mut net = None;
                for t in types {
                    if let Some(Found::Records(r, e)) = validate(t, true) {
                        all.extend(r);
                        net = net.or(e);
                    }
                }
                (!all.is_empty()).then_some(Found::Records(all, net))
            }
            _ => {
                let t = match qtype {
                    Rtype::NS => Rtype::CHILD_NS,
                    Rtype::PARENT_NS => Rtype::NS,
                    t => t,
                };
                let mut held = None;
                if let Some(f) = validate(t, skip_special) {
                    match &f {
                        Found::Special(s, ..) if s.is_failure() => held = Some(f),
                        _ => return Some(f),
                    }
                }
                if !skip_special
                    && t == Rtype::CHILD_NS
                    && parent_special
                    && let Some(f) = validate(Rtype::NS, false)
                {
                    return Some(f);
                }
                if t != Rtype::CNAME
                    && let Some(Found::Records(r, e)) = validate(Rtype::CNAME, skip_special)
                    && r.first()
                        .is_some_and(|c| matches!(c.rr.rdata, Rdata::Cname(_)))
                {
                    return Some(Found::Records(r, e));
                }
                held
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_cname(
        g: &Inner,
        qtype: Rtype,
        mut last: ResourceRecord,
        serve_stale: bool,
        ecs: Option<Subnet>,
        now: Instant,
        answer: &mut Vec<CachedRecord>,
        scope: &mut Option<Subnet>,
    ) {
        for _ in 0..MAX_CNAME_HOPS {
            let Rdata::Cname(target) = &last.rdata else {
                return;
            };
            if last.name == *target {
                return;
            }
            let Some(Found::Records(records, net)) =
                Self::query_records(g, target, qtype, serve_stale, true, ecs, now)
            else {
                return;
            };
            *scope = widest(*scope, net);
            let Some(next) = records.last().map(|c| c.rr.clone()) else {
                return;
            };
            if next.rtype != Rtype::CNAME {
                answer.extend(records);
                return;
            }
            if answer
                .iter()
                .any(|a| a.rr.rtype == Rtype::CNAME && a.rr.rdata == next.rdata)
            {
                return;
            }
            answer.extend(records);
            last = next;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn resolve_additional(
        g: &Inner,
        ref_record: &CachedRecord,
        domain: &Name,
        serve_stale: bool,
        dnssec_ok: bool,
        ecs: Option<Subnet>,
        now: Instant,
        out: &mut Vec<CachedRecord>,
    ) {
        let fresh: Vec<CachedRecord> = ref_record
            .glue
            .iter()
            .filter(|c| !c.exp.is_stale(now))
            .flat_map(|c| c.with_rrsigs(dnssec_ok))
            .collect();
        if !fresh.is_empty() {
            out.extend(fresh);
            return;
        }
        let mut ref_rr = ref_record.rr.clone();
        let mut domain = domain.clone();
        for _ in 0..MAX_CNAME_HOPS {
            if !g.zones.contains_key(&lower(&domain)) {
                return;
            }
            let alias =
                matches!(&ref_rr.rdata, Rdata::Svcb(s) | Rdata::Https(s) if s.priority == 0);
            if alias
                && let Some(Found::Records(records, _)) =
                    Self::query_records(g, &domain, ref_rr.rtype, serve_stale, true, ecs, now)
                && let Some(first) = records
                    .first()
                    .filter(|c| c.rr.rtype == ref_rr.rtype)
                    .map(|c| c.rr.clone())
                && let Rdata::Svcb(svcb) | Rdata::Https(svcb) = &first.rdata
            {
                let (target, prio) = (svcb.target.clone(), svcb.priority);
                out.extend(records);
                if prio == 0 {
                    if target.is_root()
                        || target == first.name
                        || out.iter().any(|r| r.rr.name == target)
                    {
                        return;
                    }
                    domain = target;
                    ref_rr = first;
                    continue;
                } else if !target.is_root() {
                    domain = target;
                    ref_rr = first;
                    continue;
                }
            }
            let (mut has_a, mut has_aaaa) = (false, false);
            if matches!(ref_rr.rtype, Rtype::SRV | Rtype::SVCB | Rtype::HTTPS) {
                for r in out.iter().filter(|r| r.rr.name == domain) {
                    has_a |= r.rr.rtype == Rtype::A;
                    has_aaaa |= r.rr.rtype == Rtype::AAAA;
                }
            }
            for (t, have) in [(Rtype::A, has_a), (Rtype::AAAA, has_aaaa)] {
                if !have
                    && let Some(Found::Records(r, _)) =
                        Self::query_records(g, &domain, t, serve_stale, true, ecs, now)
                    && r.first().is_some_and(|c| c.rr.rtype == t)
                {
                    out.extend(r);
                }
            }
            return;
        }
    }

    fn additional_records(
        g: &Inner,
        refs: &[CachedRecord],
        serve_stale: bool,
        dnssec_ok: bool,
        ecs: Option<Subnet>,
        now: Instant,
    ) -> Vec<CachedRecord> {
        let mut out = Vec::new();
        for r in refs {
            let target = match &r.rr.rdata {
                Rdata::Ns(t) => Some(t.clone()),
                Rdata::Mx(mx) => Some(mx.exchange.clone()),
                Rdata::Srv(srv) => Some(srv.target.clone()),
                Rdata::Svcb(s) | Rdata::Https(s) => {
                    if s.priority == 0 {
                        (!s.target.is_root() && s.target != r.rr.name).then(|| s.target.clone())
                    } else if s.target.is_root() {
                        Some(r.rr.name.clone())
                    } else {
                        Some(s.target.clone())
                    }
                }
                _ => None,
            };
            if let Some(t) = target {
                Self::resolve_additional(g, r, &t, serve_stale, dnssec_ok, ecs, now, &mut out);
            }
        }
        out
    }

    /// The closest cached delegation at or above `name`.
    /// With `dnssec_ok`, delegations cached while validation was off are skipped and the DS
    /// records (or the NSEC/NSEC3 proving there are none) are added.
    fn closest_delegation(
        g: &Inner,
        name: &Name,
        serve_stale: bool,
        dnssec_ok: bool,
        ecs: Option<Subnet>,
        now: Instant,
    ) -> Option<Vec<CachedRecord>> {
        let mut cur = Some(name.clone());
        while let Some(n) = cur {
            let found = Self::query_records(g, &n, Rtype::PARENT_NS, serve_stale, true, ecs, now)
                .or_else(|| {
                    if n.is_root() {
                        Self::query_records(g, &n, Rtype::CHILD_NS, serve_stale, true, ecs, now)
                    } else {
                        None
                    }
                });
            if let Some(Found::Records(mut r, _)) = found
                && r.first()
                    .is_some_and(|c| matches!(c.rr.rdata, Rdata::Ns(_)))
            {
                if !dnssec_ok {
                    return Some(r);
                }
                if r[0].rr.dnssec != DnssecStatus::Disabled {
                    match Self::query_records(g, &n, Rtype::DS, serve_stale, true, ecs, now) {
                        Some(Found::Records(ds, _))
                            if ds.first().is_some_and(|c| c.rr.rtype == Rtype::DS) =>
                        {
                            r.extend(ds);
                        }
                        _ => {
                            let nsecs = r[0].nsecs.clone();
                            r.extend(nsecs);
                        }
                    }
                    return Some(r);
                }
            }
            cur = n.parent();
        }
        None
    }

    fn header(request: &Message) -> Header {
        Header {
            id: request.header.id,
            qr: true,
            opcode: Opcode::QUERY,
            rd: request.header.rd,
            ra: true,
            cd: request.header.cd,
            ..Header::default()
        }
    }

    fn edns_for(
        &self,
        request: &Message,
        options: Vec<EdnsOption>,
        dnssec_ok: bool,
    ) -> Option<Edns> {
        request.edns.as_ref().map(|_| Edns {
            udp_payload_size: self.udp_payload_size,
            dnssec_ok,
            options,
            ..Edns::default()
        })
    }

    fn stale_option(code: u16, rr: &ResourceRecord) -> EdnsOption {
        EdnsOption::ExtendedError {
            info_code: code,
            extra_text: format!("{} {} {}", rr.name.to_lowercase(), rr.rtype, rr.class),
        }
    }

    fn ecs_option(request_ecs: Option<&ClientSubnet>, scope: Option<Subnet>) -> Option<EdnsOption> {
        let req = request_ecs?;
        let scope = scope?;
        Some(EdnsOption::ClientSubnet(ClientSubnet::new(
            req.address,
            req.source_prefix,
            scope.prefix(),
        )))
    }

    /// The owner name of the first cached answer record (following CNAMEs) that is due for
    /// prefetching: original TTL at least `eligibility` and remaining TTL at most `trigger`, or
    /// already stale.
    pub fn prefetch_candidate(
        &self,
        question: &Question,
        ecs: Option<&ClientSubnet>,
        eligibility: u32,
        trigger: u32,
    ) -> Option<Name> {
        self.prefetch_in(&self.read(), question, ecs, eligibility, trigger)
    }

    fn prefetch_in(
        &self,
        g: &Inner,
        question: &Question,
        ecs: Option<&ClientSubnet>,
        eligibility: u32,
        trigger: u32,
    ) -> Option<Name> {
        let s = self.settings();
        let now = Instant::now();
        let subnet = ecs.map(|c| Subnet::new(c.address, c.source_prefix));
        let Some(Found::Records(mut answer, mut scope)) =
            Self::query_records(g, &question.name, question.qtype, false, false, subnet, now)
        else {
            return None;
        };
        if let Some(last) = answer.last().map(|c| c.rr.clone())
            && last.rtype != question.qtype
            && last.rtype == Rtype::CNAME
            && question.qtype != Rtype::ANY
        {
            Self::resolve_cname(
                g,
                question.qtype,
                last,
                false,
                subnet,
                now,
                &mut answer,
                &mut scope,
            );
        }
        answer
            .iter()
            .find(|c| {
                c.rr.ttl >= eligibility
                    && (c.exp.remaining(now, s.serve_stale_answer_ttl) <= trigger
                        || c.exp.reset
                        || c.exp.is_stale(now))
            })
            .map(|c| c.rr.name.clone())
    }

    /// Answers a request from the cache. `ecs` is the client network the request is for (the
    /// server's effective ECS, which may differ from the request's option).
    pub fn query(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message> {
        self.with_access(opts.reset_expiry, |g| self.query_in(g, request, ecs, opts))
    }

    /// [`Self::query`], and for an answer [`Self::prefetch_candidate`] with `prefetch`
    /// (eligibility, trigger), under one lock: a cache hit is the busiest path under load.
    pub fn query_with_prefetch(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
        prefetch: Option<(u32, u32)>,
    ) -> (Option<Message>, Option<Name>) {
        self.with_access(opts.reset_expiry, |g| {
            let answer = self.query_in(g, request, ecs, opts);
            let candidate = match (&answer, prefetch, request.question()) {
                (Some(_), Some((eligibility, trigger)), Some(q)) => {
                    self.prefetch_in(g.r(), q, ecs, eligibility, trigger)
                }
                _ => None,
            };
            (answer, candidate)
        })
    }

    fn query_in(
        &self,
        g: &mut Access<'_>,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        opts: QueryOptions,
    ) -> Option<Message> {
        let question = request.question()?.clone();
        let s = self.settings();
        let now = Instant::now();
        let subnet = ecs.map(|c| Subnet::new(c.address, c.source_prefix));
        let dnssec_ok = request.dnssec_ok() && s.dnssec_validation;
        let found = Self::query_records(
            g.r(),
            &question.name,
            question.qtype,
            opts.serve_stale,
            false,
            subnet,
            now,
        );
        // Records cached while validation was off cannot answer a DO request with validation on.
        let mut skip_to_closest = false;
        match found {
            Some(Found::Special(spl, _, _))
                if dnssec_ok
                    && spl
                        .authority
                        .iter()
                        .any(|c| c.rr.dnssec == DnssecStatus::Disabled) =>
            {
                skip_to_closest = true;
            }
            Some(Found::Special(mut spl, mut exp, net)) => {
                if opts.reset_expiry {
                    if exp.is_stale(now) {
                        exp.reset(s.serve_stale_reset_ttl, now);
                    }
                    for r in &mut spl.authority {
                        if r.exp.is_stale(now) {
                            r.exp.reset(s.serve_stale_reset_ttl, now);
                        }
                    }
                    if let Some(w) = g.w() {
                        Self::write_back_special(w, &question, subnet, &spl, exp);
                    }
                }
                let mut options = spl.options.clone();
                if exp.reset || exp.is_stale(now) {
                    let rr = ResourceRecord::with_type(
                        question.name.clone(),
                        question.qtype,
                        question.qclass,
                        0,
                        Rdata::Unknown(Vec::new()),
                    );
                    let code = if spl.rcode == Rcode::NXDOMAIN {
                        EDE_STALE_NXDOMAIN_ANSWER
                    } else {
                        EDE_STALE_ANSWER
                    };
                    options.push(Self::stale_option(code, &rr));
                }
                if let Some(o) = Self::ecs_option(ecs, net) {
                    options.push(o);
                }
                let at = s.serve_stale_answer_ttl;
                let out = |r: &[CachedRecord], dnssec: bool, answer: bool| -> Vec<ResourceRecord> {
                    if dnssec {
                        r.iter().map(|c| c.output(now, at)).collect()
                    } else if answer {
                        filter_answer_dnssec(r).map(|c| c.output(now, at)).collect()
                    } else {
                        filter_authority_dnssec(r)
                            .map(|c| c.output(now, at))
                            .collect()
                    }
                };
                let (rcode, answer, authority, additional) = if request.header.cd {
                    (
                        spl.rcode,
                        out(&spl.answer, dnssec_ok, true),
                        out(&spl.authority, dnssec_ok, false),
                        spl.additional
                            .iter()
                            .filter(|c| c.rr.rtype != Rtype::OPT)
                            .map(|c| c.output(now, at))
                            .collect(),
                    )
                } else {
                    let answer = if spl.kind == SpecialKind::Blocked {
                        out(&spl.answer, dnssec_ok, true)
                    } else {
                        Vec::new()
                    };
                    let authority = if spl.kind == SpecialKind::Bad {
                        Vec::new()
                    } else {
                        out(&spl.authority, dnssec_ok, false)
                    };
                    (spl.rcode(), answer, authority, Vec::new())
                };
                // AD only for a secure proof (RFC 4035 section 3.2.3).
                let ad = dnssec_ok
                    && spl.kind == SpecialKind::Negative
                    && !authority.is_empty()
                    && authority.iter().all(|r| r.dnssec == DnssecStatus::Secure);
                let mut header = Self::header(request);
                header.ad = ad;
                return Some(Message {
                    header,
                    rcode,
                    questions: request.questions.clone(),
                    answers: answer,
                    authority,
                    additional,
                    edns: self.edns_for(request, options, dnssec_ok),
                });
            }
            Some(Found::Records(answer, _))
                if dnssec_ok && answer.iter().any(|c| c.rr.dnssec == DnssecStatus::Disabled) =>
            {
                skip_to_closest = true;
            }
            Some(Found::Records(mut answer, net)) => {
                let mut scope = net;
                if let Some(last) = answer.last().map(|c| c.rr.clone())
                    && last.rtype != question.qtype
                    && last.rtype == Rtype::CNAME
                    && question.qtype != Rtype::ANY
                {
                    Self::resolve_cname(
                        g.r(),
                        question.qtype,
                        last,
                        opts.serve_stale,
                        subnet,
                        now,
                        &mut answer,
                        &mut scope,
                    );
                }
                if dnssec_ok && answer.iter().any(|c| c.rr.dnssec == DnssecStatus::Disabled) {
                    skip_to_closest = true;
                } else {
                    let additional = match question.qtype {
                        Rtype::NS | Rtype::MX | Rtype::SRV | Rtype::SVCB | Rtype::HTTPS => {
                            Self::additional_records(
                                g.r(),
                                &answer,
                                opts.serve_stale,
                                dnssec_ok,
                                subnet,
                                now,
                            )
                        }
                        _ => Vec::new(),
                    };
                    return Some(self.answer_message(
                        g,
                        request,
                        ecs,
                        scope,
                        Rcode::NOERROR,
                        answer,
                        additional,
                        dnssec_ok,
                        &s,
                        now,
                        opts.reset_expiry,
                    ));
                }
            }
            None => {}
        }

        // DNAME at the topmost ancestor holding one.
        let mut ancestors: Vec<Name> = Vec::new();
        let mut cur = question.name.parent();
        while let Some(n) = cur {
            cur = n.parent();
            ancestors.push(n);
        }
        for anc in ancestors.iter().rev() {
            if skip_to_closest {
                break;
            }
            if let Some(Found::Records(r, net)) = Self::query_records(
                g.r(),
                anc,
                Rtype::DNAME,
                opts.serve_stale,
                true,
                subnet,
                now,
            ) && let Some(dname) = r.first().filter(|c| c.rr.rtype == Rtype::DNAME).cloned()
                && let Rdata::Dname(target) = &dname.rr.rdata
            {
                let substituted = question
                    .name
                    .replace_suffix(&dname.rr.name, target)
                    .ok()
                    .filter(Name::is_valid_domain_name);
                let mut scope = net;
                let (rcode, answer) = match substituted {
                    Some(result) => {
                        let mut cname = dname.clone();
                        cname.rr = ResourceRecord::with_type(
                            question.name.clone(),
                            Rtype::CNAME,
                            question.qclass,
                            dname.rr.ttl,
                            Rdata::Cname(result),
                        );
                        // The synthesized CNAME is as secure as the DNAME (RFC 6672 section 5.3.1).
                        cname.rr.dnssec = dname.rr.dnssec;
                        cname.glue.clear();
                        cname.rrsigs.clear();
                        cname.nsecs.clear();
                        let mut list = vec![dname.clone(), cname.clone()];
                        Self::resolve_cname(
                            g.r(),
                            question.qtype,
                            cname.rr.clone(),
                            opts.serve_stale,
                            subnet,
                            now,
                            &mut list,
                            &mut scope,
                        );
                        (Rcode::NOERROR, list)
                    }
                    None => (Rcode::YXDOMAIN, r),
                };
                if dnssec_ok && answer.iter().any(|c| c.rr.dnssec == DnssecStatus::Disabled) {
                    break;
                }
                return Some(self.answer_message(
                    g,
                    request,
                    ecs,
                    scope,
                    rcode,
                    answer,
                    Vec::new(),
                    dnssec_ok,
                    &s,
                    now,
                    opts.reset_expiry,
                ));
            }
        }

        // RFC 8198: a negative answer proven by validated NSEC/NSEC3 records already cached.
        if !skip_to_closest
            && s.dnssec_validation
            && s.aggressive_nsec
            && let Some(syn) = g.r().denial.synthesize(&question.name, question.qtype, now)
        {
            let at = s.serve_stale_answer_ttl;
            let authority: Vec<ResourceRecord> = if dnssec_ok {
                syn.records
                    .iter()
                    .flat_map(|c| c.with_rrsigs(true))
                    .map(|c| c.output(now, at))
                    .collect()
            } else {
                syn.records
                    .iter()
                    .take(1)
                    .map(|c| c.output(now, at))
                    .collect()
            };
            let mut header = Self::header(request);
            header.ad = dnssec_ok;
            return Some(Message {
                header,
                rcode: syn.rcode,
                questions: request.questions.clone(),
                answers: Vec::new(),
                authority,
                additional: Vec::new(),
                edns: self.edns_for(request, Vec::new(), dnssec_ok),
            });
        }

        if opts.find_closest_name_servers {
            let start = if question.qtype == Rtype::DS {
                question.name.parent()?
            } else {
                question.name.clone()
            };
            let ns =
                Self::closest_delegation(g.r(), &start, opts.serve_stale, dnssec_ok, subnet, now)?;
            return Some(self.delegation_message(
                g.r(),
                request,
                ns,
                opts.serve_stale,
                dnssec_ok,
                subnet,
                now,
            ));
        }
        None
    }

    /// A referral to the cached delegation `ns`.
    #[allow(clippy::too_many_arguments)]
    fn delegation_message(
        &self,
        g: &Inner,
        request: &Message,
        ns: Vec<CachedRecord>,
        serve_stale: bool,
        dnssec_ok: bool,
        subnet: Option<Subnet>,
        now: Instant,
    ) -> Message {
        let additional = Self::additional_records(g, &ns, serve_stale, dnssec_ok, subnet, now);
        let at = self.settings().serve_stale_answer_ttl;
        let mut header = Self::header(request);
        header.ad = dnssec_ok && ns[0].rr.dnssec == DnssecStatus::Secure;
        Message {
            header,
            rcode: Rcode::NOERROR,
            questions: request.questions.clone(),
            authority: ns.iter().map(|c| c.output(now, at)).collect(),
            additional: additional.iter().map(|c| c.output(now, at)).collect(),
            ..Message::default()
        }
    }

    fn write_back_special(
        g: &mut Inner,
        q: &Question,
        subnet: Option<Subnet>,
        spl: &Special,
        exp: Expiry,
    ) {
        let Some(zone) = g.zones.get_mut(&lower(&q.name)) else {
            return;
        };
        let Some(entries) = zone.entries_for_mut(subnet) else {
            return;
        };
        for t in [q.qtype, Rtype::NS] {
            if let Some(r) = entries.get_mut(&t)
                && let Data::Special(old, e) = &mut r.data
            {
                **old = spl.clone();
                *e = exp;
                return;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn answer_message(
        &self,
        g: &mut Access<'_>,
        request: &Message,
        ecs: Option<&ClientSubnet>,
        scope: Option<Subnet>,
        rcode: Rcode,
        mut answer: Vec<CachedRecord>,
        mut additional: Vec<CachedRecord>,
        dnssec_ok: bool,
        s: &CacheSettings,
        now: Instant,
        reset_expiry: bool,
    ) -> Message {
        if reset_expiry {
            let mut touched: Vec<(Name, Rtype)> = Vec::new();
            for r in answer.iter_mut().chain(additional.iter_mut()) {
                if r.exp.is_stale(now) {
                    r.exp.reset(s.serve_stale_reset_ttl, now);
                    touched.push((lower(&r.rr.name), r.rr.rtype));
                }
            }
            // Persist the reset so the resolver retries only after the reset TTL (RFC 8767).
            for (name, t) in touched {
                if let Some(z) = g.w().and_then(|g| g.zones.get_mut(&name)) {
                    let key = if t == Rtype::NS { Rtype::CHILD_NS } else { t };
                    for e in std::iter::once(&mut z.entries).chain(z.ecs_entries.values_mut()) {
                        if let Some(RRset {
                            data: Data::Records(recs),
                            ..
                        }) = e.get_mut(&key)
                        {
                            for c in recs.iter_mut().filter(|c| c.exp.is_stale(now)) {
                                c.exp.reset(s.serve_stale_reset_ttl, now);
                            }
                        }
                    }
                }
            }
        }
        let mut options = Vec::new();
        if let Some(stale) = answer
            .iter()
            .rev()
            .find(|r| r.exp.reset || r.exp.is_stale(now))
        {
            options.push(Self::stale_option(EDE_STALE_ANSWER, &stale.rr));
        }
        if let Some(o) = Self::ecs_option(ecs, scope) {
            options.push(o);
        }
        let at = s.serve_stale_answer_ttl;
        let mut header = Self::header(request);
        // Every answer record counts: a CNAME chain leaving a signed zone must not get AD
        // (RFC 4035 section 3.2.3).
        header.ad = dnssec_ok
            && !answer.is_empty()
            && answer.iter().all(|c| c.rr.dnssec == DnssecStatus::Secure);
        let mut authority = Vec::new();
        let answers: Vec<ResourceRecord> = if dnssec_ok {
            let mut out = Vec::new();
            for c in answer.iter().filter(|c| c.rr.rtype != Rtype::RRSIG) {
                out.push(c.output(now, at));
                out.extend(c.rrsigs.iter().map(|r| r.output(now, at)));
                for n in &c.nsecs {
                    authority.push(n.output(now, at));
                    authority.extend(n.rrsigs.iter().map(|r| r.output(now, at)));
                }
            }
            out
        } else {
            answer.iter().map(|c| c.output(now, at)).collect()
        };
        Message {
            header,
            rcode,
            questions: request.questions.clone(),
            answers,
            authority,
            additional: additional.iter().map(|c| c.output(now, at)).collect(),
            edns: self.edns_for(request, options, dnssec_ok),
        }
    }

    /// The closest delegation in the cache (fresh records only).
    pub fn query_closest_delegation(
        &self,
        request: &Message,
        ecs: Option<&ClientSubnet>,
    ) -> Option<Message> {
        let question = request.question()?;
        let start = if question.qtype == Rtype::DS {
            question.name.parent()?
        } else {
            question.name.clone()
        };
        let now = Instant::now();
        let dnssec_ok = request.dnssec_ok() && self.settings().dnssec_validation;
        let subnet = ecs.map(|c| Subnet::new(c.address, c.source_prefix));
        let g = self.read();
        let ns = Self::closest_delegation(&g, &start, false, dnssec_ok, subnet, now)?;
        Some(self.delegation_message(&g, request, ns, false, dnssec_ok, subnet, now))
    }

    /// The names one label below `name` that have cache entries at or below them, sorted,
    /// at most `max`; and whether there were more.
    pub fn children(&self, name: &Name, max: usize) -> (Vec<Name>, bool) {
        let name = lower(name);
        let depth = name.label_count() + 1;
        let mut out: std::collections::BTreeSet<Name> = std::collections::BTreeSet::new();
        let g = self.read();
        for k in g.zones.keys() {
            if k.label_count() < depth || !k.is_subdomain_of(&name) {
                continue;
            }
            let mut child = k.clone();
            while child.label_count() > depth {
                match child.parent() {
                    Some(p) => child = p,
                    None => break,
                }
            }
            out.insert(child);
        }
        let more = out.len() > max;
        (out.into_iter().take(max).collect(), more)
    }

    /// Every cached record at `name` (for diagnostics and the cache API).
    pub fn list_records(&self, name: &Name) -> Vec<ResourceRecord> {
        let now = Instant::now();
        let at = self.settings().serve_stale_answer_ttl;
        let g = self.read();
        let Some(z) = g.zones.get(&lower(name)) else {
            return Vec::new();
        };
        z.entries
            .values()
            .chain(z.ecs_entries.values().flat_map(HashMap::values))
            .filter_map(RRset::records)
            .flatten()
            .map(|c| c.output(now, at))
            .collect()
    }
}

mod aggressive;
mod persist;
mod sizing;
pub use sizing::{SizingAdvice, SizingStats, SizingStep, advise};

#[cfg(test)]
mod tests;
