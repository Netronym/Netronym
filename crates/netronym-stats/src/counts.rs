//! Counter sets (one per minute or hour).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{Entry, Kind, Point, Tally};

/// Above this many keys a top list is cut back to [`KEEP`] (the smallest counts go), so random
/// names cannot exhaust memory. The lists are then approximate, like AdGuard Home's.
const LIMIT: usize = 20_000;
const KEEP: usize = 5_000;

/// Queries a filter list decided.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ListCount {
    /// By a rule the list holds (every holder gets the hit).
    pub hits: u64,
    /// By a rule no other list of the client holds.
    pub sole: u64,
}

/// The counters of one interval.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counts {
    pub total: u64,
    pub no_error: u64,
    pub server_failure: u64,
    pub nx_domain: u64,
    pub refused: u64,
    pub authoritative: u64,
    pub recursive: u64,
    pub cached: u64,
    pub blocked: u64,
    pub rewritten: u64,
    pub dropped: u64,
    pub refused_kind: u64,
    /// Total time to answer, microseconds (dropped queries not included).
    pub elapsed_us: u64,
    pub clients: Tally,
    pub domains: Tally,
    pub blocked_domains: Tally,
    pub qtypes: Tally,
    pub protocols: Tally,
    /// Clients by blocked queries.
    pub blocked_clients: Tally,
    /// Recursive queries answered (not from the cache) by upstream server.
    pub upstreams: Tally,
    /// Their total time to answer, microseconds, by upstream server.
    pub upstream_us: Tally,
    /// Queries decided by each list's rules (every holder), and by that list alone; saved in
    /// `list_hours`, not in the JSON.
    #[serde(skip)]
    pub lists: BTreeMap<u32, ListCount>,
}

/// An upstream server's share of the answers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UpstreamTop {
    pub name: String,
    pub count: u64,
    /// Average time to answer the queries it answered, milliseconds.
    pub average_ms: f64,
}

/// The `n` upstreams with the most answers.
pub fn top_upstreams(c: &Counts, n: usize) -> Vec<UpstreamTop> {
    top(&c.upstreams, n)
        .into_iter()
        .map(|t| UpstreamTop {
            average_ms: c.upstream_us.get(&t.name).copied().unwrap_or(0) as f64
                / t.count.max(1) as f64
                / 1000.0,
            name: t.name,
            count: t.count,
        })
        .collect()
}

/// One entry of a top list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Top {
    pub name: String,
    pub count: u64,
}

fn bump(t: &mut Tally, key: &str, n: u64) {
    if let Some(v) = t.get_mut(key) {
        *v += n;
    } else {
        t.insert(key.to_string(), n);
        if t.len() > LIMIT {
            prune(t, KEEP);
        }
    }
}

fn prune(t: &mut Tally, keep: usize) {
    let mut v: Vec<(String, u64)> = std::mem::take(t).into_iter().collect();
    v.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    v.truncate(keep);
    t.extend(v);
}

/// The `n` largest entries, largest first (ties by name).
pub fn top(t: &Tally, n: usize) -> Vec<Top> {
    let mut v: Vec<(&String, &u64)> = t.iter().collect();
    v.sort_unstable_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    v.into_iter()
        .take(n)
        .map(|(k, c)| Top {
            name: k.clone(),
            count: *c,
        })
        .collect()
}

impl Counts {
    pub fn add(&mut self, e: &Entry) {
        self.total += 1;
        match e.rcode.as_str() {
            "NOERROR" => self.no_error += 1,
            "SERVFAIL" => self.server_failure += 1,
            "NXDOMAIN" => self.nx_domain += 1,
            "REFUSED" => self.refused += 1,
            _ => {}
        }
        match e.kind {
            Kind::Authoritative => self.authoritative += 1,
            Kind::Recursive => self.recursive += 1,
            Kind::Cached => self.cached += 1,
            Kind::Blocked => self.blocked += 1,
            Kind::Rewritten => self.rewritten += 1,
            Kind::Dropped => self.dropped += 1,
            Kind::Refused => self.refused_kind += 1,
        }
        if e.kind != Kind::Dropped {
            self.elapsed_us += u64::from(e.elapsed_us);
        }
        // Formatted on the stack: this runs for every query.
        let mut buf = [0u8; 64];
        let client: &str = match &e.client_name {
            Some(n) => n,
            None => {
                use std::io::Write;
                let mut c = std::io::Cursor::new(&mut buf[..]);
                let _ = write!(c, "{}", e.client);
                let len = c.position() as usize;
                std::str::from_utf8(&buf[..len]).unwrap_or_default()
            }
        };
        bump(&mut self.clients, client, 1);
        bump(&mut self.domains, &e.qname, 1);
        if e.kind == Kind::Blocked {
            bump(&mut self.blocked_domains, &e.qname, 1);
            bump(&mut self.blocked_clients, client, 1);
        }
        if let Some(u) = e.upstream.as_deref()
            && e.kind == Kind::Recursive
        {
            bump(&mut self.upstreams, u, 1);
            bump(&mut self.upstream_us, u, u64::from(e.elapsed_us));
        }
        bump(&mut self.qtypes, &e.qtype, 1);
        bump(&mut self.protocols, &e.protocol, 1);
        if let Some(l) = e.list {
            for id in std::iter::once(l).chain(e.also_lists.iter().copied()) {
                self.lists.entry(id).or_default().hits += 1;
            }
            if e.also_lists.is_empty() {
                self.lists.entry(l).or_default().sole += 1;
            }
        }
    }

    /// Queries that got an answer.
    pub fn answered(&self) -> u64 {
        self.total - self.dropped
    }

    pub fn merge(&mut self, o: &Counts) {
        self.total += o.total;
        self.no_error += o.no_error;
        self.server_failure += o.server_failure;
        self.nx_domain += o.nx_domain;
        self.refused += o.refused;
        self.authoritative += o.authoritative;
        self.recursive += o.recursive;
        self.cached += o.cached;
        self.blocked += o.blocked;
        self.rewritten += o.rewritten;
        self.dropped += o.dropped;
        self.refused_kind += o.refused_kind;
        self.elapsed_us += o.elapsed_us;
        for (id, c) in &o.lists {
            let m = self.lists.entry(*id).or_default();
            m.hits += c.hits;
            m.sole += c.sole;
        }
        for (mine, theirs) in [
            (&mut self.clients, &o.clients),
            (&mut self.domains, &o.domains),
            (&mut self.blocked_domains, &o.blocked_domains),
            (&mut self.qtypes, &o.qtypes),
            (&mut self.protocols, &o.protocols),
            (&mut self.blocked_clients, &o.blocked_clients),
            (&mut self.upstreams, &o.upstreams),
            (&mut self.upstream_us, &o.upstream_us),
        ] {
            for (k, v) in theirs {
                bump(mine, k, *v);
            }
        }
    }

    pub fn add_to_point(&self, p: &mut Point) {
        p.total += self.total;
        p.blocked += self.blocked;
        p.cached += self.cached;
        p.authoritative += self.authoritative;
        p.recursive += self.recursive;
        p.rewritten += self.rewritten;
        p.dropped += self.dropped;
        p.refused += self.refused;
        p.server_failure += self.server_failure;
        p.nx_domain += self.nx_domain;
    }

    /// Cut the top lists down for storage.
    pub fn compact(&mut self, keep: usize) {
        for t in [
            &mut self.clients,
            &mut self.domains,
            &mut self.blocked_domains,
            &mut self.blocked_clients,
        ] {
            if t.len() > keep {
                prune(t, keep);
            }
        }
    }
}
