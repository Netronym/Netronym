//! Prometheus metrics:
//! counters kept for every query whatever the query log and statistics settings, read by
//! `GET /metrics` in the text exposition format.

use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use netronym_proto::{Rcode, Rtype};
use netronym_stats::Kind;

const KINDS: [Kind; 7] = [
    Kind::Authoritative,
    Kind::Recursive,
    Kind::Cached,
    Kind::Blocked,
    Kind::Rewritten,
    Kind::Refused,
    Kind::Dropped,
];
/// The index of [`Kind::Blocked`] in [`KINDS`].
const BLOCKED: usize = 3;
const RCODES: [&str; 6] = [
    "NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "NONE", "other",
];
const PROTOCOLS: [&str; 5] = ["udp", "tcp", "tls", "https", "quic"];
const QTYPES: [Rtype; 12] = [
    Rtype::A,
    Rtype::AAAA,
    Rtype::HTTPS,
    Rtype::SVCB,
    Rtype::PTR,
    Rtype::CNAME,
    Rtype::MX,
    Rtype::TXT,
    Rtype::SRV,
    Rtype::NS,
    Rtype::SOA,
    Rtype::ANY,
];
/// Histogram bounds, seconds.
const BUCKETS: [f64; 13] = [
    0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0,
];

/// The query counters.
#[derive(Debug)]
pub struct Metrics {
    started: Instant,
    started_at: jiff::Timestamp,
    kinds: [AtomicU64; 7],
    rcodes: [AtomicU64; 6],
    protocols: [AtomicU64; 5],
    qtypes: [AtomicU64; 13],
    buckets: [AtomicU64; 13],
    count: AtomicU64,
    sum_us: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Metrics {
            started: Instant::now(),
            started_at: jiff::Timestamp::now(),
            kinds: Default::default(),
            rcodes: Default::default(),
            protocols: Default::default(),
            qtypes: Default::default(),
            buckets: Default::default(),
            count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
    }
}

/// Values the counters do not hold, read when the metrics are asked for.
#[derive(Debug, Default)]
pub struct Gauges {
    pub cache_entries: u64,
    pub zones: u64,
    pub block_rules: u64,
    pub allow_rules: u64,
    pub dhcp_leases: Option<u64>,
    pub protection_active: bool,
    /// Health of every upstream.
    pub upstreams: Vec<netronym_client::HealthSnapshot>,
    /// The main cache's size counters, when it keeps them.
    pub cache_sizing: Option<netronym_resolver::cache::SizingStats>,
    /// Second-opinion checks skipped so far; `Some` when `[upstream_check]` is on.
    pub upstream_checks_skipped: Option<u64>,
}

/// A label value in the text format: `\`, `"` and newlines escaped.
pub fn escape_label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn render_cache_sizing(out: &mut String, s: &netronym_resolver::cache::SizingStats) {
    let header = |out: &mut String, name: &str, kind: &str, help: &str| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    };
    header(
        out,
        "netronym_cache_lookups_total",
        "counter",
        "Client lookups in the main cache by result.",
    );
    let _ = writeln!(
        out,
        "netronym_cache_lookups_total{{result=\"hit\"}} {}",
        s.hits
    );
    let _ = writeln!(
        out,
        "netronym_cache_lookups_total{{result=\"miss\"}} {}",
        s.misses
    );
    header(
        out,
        "netronym_cache_evictions_total",
        "counter",
        "Entries evicted to stay under maximum_entries.",
    );
    let _ = writeln!(out, "netronym_cache_evictions_total {}", s.evictions);
    header(
        out,
        "netronym_cache_peak_entries",
        "gauge",
        "The most entries the cache held at once since start.",
    );
    let _ = writeln!(out, "netronym_cache_peak_entries {}", s.peak_entries);
    header(
        out,
        "netronym_cache_maximum_entries",
        "gauge",
        "The cache's entry limit (0: none).",
    );
    let _ = writeln!(out, "netronym_cache_maximum_entries {}", s.maximum_entries);
    header(
        out,
        "netronym_cache_sizing_extra_hits_total",
        "counter",
        "Estimated lookups a cache this much percent larger would have answered from memory in addition (cumulative over sizes).",
    );
    for (size, n) in ["125", "150", "200"].iter().zip(s.extra_hits) {
        let _ = writeln!(
            out,
            "netronym_cache_sizing_extra_hits_total{{size=\"{size}\"}} {n}"
        );
    }
}

fn render_upstreams(
    out: &mut String,
    upstreams: &[netronym_client::HealthSnapshot],
    checks_skipped: Option<u64>,
) {
    use netronym_client::{Breaker, CheckResult};
    if upstreams.is_empty() {
        return;
    }
    let header = |out: &mut String, name: &str, kind: &str, help: &str| {
        let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    };
    header(
        out,
        "netronym_upstream_requests_total",
        "counter",
        "Attempts at an upstream (not counting probes or cancelled ones).",
    );
    for u in upstreams {
        let _ = writeln!(
            out,
            "netronym_upstream_requests_total{{upstream=\"{}\"}} {}",
            escape_label(&u.key),
            u.total_requests
        );
    }
    header(
        out,
        "netronym_upstream_failures_total",
        "counter",
        "Failed attempts at an upstream by kind (error_rcode: answered with an error RCODE).",
    );
    for u in upstreams {
        let key = escape_label(&u.key);
        for (kind, n) in [
            ("timeout", u.total_timeouts),
            ("network", u.total_network),
            ("bad_response", u.total_bad),
            ("error_rcode", u.total_error_rcodes),
        ] {
            let _ = writeln!(
                out,
                "netronym_upstream_failures_total{{upstream=\"{key}\",kind=\"{kind}\"}} {n}"
            );
        }
    }
    header(
        out,
        "netronym_upstream_wins_total",
        "counter",
        "Responses returned to clients from an upstream.",
    );
    for u in upstreams {
        let _ = writeln!(
            out,
            "netronym_upstream_wins_total{{upstream=\"{}\"}} {}",
            escape_label(&u.key),
            u.total_wins
        );
    }
    header(
        out,
        "netronym_upstream_latency_seconds",
        "gauge",
        "Response time quantiles over the last five to ten minutes.",
    );
    for u in upstreams {
        let key = escape_label(&u.key);
        for (q, v) in [("0.5", u.p50), ("0.95", u.p95), ("0.99", u.p99)] {
            if let Some(v) = v {
                let _ = writeln!(
                    out,
                    "netronym_upstream_latency_seconds{{upstream=\"{key}\",quantile=\"{q}\"}} {}",
                    v.as_secs_f64()
                );
            }
        }
    }
    header(
        out,
        "netronym_upstream_breaker_state",
        "gauge",
        "Circuit breaker: 0 closed, 1 half-open, 2 open.",
    );
    for u in upstreams {
        let state = match u.breaker {
            Breaker::Closed => 0,
            Breaker::HalfOpen => 1,
            Breaker::Open => 2,
        };
        let _ = writeln!(
            out,
            "netronym_upstream_breaker_state{{upstream=\"{}\"}} {state}",
            escape_label(&u.key)
        );
    }
    header(
        out,
        "netronym_upstream_dnssec_total",
        "counter",
        "DNSSEC verdicts of an upstream's validated answers.",
    );
    for u in upstreams {
        let key = escape_label(&u.key);
        for (verdict, n) in ["secure", "insecure", "bogus", "indeterminate"]
            .iter()
            .zip(u.quality.dnssec)
        {
            let _ = writeln!(
                out,
                "netronym_upstream_dnssec_total{{upstream=\"{key}\",verdict=\"{verdict}\"}} {n}"
            );
        }
    }
    header(
        out,
        "netronym_upstream_ede_total",
        "counter",
        "Answers carrying an Extended DNS Error code (RFC 8914), by upstream.",
    );
    for u in upstreams {
        let key = escape_label(&u.key);
        for (code, n) in &u.quality.ede {
            let _ = writeln!(
                out,
                "netronym_upstream_ede_total{{upstream=\"{key}\",code=\"{code}\"}} {n}"
            );
        }
    }
    let Some(skipped) = checks_skipped else {
        return;
    };
    header(
        out,
        "netronym_upstream_checks_total",
        "counter",
        "Second opinions on an upstream's answers by result.",
    );
    for u in upstreams {
        let key = escape_label(&u.key);
        for r in CheckResult::ALL {
            let _ = writeln!(
                out,
                "netronym_upstream_checks_total{{upstream=\"{key}\",result=\"{}\"}} {}",
                r.label(),
                u.quality.checks[r as usize]
            );
        }
    }
    header(
        out,
        "netronym_upstream_checks_skipped_total",
        "counter",
        "Second opinions skipped for lack of another upstream or of a free slot.",
    );
    let _ = writeln!(out, "netronym_upstream_checks_skipped_total {skipped}");
}

fn add(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

impl Metrics {
    /// Counts one query: `elapsed_us` is ignored for dropped ones.
    /// Every query counted since [`Metrics::started_at`], whatever its outcome: what
    /// `netronym_queries_total` sums to.
    pub fn queries_total(&self) -> u64 {
        self.kinds.iter().map(|a| a.load(Ordering::Relaxed)).sum()
    }

    /// Blocked queries since [`Metrics::started_at`] (`netronym_queries_total{outcome="blocked"}`).
    pub fn blocked_total(&self) -> u64 {
        self.kinds[BLOCKED].load(Ordering::Relaxed)
    }

    /// When the counters started: this process's start.
    pub fn started_at(&self) -> jiff::Timestamp {
        self.started_at
    }

    pub fn record(
        &self,
        kind: Kind,
        rcode: Option<Rcode>,
        protocol: &str,
        qtype: Rtype,
        elapsed_us: u32,
    ) {
        if let Some(i) = KINDS.iter().position(|k| *k == kind) {
            add(&self.kinds[i]);
        }
        let rc = match rcode {
            None => 4,
            Some(Rcode::NOERROR) => 0,
            Some(Rcode::NXDOMAIN) => 1,
            Some(Rcode::SERVFAIL) => 2,
            Some(Rcode::REFUSED) => 3,
            Some(_) => 5,
        };
        add(&self.rcodes[rc]);
        if let Some(i) = PROTOCOLS.iter().position(|p| *p == protocol) {
            add(&self.protocols[i]);
        }
        add(&self.qtypes[QTYPES
            .iter()
            .position(|t| *t == qtype)
            .unwrap_or(QTYPES.len())]);
        if kind != Kind::Dropped {
            let secs = f64::from(elapsed_us) / 1e6;
            if let Some(i) = BUCKETS.iter().position(|b| secs <= *b) {
                add(&self.buckets[i]);
            }
            add(&self.count);
            self.sum_us
                .fetch_add(u64::from(elapsed_us), Ordering::Relaxed);
        }
    }

    /// The text exposition format (version 0.0.4).
    pub fn render(&self, g: &Gauges) -> String {
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        let mut out = String::with_capacity(4096);
        let header = |out: &mut String, name: &str, kind: &str, help: &str| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
        };
        header(
            &mut out,
            "netronym_queries_total",
            "counter",
            "Queries by outcome.",
        );
        for (k, a) in KINDS.iter().zip(&self.kinds) {
            let _ = writeln!(
                out,
                "netronym_queries_total{{outcome=\"{}\"}} {}",
                k.as_str(),
                get(a)
            );
        }
        header(
            &mut out,
            "netronym_responses_total",
            "counter",
            "Responses by RCODE (NONE: dropped).",
        );
        for (r, a) in RCODES.iter().zip(&self.rcodes) {
            let _ = writeln!(out, "netronym_responses_total{{rcode=\"{r}\"}} {}", get(a));
        }
        header(
            &mut out,
            "netronym_queries_by_protocol_total",
            "counter",
            "Queries by transport.",
        );
        for (p, a) in PROTOCOLS.iter().zip(&self.protocols) {
            let _ = writeln!(
                out,
                "netronym_queries_by_protocol_total{{protocol=\"{p}\"}} {}",
                get(a)
            );
        }
        header(
            &mut out,
            "netronym_queries_by_type_total",
            "counter",
            "Queries by record type.",
        );
        for (i, a) in self.qtypes.iter().enumerate() {
            let t = QTYPES
                .get(i)
                .map_or_else(|| "other".to_string(), Rtype::to_string);
            let _ = writeln!(
                out,
                "netronym_queries_by_type_total{{type=\"{t}\"}} {}",
                get(a)
            );
        }
        header(
            &mut out,
            "netronym_response_seconds",
            "histogram",
            "Time to answer (dropped queries not included).",
        );
        let mut cumulative = 0;
        for (b, a) in BUCKETS.iter().zip(&self.buckets) {
            cumulative += get(a);
            let _ = writeln!(
                out,
                "netronym_response_seconds_bucket{{le=\"{b}\"}} {cumulative}"
            );
        }
        let count = get(&self.count);
        let _ = writeln!(
            out,
            "netronym_response_seconds_bucket{{le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "netronym_response_seconds_sum {}",
            get(&self.sum_us) as f64 / 1e6
        );
        let _ = writeln!(out, "netronym_response_seconds_count {count}");
        let gauge = |out: &mut String, name: &str, help: &str, v: f64| {
            header(out, name, "gauge", help);
            let _ = writeln!(out, "{name} {v}");
        };
        gauge(
            &mut out,
            "netronym_cache_entries",
            "Entries in the resolver caches.",
            g.cache_entries as f64,
        );
        gauge(&mut out, "netronym_zones", "Zones hosted.", g.zones as f64);
        gauge(
            &mut out,
            "netronym_filter_block_rules",
            "Block rules loaded.",
            g.block_rules as f64,
        );
        gauge(
            &mut out,
            "netronym_filter_allow_rules",
            "Allow rules loaded.",
            g.allow_rules as f64,
        );
        gauge(
            &mut out,
            "netronym_protection_active",
            "1 when blocking applies (on and not paused).",
            if g.protection_active { 1.0 } else { 0.0 },
        );
        if let Some(l) = g.dhcp_leases {
            gauge(
                &mut out,
                "netronym_dhcp_leases",
                "Active DHCP leases.",
                l as f64,
            );
        }
        if let Some(s) = &g.cache_sizing {
            render_cache_sizing(&mut out, s);
        }
        render_upstreams(&mut out, &g.upstreams, g.upstream_checks_skipped);
        gauge(
            &mut out,
            "netronym_uptime_seconds",
            "Seconds since the server started.",
            self.started.elapsed().as_secs_f64().floor(),
        );
        let _ = writeln!(
            out,
            "# HELP netronym_build_info The running version.\n# TYPE netronym_build_info gauge\nnetronym_build_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totals_match_the_exposition() {
        assert_eq!(KINDS[BLOCKED], Kind::Blocked);
        let m = Metrics::default();
        assert_eq!((m.queries_total(), m.blocked_total()), (0, 0));
        m.record(Kind::Blocked, Some(Rcode::NOERROR), "udp", Rtype::A, 300);
        m.record(Kind::Recursive, Some(Rcode::NOERROR), "udp", Rtype::A, 300);
        m.record(Kind::Dropped, None, "udp", Rtype::A, 300);
        assert_eq!((m.queries_total(), m.blocked_total()), (3, 1));
        let text = m.render(&Gauges::default());
        let parsed: Vec<u64> = text
            .lines()
            .filter(|l| l.starts_with("netronym_queries_total{"))
            .map(|l| l.rsplit(' ').next().unwrap().parse().unwrap())
            .collect();
        assert_eq!(parsed.iter().sum::<u64>(), 3);
        assert!(
            text.lines()
                .any(|l| l == "netronym_queries_total{outcome=\"blocked\"} 1")
        );
    }

    #[test]
    fn exposition() {
        let m = Metrics::default();
        m.record(Kind::Blocked, Some(Rcode::NOERROR), "udp", Rtype::A, 300);
        m.record(
            Kind::Recursive,
            Some(Rcode::NXDOMAIN),
            "https",
            Rtype::CAA,
            20_000,
        );
        m.record(Kind::Dropped, None, "tcp", Rtype::AAAA, 9_000_000);
        let text = m.render(&Gauges {
            cache_entries: 12,
            dhcp_leases: Some(3),
            protection_active: true,
            cache_sizing: Some(netronym_resolver::cache::SizingStats {
                hits: 90,
                misses: 10,
                evictions: 7,
                extra_hits: [16, 32, 48],
                entries: 50,
                peak_entries: 60,
                maximum_entries: 100,
            }),
            upstream_checks_skipped: Some(4),
            upstreams: {
                let registry = netronym_client::HealthRegistry::new();
                let e = registry.entry("tls://dns\"x\\y\n (1.2.3.4)");
                let t = std::time::Instant::now();
                e.health.record(
                    netronym_client::health::Outcome::Answer { rcode_ok: true },
                    std::time::Duration::from_millis(10),
                    t,
                );
                e.health.record(
                    netronym_client::health::Outcome::Timeout,
                    std::time::Duration::ZERO,
                    t,
                );
                registry.record_win(&e, t);
                e.quality.note_dnssec(netronym_client::DnssecVerdict::Bogus);
                e.quality.note_ede(&netronym_proto::Message {
                    edns: Some(netronym_proto::edns::Edns {
                        options: vec![netronym_proto::edns::EdnsOption::ExtendedError {
                            info_code: 15,
                            extra_text: String::new(),
                        }],
                        ..Default::default()
                    }),
                    ..netronym_proto::Message::default()
                });
                e.quality.note_check(netronym_client::CheckResult::Filtered);
                registry.snapshot(t)
            },
            ..Gauges::default()
        });
        for line in [
            "netronym_queries_total{outcome=\"blocked\"} 1",
            "netronym_queries_total{outcome=\"dropped\"} 1",
            "netronym_responses_total{rcode=\"NXDOMAIN\"} 1",
            "netronym_responses_total{rcode=\"NONE\"} 1",
            "netronym_queries_by_protocol_total{protocol=\"https\"} 1",
            "netronym_queries_by_type_total{type=\"other\"} 1",
            "netronym_response_seconds_bucket{le=\"0.0005\"} 1",
            "netronym_response_seconds_bucket{le=\"0.025\"} 2",
            "netronym_response_seconds_bucket{le=\"+Inf\"} 2",
            "netronym_response_seconds_sum 0.0203",
            "netronym_response_seconds_count 2",
            "netronym_cache_entries 12",
            "netronym_dhcp_leases 3",
            "netronym_protection_active 1",
            "# TYPE netronym_response_seconds histogram",
            "netronym_upstream_requests_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\"} 2",
            "netronym_upstream_failures_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",kind=\"timeout\"} 1",
            "netronym_upstream_wins_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\"} 1",
            "netronym_upstream_breaker_state{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\"} 0",
            "# TYPE netronym_upstream_latency_seconds gauge",
            "netronym_cache_lookups_total{result=\"hit\"} 90",
            "netronym_cache_lookups_total{result=\"miss\"} 10",
            "netronym_cache_evictions_total 7",
            "netronym_cache_peak_entries 60",
            "netronym_cache_maximum_entries 100",
            "netronym_cache_sizing_extra_hits_total{size=\"150\"} 32",
            "netronym_upstream_dnssec_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",verdict=\"bogus\"} 1",
            "netronym_upstream_dnssec_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",verdict=\"secure\"} 0",
            "netronym_upstream_checks_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",result=\"filtered\"} 1",
            "netronym_upstream_checks_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",result=\"same\"} 0",
            "netronym_upstream_ede_total{upstream=\"tls://dns\\\"x\\\\y\\n (1.2.3.4)\",code=\"15\"} 1",
            "netronym_upstream_checks_skipped_total 4",
        ] {
            assert!(text.lines().any(|l| l == line), "{line} missing in\n{text}");
        }
    }
}
