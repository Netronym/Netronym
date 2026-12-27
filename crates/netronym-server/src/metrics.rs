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
}

fn add(a: &AtomicU64) {
    a.fetch_add(1, Ordering::Relaxed);
}

impl Metrics {
    /// Counts one query: `elapsed_us` is ignored for dropped ones.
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
        ] {
            assert!(text.lines().any(|l| l == line), "{line} missing in\n{text}");
        }
    }
}
