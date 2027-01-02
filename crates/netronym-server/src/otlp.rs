//! OpenTelemetry export over OTLP/HTTP with binary protobuf (`Content-Type:
//! application/x-protobuf`): every `interval_secs` the metrics `/metrics` serves are posted to
//! `<endpoint>/v1/metrics` (counters as cumulative monotonic sums, gauges, histograms with their
//! buckets), and with `logs = true` the queries `[log_export]` would export are posted to
//! `<endpoint>/v1/logs` as log records (through the log export queue, see `logexport.rs`).
//! There are no traces.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/otlp.rs` (Apache-2.0 OR MIT; used here under the
//! MIT license, see NOTICE): converting the Prometheus exposition to OTLP metrics (which keeps
//! the two exports identical by construction), the exposition parser and its escaping rules,
//! the histogram conversion, and query rows as OTLP log records. Here the messages are encoded
//! as protobuf by hand (the protobuf module) instead of as JSON.
//!
//! ```toml
//! [otlp]
//! endpoint = "http://collector:4318"        # the base URL
//! headers = { Authorization = "Bearer abc" }   # secret
//! resource_attributes = { "deployment.environment" = "home" }
//! interval_secs = 60
//! logs = false
//! ```
//!
//! The export runs off the DNS path: one request per interval; a collector that is down costs
//! only that interval's points.
//!
//! The protobuf field numbers are those of opentelemetry-proto v1.12.0 (commit
//! 0373fe874d44dc914aff4d7e9bc1e064d4a10a50; `metrics/v1/metrics.proto`, `logs/v1/logs.proto`,
//! `common/v1/common.proto`, `resource/v1/resource.proto` and the `collector` services),
//! checked against the official files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use netronym_client::http::HttpSettings;
use netronym_stats::Entry;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::protobuf::{double, fixed64, message, packed_double, packed_fixed64, string, uint};

/// `[otlp]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OtlpConfig {
    /// The collector's base URL, `http(s)://host:4318`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Extra request headers (secret).
    pub headers: BTreeMap<String, String>,
    /// Added to the resource; an entry with a default's key replaces it.
    pub resource_attributes: BTreeMap<String, String>,
    pub interval_secs: u32,
    pub timeout_secs: u32,
    /// CA certificates (PEM) to trust besides the system's, for `https`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_file: Option<PathBuf>,
    /// Send the metrics.
    pub metrics: bool,
    /// Send the query log export's entries as log records.
    pub logs: bool,
}

impl Default for OtlpConfig {
    fn default() -> OtlpConfig {
        OtlpConfig {
            endpoint: None,
            headers: BTreeMap::new(),
            resource_attributes: BTreeMap::new(),
            interval_secs: 60,
            timeout_secs: 10,
            ca_file: None,
            metrics: true,
            logs: false,
        }
    }
}

impl OtlpConfig {
    /// Makes a relative `ca_file` relative to `base`; checks the values.
    pub fn resolve(&mut self, base: &Path) -> Result<(), String> {
        let https = match &self.endpoint {
            Some(e) => {
                let u = url::Url::parse(e).map_err(|e| format!("[otlp] endpoint: {e}"))?;
                if !matches!(u.scheme(), "http" | "https") || u.host().is_none() {
                    return Err("[otlp] endpoint must be an http:// or https:// URL".into());
                }
                u.scheme() == "https"
            }
            None => {
                if self.logs {
                    return Err("[otlp] logs needs an endpoint".into());
                }
                if self.ca_file.is_some() {
                    return Err("[otlp] ca_file needs an endpoint".into());
                }
                false
            }
        };
        if self.interval_secs < 5 {
            return Err("[otlp] interval_secs must be at least 5".into());
        }
        if !(1..=60).contains(&self.timeout_secs) {
            return Err("[otlp] timeout_secs must be between 1 and 60".into());
        }
        if let Some(ca) = &mut self.ca_file {
            if !https {
                return Err("[otlp] ca_file is for an https:// endpoint".into());
            }
            if ca.is_relative() {
                *ca = base.join(&*ca);
            }
        }
        for name in self.headers.keys() {
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
                return Err(format!("[otlp] invalid header name {name:?}"));
            }
        }
        Ok(())
    }

    /// `<endpoint>/v1/<signal>`.
    fn url(&self, path: &str) -> Option<String> {
        let e = self.endpoint.as_deref()?;
        Some(format!("{}/v1/{path}", e.trim_end_matches('/')))
    }
}

/// The OTLP `Resource`: attribute names and values.
#[derive(Debug, Clone, PartialEq)]
pub struct Resource(Vec<(String, String)>);

/// `service.name`, `service.version`, `host.name` and `service.instance.id` (the host), then the
/// configured attributes, which replace a default with the same key.
pub fn resource(cfg: &OtlpConfig, host: &str) -> Resource {
    let mut attrs: Vec<(String, String)> = vec![
        ("service.name".into(), "netronym".into()),
        ("service.version".into(), env!("CARGO_PKG_VERSION").into()),
        ("host.name".into(), host.into()),
        ("service.instance.id".into(), host.into()),
    ];
    for (k, v) in &cfg.resource_attributes {
        match attrs.iter_mut().find(|(key, _)| key == k) {
            Some(a) => a.1.clone_from(v),
            None => attrs.push((k.clone(), v.clone())),
        }
    }
    Resource(attrs)
}

/// One sample line: labels and value.
#[derive(Debug, Clone, PartialEq)]
struct Sample {
    labels: Vec<(String, String)>,
    value: f64,
}

/// A metric family from the exposition.
#[derive(Debug, Clone, Default, PartialEq)]
struct Family {
    name: String,
    kind: String,
    help: String,
    samples: Vec<(String, Sample)>,
}

/// Parses one `name{a="b",c="d"} value` line.
fn sample(line: &str) -> Option<(String, Sample)> {
    let (head, value) = line.rsplit_once(' ')?;
    let value: f64 = match value {
        "+Inf" => f64::INFINITY,
        "-Inf" => f64::NEG_INFINITY,
        v => v.parse().ok()?,
    };
    let (name, labels) = match head.split_once('{') {
        Some((n, rest)) => (n, rest.strip_suffix('}')?),
        None => (head, ""),
    };
    let mut out = Vec::new();
    let mut rest = labels;
    while !rest.is_empty() {
        let (k, after) = rest.split_once("=\"")?;
        // The value ends at the first unescaped quote.
        let mut v = String::new();
        let mut chars = after.char_indices();
        let mut end = None;
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    if let Some((_, n)) = chars.next() {
                        v.push(match n {
                            'n' => '\n',
                            other => other,
                        });
                    }
                }
                '"' => {
                    end = Some(i);
                    break;
                }
                c => v.push(c),
            }
        }
        let end = end?;
        out.push((k.trim_start_matches(',').to_owned(), v));
        rest = after[end + 1..].trim_start_matches(',');
    }
    Some((name.to_owned(), Sample { labels: out, value }))
}

/// The exposition's families, in order.
fn parse(text: &str) -> Vec<Family> {
    let mut fams: Vec<Family> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (n, h) = rest.split_once(' ').unwrap_or((rest, ""));
            fams.push(Family {
                name: n.to_owned(),
                help: h.to_owned(),
                kind: "untyped".into(),
                samples: Vec::new(),
            });
        } else if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (n, k) = rest.split_once(' ').unwrap_or((rest, "untyped"));
            match fams.last_mut() {
                Some(f) if f.name == n => k.clone_into(&mut f.kind),
                _ => fams.push(Family {
                    name: n.to_owned(),
                    kind: k.to_owned(),
                    ..Family::default()
                }),
            }
        } else if !line.starts_with('#')
            && !line.trim().is_empty()
            && let Some(s) = sample(line)
            && let Some(f) = fams.last_mut()
        {
            f.samples.push(s);
        }
    }
    fams
}

/// A value of `AnyValue`.
enum Any<'a> {
    Str(&'a str),
    Int(i64),
    Double(f64),
    Bool(bool),
}

/// A `KeyValue` as field `field` of the enclosing message.
fn attribute(out: &mut Vec<u8>, field: u32, key: &str, value: &Any<'_>) {
    message(out, field, |kv| {
        string(kv, 1, key);
        message(kv, 2, |v| match value {
            Any::Str(s) => string(v, 1, s),
            Any::Bool(b) => uint(v, 2, u64::from(*b)),
            Any::Int(i) => uint(v, 3, *i as u64),
            Any::Double(d) => double(v, 4, *d),
        });
    });
}

fn write_resource(out: &mut Vec<u8>, r: &Resource) {
    for (k, v) in &r.0 {
        attribute(out, 1, k, &Any::Str(v));
    }
}

fn write_scope(out: &mut Vec<u8>) {
    string(out, 1, "netronym");
    string(out, 2, env!("CARGO_PKG_VERSION"));
}

/// A histogram series: `(upper bound, cumulative count)` buckets, the sum, the count.
type HistogramParts = (Vec<(f64, f64)>, f64, f64);

fn write_histogram(out: &mut Vec<u8>, f: &Family, start_ns: u64, now_ns: u64) -> bool {
    // Group bucket/sum/count lines by their labels (minus `le`).
    let mut by: BTreeMap<Vec<(String, String)>, HistogramParts> = BTreeMap::new();
    for (name, s) in &f.samples {
        let mut labels = s.labels.clone();
        let le = labels
            .iter()
            .position(|(k, _)| k == "le")
            .map(|i| labels.remove(i).1);
        let e = by.entry(labels).or_default();
        if name.ends_with("_bucket") {
            let bound = match le.as_deref() {
                Some("+Inf") | None => f64::INFINITY,
                Some(b) => b.parse().unwrap_or(f64::INFINITY),
            };
            e.0.push((bound, s.value));
        } else if name.ends_with("_sum") {
            e.1 = s.value;
        } else if name.ends_with("_count") {
            e.2 = s.value;
        }
    }
    if by.is_empty() {
        return false;
    }
    message(out, 9, |h| {
        for (labels, (mut buckets, sum, count)) in by {
            buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
            // Cumulative to per bucket; the last (+Inf) closes the list.
            let mut prev = 0.0;
            let mut counts = Vec::new();
            let mut bounds = Vec::new();
            for (b, c) in &buckets {
                counts.push((c - prev).max(0.0).round() as u64);
                prev = *c;
                if b.is_finite() {
                    bounds.push(*b);
                }
            }
            if buckets.last().is_none_or(|(b, _)| b.is_finite()) {
                counts.push((count - prev).max(0.0).round() as u64);
            }
            message(h, 1, |p| {
                for (k, v) in &labels {
                    attribute(p, 9, k, &Any::Str(v));
                }
                fixed64(p, 2, start_ns);
                fixed64(p, 3, now_ns);
                fixed64(p, 4, count.max(0.0).round() as u64);
                if sum.is_finite() {
                    double(p, 5, sum);
                }
                packed_fixed64(p, 6, &counts);
                packed_double(p, 7, &bounds);
            });
        }
        uint(h, 2, CUMULATIVE);
    });
    true
}

/// `AGGREGATION_TEMPORALITY_CUMULATIVE`.
const CUMULATIVE: u64 = 2;

fn write_numbers(out: &mut Vec<u8>, f: &Family, start_ns: Option<u64>, now_ns: u64) -> bool {
    let points: Vec<&Sample> = f
        .samples
        .iter()
        .map(|(_, s)| s)
        .filter(|s| s.value.is_finite())
        .collect();
    if points.is_empty() {
        return false;
    }
    let counter = f.kind == "counter";
    message(out, if counter { 7 } else { 5 }, |d| {
        for s in points {
            message(d, 1, |p| {
                for (k, v) in &s.labels {
                    attribute(p, 7, k, &Any::Str(v));
                }
                if let Some(start) = start_ns {
                    fixed64(p, 2, start);
                }
                fixed64(p, 3, now_ns);
                double(p, 4, s.value);
            });
        }
        if counter {
            uint(d, 2, CUMULATIVE);
            uint(d, 3, 1);
        }
    });
    true
}

/// The `ExportMetricsServiceRequest` for `text` (Prometheus exposition).
pub(crate) fn metrics_request(
    text: &str,
    resource: &Resource,
    start_ns: u64,
    now_ns: u64,
) -> Vec<u8> {
    let mut req = Vec::new();
    message(&mut req, 1, |rm| {
        message(rm, 1, |r| write_resource(r, resource));
        message(rm, 2, |sm| {
            message(sm, 1, write_scope);
            for f in parse(text) {
                let mut m = Vec::new();
                string(&mut m, 1, &f.name);
                if !f.help.is_empty() {
                    string(&mut m, 2, &f.help);
                }
                let any = if f.kind == "histogram" {
                    write_histogram(&mut m, &f, start_ns, now_ns)
                } else {
                    let start = (f.kind == "counter").then_some(start_ns);
                    write_numbers(&mut m, &f, start, now_ns)
                };
                if any {
                    crate::protobuf::bytes(sm, 2, &m);
                }
            }
        });
    });
    req
}

/// The `ExportLogsServiceRequest` for `entries`: one log record each, with the fields as
/// attributes (`dns.question.name`, `client.address`, ...).
pub(crate) fn logs_request(entries: &[Arc<Entry>], resource: &Resource) -> Vec<u8> {
    let observed = now_unix_nano();
    let mut req = Vec::new();
    message(&mut req, 1, |rl| {
        message(rl, 1, |r| write_resource(r, resource));
        message(rl, 2, |sl| {
            message(sl, 1, write_scope);
            for e in entries {
                message(sl, 2, |rec| log_record(rec, e, observed));
            }
        });
    });
    req
}

fn log_record(rec: &mut Vec<u8>, e: &Entry, observed: u64) {
    let blocked = e.kind == netronym_stats::Kind::Blocked;
    let time = u64::try_from(e.time_ms)
        .unwrap_or(0)
        .saturating_mul(1_000_000);
    fixed64(rec, 1, time);
    uint(rec, 2, if blocked { 13 } else { 9 });
    string(rec, 3, if blocked { "WARN" } else { "INFO" });
    message(rec, 5, |v| {
        string(
            v,
            1,
            &format!(
                "{} {} from {}: {}",
                e.qtype,
                e.qname,
                e.client,
                e.kind.as_str()
            ),
        );
    });
    let client = e.client.to_string();
    text(rec, "dns.question.name", Some(&e.qname));
    text(rec, "dns.question.type", Some(&e.qtype));
    text(rec, "dns.response_code", Some(&e.rcode));
    text(rec, "client.address", Some(&client));
    text(rec, "network.transport", Some(&e.protocol));
    text(rec, "client.name", e.client_name.as_deref());
    attribute(rec, 6, "client.persistent", &Any::Bool(e.persistent));
    text(rec, "client.dns_id", e.dns_client_id.as_deref());
    text(rec, "netronym.outcome", Some(e.kind.as_str()));
    text(rec, "netronym.reason", e.reason.as_deref());
    text(rec, "netronym.rule", e.rule.as_deref());
    if let Some(l) = e.list {
        attribute(rec, 6, "netronym.list", &Any::Int(i64::from(l)));
    }
    text(rec, "netronym.service", e.service.as_deref());
    text(rec, "netronym.group", e.group.as_deref());
    text(rec, "netronym.upstream", e.upstream.as_deref());
    text(rec, "netronym.answer", e.answer.as_deref());
    attribute(
        rec,
        6,
        "netronym.elapsed_ms",
        &Any::Double(f64::from(e.elapsed_us) / 1000.0),
    );
    if let Some(d) = e.dnssec {
        attribute(rec, 6, "netronym.dnssec", &Any::Bool(d));
    }
    fixed64(rec, 11, observed);
}

/// A string attribute of a log record, when it has a value.
fn text(rec: &mut Vec<u8>, key: &str, value: Option<&str>) {
    if let Some(v) = value.filter(|v| !v.is_empty()) {
        attribute(rec, 6, key, &Any::Str(v));
    }
}

fn now_unix_nano() -> u64 {
    u64::try_from(crate::dnstap::now_ns()).unwrap_or(u64::MAX)
}

/// The settings for the OTLP requests: `base` with the configured timeout, a 64 KiB answer limit,
/// and the system roots plus `ca_file` for TLS.
pub fn http_settings(mut base: HttpSettings, cfg: &OtlpConfig) -> Result<HttpSettings, String> {
    base.timeout = Duration::from_secs(u64::from(cfg.timeout_secs));
    base.max_size = 64 * 1024;
    base.user_agent = format!("Netronym/{}", env!("CARGO_PKG_VERSION"));
    if let Some(ca) = &cfg.ca_file {
        let pem = std::fs::read(ca).map_err(|e| format!("{}: {e}", ca.display()))?;
        base.tls = Arc::new(
            netronym_client::TlsSettings::system_with_pem(&pem)
                .map_err(|e| format!("{}: {e}", ca.display()))?,
        );
    }
    Ok(base)
}

/// One OTLP/HTTP request with the configured headers. `Err`: why it was not delivered.
pub(crate) async fn post(
    url: &str,
    body: Vec<u8>,
    cfg: &OtlpConfig,
    settings: &HttpSettings,
) -> Result<(), String> {
    let headers: Vec<(String, String)> = cfg
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    netronym_client::http::post(url, "application/x-protobuf", body, &headers, settings)
        .await
        .map_err(|e| e.to_string())
}

/// The signals exported.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Signal {
    Metrics = 0,
    Logs = 1,
}

/// Exports by signal, then `[ok, error]`.
static EXPORTS: [[AtomicU64; 2]; 2] = [
    [AtomicU64::new(0), AtomicU64::new(0)],
    [AtomicU64::new(0), AtomicU64::new(0)],
];
static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Counts one export.
pub(crate) fn count(signal: Signal, ok: bool) {
    EXPORTS[signal as usize][usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
}

/// Appends `netronym_otlp_exports_total` in the Prometheus text format; nothing unless OTLP
/// export is configured.
pub fn render_metrics(out: &mut String) {
    use std::fmt::Write as _;
    if !ACTIVE.load(Ordering::Relaxed) {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP netronym_otlp_exports_total OTLP export requests by signal and result.\n\
         # TYPE netronym_otlp_exports_total counter"
    );
    for (signal, name) in [(Signal::Metrics, "metrics"), (Signal::Logs, "logs")] {
        for (i, result) in ["ok", "error"].into_iter().enumerate() {
            let _ = writeln!(
                out,
                "netronym_otlp_exports_total{{signal=\"{name}\",result=\"{result}\"}} {}",
                EXPORTS[signal as usize][i].load(Ordering::Relaxed)
            );
        }
    }
}

/// `Some` when the OTLP logs are wanted: an endpoint and `logs = true`.
pub(crate) fn logs_target(cfg: &OtlpConfig) -> Option<OtlpConfig> {
    (cfg.endpoint.is_some() && cfg.logs).then(|| cfg.clone())
}

/// What renders the Prometheus text.
pub type MetricsText = Arc<dyn Fn() -> String + Send + Sync>;

/// One metrics export: renders the text (on a blocking thread), encodes and posts it.
pub(crate) async fn export_metrics_once(
    cfg: &OtlpConfig,
    host: &str,
    base: &HttpSettings,
    metrics: &MetricsText,
    start_ns: u64,
) -> Result<(), String> {
    let result = async {
        let url = cfg.url("metrics").ok_or("no endpoint")?;
        let settings = http_settings(base.clone(), cfg)?;
        let render = metrics.clone();
        let text = crate::audit::spawn_blocking(move || render())
            .await
            .map_err(|e| e.to_string())?;
        let body = metrics_request(&text, &resource(cfg, host), start_ns, now_unix_nano());
        post(&url, body, cfg, &settings).await
    }
    .await;
    count(Signal::Metrics, result.is_ok());
    result
}

/// Starts the metrics export task. It reads the configuration on every step (so a reload
/// applies), waits `interval_secs`, then exports; with no endpoint, or `metrics = false`, it
/// only waits. `http` is the base for the requests.
pub fn spawn(
    config: impl Fn() -> (OtlpConfig, String) + Send + 'static,
    metrics: impl Fn() -> String + Send + Sync + 'static,
    http: HttpSettings,
) -> tokio::task::JoinHandle<()> {
    let metrics: MetricsText = Arc::new(metrics);
    tokio::spawn(async move {
        let start_ns = now_unix_nano();
        let mut waited = 0u64;
        let mut failing = false;
        loop {
            let (cfg, host) = config();
            ACTIVE.store(
                cfg.endpoint.is_some() && (cfg.metrics || cfg.logs),
                Ordering::Relaxed,
            );
            if cfg.endpoint.is_none() || !cfg.metrics {
                waited = 0;
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            let remaining = u64::from(cfg.interval_secs.max(5)).saturating_sub(waited);
            if remaining > 0 {
                let step = remaining.min(5);
                tokio::time::sleep(Duration::from_secs(step)).await;
                waited += step;
                continue;
            }
            waited = 0;
            match export_metrics_once(&cfg, &host, &http, &metrics, start_ns).await {
                Ok(()) => {
                    if failing {
                        debug!("OTLP export: delivered again");
                    }
                    failing = false;
                }
                Err(why) => {
                    if !failing {
                        warn!(endpoint = ?cfg.endpoint, error = %why, "OTLP metrics not delivered (logged once until it works again)");
                    }
                    failing = true;
                }
            }
        }
    })
}

/// A minimal HTTP receiver for the tests of the exports.
#[cfg(test)]
pub(crate) mod testing {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A request: the head (lower case) and the body.
    pub(crate) struct Request {
        pub head: String,
        pub body: Vec<u8>,
    }

    /// Accepts one connection, reads one request and answers `status`.
    pub(crate) async fn receive(l: &tokio::net::TcpListener, status: &str) -> Request {
        receive_as(l, || status.to_owned()).await
    }

    /// Like `receive`, with the status chosen once the request has arrived.
    pub(crate) async fn receive_as(
        l: &tokio::net::TcpListener,
        status: impl FnOnce() -> String,
    ) -> Request {
        let (mut conn, _) = l.accept().await.unwrap();
        let mut buf = Vec::new();
        let (head, body) = loop {
            let mut chunk = [0u8; 8192];
            let n = conn.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed early");
            buf.extend_from_slice(&chunk[..n]);
            let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length: "))
                .map_or(0, |v| v.trim().parse().unwrap());
            if buf.len() >= i + 4 + len {
                break (head, buf[i + 4..i + 4 + len].to_vec());
            }
        };
        conn.write_all(format!("HTTP/1.1 {}\r\ncontent-length: 0\r\n\r\n", status()).as_bytes())
            .await
            .unwrap();
        Request { head, body }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::protobuf::{Field, Fields, all, fields, first};
    use netronym_stats::Kind;

    const TEXT: &str = "# HELP netronym_queries_total Queries.\n# TYPE netronym_queries_total counter\nnetronym_queries_total{protocol=\"udp\",status=\"cached\"} 42\n# HELP netronym_cache_entries Entries.\n# TYPE netronym_cache_entries gauge\nnetronym_cache_entries 7\n# HELP netronym_response_seconds Latency.\n# TYPE netronym_response_seconds histogram\nnetronym_response_seconds_bucket{path=\"cache\",le=\"0.001\"} 3\nnetronym_response_seconds_bucket{path=\"cache\",le=\"0.01\"} 5\nnetronym_response_seconds_bucket{path=\"cache\",le=\"+Inf\"} 6\nnetronym_response_seconds_sum{path=\"cache\"} 0.5\nnetronym_response_seconds_count{path=\"cache\"} 6\n";

    fn attrs(points: &[(u32, Field)], field: u32) -> Vec<(String, String)> {
        all(points, field)
            .into_iter()
            .map(|kv| {
                let kv = fields(kv.bytes());
                let v = fields(first(&kv, 2).unwrap().bytes());
                (
                    first(&kv, 1).unwrap().string(),
                    first(&v, 1).unwrap().string(),
                )
            })
            .collect()
    }

    fn metrics_of(body: &[u8]) -> (Fields, Vec<Fields>) {
        let req = fields(body);
        let rm = fields(first(&req, 1).unwrap().bytes());
        let resource = fields(first(&rm, 1).unwrap().bytes());
        let sm = fields(first(&rm, 2).unwrap().bytes());
        let scope = fields(first(&sm, 1).unwrap().bytes());
        assert_eq!(first(&scope, 1).unwrap().string(), "netronym");
        let metrics = all(&sm, 2).into_iter().map(|m| fields(m.bytes())).collect();
        (resource, metrics)
    }

    fn cfg() -> OtlpConfig {
        OtlpConfig {
            endpoint: Some("http://127.0.0.1:4318".into()),
            ..OtlpConfig::default()
        }
    }

    #[test]
    fn exposition_to_metrics_protobuf() {
        let mut c = cfg();
        c.resource_attributes
            .insert("service.name".into(), "edge".into());
        c.resource_attributes.insert("env".into(), "lab".into());
        let body = metrics_request(TEXT, &resource(&c, "pi"), 1, 2);
        let (res, metrics) = metrics_of(&body);
        let resource: std::collections::HashMap<_, _> = attrs(&res, 1).into_iter().collect();
        assert_eq!(resource["host.name"], "pi");
        assert_eq!(resource["service.instance.id"], "pi");
        assert_eq!(resource["service.name"], "edge", "overridden");
        assert_eq!(resource["env"], "lab");
        assert_eq!(metrics.len(), 3);

        let m = &metrics[0];
        assert_eq!(first(m, 1).unwrap().string(), "netronym_queries_total");
        let sum = fields(first(m, 7).unwrap().bytes());
        assert_eq!(first(&sum, 2).unwrap().varint(), 2, "cumulative");
        assert_eq!(first(&sum, 3).unwrap().varint(), 1, "monotonic");
        let p = fields(first(&sum, 1).unwrap().bytes());
        assert_eq!(first(&p, 4).unwrap().double(), 42.0);
        assert_eq!(first(&p, 2).unwrap().varint(), 1);
        assert_eq!(first(&p, 3).unwrap().varint(), 2);
        assert_eq!(
            attrs(&p, 7),
            [
                ("protocol".to_string(), "udp".to_string()),
                ("status".to_string(), "cached".to_string())
            ]
        );

        let m = &metrics[1];
        assert_eq!(first(m, 1).unwrap().string(), "netronym_cache_entries");
        let gauge = fields(first(m, 5).unwrap().bytes());
        let p = fields(first(&gauge, 1).unwrap().bytes());
        assert_eq!(first(&p, 4).unwrap().double(), 7.0);

        let m = &metrics[2];
        assert_eq!(first(m, 1).unwrap().string(), "netronym_response_seconds");
        let hist = fields(first(m, 9).unwrap().bytes());
        assert_eq!(first(&hist, 2).unwrap().varint(), 2, "cumulative");
        let p = fields(first(&hist, 1).unwrap().bytes());
        let counts: Vec<u64> = first(&p, 6)
            .unwrap()
            .bytes()
            .chunks(8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(counts, [3, 2, 1]);
        let bounds: Vec<f64> = first(&p, 7)
            .unwrap()
            .bytes()
            .chunks(8)
            .map(|c| f64::from_le_bytes(c.try_into().unwrap()))
            .collect();
        assert_eq!(bounds, [0.001, 0.01]);
        assert_eq!(first(&p, 4), Some(&Field::Fixed64(6)));
        assert_eq!(first(&p, 5).unwrap().double(), 0.5);
        assert_eq!(attrs(&p, 9), [("path".to_string(), "cache".to_string())]);
    }

    #[test]
    fn label_values_unescape() {
        let (n, s) = sample(r#"m{a="x\"y",b="1,2"} 3"#).unwrap();
        assert_eq!(n, "m");
        assert_eq!(
            s.labels,
            vec![("a".into(), "x\"y".into()), ("b".into(), "1,2".into())]
        );
    }

    fn entry() -> Entry {
        Entry {
            time_ms: 1_700_000_000_123,
            client: "192.0.2.1".parse().unwrap(),
            client_name: None,
            persistent: false,
            dns_client_id: None,
            group: Some("kids".into()),
            client_id: None,
            group_id: None,
            protocol: "udp".into(),
            qname: "ads.example".into(),
            qtype: "A".into(),
            rcode: "NOERROR".into(),
            kind: Kind::Blocked,
            reason: Some("block_list".into()),
            rule: Some("||ads.example^".into()),
            list: Some(3),
            also_lists: Vec::new(),
            service: None,
            answer: Some("A 0.0.0.0".into()),
            elapsed_us: 1500,
            upstream: None,
            dnssec: Some(false),
            log: true,
            count: true,
        }
    }

    #[test]
    fn entries_to_logs_protobuf() {
        let body = logs_request(&[Arc::new(entry())], &resource(&cfg(), "pi"));
        let req = fields(&body);
        let rl = fields(first(&req, 1).unwrap().bytes());
        assert!(first(&rl, 1).is_some());
        let sl = fields(first(&rl, 2).unwrap().bytes());
        let records = all(&sl, 2);
        assert_eq!(records.len(), 1);
        let r = fields(records[0].bytes());
        assert_eq!(
            first(&r, 1),
            Some(&Field::Fixed64(1_700_000_000_123_000_000))
        );
        assert_eq!(first(&r, 2).unwrap().varint(), 13);
        assert_eq!(first(&r, 3).unwrap().string(), "WARN");
        let body = fields(first(&r, 5).unwrap().bytes());
        assert_eq!(
            first(&body, 1).unwrap().string(),
            "A ads.example from 192.0.2.1: blocked"
        );
        let a = attrs_any(&r);
        assert_eq!(a["dns.question.name"], "ads.example");
        assert_eq!(a["client.address"], "192.0.2.1");
        assert_eq!(a["network.transport"], "udp");
        assert_eq!(a["netronym.outcome"], "blocked");
        assert_eq!(a["netronym.group"], "kids");
        assert_eq!(a["netronym.list"], "int 3");
        assert_eq!(a["netronym.elapsed_ms"], "double 1.5");
        assert_eq!(a["netronym.dnssec"], "bool false");
        assert!(!a.contains_key("client.name"), "empty ones left out");
        assert!(first(&r, 11).is_some());
    }

    /// Attributes of a log record, values as text with their kind for non-strings.
    fn attrs_any(r: &[(u32, Field)]) -> std::collections::HashMap<String, String> {
        all(r, 6)
            .into_iter()
            .map(|kv| {
                let kv = fields(kv.bytes());
                let v = fields(first(&kv, 2).unwrap().bytes());
                let (n, f) = &v[0];
                let shown = match n {
                    1 => f.string(),
                    2 => format!("bool {}", f.varint() != 0),
                    3 => format!("int {}", f.varint()),
                    4 => format!("double {}", f.double()),
                    _ => panic!("field {n}"),
                };
                (first(&kv, 1).unwrap().string(), shown)
            })
            .collect()
    }

    fn http() -> HttpSettings {
        HttpSettings {
            tls: netronym_client::TlsSettings::system(),
            resolver: Arc::new(netronym_client::SystemResolver),
            ipv6_mode: netronym_client::Ipv6Mode::Disabled,
            proxy: None,
            timeout: Duration::from_secs(5),
            max_size: 1024,
            user_agent: "netronym-test".into(),
        }
    }

    #[tokio::test]
    async fn posts_to_an_http_receiver() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = cfg();
        c.endpoint = Some(format!("http://{}/", l.local_addr().unwrap()));
        c.headers.insert("X-Token".into(), "abc".into());
        let metrics: MetricsText = Arc::new(|| TEXT.to_owned());
        let settings = http();
        let errors = || EXPORTS[0][1].load(Ordering::Relaxed);
        let ok = EXPORTS[0][0].load(Ordering::Relaxed);
        let (result, req) = tokio::join!(
            export_metrics_once(&c, "pi", &settings, &metrics, 1),
            testing::receive(&l, "200 OK")
        );
        result.unwrap();
        assert!(req.head.starts_with("post /v1/metrics "), "{}", req.head);
        assert!(req.head.contains("content-type: application/x-protobuf"));
        assert!(req.head.contains("x-token: abc"), "{}", req.head);
        let (_, metrics_in) = metrics_of(&req.body);
        assert_eq!(
            first(&metrics_in[0], 1).unwrap().string(),
            "netronym_queries_total"
        );
        assert!(EXPORTS[0][0].load(Ordering::Relaxed) > ok);

        let before = errors();
        let (result, _) = tokio::join!(
            export_metrics_once(&c, "pi", &settings, &metrics, 1),
            testing::receive(&l, "503 Service Unavailable")
        );
        assert!(result.unwrap_err().contains("503"));
        assert!(errors() > before);
    }

    #[test]
    fn config_checks() {
        let base = Path::new("/etc/netronym");
        let mut c: OtlpConfig = toml::from_str(
            "endpoint = \"https://otel.example:4318/\"\nca_file = \"ca.pem\"\nheaders = { Authorization = \"Bearer t\" }",
        )
        .unwrap();
        c.resolve(base).unwrap();
        assert_eq!(
            c.ca_file.as_deref(),
            Some(Path::new("/etc/netronym/ca.pem"))
        );
        assert_eq!(c.url("logs").unwrap(), "https://otel.example:4318/v1/logs");
        for bad in [
            "endpoint = \"not a url\"",
            "endpoint = \"ftp://x.example\"",
            "endpoint = \"http://x.example\"\ninterval_secs = 1",
            "endpoint = \"http://x.example\"\ntimeout_secs = 61",
            "logs = true",
            "ca_file = \"ca.pem\"",
            "endpoint = \"http://x.example\"\nca_file = \"ca.pem\"",
            "endpoint = \"http://x.example\"\nheaders = { \"bad name\" = \"x\" }",
        ] {
            let mut c: OtlpConfig = toml::from_str(bad).unwrap();
            assert!(c.resolve(base).is_err(), "{bad}");
        }
    }
}
