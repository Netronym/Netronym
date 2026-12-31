//! Import from AdGuard Home: `AdGuardHome.yaml` (schema versions from 20; written for 35), and
//! from its folder also `data/leases.json` (static DHCP leases).
//!
//! Netronym's filtering follows AdGuard Home's, so most settings carry over as they are:
//! filter lists, user rules, rewrites, blocked services with their pause schedule, safe search,
//! persistent clients with their tags and settings, and access lists. Domain-specific
//! upstreams (`[/example.lan/]192.0.2.1`) become conditional forwarder zones.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use serde_json::Value as Json;
use toml::{Table, Value};

use crate::output::{Imported, Zone};
use crate::report::Report;
use crate::technitium::settings::{push_array, set};

/// The schema version this import was written against.
const SCHEMA: u64 = 35;

fn yaml_to_json(y: &yaml_rust2::Yaml) -> Json {
    use yaml_rust2::Yaml;
    match y {
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or(Json::String(s.clone()), Json::Number),
        Yaml::Integer(i) => Json::from(*i),
        Yaml::String(s) => Json::String(s.clone()),
        Yaml::Boolean(b) => Json::Bool(*b),
        Yaml::Array(a) => Json::Array(a.iter().map(yaml_to_json).collect()),
        Yaml::Hash(h) => Json::Object(
            h.iter()
                .map(|(k, v)| {
                    let key = match k {
                        Yaml::String(s) => s.clone(),
                        Yaml::Integer(i) => i.to_string(),
                        Yaml::Boolean(b) => b.to_string(),
                        _ => String::new(),
                    };
                    (key, yaml_to_json(v))
                })
                .collect(),
        ),
        Yaml::Alias(_) | Yaml::Null | Yaml::BadValue => Json::Null,
    }
}

/// Parses `AdGuardHome.yaml`.
pub fn parse(text: &str) -> Result<Json, String> {
    let docs = yaml_rust2::YamlLoader::load_from_str(text).map_err(|e| e.to_string())?;
    let doc = docs
        .first()
        .ok_or_else(|| "the file is empty".to_string())?;
    let v = yaml_to_json(doc);
    if !v.is_object() {
        return Err("not an AdGuard Home configuration".into());
    }
    Ok(v)
}

fn get<'a>(v: &'a Json, path: &str) -> Option<&'a Json> {
    path.split('.').try_fold(v, |cur, k| cur.get(k))
}

fn s<'a>(v: &'a Json, path: &str) -> Option<&'a str> {
    get(v, path)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|x| !x.is_empty())
}

fn b(v: &Json, path: &str) -> Option<bool> {
    get(v, path).and_then(|x| x.as_bool())
}

fn n(v: &Json, path: &str) -> Option<i64> {
    get(v, path).and_then(|x| x.as_i64())
}

fn list(v: &Json, path: &str) -> Vec<String> {
    get(v, path)
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| match x {
                    Json::String(s) => Some(s.trim().to_string()),
                    Json::Number(n) => Some(n.to_string()),
                    _ => None,
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn strs(items: &[String]) -> Value {
    Value::Array(items.iter().map(|s| Value::String(s.clone())).collect())
}

/// AdGuard Home's durations (`timeutil.Duration`): Go's form plus days (`7d`, `2160h`,
/// `23h59m`, `30s`, `1.5h`). Returns seconds.
pub fn duration_secs(text: &str) -> Option<f64> {
    let t = text.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(n) = t.parse::<f64>() {
        return Some(n);
    }
    let mut total = 0.0;
    let mut rest = t;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let value: f64 = rest[..num_end].parse().ok()?;
        rest = &rest[num_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(rest.len());
        let factor = match &rest[..unit_end] {
            "d" => 86_400.0,
            "h" => 3_600.0,
            "m" => 60.0,
            "s" => 1.0,
            "ms" => 1e-3,
            "us" | "µs" => 1e-6,
            "ns" => 1e-9,
            _ => return None,
        };
        rest = &rest[unit_end..];
        total += value * factor;
    }
    Some(total)
}

/// A pause range of a day (`start`/`end` durations since midnight) as `HH:MM-HH:MM`.
fn day_range(v: &Json) -> Option<String> {
    let secs = |k: &str| match v.get(k)? {
        Json::String(s) => duration_secs(s),
        Json::Number(n) => n.as_f64().map(|ms| ms / 1000.0),
        _ => None,
    };
    let (start, end) = (secs("start")?, secs("end")?);
    let hm = |t: f64| {
        let m = (t / 60.0).round() as u32;
        format!("{:02}:{:02}", m / 60, m % 60)
    };
    // AdGuard Home ends a whole day at 23:59 (end is exclusive in Netronym).
    let end_text = if end >= 86_340.0 {
        "24:00".to_string()
    } else {
        hm(end)
    };
    Some(format!("{}-{end_text}", hm(start)))
}

fn schedule(v: Option<&Json>) -> Option<Table> {
    let v = v?;
    let mut t = Table::new();
    for day in ["sun", "mon", "tue", "wed", "thu", "fri", "sat"] {
        if let Some(r) = v.get(day).and_then(day_range) {
            t.insert(day.into(), Value::Array(vec![Value::String(r)]));
        }
    }
    if t.is_empty() {
        return None;
    }
    if let Some(tz) = v.get("time_zone").and_then(|z| z.as_str())
        && tz != "Local"
        && !tz.is_empty()
    {
        t.insert("time_zone".into(), Value::String(tz.into()));
    }
    Some(t)
}

fn blocked_services(v: Option<&Json>) -> Option<Table> {
    let v = v?;
    let ids = list(v, "ids");
    let mut t = Table::new();
    t.insert("ids".into(), strs(&ids));
    if let Some(p) = schedule(v.get("schedule")) {
        t.insert("pause".into(), Value::Table(p));
    }
    Some(t)
}

fn safe_search(v: Option<&Json>) -> Option<Table> {
    let v = v?;
    let mut t = Table::new();
    for k in [
        "enabled",
        "bing",
        "duckduckgo",
        "ecosia",
        "google",
        "pixabay",
        "yandex",
        "youtube",
    ] {
        t.insert(k.into(), Value::Boolean(b(v, k).unwrap_or(false)));
    }
    Some(t)
}

/// Splits upstream lines into plain servers and domain-specific ones.
struct Upstreams {
    general: Vec<String>,
    /// (domain, servers); `#` means "the general upstreams".
    by_domain: Vec<(String, Vec<String>)>,
}

fn upstreams(lines: &[String], r: &mut Report, area: &str) -> Upstreams {
    let mut u = Upstreams {
        general: Vec::new(),
        by_domain: Vec::new(),
    };
    for line in lines {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("[/") {
            let Some((domains, servers)) = rest.split_once("/]") else {
                r.skipped(area, format!("upstream {line:?}: not understood"));
                continue;
            };
            let servers: Vec<String> = servers.split_whitespace().map(str::to_string).collect();
            for d in domains.split('/').filter(|d| !d.is_empty()) {
                u.by_domain
                    .push((d.trim_end_matches('.').to_string(), servers.clone()));
            }
            continue;
        }
        for s in line.split_whitespace() {
            u.general.push(s.to_string());
        }
    }
    u
}

/// AdGuard Home's upstream notation in Netronym's: `sdns://` stamps and `h3://` are not
/// supported; the rest is the same.
fn upstream(s: &str, r: &mut Report, area: &str) -> Option<String> {
    if s.starts_with("sdns://") {
        r.skipped(area, format!("upstream {s}: DNS stamps are not supported"));
        return None;
    }
    if let Some(rest) = s.strip_prefix("h3://") {
        r.approximated(
            area,
            format!("upstream {s}: DNS-over-HTTP/3 becomes DNS-over-HTTPS"),
        );
        return Some(format!("https://{rest}"));
    }
    Some(s.to_string())
}

/// A conditional forwarder zone for `domain` forwarding to `server` (the FWD record's data).
pub(crate) fn forwarder_zone(
    domain: &str,
    servers: &[String],
    r: &mut Report,
    area: &str,
) -> Option<Zone> {
    let name = netronym_proto::Name::parse(&format!("{domain}.")).ok()?;
    let mut zones = netronym_zone::auth::AuthZones::new();
    let server_domain = netronym_proto::Name::parse("localhost.").ok()?;
    let mut records = Vec::new();
    for srv in servers {
        let address = netronym_client::NameServerAddress::parse(srv).ok();
        let Some(address) = address else {
            r.skipped(area, format!("{domain}: upstream {srv:?} not understood"));
            continue;
        };
        let protocol = match address.protocol() {
            netronym_client::Protocol::Tcp => "tcp",
            netronym_client::Protocol::Tls => "tls",
            netronym_client::Protocol::Https => "https",
            netronym_client::Protocol::Quic => "quic",
            _ => "udp",
        };
        let text = format!("{name} 0 FWD {protocol} {srv}");
        match netronym_proto::ResourceRecord::parse(&text, &netronym_proto::Name::root(), 0) {
            Ok(rr) => records.push(rr),
            Err(e) => r.skipped(area, format!("{domain}: upstream {srv}: {e}")),
        }
    }
    let first = records.first()?.clone();
    zones
        .create_forwarder(
            &name,
            &server_domain,
            Some((first.rdata, netronym_zone::record::RecordInfo::new())),
        )
        .ok()?;
    for rr in records.into_iter().skip(1) {
        let _ = zones.add_record(&name, rr, netronym_zone::record::RecordInfo::new());
    }
    let apex = zones.apex(&name)?;
    Some(Zone {
        name: name.clone(),
        kind: apex.kind,
        disabled: false,
        options: apex.options.clone(),
        records: zones.zone_records(&name),
        history: Vec::new(),
        last_modified: 0,
        expiry: None,
        validation_failed: false,
        keys: Vec::new(),
    })
}

fn dns(v: &Json, t: &mut Table, zones: &mut Vec<Zone>, r: &mut Report) {
    const AREA: &str = "dns";
    let port = n(v, "dns.port").unwrap_or(53);
    let hosts = list(v, "dns.bind_hosts");
    let mut listen = Vec::new();
    for h in if hosts.is_empty() {
        vec!["0.0.0.0".to_string()]
    } else {
        hosts
    } {
        match h.parse::<IpAddr>() {
            Ok(ip) => {
                listen.push(SocketAddr::new(ip, u16::try_from(port).unwrap_or(53)).to_string())
            }
            Err(_) => r.skipped(AREA, format!("listen address {h}")),
        }
    }
    set(t, "listen", strs(&listen));
    let ups = upstreams(&list(v, "dns.upstream_dns"), r, "dns.upstream_dns");
    if s(v, "dns.upstream_dns_file").is_some() {
        r.skipped(
            AREA,
            "upstream_dns_file: copy its servers into [forwarding] forwarders",
        );
    }
    let general: Vec<String> = ups
        .general
        .iter()
        .filter_map(|u| upstream(u, r, "dns.upstream_dns"))
        .collect();
    if !general.is_empty() {
        r.mapped(AREA, format!("upstream servers {}", general.join(", ")));
        set(t, "forwarding.forwarders", strs(&general));
    }
    let mut forwarded = Vec::new();
    for (domain, servers) in &ups.by_domain {
        if servers.iter().any(|s| s == "#") {
            r.skipped(
                "dns.upstream_dns",
                format!("[/{domain}/]#: exceptions to domain-specific upstreams"),
            );
            continue;
        }
        let servers: Vec<String> = servers
            .iter()
            .filter_map(|u| upstream(u, r, "dns.upstream_dns"))
            .collect();
        if let Some(z) = forwarder_zone(domain, &servers, r, "dns.upstream_dns") {
            zones.push(z);
            forwarded.push(domain.clone());
        }
    }
    if !forwarded.is_empty() {
        r.mapped(
            AREA,
            format!(
                "domain-specific upstreams as conditional forwarder zones: {}",
                forwarded.join(", ")
            ),
        );
    }
    match s(v, "dns.upstream_mode") {
        Some("parallel") | Some("fastest_addr") => set(t, "forwarding.strategy", "parallel"),
        _ => set(t, "forwarding.strategy", "sequential"),
    }
    if s(v, "dns.upstream_mode") == Some("fastest_addr") {
        r.approximated(
            AREA,
            "fastest_addr upstream mode: upstreams are asked in parallel",
        );
    }
    if let Some(secs) = s(v, "dns.upstream_timeout").and_then(duration_secs) {
        set(t, "forwarding.timeout_ms", (secs * 1000.0) as i64);
    }
    if !list(v, "dns.bootstrap_dns").is_empty() {
        r.approximated(
            AREA,
            "bootstrap DNS servers: Netronym resolves upstream host names itself",
        );
    }
    let fallback: Vec<String> = list(v, "dns.fallback_dns")
        .iter()
        .filter_map(|u| upstream(u, r, "dns.fallback_dns"))
        .collect();
    if !fallback.is_empty() {
        set(t, "forwarding.fallback", strs(&fallback));
        r.mapped(
            AREA,
            format!("fallback DNS servers {}", fallback.join(", ")),
        );
    }
    // Requests per second per subnet → per minute.
    let rps = n(v, "dns.ratelimit").unwrap_or(0);
    let limit = |prefix: i64| {
        let mut e = Table::new();
        e.insert("prefix".into(), Value::Integer(prefix));
        e.insert("udp".into(), Value::Integer(rps * 60));
        e.insert("tcp".into(), Value::Integer(rps * 60));
        Value::Array(vec![Value::Table(e)])
    };
    if rps > 0 {
        set(
            t,
            "rate_limit.ipv4",
            limit(n(v, "dns.ratelimit_subnet_len_ipv4").unwrap_or(24)),
        );
        set(
            t,
            "rate_limit.ipv6",
            limit(n(v, "dns.ratelimit_subnet_len_ipv6").unwrap_or(56)),
        );
        r.mapped(
            AREA,
            format!("rate limit {rps} requests per second per subnet"),
        );
    } else {
        set(t, "rate_limit.ipv4", Value::Array(Vec::new()));
        set(t, "rate_limit.ipv6", Value::Array(Vec::new()));
    }
    set(
        t,
        "rate_limit.bypass",
        strs(&list(v, "dns.ratelimit_whitelist")),
    );
    let allowed = list(v, "dns.allowed_clients");
    if !allowed.is_empty() {
        set(t, "access.allowed_clients", strs(&allowed));
    }
    let disallowed = list(v, "dns.disallowed_clients");
    if !disallowed.is_empty() {
        set(t, "access.disallowed_clients", strs(&disallowed));
    }
    let mut questions = Vec::new();
    for h in list(v, "dns.blocked_hosts") {
        let (name, subdomains) = match h.strip_prefix("*.") {
            Some(rest) => (rest.to_string(), true),
            None => (h.clone(), false),
        };
        if name.contains(['|', '^', '$', '/', '*']) {
            r.skipped(
                AREA,
                format!("blocked host pattern {h:?}: only names are imported"),
            );
            continue;
        }
        let mut e = Table::new();
        e.insert("name".into(), Value::String(name));
        if subdomains {
            e.insert("subdomains".into(), Value::Boolean(true));
        }
        questions.push(Value::Table(e));
    }
    if b(v, "dns.refuse_any") == Some(true) {
        let mut e = Table::new();
        e.insert("type".into(), Value::String("ANY".into()));
        questions.push(Value::Table(e));
        r.approximated(
            AREA,
            "refuse_any: ANY queries are dropped instead of refused",
        );
    }
    if !questions.is_empty() {
        set(t, "access.blocked_questions", Value::Array(questions));
    }
    let proxies = list(v, "dns.trusted_proxies");
    if !proxies.is_empty() {
        set(t, "trusted_proxies", strs(&proxies));
    }
    if b(v, "dns.cache_enabled") == Some(false) {
        set(t, "cache.maximum_entries", 0);
    } else if let Some(bytes) = n(v, "dns.cache_size").filter(|b| *b > 0) {
        // Netronym counts entries, not bytes: about 512 bytes each.
        let entries = (bytes / 512).max(1000);
        set(t, "cache.maximum_entries", entries);
        r.approximated(AREA, format!("cache of {bytes} bytes: {entries} entries"));
    }
    if let Some(min) = n(v, "dns.cache_ttl_min").filter(|x| *x > 0) {
        set(t, "cache.minimum_ttl", min);
    }
    if let Some(max) = n(v, "dns.cache_ttl_max").filter(|x| *x > 0) {
        set(t, "cache.maximum_ttl", max);
    }
    let optimistic = b(v, "dns.cache_optimistic").unwrap_or(false);
    set(t, "cache.serve_stale", optimistic);
    if optimistic {
        set(t, "cache.serve_stale_answer_ttl", 30);
    }
    set(
        t,
        "ecs.enabled",
        b(v, "dns.edns_client_subnet.enabled").unwrap_or(false),
    );
    if b(v, "dns.edns_client_subnet.use_custom") == Some(true)
        && let Some(ip) = s(v, "dns.edns_client_subnet.custom_ip")
    {
        let key = if ip.contains(':') {
            "ecs.ipv6_override"
        } else {
            "ecs.ipv4_override"
        };
        set(t, key, ip.to_string());
    }
    if b(v, "dns.enable_dnssec") == Some(false) {
        r.approximated(
            AREA,
            "DNSSEC was off in AdGuard Home; Netronym validates answers (dnssec_validation)",
        );
    }
    if b(v, "dns.aaaa_disabled") == Some(true) {
        let mut f = Table::new();
        f.insert("enabled".into(), Value::Boolean(true));
        set(t, "filtering.filter_aaaa", Value::Table(f));
        r.approximated(
            AREA,
            "aaaa_disabled: AAAA queries for names that have A records get empty answers",
        );
    }
    if b(v, "dns.use_dns64") == Some(true) {
        let mut f = Table::new();
        f.insert("enabled".into(), Value::Boolean(true));
        if let Some(p) = list(v, "dns.dns64_prefixes").first() {
            f.insert("prefix".into(), Value::String(p.clone()));
        }
        set(t, "filtering.dns64", Value::Table(f));
    }
    if b(v, "dns.hostsfile_enabled") == Some(false) {
        set(t, "filtering.hosts_files", Value::Array(Vec::new()));
    }
    if b(v, "dns.use_private_ptr_resolvers") != Some(false) {
        let ptr: Vec<String> = list(v, "dns.local_ptr_upstreams")
            .iter()
            .filter_map(|u| upstream(u, r, "dns.local_ptr_upstreams"))
            .collect();
        if !ptr.is_empty() {
            set(t, "forwarding.private_ptr_upstreams", strs(&ptr));
            r.mapped(
                AREA,
                format!("private reverse DNS servers {}", ptr.join(", ")),
            );
        }
    }
    let bogus = list(v, "dns.bogus_nxdomain");
    if !bogus.is_empty() {
        set(t, "forwarding.bogus_nxdomain", strs(&bogus));
        r.mapped(AREA, format!("{} bogus NXDOMAIN addresses", bogus.len()));
    }
}

fn filtering(v: &Json, t: &mut Table, r: &mut Report) {
    const AREA: &str = "filtering";
    set(
        t,
        "filtering.protection",
        b(v, "filtering.protection_enabled").unwrap_or(true),
    );
    if b(v, "filtering.filtering_enabled") == Some(false) {
        set(t, "filtering.filtering", false);
    }
    let mut mode = Table::new();
    match s(v, "filtering.blocking_mode").unwrap_or("default") {
        "refused" => {
            mode.insert("mode".into(), Value::String("refused".into()));
        }
        "nxdomain" => {
            mode.insert("mode".into(), Value::String("nxdomain".into()));
        }
        "null_ip" => {
            mode.insert("mode".into(), Value::String("null_ip".into()));
        }
        "custom_ip" => {
            mode.insert("mode".into(), Value::String("custom_ip".into()));
            if let Some(a) = s(v, "filtering.blocking_ipv4") {
                mode.insert("ipv4".into(), Value::String(a.into()));
            }
            if let Some(a) = s(v, "filtering.blocking_ipv6") {
                mode.insert("ipv6".into(), Value::String(a.into()));
            }
        }
        _ => {
            mode.insert("mode".into(), Value::String("default".into()));
        }
    }
    set(t, "filtering.blocking_mode", Value::Table(mode));
    if let Some(ttl) = n(v, "filtering.blocked_response_ttl") {
        set(t, "filtering.blocked_response_ttl", ttl);
    }
    if let Some(h) = n(v, "filtering.filters_update_interval") {
        set(t, "filtering.update_interval_hours", h);
    }
    let rewrites_on = b(v, "filtering.rewrites_enabled").unwrap_or(true);
    let rewrites: Vec<Value> = get(v, "filtering.rewrites")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|rw| {
            let mut e = Table::new();
            e.insert("domain".into(), Value::String(s(rw, "domain")?.into()));
            e.insert("answer".into(), Value::String(s(rw, "answer")?.into()));
            if !rewrites_on || b(rw, "enabled") == Some(false) {
                e.insert("enabled".into(), Value::Boolean(false));
            }
            Some(Value::Table(e))
        })
        .collect();
    if !rewrites.is_empty() {
        r.mapped(AREA, format!("{} DNS rewrites", rewrites.len()));
        set(t, "filtering.rewrites", Value::Array(rewrites));
    }
    if let Some(bs) = blocked_services(get(v, "filtering.blocked_services"))
        && bs
            .get("ids")
            .and_then(|i| i.as_array())
            .is_some_and(|a| !a.is_empty())
    {
        set(t, "filtering.blocked_services", Value::Table(bs));
        r.mapped(AREA, "blocked services and their pause schedule");
    }
    if let Some(ss) = safe_search(get(v, "filtering.safe_search")) {
        set(t, "filtering.safe_search", Value::Table(ss));
    }
    if b(v, "filtering.safebrowsing_enabled") == Some(true) {
        r.skipped(
            AREA,
            "safe browsing (AdGuard's lookup service): add a malware/phishing filter list instead",
        );
    }
    if b(v, "filtering.parental_enabled") == Some(true) {
        r.skipped(
            AREA,
            "parental control (AdGuard's lookup service): add an adult content filter list instead",
        );
    }
    let mut next_id = 0u32;
    let mut ids = std::collections::BTreeSet::new();
    for (key, kind) in [("filters", "block"), ("whitelist_filters", "allow")] {
        for f in get(v, key)
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default()
        {
            let Some(url) = s(&f, "url") else { continue };
            // AdGuard Home's ids are timestamps, beyond Netronym's range: numbered anew.
            next_id += 1;
            let id = next_id;
            ids.insert(id);
            let mut e = Table::new();
            e.insert("id".into(), Value::Integer(i64::from(id)));
            if let Some(name) = s(&f, "name") {
                e.insert("name".into(), Value::String(name.into()));
            }
            e.insert("url".into(), Value::String(url.into()));
            if kind == "allow" {
                e.insert("kind".into(), Value::String("allow".into()));
            }
            if b(&f, "enabled") == Some(false) {
                e.insert("enabled".into(), Value::Boolean(false));
            }
            push_array(t, "filtering", "filter_list", e);
        }
    }
    if !ids.is_empty() {
        r.mapped(AREA, format!("{} filter lists", ids.len()));
    }
    let rules: Vec<String> = list(v, "user_rules")
        .into_iter()
        .filter(|l| !l.starts_with('!') && !l.starts_with('#'))
        .collect();
    if !rules.is_empty() {
        r.mapped(AREA, format!("{} custom rules", rules.len()));
        set(t, "filtering.rules", strs(&rules));
    }
}

fn clients(v: &Json, t: &mut Table, r: &mut Report) {
    const AREA: &str = "clients";
    let persistent = get(v, "clients.persistent")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default();
    for c in &persistent {
        let Some(name) = s(c, "name") else { continue };
        let mut e = Table::new();
        e.insert("name".into(), Value::String(name.into()));
        e.insert("ids".into(), strs(&list(c, "ids")));
        let tags = list(c, "tags");
        if !tags.is_empty() {
            e.insert("tags".into(), strs(&tags));
        }
        if b(c, "use_global_settings") == Some(false) {
            e.insert(
                "filtering".into(),
                Value::Boolean(b(c, "filtering_enabled").unwrap_or(true)),
            );
            if let Some(ss) = safe_search(c.get("safe_search")) {
                e.insert("safe_search".into(), Value::Table(ss));
            }
            if b(c, "parental_enabled") == Some(true) || b(c, "safebrowsing_enabled") == Some(true)
            {
                r.skipped(
                    AREA,
                    format!("client {name}: parental control and safe browsing"),
                );
            }
        }
        if b(c, "use_global_blocked_services") == Some(false)
            && let Some(bs) = blocked_services(c.get("blocked_services"))
        {
            e.insert("blocked_services".into(), Value::Table(bs));
        }
        let ups: Vec<String> = upstreams(&list(c, "upstreams"), r, AREA)
            .general
            .iter()
            .filter_map(|u| upstream(u, r, AREA))
            .collect();
        if !ups.is_empty() {
            e.insert("upstreams".into(), strs(&ups));
        }
        if b(c, "ignore_querylog") == Some(true) {
            e.insert("query_log".into(), Value::Boolean(false));
        }
        if b(c, "ignore_statistics") == Some(true) {
            e.insert("statistics".into(), Value::Boolean(false));
        }
        push_array(t, "filtering", "client", e);
    }
    if !persistent.is_empty() {
        r.mapped(
            AREA,
            format!(
                "{} persistent clients with their settings",
                persistent.len()
            ),
        );
    }
}

fn logs(v: &Json, t: &mut Table, r: &mut Report) {
    set(
        t,
        "query_log.enabled",
        b(v, "querylog.enabled").unwrap_or(true),
    );
    if let Some(secs) = s(v, "querylog.interval").and_then(duration_secs) {
        set(
            t,
            "query_log.retention_days",
            ((secs / 86_400.0).ceil() as i64).max(1),
        );
    }
    let ignored = list(v, "querylog.ignored");
    if b(v, "querylog.ignored_enabled") != Some(false) && !ignored.is_empty() {
        set(t, "query_log.ignored", strs(&ignored));
    }
    set(
        t,
        "statistics.enabled",
        b(v, "statistics.enabled").unwrap_or(true),
    );
    if let Some(secs) = s(v, "statistics.interval").and_then(duration_secs) {
        set(
            t,
            "statistics.retention_days",
            ((secs / 86_400.0).ceil() as i64).max(1),
        );
    }
    if !list(v, "statistics.ignored").is_empty() {
        r.approximated(
            "statistics",
            "domains ignored by the statistics: Netronym's query log ignore list covers both",
        );
    }
    if b(v, "log.verbose") == Some(true) {
        set(t, "log.level", "debug");
    }
    r.mapped("querylog, statistics", "retention and ignored domains");
}

fn http(v: &Json, t: &mut Table, r: &mut Report) {
    if let Some(addr) = s(v, "http.address") {
        match addr.parse::<SocketAddr>() {
            Ok(a) => set(t, "http.listen", strs(&[a.to_string()])),
            Err(_) => r.skipped("http", format!("web address {addr}")),
        }
    }
    if b(v, "tls.enabled") != Some(true) {
        return;
    }
    const AREA: &str = "tls";
    let (cert, key) = (s(v, "tls.certificate_path"), s(v, "tls.private_key_path"));
    let (Some(cert), Some(key)) = (cert, key) else {
        r.skipped(
            AREA,
            "encryption with a certificate pasted into the settings: save it as PEM files and set [tls] certificate and private_key",
        );
        return;
    };
    set(t, "tls.certificate", cert.to_string());
    set(t, "tls.private_key", key.to_string());
    if let Some(name) = s(v, "tls.server_name") {
        set(t, "tls.server_name", name.to_string());
    }
    let everywhere = |port: i64| {
        let p = u16::try_from(port).unwrap_or(0);
        vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), p).to_string()]
    };
    if let Some(p) = n(v, "tls.port_dns_over_tls").filter(|p| *p > 0) {
        set(t, "dot_listen", strs(&everywhere(p)));
    }
    if let Some(p) = n(v, "tls.port_dns_over_quic").filter(|p| *p > 0) {
        set(t, "doq_listen", strs(&everywhere(p)));
    }
    if let Some(p) = n(v, "tls.port_https").filter(|p| *p > 0) {
        set(t, "doh_listen", strs(&everywhere(p)));
        r.approximated(
            AREA,
            format!("HTTPS port {p}: DNS-over-HTTPS there; the web interface stays on [http]"),
        );
    }
    if n(v, "tls.port_dnscrypt").unwrap_or(0) > 0 {
        r.skipped(AREA, "DNSCrypt");
    }
    r.mapped(AREA, "certificate files and encrypted DNS listeners");
}

/// A static lease from `data/leases.json`.
struct StaticLease {
    mac: String,
    ip: Ipv4Addr,
    hostname: Option<String>,
}

fn dhcp(v: &Json, leases: &[StaticLease], t: &mut Table, r: &mut Report) {
    const AREA: &str = "dhcp";
    let (Some(start), Some(end), Some(mask)) = (
        s(v, "dhcp.dhcpv4.range_start"),
        s(v, "dhcp.dhcpv4.range_end"),
        s(v, "dhcp.dhcpv4.subnet_mask"),
    ) else {
        return;
    };
    let mut e = Table::new();
    let name = s(v, "dhcp.interface_name").unwrap_or("dhcp");
    e.insert("name".into(), Value::String(name.into()));
    let enabled = b(v, "dhcp.enabled").unwrap_or(false);
    if !enabled {
        e.insert("enabled".into(), Value::Boolean(false));
    }
    e.insert(
        "range".into(),
        Value::Array(vec![Value::String(start.into()), Value::String(end.into())]),
    );
    e.insert("subnet_mask".into(), Value::String(mask.into()));
    if let Some(gw) = s(v, "dhcp.dhcpv4.gateway_ip") {
        e.insert("router".into(), Value::String(gw.into()));
    }
    if let Some(secs) = n(v, "dhcp.dhcpv4.lease_duration").filter(|s| *s > 0) {
        e.insert("lease_hours".into(), Value::Integer(secs / 3600));
        if secs % 3600 >= 60 {
            e.insert("lease_minutes".into(), Value::Integer((secs % 3600) / 60));
        }
    }
    if let Some(d) = s(v, "dhcp.local_domain_name") {
        e.insert("domain_name".into(), Value::String(d.into()));
    }
    if let Some(ms) = n(v, "dhcp.dhcpv4.icmp_timeout_msec") {
        e.insert("ping_check".into(), Value::Boolean(ms > 0));
        if ms > 0 {
            e.insert("ping_timeout_ms".into(), Value::Integer(ms));
        }
    }
    let mut options = Vec::new();
    for o in list(v, "dhcp.dhcpv4.options") {
        let mut parts = o.splitn(3, ' ');
        let (Some(code), Some(kind), value) =
            (parts.next(), parts.next(), parts.next().unwrap_or(""))
        else {
            continue;
        };
        let Ok(code) = code.parse::<u8>() else {
            continue;
        };
        let data: Option<Vec<u8>> = match kind {
            "hex" => data_encoding::HEXLOWER_PERMISSIVE
                .decode(value.as_bytes())
                .ok(),
            "text" => Some(value.as_bytes().to_vec()),
            "ip" => value.parse::<Ipv4Addr>().ok().map(|a| a.octets().to_vec()),
            "ips" => value
                .split(',')
                .map(|a| a.trim().parse::<Ipv4Addr>().ok().map(|a| a.octets()))
                .collect::<Option<Vec<_>>>()
                .map(|v| v.concat()),
            "u8" => value.parse::<u8>().ok().map(|b| vec![b]),
            "u16" => value.parse::<u16>().ok().map(|b| b.to_be_bytes().to_vec()),
            "bool" => value.parse::<bool>().ok().map(|b| vec![u8::from(b)]),
            "dur" => duration_secs(value).map(|s| (s as u32).to_be_bytes().to_vec()),
            _ => None,
        };
        match data {
            Some(d) => {
                let mut ot = Table::new();
                ot.insert("code".into(), Value::Integer(i64::from(code)));
                ot.insert(
                    "hex".into(),
                    Value::String(data_encoding::HEXLOWER.encode(&d)),
                );
                options.push(Value::Table(ot));
            }
            None => r.skipped(AREA, format!("DHCP option {o:?}")),
        }
    }
    if !options.is_empty() {
        e.insert("options".into(), Value::Array(options));
    }
    let reservations: Vec<Value> = leases
        .iter()
        .map(|l| {
            let mut rt = Table::new();
            rt.insert("mac".into(), Value::String(l.mac.clone()));
            rt.insert("address".into(), Value::String(l.ip.to_string()));
            if let Some(h) = &l.hostname {
                rt.insert("host_name".into(), Value::String(h.clone()));
            }
            Value::Table(rt)
        })
        .collect();
    let n_res = reservations.len();
    if !reservations.is_empty() {
        e.insert("reservations".into(), Value::Array(reservations));
    }
    push_array(t, "dhcp", "scope", e);
    if enabled {
        set(t, "dhcp.enabled", true);
    }
    r.mapped(
        AREA,
        format!(
            "{} scope {start}–{end} with {n_res} static leases",
            if enabled { "enabled" } else { "disabled" }
        ),
    );
    if s(v, "dhcp.dhcpv6.range_start").is_some() {
        r.skipped(AREA, "DHCPv6 (Netronym serves DHCPv4)");
    }
}

fn users(v: &Json, r: &mut Report) -> Option<netronym_api::auth::store::ImportedAuth> {
    use netronym_api::auth::password::PasswordHashValue;
    use netronym_api::auth::permissions::ADMINISTRATORS;
    let mut out = netronym_api::auth::store::ImportedAuth::default();
    for u in get(v, "users")
        .and_then(|a| a.as_array())
        .cloned()
        .unwrap_or_default()
    {
        let (Some(name), Some(hash)) = (s(&u, "name"), s(&u, "password")) else {
            continue;
        };
        let username = name.to_lowercase();
        out.users.push(netronym_api::auth::store::User {
            username: username.clone(),
            display_name: name.to_string(),
            password: PasswordHashValue::Bcrypt(hash.to_string()),
            disabled: false,
            session_timeout_secs: netronym_api::auth::store::DEFAULT_SESSION_TIMEOUT,
            groups: vec![ADMINISTRATORS.to_string()],
            created: jiff::Timestamp::now(),
            last_login: None,
            totp: None,
            source: netronym_api::auth::store::UserSource::Local,
        });
    }
    if out.users.is_empty() {
        return None;
    }
    r.mapped(
        "users",
        format!(
            "{} users as administrators (their passwords work as they are)",
            out.users.len()
        ),
    );
    Some(out)
}

/// Where AdGuard Home's files come from: the YAML file, or its folder (with `data/`).
pub struct Source {
    pub yaml: String,
    pub leases: Option<String>,
}

impl Source {
    /// `AdGuardHome.yaml`, or a folder holding it (and `data/leases.json`, also looked for
    /// in `work/data/` and `../work/data/` as the container image lays them out).
    pub fn open(path: &Path) -> Result<Source, String> {
        let (yaml_path, dir): (PathBuf, PathBuf) = if path.is_dir() {
            let candidates = [
                path.join("AdGuardHome.yaml"),
                path.join("conf/AdGuardHome.yaml"),
            ];
            let y = candidates
                .iter()
                .find(|p| p.exists())
                .cloned()
                .ok_or_else(|| format!("{}: no AdGuardHome.yaml", path.display()))?;
            (y, path.to_path_buf())
        } else {
            (
                path.to_path_buf(),
                path.parent().unwrap_or(Path::new(".")).to_path_buf(),
            )
        };
        let yaml = std::fs::read_to_string(&yaml_path)
            .map_err(|e| format!("{}: {e}", yaml_path.display()))?;
        let leases = [
            dir.join("data/leases.json"),
            dir.join("work/data/leases.json"),
            dir.join("../work/data/leases.json"),
        ]
        .iter()
        .find_map(|p| std::fs::read_to_string(p).ok());
        Ok(Source { yaml, leases })
    }
}

fn static_leases(text: Option<&str>, r: &mut Report) -> Vec<StaticLease> {
    let Some(text) = text else { return Vec::new() };
    let Ok(v) = serde_json::from_str::<Json>(text) else {
        r.skipped("data/leases.json", "not understood");
        return Vec::new();
    };
    v.get("leases")
        .and_then(|l| l.as_array())
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter(|l| b(l, "static") == Some(true))
        .filter_map(|l| {
            Some(StaticLease {
                mac: s(l, "mac")?.to_lowercase().replace('-', ":"),
                ip: s(l, "ip")?.parse().ok()?,
                hostname: s(l, "hostname").map(str::to_string),
            })
        })
        .collect()
}

/// Imports `src` into a configuration for `config_path`.
pub fn import(
    src: &Source,
    config_path: &Path,
    data_dir: Option<&Path>,
) -> Result<Imported, String> {
    let v = parse(&src.yaml)?;
    let mut r = Report::default();
    let mut t = Table::new();
    if let Some(d) = data_dir {
        set(&mut t, "data_dir", d.to_string_lossy().into_owned());
    }
    let version = n(&v, "schema_version").unwrap_or(0);
    if version < 20 {
        return Err(format!(
            "schema version {version}: open the configuration in a current AdGuard Home first, so it is migrated"
        ));
    }
    if version as u64 > SCHEMA {
        r.approximated(
            "AdGuardHome.yaml",
            format!("schema version {version} is newer than {SCHEMA}, which this import knows"),
        );
    } else {
        r.mapped("AdGuardHome.yaml", format!("schema version {version}"));
    }
    let mut zones = Vec::new();
    dns(&v, &mut t, &mut zones, &mut r);
    filtering(&v, &mut t, &mut r);
    clients(&v, &mut t, &mut r);
    logs(&v, &mut t, &mut r);
    http(&v, &mut t, &mut r);
    let leases = static_leases(src.leases.as_deref(), &mut r);
    dhcp(&v, &leases, &mut t, &mut r);
    let auth = users(&v, &mut r);
    if s(&v, "http_proxy").is_some() {
        r.skipped("http_proxy", "outgoing HTTP proxy");
    }
    let config = crate::output::render(&t, "AdGuard Home", "import-adguard")?;
    crate::output::check(&config, config_path)?;
    Ok(Imported {
        config,
        report: r,
        zones,
        auth,
        files: Vec::new(),
    })
}

pub const USAGE: &str = "netronymd [-c FILE] import-adguard SOURCE [--data-dir DIR] [--force]
    Imports AdGuard Home's AdGuardHome.yaml (SOURCE, or the folder holding it, where
    data/leases.json gives the static DHCP leases): settings into FILE (default
    /etc/netronym/netronym.toml), users and forwarder zones into the data folder (DIR,
    default /var/lib/netronym), and writes import-report.txt beside FILE. Existing files are
    kept unless --force is given.";

pub fn run(
    args: &[String],
    config_path: &Path,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    crate::output::run_command(args, config_path, out, USAGE, |source, data_dir| {
        let src = Source::open(source)?;
        import(&src, config_path, data_dir)
    })
}

#[cfg(test)]
mod tests;
