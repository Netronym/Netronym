//! Technitium's server settings as `netronym.toml` keys.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use toml::{Table, Value};

use super::binary::{EndPoint, protocol_name};
use super::dns_config::DnsConfig;
use super::lists::BlockListConfig;
use super::webservice::WebServiceConfig;
use crate::report::Report;

/// Sets `path` (dotted) in `t`, creating tables on the way.
pub fn set(t: &mut Table, path: &str, v: impl Into<Value>) {
    let mut parts: Vec<&str> = path.split('.').collect();
    let Some(last) = parts.pop() else { return };
    let mut cur = t;
    for p in parts {
        let entry = cur
            .entry(p.to_string())
            .or_insert_with(|| Value::Table(Table::new()));
        if !entry.is_table() {
            *entry = Value::Table(Table::new());
        }
        let Value::Table(next) = entry else { return };
        cur = next;
    }
    cur.insert(last.to_string(), v.into());
}

fn strings<I: IntoIterator<Item = S>, S: ToString>(items: I) -> Value {
    Value::Array(
        items
            .into_iter()
            .map(|s| Value::String(s.to_string()))
            .collect(),
    )
}

fn int(v: impl Into<i64>) -> Value {
    Value::Integer(v.into())
}

/// A non-negative `i32` setting, or `None`.
fn non_negative(v: i32) -> Option<i64> {
    (v >= 0).then_some(i64::from(v))
}

/// `0.0.0.0:<port>` and `[::]:<port>` (Technitium's optional protocols listen everywhere).
fn everywhere(port: i32) -> Vec<String> {
    let Ok(port) = u16::try_from(port) else {
        return Vec::new();
    };
    vec![
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port).to_string(),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).to_string(),
    ]
}

/// `TsigAlgorithm` names as `[[tsig_key]] algorithm`.
fn tsig_algorithm(a: u8) -> Option<&'static str> {
    Some(match a {
        1 => "hmac-md5",
        3 => "hmac-sha1",
        4 => "hmac-sha224",
        5 => "hmac-sha256",
        6 => "hmac-sha256-128",
        7 => "hmac-sha384",
        8 => "hmac-sha384-192",
        9 => "hmac-sha512",
        10 => "hmac-sha512-256",
        _ => return None,
    })
}

/// A forwarder in Netronym's notation.
pub fn forwarder(address: &str, protocol: Option<u8>) -> String {
    let a = address.trim();
    if a.contains("://") {
        return a.to_string();
    }
    match protocol.map(protocol_name) {
        None | Some("udp") => a.to_string(),
        Some("https") => format!("https://{a}"),
        Some(p) => format!("{p}://{a}"),
    }
}

const AREA: &str = "dns.config";

/// `dns.config` into `t`.
pub fn map_dns(c: &DnsConfig, t: &mut Table, r: &mut Report) {
    r.mapped(AREA, format!("format version {}", c.version));
    if !c.server_domain.is_empty() {
        set(t, "server_domain", c.server_domain.clone());
    }
    let mut listen = Vec::new();
    for ep in &c.local_end_points {
        match ep {
            EndPoint::Ip(a) => listen.push(a.to_string()),
            EndPoint::Interface(a, name) if name.is_empty() => listen.push(a.to_string()),
            EndPoint::Interface(a, name) => {
                listen.push(a.to_string());
                r.approximated(
                    AREA,
                    format!("listener {a} on interface {name}: listens on the address only"),
                );
            }
            EndPoint::Domain(d, p) => {
                r.skipped(
                    AREA,
                    format!("listener {d}:{p}: a domain name is not an address"),
                );
            }
        }
    }
    if !listen.is_empty() {
        set(t, "listen", strings(listen));
    }
    outgoing_source(t, r, c);
    set(
        t,
        "authoritative.default_record_ttl",
        int(c.default_record_ttl),
    );
    set(
        t,
        "authoritative.default_ns_record_ttl",
        int(c.default_ns_record_ttl),
    );
    set(
        t,
        "authoritative.default_soa_record_ttl",
        int(c.default_soa_record_ttl),
    );
    if !c.responsible_person.is_empty() {
        set(
            t,
            "authoritative.responsible_person",
            c.responsible_person.clone(),
        );
    }
    set(
        t,
        "authoritative.soa_serial_date_scheme",
        c.soa_serial_date_scheme,
    );
    set(t, "authoritative.min_soa_refresh", int(c.min_soa_refresh));
    set(t, "authoritative.min_soa_retry", int(c.min_soa_retry));
    set(
        t,
        "authoritative.zone_transfer_allowed_networks",
        strings(&c.zone_transfer_allowed_networks),
    );
    set(
        t,
        "authoritative.notify_allowed_networks",
        strings(&c.notify_allowed_networks),
    );
    if c.check_for_update || c.apps_automatic_update {
        r.skipped(
            AREA,
            "update checks and automatic app updates: Netronym is updated with the system and has its apps built in",
        );
    }
    set(
        t,
        "recursion.ipv6",
        match c.ipv6_mode {
            1 => "enabled",
            2 => "preferred",
            _ => "disabled",
        },
    );
    if c.udp_socket_pool || !c.socket_pool_excluded_ports.is_empty() {
        r.skipped(
            AREA,
            "UDP socket pool: Netronym always uses a random source port per query",
        );
    }
    set(t, "udp_payload_size", int(c.udp_payload_size));
    set(t, "dnssec_validation", c.dnssec_validation);
    set(t, "ecs.enabled", c.ecs);
    set(t, "ecs.ipv4_prefix", int(c.ecs_ipv4_prefix));
    set(t, "ecs.ipv6_prefix", int(c.ecs_ipv6_prefix));
    if let Some(n) = c.ecs_ipv4_override {
        set(t, "ecs.ipv4_override", n.to_string());
    }
    if let Some(n) = c.ecs_ipv6_override {
        set(t, "ecs.ipv6_override", n.to_string());
    }
    let limits = |l: &[(i32, i32, i32)]| {
        Value::Array(
            l.iter()
                .filter(|(p, _, _)| *p >= 0)
                .map(|(p, u, tc)| {
                    let mut e = Table::new();
                    e.insert("prefix".into(), int(*p));
                    e.insert("udp".into(), int((*u).max(0)));
                    e.insert("tcp".into(), int((*tc).max(0)));
                    Value::Table(e)
                })
                .collect(),
        )
    };
    set(t, "rate_limit.ipv4", limits(&c.qpm_ipv4));
    set(t, "rate_limit.ipv6", limits(&c.qpm_ipv6));
    if let Some(m) = non_negative(c.qpm_sample_minutes).filter(|m| *m > 0) {
        set(t, "rate_limit.sample_minutes", m);
    }
    set(
        t,
        "rate_limit.udp_truncation_percent",
        int(c.qpm_udp_truncation_percent.clamp(0, 100)),
    );
    set(t, "rate_limit.bypass", strings(&c.qpm_bypass));
    if let Some(v) = non_negative(c.client_timeout_ms) {
        set(t, "recursion.client_timeout_ms", v);
    }
    if let Some(v) = non_negative(c.tcp_send_timeout_ms) {
        set(t, "tcp_send_timeout_ms", v);
    }
    if let Some(v) = non_negative(c.tcp_receive_timeout_ms) {
        set(t, "tcp_receive_timeout_ms", v);
    }
    if let Some(v) = non_negative(c.quic_idle_timeout_ms) {
        set(t, "quic_idle_timeout_ms", v);
    }
    if let Some(v) = non_negative(c.quic_max_inbound_streams) {
        set(t, "quic_max_inbound_streams", v);
    }
    if let Some(v) = non_negative(c.listen_backlog) {
        set(t, "listen_backlog", v);
    }
    if let Some(v) = non_negative(c.udp_send_buffer_kb).filter(|v| *v > 0) {
        set(t, "udp_send_buffer_kb", v);
    }
    if let Some(v) = non_negative(c.udp_receive_buffer_kb).filter(|v| *v > 0) {
        set(t, "udp_receive_buffer_kb", v);
    }
    if c.max_concurrent_resolutions_per_core > 0 {
        set(
            t,
            "recursion.max_concurrent_resolutions_per_core",
            int(c.max_concurrent_resolutions_per_core),
        );
    }
    map_protocols(c, t, r);
    for k in &c.tsig_keys {
        let Some(alg) = tsig_algorithm(k.algorithm) else {
            r.skipped(
                AREA,
                format!(
                    "TSIG key {}: algorithm {} is not supported",
                    k.name, k.algorithm
                ),
            );
            continue;
        };
        let mut e = Table::new();
        e.insert("name".into(), Value::String(k.name.clone()));
        e.insert("algorithm".into(), Value::String(alg.into()));
        e.insert("secret".into(), Value::String(k.secret.clone()));
        let keys = t
            .entry("tsig_key".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Value::Array(a) = keys {
            a.push(Value::Table(e));
        }
        r.mapped(AREA, format!("TSIG key {}", k.name));
    }
    set(
        t,
        "recursion.mode",
        match c.recursion {
            0 => "deny",
            1 => "allow",
            3 => "use-specified-network-acl",
            _ => "allow-only-for-private-networks",
        },
    );
    if !c.recursion_acl.is_empty() {
        set(t, "recursion.acl", strings(&c.recursion_acl));
    }
    set(t, "recursion.randomize_name", c.randomize_name);
    set(t, "recursion.qname_minimization", c.qname_minimization);
    set(t, "locally_served_zones", c.locally_served_zones);
    if let Some(v) = non_negative(c.resolver_retries) {
        set(t, "recursion.retries", v);
    }
    if let Some(v) = non_negative(c.resolver_timeout_ms) {
        set(t, "recursion.timeout_ms", v);
    }
    if let Some(v) = non_negative(c.resolver_concurrency).filter(|v| *v > 0) {
        set(t, "recursion.concurrency", v);
    }
    if let Some(v) = non_negative(c.resolver_max_stack_count).filter(|v| *v > 0) {
        set(t, "recursion.max_stack_count", v);
    }
    set(t, "cache.save", c.save_cache);
    set(t, "cache.serve_stale", c.serve_stale);
    set(t, "cache.serve_stale_ttl", int(c.serve_stale_ttl));
    set(
        t,
        "cache.serve_stale_answer_ttl",
        int(c.serve_stale_answer_ttl),
    );
    set(
        t,
        "cache.serve_stale_reset_ttl",
        int(c.serve_stale_reset_ttl),
    );
    if let Some(v) = non_negative(c.serve_stale_max_wait_ms) {
        set(t, "cache.serve_stale_max_wait_ms", v);
    }
    if c.cache_maximum_entries >= 0 {
        set(t, "cache.maximum_entries", c.cache_maximum_entries);
    }
    set(t, "cache.minimum_ttl", int(c.cache_minimum_ttl));
    set(t, "cache.maximum_ttl", int(c.cache_maximum_ttl));
    set(t, "cache.negative_ttl", int(c.cache_negative_ttl));
    set(t, "cache.failure_ttl", int(c.cache_failure_ttl));
    set(t, "cache.prefetch", c.cache_prefetch);
    if let Some(v) = non_negative(c.cache_prefetch_eligibility) {
        set(t, "cache.prefetch_eligibility", v);
    }
    if let Some(v) = non_negative(c.cache_prefetch_trigger) {
        set(t, "cache.prefetch_trigger", v);
    }
    map_blocking(c, t, r);
    if let Some(p) = &c.proxy {
        r.skipped(
            AREA,
            format!(
                "{} proxy {}:{} for outgoing queries: Netronym has no server-wide proxy (FWD records can name one)",
                if p.kind == 2 { "SOCKS5" } else { "HTTP" },
                p.address,
                p.port
            ),
        );
    }
    if !c.forwarders.is_empty() {
        let list: Vec<String> = c
            .forwarders
            .iter()
            .map(|f| forwarder(&f.address, f.protocol))
            .collect();
        r.mapped(AREA, format!("forwarders {}", list.join(", ")));
        set(t, "forwarding.forwarders", strings(list));
    }
    set(
        t,
        "forwarding.strategy",
        if c.concurrent_forwarding {
            "parallel"
        } else {
            "sequential"
        },
    );
    if let Some(v) = non_negative(c.forwarder_retries) {
        set(t, "forwarding.retries", v);
    }
    if let Some(v) = non_negative(c.forwarder_timeout_ms) {
        set(t, "forwarding.timeout_ms", v);
    }
    if let Some(v) = non_negative(c.forwarder_concurrency).filter(|v| *v > 0) {
        set(t, "forwarding.concurrency", v);
    }
    if c.log_queries {
        r.approximated(
            AREA,
            "query logging: Technitium wrote queries to its log file; Netronym keeps them in the query log (on by default)",
        );
    }
    if c.max_stat_file_days > 0 {
        set(t, "statistics.retention_days", int(c.max_stat_file_days));
    }
    set(t, "statistics.enabled", true);
    r.mapped(
        AREA,
        "zone defaults, recursion, cache, ECS, rate limits, timeouts and buffers",
    );
}

fn map_protocols(c: &DnsConfig, t: &mut Table, r: &mut Report) {
    if !c.dns_over_http_real_ip_header.is_empty() {
        set(
            t,
            "http_real_ip_header",
            c.dns_over_http_real_ip_header.clone(),
        );
    }
    let proxies: Vec<String> = c
        .reverse_proxy_acl
        .iter()
        .map(ToString::to_string)
        .collect();
    let wants_proxies =
        c.dns_over_udp_proxy || c.dns_over_tcp_proxy || c.dns_over_http || c.ecs_source_address;
    if wants_proxies && !proxies.is_empty() {
        set(t, "trusted_proxies", strings(&proxies));
        r.mapped(AREA, format!("reverse proxies {}", proxies.join(", ")));
    }
    if c.dns_over_udp_proxy || c.dns_over_tcp_proxy {
        if proxies.is_empty() {
            r.skipped(
                AREA,
                "PROXY protocol listeners: no reverse proxy is allowed",
            );
        } else {
            let port = if c.dns_over_udp_proxy {
                c.dns_over_udp_proxy_port
            } else {
                c.dns_over_tcp_proxy_port
            };
            set(t, "proxy_listen", strings(everywhere(port)));
            if c.dns_over_udp_proxy
                && c.dns_over_tcp_proxy
                && c.dns_over_udp_proxy_port != c.dns_over_tcp_proxy_port
            {
                r.approximated(
                    AREA,
                    format!(
                        "PROXY protocol over UDP ({}) and TCP ({}) on different ports: both on {port}",
                        c.dns_over_udp_proxy_port, c.dns_over_tcp_proxy_port
                    ),
                );
            } else if c.dns_over_udp_proxy != c.dns_over_tcp_proxy {
                r.approximated(
                    AREA,
                    "PROXY protocol on one transport only: Netronym serves UDP and TCP",
                );
            }
        }
    }
    if c.dns_over_http {
        set(
            t,
            "doh_plain_listen",
            strings(everywhere(c.dns_over_http_port)),
        );
    }
    if c.dns_over_http_unix_socket || c.dns_over_https_unix_socket {
        r.skipped(AREA, "DNS-over-HTTP(S) on Unix sockets");
    }
    let encrypted = [
        (
            c.dns_over_tls,
            "DNS-over-TLS",
            "dot_listen",
            c.dns_over_tls_port,
        ),
        (
            c.dns_over_https,
            "DNS-over-HTTPS",
            "doh_listen",
            c.dns_over_https_port,
        ),
        (
            c.dns_over_http3,
            "DNS-over-HTTP/3",
            "doh3_listen",
            c.dns_over_https_port,
        ),
        (
            c.dns_over_quic,
            "DNS-over-QUIC",
            "doq_listen",
            c.dns_over_quic_port,
        ),
    ];
    let on: Vec<String> = encrypted
        .iter()
        .filter(|(e, ..)| *e)
        .map(|(_, name, key, port)| format!("{name} ({key} = {:?})", everywhere(*port)))
        .collect();
    if !on.is_empty() {
        r.skipped(
            AREA,
            format!(
                "{}: they need a PEM certificate; convert {} to PEM, set [tls] certificate and private_key, then add the listeners",
                on.join(", "),
                if c.tls_certificate_path.is_empty() {
                    "your certificate".to_string()
                } else {
                    c.tls_certificate_path.clone()
                }
            ),
        );
    }
}

fn map_blocking(c: &DnsConfig, t: &mut Table, r: &mut Report) {
    set(t, "filtering.protection", c.blocking);
    set(t, "filtering.blocking_report", c.blocking_report);
    let mut mode = Table::new();
    match c.blocking_type {
        1 => {
            mode.insert("mode".into(), Value::String("nxdomain".into()));
        }
        2 => {
            mode.insert("mode".into(), Value::String("custom_ip".into()));
            let v4 = c.custom_blocking_addresses.iter().find(|a| a.is_ipv4());
            let v6 = c.custom_blocking_addresses.iter().find(|a| a.is_ipv6());
            if let Some(a) = v4 {
                mode.insert("ipv4".into(), Value::String(a.to_string()));
            }
            if let Some(a) = v6 {
                mode.insert("ipv6".into(), Value::String(a.to_string()));
            }
            if c.custom_blocking_addresses.len()
                > usize::from(v4.is_some()) + usize::from(v6.is_some())
            {
                r.approximated(
                    AREA,
                    "custom blocking addresses: Netronym answers with one IPv4 and one IPv6 address",
                );
            }
        }
        _ => {
            mode.insert("mode".into(), Value::String("null_ip".into()));
        }
    }
    set(t, "filtering.blocking_mode", Value::Table(mode));
    set(
        t,
        "filtering.blocked_response_ttl",
        int(c.blocking_answer_ttl),
    );
    if !c.blocking_bypass.is_empty() {
        let mut client = Table::new();
        client.insert(
            "name".into(),
            Value::String("Blocking bypass (imported)".into()),
        );
        client.insert("ids".into(), strings(&c.blocking_bypass));
        client.insert("filtering".into(), Value::Boolean(false));
        push_array(t, "filtering", "client", client);
        r.approximated(
            AREA,
            format!(
                "blocking bypass list {}: a client with filtering off",
                c.blocking_bypass
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
    }
}

/// Appends `entry` to the array of tables `section.key`.
pub fn push_array(t: &mut Table, section: &str, key: &str, entry: Table) {
    let sec = t
        .entry(section.to_string())
        .or_insert_with(|| Value::Table(Table::new()));
    let Value::Table(sec) = sec else { return };
    let arr = sec
        .entry(key.to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(a) = arr {
        a.push(Value::Table(entry));
    }
}

/// `webservice.config` into `[http]`.
pub fn map_web(c: &WebServiceConfig, t: &mut Table, r: &mut Report) {
    const AREA: &str = "webservice.config";
    let mut addresses: Vec<IpAddr> = if c.local_addresses.is_empty() {
        vec![Ipv4Addr::UNSPECIFIED.into(), Ipv6Addr::UNSPECIFIED.into()]
    } else {
        c.local_addresses.clone()
    };
    // .NET listens on IPv4 too when bound to [::]; Netronym's [::] listener is IPv6 only.
    let v4_any: IpAddr = Ipv4Addr::UNSPECIFIED.into();
    if addresses.contains(&Ipv6Addr::UNSPECIFIED.into()) && !addresses.contains(&v4_any) {
        addresses.insert(0, v4_any);
    }
    let at = |port: i32| -> Vec<String> {
        let Ok(port) = u16::try_from(port) else {
            return Vec::new();
        };
        addresses
            .iter()
            .map(|a| SocketAddr::new(*a, port).to_string())
            .collect()
    };
    set(t, "http.listen", strings(at(c.http_port)));
    if c.tls {
        set(t, "http.https_listen", strings(at(c.tls_port)));
        set(t, "http.redirect_to_https", c.http_to_tls_redirect);
        if !c.tls_certificate_path.is_empty() {
            r.skipped(
                AREA,
                format!(
                    "web service certificate {}: convert it to PEM and set [http] certificate and private_key (a self-signed one is used until then)",
                    c.tls_certificate_path
                ),
            );
        }
    }
    if c.http3 {
        r.skipped(AREA, "HTTP/3 for the web service");
    }
    if c.http_unix_socket.is_some() || c.tls_unix_socket.is_some() {
        r.skipped(AREA, "web service on Unix sockets");
    }
    if let Some(acl) = &c.reverse_proxy_acl
        && !acl.is_empty()
    {
        set(t, "http.trusted_proxies", strings(acl));
    }
    if !c.real_ip_header.is_empty() {
        set(t, "http.real_ip_header", c.real_ip_header.clone());
    }
    r.mapped(AREA, "web service listeners, reverse proxies and header");
}

/// Allowed and blocked zones as custom rules.
pub fn map_allowed_blocked(allowed: &[String], blocked: &[String], t: &mut Table, r: &mut Report) {
    let mut rules: Vec<String> = Vec::new();
    for d in allowed {
        rules.push(format!("@@||{}^", d.trim_end_matches('.')));
    }
    for d in blocked {
        rules.push(format!("||{}^", d.trim_end_matches('.')));
    }
    if rules.is_empty() {
        return;
    }
    r.mapped(
        "allowed.config, blocked.config",
        format!(
            "{} allowed and {} blocked domains as custom rules (subdomains included, as in Technitium)",
            allowed.len(),
            blocked.len()
        ),
    );
    set(t, "filtering.rules", strings(rules));
}

/// Block list URLs as filter lists (a leading `!` marks an allow list).
pub fn map_block_lists(c: &BlockListConfig, t: &mut Table, r: &mut Report) {
    const AREA: &str = "blocklist.config";
    if c.update_interval_hours > 0 {
        set(
            t,
            "filtering.update_interval_hours",
            int(c.update_interval_hours),
        );
    }
    for (i, url) in c.urls.iter().enumerate() {
        let (kind, url) = match url.strip_prefix('!') {
            Some(u) => ("allow", u.trim()),
            None => ("block", url.trim()),
        };
        let mut e = Table::new();
        e.insert("id".into(), int(i64::try_from(i + 1).unwrap_or(i64::MAX)));
        e.insert("url".into(), Value::String(url.to_string()));
        if kind == "allow" {
            e.insert("kind".into(), Value::String("allow".into()));
        }
        push_array(t, "filtering", "filter_list", e);
        r.mapped(AREA, format!("{kind} list {url}"));
    }
}

/// Technitium picks an outgoing address from a list of networks; Netronym has one host address
/// per family (`[recursion] source_ipv4`/`source_ipv6`). The first entry of each family maps when
/// it is a single host and an address of this host.
fn outgoing_source(t: &mut Table, r: &mut Report, c: &DnsConfig) {
    for (key, list) in [
        ("recursion.source_ipv4", &c.ipv4_source_addresses),
        ("recursion.source_ipv6", &c.ipv6_source_addresses),
    ] {
        let Some(first) = list.first() else { continue };
        let full = if first.address.is_ipv4() { 32 } else { 128 };
        if first.prefix == full {
            // Binding is what `[recursion]` does at startup; an address that is not on this host
            // would fail the whole configuration check.
            if std::net::UdpSocket::bind((first.address, 0)).is_ok() {
                set(t, key, first.address.to_string());
                r.mapped(AREA, format!("outgoing source address {first}"));
            } else {
                r.skipped(
                    AREA,
                    format!(
                        "outgoing source address {first}: not an address of this host; set {key} to one of this host's own addresses"
                    ),
                );
            }
        } else {
            r.skipped(
                AREA,
                format!(
                    "outgoing source network {first}: Netronym sends from one address; set {key} to an address of this host"
                ),
            );
        }
        if list.len() > 1 {
            r.skipped(
                AREA,
                format!(
                    "outgoing source addresses after the first ({} more): Netronym uses one address per IP family",
                    list.len() - 1
                ),
            );
        }
    }
}
