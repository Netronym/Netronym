//! `dns.config` (`DnsServer.ReadConfigFrom`, format "DC", versions 1–7).
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/DnsServer.cs` (`ReadConfigFrom`)
//! (GPL-3.0), translated to Rust and modified.

use std::net::IpAddr;

use super::binary::{AclEntry, EndPoint, NameServer, Network, ReadResult, Reader};

/// A `qpmPrefixLimits` entry: prefix → (UDP, TCP) queries per minute.
pub type PrefixLimit = (i32, i32, i32);

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Proxy {
    /// 1 HTTP, 2 SOCKS5.
    pub kind: u8,
    pub address: String,
    pub port: i32,
    pub credentials: Option<(String, String)>,
    pub bypass: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TsigKey {
    pub name: String,
    pub secret: String,
    /// `TsigAlgorithm`.
    pub algorithm: u8,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DnsConfig {
    pub version: u8,
    pub server_domain: String,
    pub local_end_points: Vec<EndPoint>,
    pub ipv4_source_addresses: Vec<Network>,
    pub ipv6_source_addresses: Vec<Network>,
    pub default_record_ttl: u32,
    pub default_ns_record_ttl: u32,
    pub default_soa_record_ttl: u32,
    pub responsible_person: String,
    pub soa_serial_date_scheme: bool,
    pub min_soa_refresh: u32,
    pub min_soa_retry: u32,
    pub zone_transfer_allowed_networks: Vec<Network>,
    pub notify_allowed_networks: Vec<Network>,
    pub check_for_update: bool,
    pub apps_automatic_update: bool,
    /// 0 disabled, 1 enabled, 2 preferred.
    pub ipv6_mode: u8,
    pub udp_socket_pool: bool,
    pub socket_pool_excluded_ports: Vec<u16>,
    pub udp_payload_size: u16,
    pub dnssec_validation: bool,
    pub ecs: bool,
    pub ecs_ipv4_prefix: u8,
    pub ecs_ipv6_prefix: u8,
    pub ecs_ipv4_override: Option<Network>,
    pub ecs_ipv6_override: Option<Network>,
    pub qpm_ipv4: Vec<PrefixLimit>,
    pub qpm_ipv6: Vec<PrefixLimit>,
    pub qpm_sample_minutes: i32,
    pub qpm_udp_truncation_percent: i32,
    pub qpm_bypass: Vec<Network>,
    pub client_timeout_ms: i32,
    pub tcp_send_timeout_ms: i32,
    pub tcp_receive_timeout_ms: i32,
    pub quic_idle_timeout_ms: i32,
    pub quic_max_inbound_streams: i32,
    pub listen_backlog: i32,
    pub udp_send_buffer_kb: i32,
    pub udp_receive_buffer_kb: i32,
    pub max_concurrent_resolutions_per_core: u16,
    pub ecs_source_address: bool,
    pub dns_over_udp_proxy: bool,
    pub dns_over_tcp_proxy: bool,
    pub dns_over_http: bool,
    pub dns_over_http_unix_socket: bool,
    pub dns_over_https_unix_socket: bool,
    pub dns_over_tls: bool,
    pub dns_over_https: bool,
    pub dns_over_http3: bool,
    pub dns_over_quic: bool,
    pub dns_over_http_help_redirect: bool,
    pub dns_over_udp_proxy_port: i32,
    pub dns_over_tcp_proxy_port: i32,
    pub dns_over_http_port: i32,
    pub dns_over_http_unix_socket_path: String,
    pub dns_over_https_unix_socket_path: String,
    pub dns_over_tls_port: i32,
    pub dns_over_https_port: i32,
    pub dns_over_quic_port: i32,
    pub reverse_proxy_acl: Vec<AclEntry>,
    pub tls_certificate_path: String,
    pub tls_certificate_password: String,
    pub dns_over_http_real_ip_header: String,
    pub tsig_keys: Vec<TsigKey>,
    /// 0 deny, 1 allow, 2 private networks only, 3 ACL.
    pub recursion: u8,
    pub recursion_acl: Vec<AclEntry>,
    pub randomize_name: bool,
    pub qname_minimization: bool,
    pub locally_served_zones: bool,
    pub resolver_retries: i32,
    pub resolver_timeout_ms: i32,
    pub resolver_concurrency: i32,
    pub resolver_max_stack_count: i32,
    pub save_cache: bool,
    pub serve_stale: bool,
    pub serve_stale_ttl: u32,
    pub serve_stale_answer_ttl: u32,
    pub serve_stale_reset_ttl: u32,
    pub serve_stale_max_wait_ms: i32,
    pub cache_maximum_entries: i64,
    pub cache_minimum_ttl: u32,
    pub cache_maximum_ttl: u32,
    pub cache_negative_ttl: u32,
    pub cache_failure_ttl: u32,
    pub cache_prefetch: bool,
    pub cache_prefetch_eligibility: i32,
    pub cache_prefetch_trigger: i32,
    pub blocking: bool,
    pub blocking_report: bool,
    pub blocking_bypass: Vec<Network>,
    /// 0 any address, 1 NXDOMAIN, 2 custom address.
    pub blocking_type: u8,
    pub custom_blocking_addresses: Vec<IpAddr>,
    pub blocking_answer_ttl: u32,
    pub proxy: Option<Proxy>,
    pub forwarders: Vec<NameServer>,
    pub concurrent_forwarding: bool,
    pub forwarder_retries: i32,
    pub forwarder_timeout_ms: i32,
    pub forwarder_concurrency: i32,
    pub ignore_resolver_logs: bool,
    pub log_queries: bool,
    pub in_memory_stats: bool,
    pub max_stat_file_days: i32,
}

fn prefix_limits(r: &mut Reader) -> ReadResult<Vec<PrefixLimit>> {
    let n = r.u8()?;
    (0..n).map(|_| Ok((r.i32()?, r.i32()?, r.i32()?))).collect()
}

/// Parses `dns.config`.
pub fn parse(data: &[u8]) -> ReadResult<DnsConfig> {
    let mut r = Reader::new("dns.config", data);
    r.magic("DC")?;
    let version = r.u8()?;
    if !(1..=7).contains(&version) {
        return r.err(format!("version {version} is not supported (1 to 7 are)"));
    }
    let mut c = DnsConfig {
        version,
        ..DnsConfig::default()
    };
    c.server_domain = r.short_string()?;
    let n = r.u8()?;
    for _ in 0..n {
        c.local_end_points.push(r.end_point()?);
    }
    c.ipv4_source_addresses = r.networks()?;
    c.ipv6_source_addresses = r.networks()?;
    c.default_record_ttl = r.u32()?;
    if version >= 2 {
        c.default_ns_record_ttl = r.u32()?;
        c.default_soa_record_ttl = r.u32()?;
    } else {
        c.default_ns_record_ttl = 14_400;
        c.default_soa_record_ttl = 900;
    }
    c.responsible_person = r.string()?;
    c.soa_serial_date_scheme = r.bool()?;
    c.min_soa_refresh = r.u32()?;
    c.min_soa_retry = r.u32()?;
    c.zone_transfer_allowed_networks = r.networks()?;
    c.notify_allowed_networks = r.networks()?;
    c.check_for_update = if version >= 4 { r.bool()? } else { true };
    c.apps_automatic_update = r.bool()?;
    c.ipv6_mode = if version >= 3 {
        r.u8()?
    } else if r.bool()? {
        2
    } else {
        0
    };
    c.udp_socket_pool = r.bool()?;
    let n = r.u16()?;
    for _ in 0..n {
        c.socket_pool_excluded_ports.push(r.u16()?);
    }
    c.udp_payload_size = r.u16()?;
    c.dnssec_validation = r.bool()?;
    c.ecs = r.bool()?;
    c.ecs_ipv4_prefix = r.u8()?;
    c.ecs_ipv6_prefix = r.u8()?;
    if r.bool()? {
        c.ecs_ipv4_override = Some(r.network()?);
    }
    if r.bool()? {
        c.ecs_ipv6_override = Some(r.network()?);
    }
    c.qpm_ipv4 = prefix_limits(&mut r)?;
    c.qpm_ipv6 = prefix_limits(&mut r)?;
    c.qpm_sample_minutes = r.i32()?;
    c.qpm_udp_truncation_percent = r.i32()?;
    c.qpm_bypass = r.networks()?;
    c.client_timeout_ms = r.i32()?;
    c.tcp_send_timeout_ms = r.i32()?;
    c.tcp_receive_timeout_ms = r.i32()?;
    c.quic_idle_timeout_ms = r.i32()?;
    c.quic_max_inbound_streams = r.i32()?;
    c.listen_backlog = r.i32()?;
    if version >= 3 {
        c.udp_send_buffer_kb = r.i32()?;
        c.udp_receive_buffer_kb = r.i32()?;
    } else {
        c.udp_send_buffer_kb = 2048;
        c.udp_receive_buffer_kb = 2048;
    }
    c.max_concurrent_resolutions_per_core = r.u16()?;
    if version >= 3 {
        c.ecs_source_address = r.bool()?;
    }
    c.dns_over_udp_proxy = r.bool()?;
    c.dns_over_tcp_proxy = r.bool()?;
    c.dns_over_http = r.bool()?;
    if version >= 4 {
        c.dns_over_http_unix_socket = r.bool()?;
    }
    if version >= 5 {
        c.dns_over_https_unix_socket = r.bool()?;
    }
    c.dns_over_tls = r.bool()?;
    c.dns_over_https = r.bool()?;
    c.dns_over_http3 = r.bool()?;
    c.dns_over_quic = r.bool()?;
    c.dns_over_http_help_redirect = if version >= 4 { r.bool()? } else { true };
    c.dns_over_udp_proxy_port = r.i32()?;
    c.dns_over_tcp_proxy_port = r.i32()?;
    c.dns_over_http_port = r.i32()?;
    if version >= 4 {
        c.dns_over_http_unix_socket_path = r.short_string()?;
    }
    if version >= 5 {
        c.dns_over_https_unix_socket_path = r.short_string()?;
    }
    c.dns_over_tls_port = r.i32()?;
    c.dns_over_https_port = r.i32()?;
    c.dns_over_quic_port = r.i32()?;
    c.reverse_proxy_acl = r.acl()?;
    c.tls_certificate_path = r.short_string()?;
    c.tls_certificate_password = r.short_string()?;
    c.dns_over_http_real_ip_header = r.short_string()?;
    let n = r.u8()?;
    for _ in 0..n {
        let name = r.short_string()?;
        let secret = r.short_string()?;
        let algorithm = r.u8()?;
        c.tsig_keys.push(TsigKey {
            name,
            secret,
            algorithm,
        });
    }
    c.recursion = r.u8()?;
    c.recursion_acl = r.acl()?;
    c.randomize_name = r.bool()?;
    c.qname_minimization = r.bool()?;
    c.locally_served_zones = if version >= 4 { r.bool()? } else { true };
    c.resolver_retries = r.i32()?;
    c.resolver_timeout_ms = r.i32()?;
    c.resolver_concurrency = r.i32()?;
    c.resolver_max_stack_count = r.i32()?;
    c.save_cache = r.bool()?;
    c.serve_stale = r.bool()?;
    c.serve_stale_ttl = r.u32()?;
    c.serve_stale_answer_ttl = r.u32()?;
    c.serve_stale_reset_ttl = r.u32()?;
    c.serve_stale_max_wait_ms = r.i32()?;
    c.cache_maximum_entries = r.i64()?;
    c.cache_minimum_ttl = r.u32()?;
    c.cache_maximum_ttl = r.u32()?;
    c.cache_negative_ttl = r.u32()?;
    c.cache_failure_ttl = r.u32()?;
    c.cache_prefetch = if version >= 7 { r.bool()? } else { true };
    c.cache_prefetch_eligibility = r.i32()?;
    c.cache_prefetch_trigger = r.i32()?;
    if version < 7 && c.cache_prefetch_trigger < 1 {
        c.cache_prefetch = false;
    }
    if version < 6 {
        r.i32()?;
        r.i32()?;
    }
    c.blocking = r.bool()?;
    c.blocking_report = r.bool()?;
    c.blocking_bypass = r.networks()?;
    c.blocking_type = r.u8()?;
    let n = r.u8()?;
    for _ in 0..n {
        c.custom_blocking_addresses.push(r.ip()?);
    }
    c.blocking_answer_ttl = r.u32()?;
    let proxy_kind = r.u8()?;
    if proxy_kind != 0 {
        let address = r.short_string()?;
        let port = r.i32()?;
        let credentials = if r.bool()? {
            Some((r.short_string()?, r.short_string()?))
        } else {
            None
        };
        let n = r.u8()?;
        let mut bypass = Vec::new();
        for _ in 0..n {
            bypass.push(r.short_string()?);
        }
        c.proxy = Some(Proxy {
            kind: proxy_kind,
            address,
            port,
            credentials,
            bypass,
        });
    }
    let n = r.u8()?;
    for _ in 0..n {
        c.forwarders.push(r.name_server()?);
    }
    c.concurrent_forwarding = r.bool()?;
    c.forwarder_retries = r.i32()?;
    c.forwarder_timeout_ms = r.i32()?;
    c.forwarder_concurrency = r.i32()?;
    c.ignore_resolver_logs = r.bool()?;
    c.log_queries = r.bool()?;
    c.in_memory_stats = r.bool()?;
    c.max_stat_file_days = r.i32()?;
    Ok(c)
}
