//! `scopes/<name>.scope` (`Scope(Stream)`, format "SC", versions 1–10) and `log.config`
//! (`LogManager`, format "LS", versions 1–2).
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dhcp/Scope.cs` and
//! `DnsServerCore/LogManager.cs` (the config readers) (GPL-3.0), translated to Rust and modified.

use std::net::{IpAddr, Ipv4Addr};

use toml::{Table, Value};

use super::binary::{ReadResult, Reader};
use super::settings::{push_array, set};
use crate::report::Report;

#[derive(Debug, Clone, Default)]
pub struct Lease {
    /// 1 dynamic, 2 reserved.
    pub kind: u8,
    pub host_name: Option<String>,
    pub hardware_address: Vec<u8>,
    pub address: Option<IpAddr>,
    pub comments: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Scope {
    pub version: u8,
    pub name: String,
    pub enabled: bool,
    pub start: Option<IpAddr>,
    pub end: Option<IpAddr>,
    pub mask: Option<IpAddr>,
    pub lease_days: u16,
    pub lease_hours: u8,
    pub lease_minutes: u8,
    pub offer_delay_ms: u16,
    pub ping_check: bool,
    pub ping_timeout_ms: u16,
    pub ping_retries: u8,
    pub domain_name: Option<String>,
    pub domain_search: Vec<String>,
    pub dns_updates: bool,
    pub dns_overwrite: bool,
    pub dns_ttl: u32,
    pub server_address: Option<IpAddr>,
    pub server_host_name: Option<String>,
    pub boot_file_name: Option<String>,
    pub router: Option<IpAddr>,
    /// `None`: this server.
    pub dns_servers: Option<Vec<IpAddr>>,
    pub wins_servers: Vec<IpAddr>,
    pub ntp_servers: Vec<IpAddr>,
    pub ntp_server_names: Vec<String>,
    /// (destination/prefix, router).
    pub static_routes: Vec<(String, Ipv4Addr)>,
    pub vendor_info: Vec<(String, Vec<u8>)>,
    pub capwap: Vec<IpAddr>,
    pub tftp: Vec<IpAddr>,
    pub options: Vec<(u8, Vec<u8>)>,
    pub exclusions: Vec<(IpAddr, IpAddr)>,
    pub reserved: Vec<Lease>,
    pub allow_only_reserved: bool,
    pub block_locally_administered: bool,
    pub ignore_client_id: bool,
    pub dynamic_leases: usize,
}

fn ips(r: &mut Reader) -> ReadResult<Vec<IpAddr>> {
    let n = r.u8()?;
    (0..n).map(|_| r.ip()).collect()
}

fn opt_ip(a: IpAddr) -> Option<IpAddr> {
    (!a.is_unspecified()).then_some(a)
}

fn opt_str(s: String) -> Option<String> {
    (!s.trim().is_empty()).then_some(s)
}

fn lease(r: &mut Reader) -> ReadResult<Lease> {
    let version = r.u8()?;
    if !(1..=2).contains(&version) {
        return r.err(format!("lease version {version}"));
    }
    let kind = r.u8()?;
    // The client identifier option: code, length, value.
    r.u8()?;
    let n = r.u8()? as usize;
    r.bytes(n)?;
    let host_name = opt_str(r.short_string()?);
    let hardware_address = r.buffer()?;
    let address = Some(r.ip()?);
    let comments = if version >= 2 {
        opt_str(r.short_string()?)
    } else {
        None
    };
    r.date_time_ms()?;
    r.date_time_ms()?;
    Ok(Lease {
        kind,
        host_name,
        hardware_address,
        address,
        comments,
    })
}

pub fn parse_scope(what: &str, data: &[u8]) -> ReadResult<Scope> {
    let mut r = Reader::new(what, data);
    r.magic("SC")?;
    let version = r.u8()?;
    if !(1..=10).contains(&version) {
        return r.err(format!("scope version {version}"));
    }
    let mut s = Scope {
        version,
        name: r.short_string()?,
        enabled: r.bool()?,
        start: Some(r.ip()?),
        end: Some(r.ip()?),
        mask: Some(r.ip()?),
        lease_days: r.u16()?,
        lease_hours: r.u8()?,
        lease_minutes: r.u8()?,
        offer_delay_ms: r.u16()?,
        ..Scope::default()
    };
    if version >= 5 {
        s.ping_check = r.bool()?;
        s.ping_timeout_ms = r.u16()?;
        s.ping_retries = r.u8()?;
    }
    s.domain_name = opt_str(r.short_string()?);
    if version >= 7 {
        let n = r.u8()?;
        for _ in 0..n {
            s.domain_search.push(r.short_string()?);
        }
        s.dns_updates = r.bool()?;
    }
    if version >= 10 {
        s.dns_overwrite = r.bool()?;
    }
    s.dns_ttl = r.u32()?;
    if version >= 2 {
        s.server_address = opt_ip(r.ip()?);
    }
    if version >= 3 {
        s.server_host_name = opt_str(r.short_string()?);
        s.boot_file_name = opt_str(r.short_string()?);
    }
    s.router = opt_ip(r.ip()?);
    let n = r.u8()?;
    s.dns_servers = if n == 255 {
        None
    } else {
        Some((0..n).map(|_| r.ip()).collect::<ReadResult<_>>()?)
    };
    s.wins_servers = ips(&mut r)?;
    s.ntp_servers = ips(&mut r)?;
    if version >= 7 {
        let n = r.u8()?;
        for _ in 0..n {
            s.ntp_server_names.push(r.short_string()?);
        }
    }
    let n = r.u8()?;
    for _ in 0..n {
        let width = r.u8()?;
        if width > 32 {
            return r.err(format!("static route prefix {width}"));
        }
        let mut dest = [0u8; 4];
        let used = usize::from(width).div_ceil(8);
        dest[..used].copy_from_slice(r.bytes(used)?);
        let router: [u8; 4] = r.bytes(4)?.try_into().unwrap_or([0; 4]);
        s.static_routes.push((
            format!("{}/{width}", Ipv4Addr::from(dest)),
            Ipv4Addr::from(router),
        ));
    }
    if version >= 4 {
        let n = r.u8()?;
        for _ in 0..n {
            let class = r.short_string()?;
            s.vendor_info.push((class, r.buffer()?));
        }
    }
    if version >= 7 {
        s.capwap = ips(&mut r)?;
    }
    if version >= 8 {
        s.tftp = ips(&mut r)?;
        let n = r.u8()?;
        for _ in 0..n {
            let code = r.u8()?;
            let len = r.u16()? as usize;
            s.options.push((code, r.bytes(len)?.to_vec()));
        }
    }
    let n = r.u8()?;
    for _ in 0..n {
        s.exclusions.push((r.ip()?, r.ip()?));
    }
    let n = r.i32()?;
    for _ in 0..n.max(0) {
        s.reserved.push(lease(&mut r)?);
    }
    s.allow_only_reserved = r.bool()?;
    if version >= 6 {
        s.block_locally_administered = r.bool()?;
    }
    if version >= 9 {
        s.ignore_client_id = r.bool()?;
    }
    let n = r.i32()?;
    for _ in 0..n.max(0) {
        lease(&mut r)?;
        s.dynamic_leases += 1;
    }
    Ok(s)
}

fn v4(a: Option<IpAddr>) -> Option<Ipv4Addr> {
    match a {
        Some(IpAddr::V4(a)) => Some(a),
        _ => None,
    }
}

fn v4_list(a: &[IpAddr]) -> Value {
    Value::Array(
        a.iter()
            .filter_map(|a| v4(Some(*a)))
            .map(|a| Value::String(a.to_string()))
            .collect(),
    )
}

fn mac(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Adds the scope as `[[dhcp.scope]]`.
pub fn map_scope(s: &Scope, t: &mut Table, r: &mut Report) {
    let area = format!("scopes/{}.scope", s.name);
    let (Some(start), Some(end), Some(mask)) = (v4(s.start), v4(s.end), v4(s.mask)) else {
        r.skipped(&area, "not an IPv4 scope");
        return;
    };
    let mut e = Table::new();
    let str_ = |v: &str| Value::String(v.to_string());
    e.insert("name".into(), str_(&s.name));
    if !s.enabled {
        e.insert("enabled".into(), Value::Boolean(false));
    }
    e.insert(
        "range".into(),
        Value::Array(vec![str_(&start.to_string()), str_(&end.to_string())]),
    );
    e.insert("subnet_mask".into(), str_(&mask.to_string()));
    e.insert(
        "lease_hours".into(),
        Value::Integer(i64::from(s.lease_days) * 24 + i64::from(s.lease_hours)),
    );
    if s.lease_minutes > 0 {
        e.insert(
            "lease_minutes".into(),
            Value::Integer(i64::from(s.lease_minutes)),
        );
    }
    e.insert(
        "offer_delay_ms".into(),
        Value::Integer(i64::from(s.offer_delay_ms)),
    );
    e.insert("ping_check".into(), Value::Boolean(s.ping_check));
    if s.ping_check {
        e.insert(
            "ping_timeout_ms".into(),
            Value::Integer(i64::from(s.ping_timeout_ms)),
        );
        e.insert(
            "ping_retries".into(),
            Value::Integer(i64::from(s.ping_retries)),
        );
    }
    if let Some(d) = &s.domain_name {
        e.insert("domain_name".into(), str_(d));
    }
    if !s.domain_search.is_empty() {
        e.insert(
            "domain_search".into(),
            Value::Array(s.domain_search.iter().map(|d| str_(d)).collect()),
        );
    }
    e.insert("dns_updates".into(), Value::Boolean(s.dns_updates));
    e.insert("dns_overwrite".into(), Value::Boolean(s.dns_overwrite));
    e.insert("dns_ttl".into(), Value::Integer(i64::from(s.dns_ttl)));
    if let Some(a) = v4(s.server_address) {
        e.insert("next_server".into(), str_(&a.to_string()));
    }
    if let Some(h) = &s.server_host_name {
        e.insert("server_host_name".into(), str_(h));
    }
    if let Some(b) = &s.boot_file_name {
        e.insert("boot_file_name".into(), str_(b));
    }
    if let Some(a) = v4(s.router) {
        e.insert("router".into(), str_(&a.to_string()));
    }
    if let Some(d) = &s.dns_servers {
        e.insert("dns_servers".into(), v4_list(d));
    }
    if !s.wins_servers.is_empty() {
        e.insert("wins_servers".into(), v4_list(&s.wins_servers));
    }
    if !s.ntp_servers.is_empty() {
        e.insert("ntp_servers".into(), v4_list(&s.ntp_servers));
    }
    if !s.ntp_server_names.is_empty() {
        r.skipped(
            &area,
            format!(
                "NTP servers by name ({}): Netronym sends addresses only",
                s.ntp_server_names.join(", ")
            ),
        );
    }
    if !s.static_routes.is_empty() {
        e.insert(
            "static_routes".into(),
            Value::Array(
                s.static_routes
                    .iter()
                    .map(|(d, router)| {
                        let mut rt = Table::new();
                        rt.insert("destination".into(), str_(d));
                        rt.insert("router".into(), str_(&router.to_string()));
                        Value::Table(rt)
                    })
                    .collect(),
            ),
        );
    }
    if !s.capwap.is_empty() {
        e.insert("capwap_controllers".into(), v4_list(&s.capwap));
    }
    if !s.tftp.is_empty() {
        e.insert("tftp_servers".into(), v4_list(&s.tftp));
    }
    if !s.vendor_info.is_empty() {
        let mut vi = Table::new();
        for (class, data) in &s.vendor_info {
            vi.insert(class.clone(), str_(&data_encoding::HEXLOWER.encode(data)));
        }
        e.insert("vendor_info".into(), Value::Table(vi));
    }
    if !s.options.is_empty() {
        e.insert(
            "options".into(),
            Value::Array(
                s.options
                    .iter()
                    .map(|(code, data)| {
                        let mut o = Table::new();
                        o.insert("code".into(), Value::Integer(i64::from(*code)));
                        o.insert("hex".into(), str_(&data_encoding::HEXLOWER.encode(data)));
                        Value::Table(o)
                    })
                    .collect(),
            ),
        );
    }
    let exclusions: Vec<Value> = s
        .exclusions
        .iter()
        .filter_map(|(a, b)| Some((v4(Some(*a))?, v4(Some(*b))?)))
        .map(|(a, b)| Value::Array(vec![str_(&a.to_string()), str_(&b.to_string())]))
        .collect();
    if !exclusions.is_empty() {
        e.insert("exclusions".into(), Value::Array(exclusions));
    }
    let mut seen_addresses = std::collections::BTreeSet::new();
    let mut seen_macs = std::collections::BTreeSet::new();
    let reservations: Vec<Value> = s
        .reserved
        .iter()
        .filter_map(|l| {
            let address = v4(l.address)?;
            let m = mac(&l.hardware_address);
            if !seen_addresses.insert(address) || !seen_macs.insert(m.clone()) {
                r.approximated(
                    &area,
                    format!(
                        "reservation of {address} for {m}{}: Netronym reserves an address for one MAC address (and a MAC address one address), so only the first reservation is kept",
                        l.host_name
                            .as_deref()
                            .map(|h| format!(" ({h})"))
                            .unwrap_or_default()
                    ),
                );
                return None;
            }
            let mut rt = Table::new();
            rt.insert("mac".into(), str_(&m));
            rt.insert("address".into(), str_(&address.to_string()));
            if let Some(h) = &l.host_name {
                rt.insert("host_name".into(), str_(h));
            }
            if let Some(c) = &l.comments {
                rt.insert("comments".into(), str_(c));
            }
            Some(Value::Table(rt))
        })
        .collect();
    let n_reserved = reservations.len();
    if !reservations.is_empty() {
        e.insert("reservations".into(), Value::Array(reservations));
    }
    if s.allow_only_reserved {
        e.insert("allow_only_reserved".into(), Value::Boolean(true));
    }
    if s.block_locally_administered {
        e.insert("block_locally_administered".into(), Value::Boolean(true));
    }
    if s.ignore_client_id {
        e.insert("ignore_client_id".into(), Value::Boolean(true));
    }
    push_array(t, "dhcp", "scope", e);
    if s.enabled {
        set(t, "dhcp.enabled", true);
    }
    r.mapped(
        &area,
        format!(
            "{} scope {start}–{end} with {n_reserved} reservations",
            if s.enabled { "enabled" } else { "disabled" }
        ),
    );
    if s.dynamic_leases > 0 {
        r.skipped(
            &area,
            format!(
                "{} current leases (clients renew them from Netronym)",
                s.dynamic_leases
            ),
        );
    }
}

/// `log.config` into `[log]`.
pub fn map_log(data: &[u8], t: &mut Table, r: &mut Report) -> ReadResult<()> {
    const AREA: &str = "log.config";
    let mut rd = Reader::new(AREA, data);
    rd.magic("LS")?;
    let version = rd.u8()?;
    if !(1..=2).contains(&version) {
        return rd.err(format!("version {version}"));
    }
    let kind = rd.u8()?;
    let folder = rd.short_string()?;
    if version >= 2 {
        rd.bool()?;
    }
    let days = rd.i32()?;
    let local_time = rd.bool()?;
    // 1 file, 3 file and console.
    if matches!(kind, 1 | 3) {
        let absolute = folder.starts_with('/');
        if absolute {
            set(t, "log.dir", folder.clone());
            r.mapped(AREA, format!("server log files in {folder}"));
        } else {
            set(t, "log.dir", "logs");
            r.approximated(
                AREA,
                format!(
                    "server log folder {folder:?} was relative to Technitium's config folder; Netronym writes to \"logs\" beside netronym.toml"
                ),
            );
        }
        if days > 0 {
            set(t, "log.max_files", i64::from(days));
        }
    }
    if local_time {
        r.skipped(AREA, "local time in log files (Netronym writes UTC)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_reservations_keep_the_first() {
        let lease = |mac: u8, ip: &str| Lease {
            kind: 2,
            host_name: Some(format!("h{mac}")),
            hardware_address: vec![2, 0, 0, 0, 0, mac],
            address: Some(ip.parse().unwrap()),
            comments: None,
        };
        let s = Scope {
            name: "lan".into(),
            enabled: true,
            start: Some("10.0.0.10".parse().unwrap()),
            end: Some("10.0.0.20".parse().unwrap()),
            mask: Some("255.255.255.0".parse().unwrap()),
            reserved: vec![
                lease(1, "10.0.0.11"),
                lease(2, "10.0.0.11"),
                lease(1, "10.0.0.12"),
                lease(3, "10.0.0.13"),
            ],
            ..Scope::default()
        };
        let mut t = Table::new();
        let mut r = Report::default();
        map_scope(&s, &mut t, &mut r);
        let scope = &t["dhcp"]["scope"][0];
        let res = scope["reservations"].as_array().unwrap();
        assert_eq!(res.len(), 2);
        assert_eq!(res[0]["address"].as_str(), Some("10.0.0.11"));
        assert_eq!(res[1]["mac"].as_str(), Some("02:00:00:00:00:03"));
        assert_eq!(r.count(crate::report::Level::Approximated), 2);
    }
}
