//! Local lease files:
//!
//! - dnsmasq (`/var/lib/misc/dnsmasq.leases`, OpenWrt `/tmp/dhcp.leases`): one lease a line,
//!   `expiry mac address name|* clientid|*` (`expiry` 0: no end); DHCPv6 lines have an IAID
//!   where IPv4 lines have the MAC; `duid` and similar lines are skipped;
//! - ISC dhcpd (`/var/lib/dhcp/dhcpd.leases`): `lease <address> { ... }` blocks appended as they
//!   change, the last one of an address counting; active bindings that have not ended;
//! - Kea's memfile (`/var/lib/kea/kea-leases4.csv`): CSV with a header, rows appended as leases
//!   change, the last row of an address counting; assigned leases that have not ended.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/routers/lease_file.rs` and
//! `crates/telltale/src/routers/lease_file_golden.leases` (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE): the lease file formats and the
//! dnsmasq test data.

use std::collections::HashMap;
use std::net::IpAddr;

use super::{Entry, LeaseFormat, MAX_ANSWER, entry};

pub(super) async fn read(path: &str, format: LeaseFormat) -> Result<Vec<Entry>, String> {
    let p = path.to_string();
    tokio::task::spawn_blocking(move || -> Result<Vec<Entry>, String> {
        let meta = std::fs::metadata(&p).map_err(|e| format!("{p}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{p}: not a file"));
        }
        if meta.len() > MAX_ANSWER as u64 {
            return Err(format!("{p}: larger than {} MiB", MAX_ANSWER >> 20));
        }
        let bytes = std::fs::read(&p).map_err(|e| format!("{p}: {e}"))?;
        let now = super::super::unix_ms() / 1000;
        parse(&String::from_utf8_lossy(&bytes), format, now).map_err(|e| format!("{p}: {e}"))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The leases in `text`, in `format` (`auto`: told from the contents), at Unix time `now`.
pub(super) fn parse(text: &str, format: LeaseFormat, now: u64) -> Result<Vec<Entry>, String> {
    let format = match format {
        LeaseFormat::Auto => detect(text),
        f => f,
    };
    match format {
        LeaseFormat::Isc => isc(text, now),
        LeaseFormat::Kea => kea(text, now),
        _ => dnsmasq(text, now),
    }
}

fn detect(text: &str) -> LeaseFormat {
    let first = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .unwrap_or_default();
    if first.starts_with("address,") {
        LeaseFormat::Kea
    } else if text.lines().any(|l| l.trim_start().starts_with("lease ")) {
        LeaseFormat::Isc
    } else {
        LeaseFormat::Dnsmasq
    }
}

fn not_a_lease_file(text: &str, kind: &str) -> Result<Vec<Entry>, String> {
    if text.trim().is_empty() {
        Ok(Vec::new())
    } else {
        Err(format!("not a {kind} lease file"))
    }
}

pub(super) fn dnsmasq(text: &str, now: u64) -> Result<Vec<Entry>, String> {
    let mut out = Vec::new();
    let mut lease_lines = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if matches!(f.first(), Some(&("duid" | "agent-info" | "vendorclass"))) {
            lease_lines += 1;
            continue;
        }
        if f.len() < 4 {
            continue;
        }
        let Ok(expiry) = f[0].parse::<u64>() else {
            continue;
        };
        if f[2].parse::<IpAddr>().is_err() {
            continue;
        }
        lease_lines += 1;
        if expiry != 0 && expiry < now {
            continue;
        }
        let name = (f[3] != "*").then_some(f[3]);
        out.extend(entry(f[2], Some(f[1]), name));
    }
    if lease_lines == 0 {
        return not_a_lease_file(text, "dnsmasq");
    }
    Ok(out)
}

/// An ISC date (`4 2026/12/29 10:00:00` in UTC, `epoch 1798500000`, `never`) as Unix seconds;
/// `None` for never.
fn isc_time(v: &str) -> Option<u64> {
    let f: Vec<&str> = v.split_whitespace().collect();
    match f.as_slice() {
        ["never"] => None,
        ["epoch", s, ..] => s.parse().ok(),
        [_, date, time, ..] => {
            let dt: jiff::civil::DateTime =
                format!("{}T{time}", date.replace('/', "-")).parse().ok()?;
            let ts = dt.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
            u64::try_from(ts.as_second()).ok()
        }
        _ => Some(0),
    }
}

/// Where the next `lease ` starting a line (after blanks) is: comments such as dhcpd's header
/// ("This lease file was written by ...") don't count.
fn next_lease(text: &str) -> Option<usize> {
    let mut at = 0;
    for line in text.split_inclusive('\n') {
        let blanks = line.len() - line.trim_start().len();
        if line[blanks..].starts_with("lease ") {
            return Some(at + blanks);
        }
        at += line.len();
    }
    None
}

pub(super) fn isc(text: &str, now: u64) -> Result<Vec<Entry>, String> {
    let mut leases: HashMap<IpAddr, (usize, Option<Entry>)> = HashMap::new();
    let mut blocks = 0;
    let mut rest = text;
    while let Some(i) = next_lease(rest) {
        rest = &rest[i + 6..];
        let Some(open) = rest.find('{') else { break };
        if rest[..open].contains('\n') {
            continue;
        }
        let Some(close) = rest[open..].find('}').map(|c| c + open) else {
            break;
        };
        let addr = rest[..open].trim();
        let body = &rest[open + 1..close];
        rest = &rest[close + 1..];
        let Ok(ip) = addr.parse::<IpAddr>() else {
            continue;
        };
        blocks += 1;
        let mut state = None;
        let mut ends = Some(0);
        let mut mac = None;
        let mut name = None;
        let mut ddns = None;
        for stmt in body.split(';').map(str::trim) {
            if let Some(v) = stmt.strip_prefix("binding state ") {
                state = Some(v.trim());
            } else if let Some(v) = stmt.strip_prefix("ends ") {
                ends = isc_time(v);
            } else if let Some(v) = stmt.strip_prefix("hardware ethernet ") {
                mac = Some(v.trim());
            } else if let Some(v) = stmt.strip_prefix("client-hostname ") {
                name = Some(v.trim().trim_matches('"'));
            } else if let Some(v) = stmt.strip_prefix("set ddns-hostname = ") {
                ddns = Some(v.trim().trim_matches('"'));
            }
        }
        let live = matches!(state, None | Some("active" | "static"))
            && ends.is_none_or(|e| e == 0 || e >= now);
        let e = live
            .then(|| entry(&ip.to_string(), mac, name.or(ddns)))
            .flatten();
        leases.insert(ip, (blocks, e));
    }
    if blocks == 0 {
        return not_a_lease_file(text, "ISC dhcpd");
    }
    let mut out: Vec<(usize, Entry)> = leases
        .into_values()
        .filter_map(|(n, e)| Some((n, e?)))
        .collect();
    out.sort_by_key(|(n, _)| *n);
    Ok(out.into_iter().map(|(_, e)| e).collect())
}

/// One field of a Kea CSV row (Kea writes `,` inside a value as `&#x2c`).
fn kea_field(v: &str) -> String {
    v.replace("&#x2c", ",")
}

pub(super) fn kea(text: &str, now: u64) -> Result<Vec<Entry>, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next().filter(|h| h.starts_with("address,")) else {
        return not_a_lease_file(text, "Kea");
    };
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let col = |name: &str| cols.iter().position(|c| *c == name);
    let (Some(addr), hw, host, expire, state) = (
        col("address"),
        col("hwaddr"),
        col("hostname"),
        col("expire"),
        col("state"),
    ) else {
        return not_a_lease_file(text, "Kea");
    };
    let mut leases: HashMap<IpAddr, (usize, Option<Entry>)> = HashMap::new();
    for (n, line) in lines.enumerate() {
        let f: Vec<&str> = line.split(',').collect();
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).map(|v| kea_field(v.trim()));
        let Some(ip) = get(Some(addr)).and_then(|a| a.parse::<IpAddr>().ok()) else {
            continue;
        };
        let ended = get(expire)
            .and_then(|e| e.parse::<u64>().ok())
            .is_some_and(|e| e < now);
        let assigned = get(state).is_none_or(|s| s.is_empty() || s == "0");
        let e = (assigned && !ended)
            .then(|| entry(&ip.to_string(), get(hw).as_deref(), get(host).as_deref()))
            .flatten();
        leases.insert(ip, (n, e));
    }
    let mut out: Vec<(usize, Entry)> = leases
        .into_values()
        .filter_map(|(n, e)| Some((n, e?)))
        .collect();
    out.sort_by_key(|(n, _)| *n);
    Ok(out.into_iter().map(|(_, e)| e).collect())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const NOW: u64 = 1_765_300_000;

    fn names(l: &[Entry]) -> Vec<(String, Option<String>, Option<String>)> {
        l.iter()
            .map(|e| {
                (
                    e.ip.to_string(),
                    e.mac.map(|m| m.to_string()),
                    e.name.clone(),
                )
            })
            .collect()
    }

    #[test]
    fn dnsmasq_file() {
        let text = include_str!("lease_file_golden.leases");
        let l = parse(text, LeaseFormat::Auto, NOW).unwrap();
        let s = |v: &str| Some(v.to_string());
        assert_eq!(
            names(&l),
            [
                (
                    "192.168.1.20".into(),
                    s("aa:bb:cc:00:00:01"),
                    s("phone-ana")
                ),
                ("192.168.1.21".into(), s("aa:bb:cc:00:00:02"), None),
                ("192.168.1.5".into(), s("aa:bb:cc:00:00:03"), s("printer")),
                ("192.168.1.30".into(), None, s("weird")),
                (
                    "192.168.1.22".into(),
                    s("aa:bb:cc:00:00:04"),
                    s("tv_livingroom")
                ),
                ("192.168.1.24".into(), s("02:00:00:00:00:06"), s("nas.lan")),
                ("192.168.1.25".into(), s("aa:bb:cc:00:00:07"), None),
                ("fd00::1234".into(), None, s("laptop")),
            ]
        );
        assert!(parse("", LeaseFormat::Dnsmasq, NOW).unwrap().is_empty());
        assert!(
            parse(
                "root:x:0:0:root:/root:/bin/bash\n",
                LeaseFormat::Dnsmasq,
                NOW
            )
            .unwrap_err()
            .contains("not a dnsmasq lease file")
        );
    }

    #[test]
    fn isc_file() {
        let text = r#"# The format of this file is documented in the dhcpd.leases(5) manual page.
# This lease file was written by isc-dhcp-4.4.3
authoring-byte-order little-endian;

lease 192.168.1.50 {
  starts 1 2025/12/08 10:00:00;
  ends 1 2025/12/08 11:00:00;
  binding state active;
  hardware ethernet aa:bb:cc:00:01:01;
  client-hostname "old-name";
}
lease 192.168.1.51 {
  starts 1 2025/12/08 10:00:00;
  ends never;
  binding state active;
  hardware ethernet aa:bb:cc:00:01:02;
  set ddns-hostname = "desk";
}
lease 192.168.1.52 {
  starts epoch 1765180000;
  ends epoch 1765183600;
  binding state free;
  hardware ethernet aa:bb:cc:00:01:03;
  client-hostname "gone";
}
lease 192.168.1.50 {
  starts 2 2025/12/09 18:00:00;
  ends 3 2025/12/10 18:00:00;
  tstp 3 2025/12/10 18:00:00;
  binding state active;
  next binding state free;
  hardware ethernet aa:bb:cc:00:01:01;
  uid "\001\252\273\314\000\001\001";
  client-hostname "laptop";
}
server-duid "\000\001\000\001";
"#;
        let l = parse(text, LeaseFormat::Auto, NOW).unwrap();
        let s = |v: &str| Some(v.to_string());
        assert_eq!(
            names(&l),
            [
                ("192.168.1.51".into(), s("aa:bb:cc:00:01:02"), s("desk")),
                ("192.168.1.50".into(), s("aa:bb:cc:00:01:01"), s("laptop")),
            ]
        );
        assert_eq!(isc_time("3 2025/12/10 18:00:00"), Some(1_765_389_600));
    }

    #[test]
    fn isc_header_comment_does_not_swallow_the_first_lease() {
        // The first block's address appears nowhere else in the file.
        let text = "# The format of this file is documented in the dhcpd.leases(5) manual page.\n\
            # This lease file was written by isc-dhcp-4.4.3-P1\n\n\
            authoring-byte-order little-endian;\n\n\
            lease 192.168.1.77 {\n  starts epoch 1765290000;\n  ends epoch 1765310000;\n  binding state active;\n  hardware ethernet aa:bb:cc:00:07:07;\n  client-hostname \"first\";\n}\n\
            lease 192.168.1.78 {\n  binding state active;\n  ends never;\n  hardware ethernet aa:bb:cc:00:07:08;\n  client-hostname \"second\";\n}\n";
        for format in [LeaseFormat::Auto, LeaseFormat::Isc] {
            let l = parse(text, format, NOW).unwrap();
            let s = |v: &str| Some(v.to_string());
            assert_eq!(
                names(&l),
                [
                    ("192.168.1.77".into(), s("aa:bb:cc:00:07:07"), s("first")),
                    ("192.168.1.78".into(), s("aa:bb:cc:00:07:08"), s("second")),
                ]
            );
        }
    }

    #[test]
    fn kea_file() {
        let text = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n\
            192.168.1.60,aa:bb:cc:00:02:01,01:aa:bb:cc:00:02:01,3600,1765303600,1,0,0,tablet.lan.,0,,0\n\
            192.168.1.61,aa:bb:cc:00:02:02,,3600,1765200000,1,0,0,ended,0,,0\n\
            192.168.1.62,aa:bb:cc:00:02:03,,3600,1765303600,1,0,0,declined,1,,0\n\
            192.168.1.63,aa:bb:cc:00:02:04,,3600,1765303600,1,0,0,first,0,,0\n\
            192.168.1.63,aa:bb:cc:00:02:04,,0,1765303600,1,0,0,first,2,,0\n\
            192.168.1.64,aa:bb:cc:00:02:05,,3600,1765303600,1,0,0,a&#x2cb,0,,0\n";
        let l = parse(text, LeaseFormat::Auto, NOW).unwrap();
        let s = |v: &str| Some(v.to_string());
        assert_eq!(
            names(&l),
            [
                (
                    "192.168.1.60".into(),
                    s("aa:bb:cc:00:02:01"),
                    s("tablet.lan")
                ),
                ("192.168.1.64".into(), s("aa:bb:cc:00:02:05"), s("a,b")),
            ]
        );
        assert!(parse("garbage\n", LeaseFormat::Kea, NOW).is_err());
    }

    #[test]
    fn a_big_kea_file_is_not_quadratic() {
        let mut text = String::from(
            "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n",
        );
        for n in 0..100_000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + n);
            text.push_str(&format!(
                "{ip},aa:bb:cc:00:02:01,,3600,1765303600,1,0,0,h{n},0,,0\n"
            ));
        }
        let start = std::time::Instant::now();
        let l = parse(&text, LeaseFormat::Kea, NOW).unwrap();
        assert_eq!(l.len(), 100_000);
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }
}
