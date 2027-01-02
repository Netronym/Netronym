//! Writes a week of made-up query history for the screenshot gallery's demo instance
//! (`scripts/screenshots.sh`), before the server starts.
//!
//!   demo_seed --data-dir DIR [--days 7] [--seed 19]
//!
//! It also writes the DHCP leases the demo's Leases tab shows.
//!
//! Every name, address and client is invented (documentation addresses, `example.*` names,
//! devices named by role). Entries are recorded in chronological order, from `days` ago to two
//! minutes ago, so the writer thread rolls each finished hour into the statistics. The filter
//! list ids and group and client names match `web/screenshots/fixtures/netronym.toml`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::PathBuf;

use netronym_stats::{Entry, Kind, Settings, Stats};

const MINUTE_MS: i64 = 60_000;
const DAY_MS: i64 = 24 * 60 * MINUTE_MS;

/// Filter list ids of the demo configuration.
const ADS: u32 = 1;
const TRACKERS: u32 = 2;
/// The id the filter uses for the global custom rules, and for blocked services.
const CUSTOM_RULES: u32 = 0;
const SERVICES: u32 = u32::MAX;

/// Relative load by UTC hour: quiet at night, busy in the evening.
const CURVE: [f64; 24] = [
    0.15, 0.10, 0.08, 0.08, 0.10, 0.20, 0.50, 0.90, 1.10, 1.00, 0.90, 0.95, 1.00, 0.90, 0.85, 0.90,
    1.00, 1.20, 1.50, 1.70, 1.60, 1.30, 0.80, 0.35,
];

/// xorshift64*: a fixed seed gives the same history every time.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// Favours the front of a list.
    fn skewed(&mut self, n: usize) -> usize {
        let u = self.unit();
        ((u * u * n as f64) as usize).min(n - 1)
    }
}

struct Device {
    ip: &'static str,
    name: Option<&'static str>,
    /// A configured client (true) or a name learned from a lease (false).
    persistent: bool,
    group: Option<&'static str>,
    per_day: f64,
    /// Names the device asks for, most frequent first.
    domains: &'static [&'static str],
    /// Protocol mix: the share of DoH and DoT queries.
    secure: f64,
}

const GENERAL: &[&str] = &[
    "www.example.com",
    "api.example.com",
    "cdn.example.net",
    "mail.example.net",
    "static.example.org",
    "docs.example.com",
    "news.example.org",
    "images.example.net",
    "shop.example.com",
    "search.example.org",
    "git.example.com",
    "chat.example.org",
    "maps.example.net",
    "update.example.net",
    "time.example.org",
];

const DEVICES: &[Device] = &[
    Device {
        ip: "192.168.1.10",
        name: Some("Office laptop"),
        persistent: true,
        group: None,
        per_day: 1100.0,
        domains: &[
            "www.example.com",
            "git.example.com",
            "docs.example.com",
            "api.example.com",
            "mail.example.net",
            "chat.example.org",
            "cdn.example.net",
            "news.example.org",
            "search.example.org",
            "metrics.example.com",
            "adserver.example.net",
            "ads.example.com",
            "analytics.example.org",
            "laptop.home.arpa",
            "nas.home.arpa",
        ],
        secure: 0.15,
    },
    Device {
        ip: "192.168.1.11",
        name: Some("Work phone"),
        persistent: true,
        group: None,
        per_day: 500.0,
        domains: &[
            "mail.example.net",
            "chat.example.org",
            "maps.example.net",
            "api.example.com",
            "cdn.example.net",
            "pixel.example.net",
            "banner.example.org",
            "update.example.net",
        ],
        secure: 0.4,
    },
    Device {
        ip: "192.168.1.112",
        name: Some("Printer"),
        persistent: true,
        group: Some("IoT"),
        per_day: 30.0,
        domains: &[
            "update.example.net",
            "time.example.org",
            "printer.home.arpa",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.120",
        name: Some("NAS"),
        persistent: true,
        group: None,
        per_day: 200.0,
        domains: &[
            "update.example.net",
            "time.example.org",
            "static.example.org",
            "git.example.com",
            "nas.home.arpa",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.23",
        name: Some("Kids tablet"),
        persistent: true,
        group: Some("Kids"),
        per_day: 700.0,
        domains: &[
            "www.example.com",
            "games.example",
            "images.example.net",
            "cdn.example.net",
            "news.example.org",
            "popup.example.com",
            "adserver.example.net",
            "social-widgets.example.net",
            "video.example",
            "search.example.org",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.24",
        name: Some("Game console"),
        persistent: true,
        group: Some("Kids"),
        per_day: 350.0,
        domains: &[
            "games.example",
            "update.example.net",
            "cdn.example.net",
            "chat.example.org",
            "ads2.example.net",
            "time.example.org",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.40",
        name: Some("Living room TV"),
        persistent: true,
        group: Some("IoT"),
        per_day: 500.0,
        domains: &[
            "video.example",
            "stream.video.example",
            "cdn.video.example",
            "update.example.net",
            "metrics.example.com",
            "pixel.example.net",
            "time.example.org",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.41",
        name: Some("Thermostat"),
        persistent: true,
        group: Some("IoT"),
        per_day: 30.0,
        domains: &["update.example.net", "time.example.org", "api.example.com"],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.42",
        name: Some("Doorbell camera"),
        persistent: true,
        group: Some("IoT"),
        per_day: 150.0,
        domains: &[
            "api.example.com",
            "cdn.example.net",
            "update.example.net",
            "analytics.example.org",
        ],
        secure: 0.0,
    },
    Device {
        ip: "192.168.1.130",
        name: Some("Guest phone"),
        persistent: true,
        group: Some("Guests"),
        per_day: 250.0,
        domains: &[
            "www.example.com",
            "maps.example.net",
            "images.example.net",
            "shop.example.com",
            "ads.example.com",
            "banner.example.org",
            "cdn.example.net",
        ],
        secure: 0.3,
    },
    Device {
        ip: "192.168.1.105",
        name: Some("Spare laptop"),
        persistent: false,
        group: None,
        per_day: 200.0,
        domains: &[
            "www.example.com",
            "news.example.org",
            "search.example.org",
            "static.example.org",
            "docs.example.com",
        ],
        secure: 0.0,
    },
    Device {
        ip: "2001:db8::1a",
        name: None,
        persistent: false,
        group: None,
        per_day: 250.0,
        domains: &[
            "www.example.com",
            "git.example.com",
            "api.example.com",
            "cdn.example.net",
            "mail.example.net",
            "docs.example.com",
        ],
        secure: 0.2,
    },
];

/// What the demo configuration does with a name.
enum Verdict {
    Allowed,
    Local,
    Rewritten,
    Nxdomain,
    Servfail,
    List(u32, &'static str),
    Rule(&'static str),
    Service(&'static str, &'static str),
}

fn verdict(name: &str) -> Verdict {
    match name {
        "adserver.example.net" => Verdict::List(ADS, "||adserver.example.net^"),
        "banner.example.org" => Verdict::List(ADS, "||banner.example.org^"),
        "popup.example.com" => Verdict::List(ADS, "||popup.example.com^"),
        "ads2.example.net" => Verdict::List(ADS, "||ads2.example.net^"),
        "metrics.example.com" => Verdict::List(TRACKERS, "||metrics.example.com^"),
        "pixel.example.net" => Verdict::List(TRACKERS, "||pixel.example.net^"),
        "analytics.example.org" => Verdict::List(TRACKERS, "||analytics.example.org^"),
        "ads.example.com" => Verdict::Rule("||ads.example.com^"),
        "telemetry.example.org" => Verdict::Rule("||telemetry.example.org^$client=192.168.1.41"),
        "games.example" => Verdict::Service("example_games", "||games.example^"),
        "nas.home.arpa" | "printer.home.arpa" => Verdict::Rewritten,
        "laptop.home.arpa" => Verdict::Local,
        "broken.example.net" => Verdict::Servfail,
        n if n.starts_with("nx-") => Verdict::Nxdomain,
        _ => Verdict::Allowed,
    }
}

fn hash(s: &str) -> u64 {
    s.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

fn address(name: &str, qtype: &str) -> String {
    let h = hash(name);
    let host = 10 + h % 200;
    if qtype == "AAAA" {
        return format!("AAAA 2001:db8:{:x}::{:x}", h % 0xfff, host);
    }
    let net = ["192.0.2", "198.51.100", "203.0.113"][(h / 7 % 3) as usize];
    format!("A {net}.{host}")
}

fn entry(rng: &mut Rng, time_ms: i64, d: &Device, name: &str) -> Entry {
    let client: IpAddr = d.ip.parse().unwrap();
    let qtype = match rng.below(100) {
        0..=74 => "A",
        75..=94 => "AAAA",
        _ => "HTTPS",
    };
    let secure = rng.unit() < d.secure;
    let protocol = if !secure {
        "udp"
    } else if rng.below(3) == 0 {
        "tls"
    } else {
        "https"
    };
    let mut e = Entry {
        time_ms,
        client,
        client_name: d.name.map(str::to_owned),
        persistent: d.persistent,
        dns_client_id: None,
        group: d.group.map(str::to_owned),
        client_id: None,
        group_id: None,
        protocol: protocol.into(),
        qname: name.into(),
        qtype: qtype.into(),
        rcode: "NOERROR".into(),
        kind: Kind::Cached,
        reason: None,
        rule: None,
        list: None,
        also_lists: Vec::new(),
        service: None,
        answer: None,
        elapsed_us: 0,
        upstream: None,
        dnssec: None,
        log: true,
        count: true,
    };
    let fast = 80 + rng.below(400) as u32;
    let answered = (qtype != "HTTPS").then(|| address(name, qtype));
    match verdict(name) {
        Verdict::Allowed => {
            if rng.below(100) < 45 {
                e.kind = Kind::Cached;
                e.elapsed_us = fast;
            } else {
                e.kind = Kind::Recursive;
                e.upstream = Some(
                    if rng.below(3) == 0 {
                        "127.0.0.1:5396"
                    } else {
                        "127.0.0.1:5397"
                    }
                    .into(),
                );
                e.elapsed_us = 4_000 + rng.below(40_000) as u32;
                if rng.below(100) < 60 {
                    e.dnssec = Some(true);
                }
            }
            e.answer = answered;
        }
        Verdict::Local => {
            e.kind = Kind::Authoritative;
            e.elapsed_us = 60 + rng.below(200) as u32;
            e.answer = answered;
        }
        Verdict::Rewritten => {
            e.kind = Kind::Rewritten;
            e.reason = Some("rewritten".into());
            e.elapsed_us = 50 + rng.below(150) as u32;
            e.answer = (qtype == "A").then(|| {
                if name.starts_with("nas") {
                    "A 192.168.1.8"
                } else {
                    "A 192.168.1.12"
                }
                .to_owned()
            });
        }
        Verdict::Nxdomain => {
            e.kind = Kind::Recursive;
            e.rcode = "NXDOMAIN".into();
            e.upstream = Some("127.0.0.1:5397".into());
            e.elapsed_us = 3_000 + rng.below(20_000) as u32;
        }
        Verdict::Servfail => {
            e.kind = Kind::Recursive;
            e.rcode = "SERVFAIL".into();
            e.upstream = Some("127.0.0.1:5396".into());
            e.elapsed_us = 1_500_000 + rng.below(400_000) as u32;
        }
        Verdict::List(list, rule) => {
            e.kind = Kind::Blocked;
            e.reason = Some("block_list".into());
            e.rule = Some(rule.into());
            e.list = Some(list);
            e.elapsed_us = 40 + rng.below(120) as u32;
            e.answer = (qtype != "HTTPS").then(|| {
                if qtype == "AAAA" {
                    "AAAA ::"
                } else {
                    "A 0.0.0.0"
                }
                .to_owned()
            });
        }
        Verdict::Rule(rule) => {
            e.kind = Kind::Blocked;
            e.reason = Some("block_list".into());
            e.rule = Some(rule.into());
            e.list = Some(CUSTOM_RULES);
            e.elapsed_us = 40 + rng.below(120) as u32;
            e.answer = (qtype != "HTTPS").then(|| {
                if qtype == "AAAA" {
                    "AAAA ::"
                } else {
                    "A 0.0.0.0"
                }
                .to_owned()
            });
        }
        Verdict::Service(service, rule) => {
            e.kind = Kind::Blocked;
            e.reason = Some("blocked_service".into());
            e.rule = Some(rule.into());
            e.list = Some(SERVICES);
            e.service = Some(service.into());
            e.elapsed_us = 40 + rng.below(120) as u32;
            e.answer = (qtype != "HTTPS").then(|| {
                if qtype == "AAAA" {
                    "AAAA ::"
                } else {
                    "A 0.0.0.0"
                }
                .to_owned()
            });
        }
    }
    e
}

/// `<data_dir>/dhcp/leases.json` for the demo's scope "lan": a few leases that run for another
/// day, and the two reservations in use.
fn write_leases(dir: &std::path::Path, now_s: i64) {
    let leases: Vec<serde_json::Value> = [
        ("105", "spare-laptop", 2, false),
        ("106", "guest-tablet", 5, false),
        ("107", "smart-speaker", 9, false),
        ("108", "robot-vacuum", 13, false),
        ("109", "e-reader", 20, false),
        ("112", "printer", 1, true),
        ("120", "nas", 3, true),
    ]
    .iter()
    .map(|&(host, name, hours_ago, reserved)| {
        let mac = format!("aa-bb-cc-00-10-{:02x}", host.parse::<u8>().unwrap());
        serde_json::json!({
            "client_id": format!("01-{mac}"),
            "mac": mac,
            "address": format!("192.168.1.{host}"),
            "host_name": format!("{name}.home.arpa"),
            "obtained": now_s - hours_ago * 3600,
            "expires": now_s - hours_ago * 3600 + 24 * 3600,
            "reserved": reserved,
        })
    })
    .collect();
    let dhcp = dir.join("dhcp");
    std::fs::create_dir_all(&dhcp).unwrap();
    let doc = serde_json::json!({ "lan": leases });
    std::fs::write(
        dhcp.join("leases.json"),
        serde_json::to_vec_pretty(&doc).unwrap(),
    )
    .unwrap();
}

fn main() {
    let mut dir = None;
    let mut days = 7i64;
    let mut seed = 19u64;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--data-dir" => dir = args.next().map(PathBuf::from),
            "--days" => days = args.next().and_then(|v| v.parse().ok()).expect("--days N"),
            "--seed" => seed = args.next().and_then(|v| v.parse().ok()).expect("--seed N"),
            other => panic!(
                "unknown argument {other}; usage: demo_seed --data-dir DIR [--days 7] [--seed 19]"
            ),
        }
    }
    let dir = dir.expect("--data-dir DIR");
    let stats = Stats::open(&dir, Settings::default()).expect("open the statistics");
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let curve_sum: f64 = CURVE.iter().sum();

    let now = netronym_stats::now_ms();
    let end = now / MINUTE_MS * MINUTE_MS - 2 * MINUTE_MS;
    let start = end - days * DAY_MS;
    let mut recorded = 0u64;
    let mut since_flush = 0usize;
    let mut minute = start;
    while minute < end {
        let hour = ((minute / (60 * MINUTE_MS)) % 24) as usize;
        let mut batch: Vec<Entry> = Vec::new();
        for d in DEVICES {
            let expected = d.per_day * CURVE[hour] / curve_sum / 60.0;
            let mut n = expected.floor() as usize;
            if rng.unit() < expected.fract() {
                n += 1;
            }
            for _ in 0..n {
                let name = if rng.below(100) < 3 {
                    format!("nx-{:x}.example.com", rng.next() & 0xffff)
                } else if rng.below(400) == 0 {
                    "broken.example.net".to_owned()
                } else if rng.below(100) < 25 {
                    GENERAL[rng.below(GENERAL.len())].to_owned()
                } else {
                    d.domains[rng.skewed(d.domains.len())].to_owned()
                };
                let at = minute + rng.below(MINUTE_MS as usize) as i64;
                batch.push(entry(&mut rng, at, d, &name));
            }
        }
        // The thermostat beacons to its telemetry server every five minutes.
        if (minute / MINUTE_MS) % 5 == 0 {
            let thermostat = DEVICES
                .iter()
                .find(|d| d.name == Some("Thermostat"))
                .unwrap();
            let mut e = entry(
                &mut rng,
                minute + 17_000,
                thermostat,
                "telemetry.example.org",
            );
            e.qtype = "A".into();
            e.answer = Some("A 0.0.0.0".into());
            batch.push(e);
        }
        batch.sort_by_key(|e| e.time_ms);
        recorded += batch.len() as u64;
        since_flush += batch.len();
        for e in batch {
            stats.record(e);
        }
        // The queue is bounded and drops entries when full.
        if since_flush >= 1_500 {
            stats.flush();
            since_flush = 0;
        }
        minute += MINUTE_MS;
    }
    stats.flush();
    assert_eq!(stats.dropped(), 0, "the queue dropped entries");
    stats.shutdown();
    write_leases(&dir, now / 1000);
    println!(
        "demo_seed: {recorded} queries over {days} days in {}",
        dir.display()
    );
}
