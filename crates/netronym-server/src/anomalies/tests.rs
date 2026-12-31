//! Adapted from TelltaleDNS `crates/telltale-telemetry/src/anomaly_tests.rs` and
//! `crates/telltale-telemetry/src/dga.rs` (Apache-2.0 OR MIT; used here under the MIT license,
//! see NOTICE): the synthetic network and the score fixtures.

use std::net::{IpAddr, Ipv4Addr};

use super::engine::{DOMAIN_SAMPLES, TRACKED, registrable};
use super::*;

/// xorshift64*: a tiny deterministic PRNG for the fixture.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 168, 1, last))
}

const DAY0: u64 = 1_790_000_000 / 86_400 * 86_400; // a midnight in 2026
const PHONE: u8 = 10;
const TV: u8 = 20;
const PLUG: u8 = 30;
const CAMERA: u8 = 40;
const LAPTOP: u8 = 50;
const NAS: u8 = 60;

fn at(ts_s: u64) -> i64 {
    i64::try_from(ts_s * 1000).unwrap()
}

/// Events for one hour: (ts, device, name).
fn hour_events(rng: &mut Rng, day: u64, h: u64, inject: bool) -> Vec<(u64, u8, String)> {
    let start = DAY0 + day * 86_400 + h * 3600;
    let mut ev = Vec::new();
    let mut add =
        |rng: &mut Rng, dev: u8, name: String| ev.push((start + rng.below(3600), dev, name));
    let daytime = (7..23).contains(&h);
    // Phone: diurnal, a fixed pool of 40 sites.
    for _ in 0..(if daytime {
        120 + rng.below(80)
    } else {
        4 + rng.below(6)
    }) {
        let n = format!("site{}.example", rng.below(40));
        add(rng, PHONE, n);
    }
    // The phone on day 12 at 03:00: 900 queries over its usual sites, none of them many.
    if inject && day == 12 && h == 3 {
        for _ in 0..900 {
            let n = format!("site{}.example", rng.below(40));
            add(rng, PHONE, n);
        }
    }
    // TV: app traffic plus a steady telemetry domain (~120/h).
    for _ in 0..(30 + rng.below(30)) {
        let n = format!("cdn{}.stream.example", rng.below(5));
        add(rng, TV, n);
    }
    let burst = inject && day == 10 && h == 20;
    for _ in 0..(if burst { 4100 } else { 100 + rng.below(40) }) {
        add(rng, TV, "telemetry.vendor.example".into());
    }
    // Plug: two domains, a few times an hour; on day 11, 30 new domains.
    for _ in 0..(3 + rng.below(3)) {
        let n = ["plug-api.vendor.example", "time.vendor.example"]
            [usize::try_from(rng.below(2)).unwrap()];
        add(rng, PLUG, n.into());
    }
    if inject && day == 11 && h < 15 {
        for j in 0..2 {
            add(
                rng,
                PLUG,
                format!("odd{}.domain{}.test", h * 2 + j, h * 2 + j),
            );
        }
    }
    // Camera: irregular check-ins (every 10-30 min).
    for _ in 0..(2 + rng.below(4)) {
        add(rng, CAMERA, "cam.vendor.example".into());
    }
    // Laptop: diurnal, a pool of 80 plus 1-3 genuinely new domains a day.
    for _ in 0..(if daytime {
        80 + rng.below(60)
    } else {
        2 + rng.below(4)
    }) {
        let n = format!("work{}.example", rng.below(80));
        add(rng, LAPTOP, n);
    }
    if h == 12 {
        for j in 0..=rng.below(3) {
            add(rng, LAPTOP, format!("new{day}x{j}.example"));
        }
    }
    // NAS: quiet and steady.
    for _ in 0..(15 + rng.below(10)) {
        let n = format!("update{}.nas.example", rng.below(3));
        add(rng, NAS, n);
    }
    // Camera on day 12, hours 2-10: a beacon every 300 s ± 3 s.
    if inject && day == 12 && (2..10).contains(&h) {
        let mut t = start + 7;
        while t < start + 3600 {
            ev.push((t, CAMERA, "beacon.c2.example".into()));
            t += 297 + rng.below(7);
        }
    }
    ev.sort();
    ev
}

/// Runs `days` days; `relearn_tv_on` is a day at whose start the TV relearns.
fn run_full(
    settings: EngineSettings,
    inject: bool,
    days: u64,
    relearn_tv_on: Option<u64>,
) -> (Vec<RawFinding>, Option<Relearned>) {
    let mut rng = Rng(0x7e11_7a1e);
    let mut e = Engine::new(settings);
    let mut found = Vec::new();
    let mut relearned = None;
    for day in 0..days {
        for h in 0..24 {
            if relearn_tv_on == Some(day) && h == 0 {
                relearned = e.relearn(ip(TV));
            }
            for (ts, dev, name) in hour_events(&mut rng, day, h, inject) {
                found.extend(e.observe(at(ts), ip(dev), &name, false));
            }
        }
    }
    // Close the last day.
    found.extend(e.observe(
        at(DAY0 + days * 86_400 + 1),
        ip(NAS),
        "update0.nas.example",
        false,
    ));
    (found, relearned)
}

fn run(inject: bool) -> Vec<RawFinding> {
    run_full(EngineSettings::default(), inject, 14, None).0
}

fn summary(found: &[RawFinding]) -> Vec<(AnomalyKind, IpAddr, Option<&str>)> {
    found
        .iter()
        .map(|f| (f.kind, f.device, f.domain.as_deref()))
        .collect()
}

#[test]
fn clean_baseline_has_no_findings() {
    let found = run(false);
    assert!(found.is_empty(), "false positives: {found:#?}");
}

#[test]
fn injected_scenarios_are_found_with_evidence() {
    let found = run(true);
    assert_eq!(
        summary(&found),
        [
            (AnomalyKind::DomainVolume, ip(TV), Some("vendor.example")),
            (AnomalyKind::Drift, ip(PLUG), None),
            (AnomalyKind::RateSpike, ip(PHONE), None),
            (AnomalyKind::Beacon, ip(CAMERA), Some("c2.example")),
        ],
        "{found:#?}"
    );
    let tv = &found[0];
    assert!(
        tv.observed > 4000.0 && tv.baseline > 50.0 && tv.observed > tv.threshold,
        "{tv:?}"
    );
    let plug = &found[1];
    assert!(
        plug.observed >= 30.0 && plug.detail.contains("domain") && !plug.samples.is_empty(),
        "{plug:?}"
    );
    let phone = &found[2];
    assert!(
        phone.observed >= 900.0 && phone.observed > phone.threshold && phone.baseline < 20.0,
        "{phone:?}"
    );
    let beacon = &found[3];
    assert!(
        (295.0..=305.0).contains(&beacon.observed) && beacon.spread < 5.0,
        "{beacon:?}"
    );
}

#[test]
fn replaying_gives_the_same_findings() {
    let first = serde_json::to_string(&run(true)).unwrap();
    assert_eq!(first, serde_json::to_string(&run(true)).unwrap());
}

/// `normal` queries, then `nx` NXDOMAIN answers, two a second from `start_s`: the findings with
/// the index of the query that raised each.
fn minute(
    e: &mut Engine,
    device: IpAddr,
    start_s: u64,
    normal: u32,
    nx: u32,
) -> Vec<(u32, RawFinding)> {
    let mut out = Vec::new();
    for i in 0..normal + nx {
        let nxdomain = i >= normal;
        let name = if nxdomain {
            format!("nx{i}.example")
        } else {
            format!("ok{i}.example")
        };
        let found = e.observe(at(start_s + u64::from(i) / 2), device, &name, nxdomain);
        out.extend(found.into_iter().map(|f| (i, f)));
    }
    out
}

#[test]
fn a_storm_is_raised_at_once_and_once_an_hour() {
    let hour = DAY0 + 5 * 3600;
    let mut e = Engine::default();
    // 30 NXDOMAIN answers of 40 queries: raised on the 30th answer, not at the minute's end.
    let found = minute(&mut e, ip(1), hour, 10, 30);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, 39, "raised on the last answer");
    let f = &found[0].1;
    assert_eq!(f.kind, AnomalyKind::NxdomainStorm);
    assert_eq!((f.observed, f.baseline, f.threshold), (30.0, 40.0, 30.0));
    assert!(f.detail.contains("30 NXDOMAIN answers") && f.detail.contains("75%"));
    assert_eq!(f.samples.len(), 5);
    // A second storm in the same hour makes nothing.
    assert!(minute(&mut e, ip(1), hour + 600, 10, 30).is_empty());
    // The next hour does.
    assert_eq!(minute(&mut e, ip(1), hour + 3600, 10, 30).len(), 1);
}

#[test]
fn a_storm_needs_both_bars_and_ignores_reverse_names() {
    let hour = DAY0 + 5 * 3600;
    let mut e = Engine::default();
    assert!(minute(&mut e, ip(1), hour, 11, 29).is_empty(), "29 answers");
    assert!(
        minute(&mut e, ip(2), hour, 40, 30).is_empty(),
        "30 of 70 is under 50%"
    );
    for i in 0..40 {
        let f = e.observe(
            at(hour + 60 + i),
            ip(3),
            &format!("{i}.2.0.192.in-addr.arpa"),
            true,
        );
        assert!(f.is_empty(), "reverse names never count");
    }
    // Nor do they dilute a storm: 30 forward answers among 40 reverse lookups still are one.
    for i in 0..40 {
        e.observe(
            at(hour + 600 + i / 4),
            ip(4),
            &format!("{i}.2.0.192.in-addr.arpa"),
            false,
        );
    }
    assert_eq!(minute(&mut e, ip(4), hour + 600, 0, 30).len(), 1);
}

#[test]
fn a_disabled_storm_makes_no_finding() {
    let mut e = Engine::new(EngineSettings {
        disabled: AnomalyKind::mask(&[AnomalyKind::NxdomainStorm]),
        ..EngineSettings::default()
    });
    assert!(minute(&mut e, ip(1), DAY0 + 3600, 0, 40).is_empty());
}

const BAD_NAMES: [&str; 3] = ["xjwqkzpvb.test", "qwhdkzlmpx.test", "nqmpsfhkxt.test"];

/// A device seen at the start of day 0 (or of day 2), then `n` random-looking first-seen names
/// on day 2.
fn dga_run(settings: EngineSettings, first_on_day2: bool, n: usize) -> (Engine, Vec<RawFinding>) {
    let mut e = Engine::new(settings);
    let mut found = Vec::new();
    let start = DAY0 + if first_on_day2 { 2 * 86_400 } else { 0 };
    found.extend(e.observe(at(start), ip(1), "known.example", false));
    let hour = DAY0 + 2 * 86_400 + 3 * 3600;
    for (i, name) in BAD_NAMES.iter().take(n).enumerate() {
        found.extend(e.observe(at(hour + 60 * i as u64), ip(1), name, false));
    }
    (e, found)
}

fn learned_settings() -> EngineSettings {
    EngineSettings {
        learning_days: 1,
        ..EngineSettings::default()
    }
}

#[test]
fn random_looking_names_are_found_when_the_hour_closes() {
    let (mut e, found) = dga_run(learned_settings(), false, 2);
    assert!(found.is_empty(), "not before the hour closes");
    // No traffic after them: the tick closes the hour.
    let closed = e.advance(at(DAY0 + 2 * 86_400 + 4 * 3600 + 5));
    assert_eq!(closed.len(), 1, "{closed:?}");
    let f = &closed[0];
    assert_eq!(f.kind, AnomalyKind::Dga);
    assert_eq!(f.samples, ["xjwqkzpvb.test", "qwhdkzlmpx.test"]);
    assert!(f.detail.contains("xjwqkzpvb.test (1.00)"), "{}", f.detail);
    assert_eq!(f.domain.as_deref(), Some("xjwqkzpvb.test"));
    // The window is not closed twice.
    assert!(e.advance(at(DAY0 + 2 * 86_400 + 5 * 3600)).is_empty());
}

#[test]
fn one_random_name_or_an_unlearned_device_is_not_reported() {
    let (mut e, _) = dga_run(learned_settings(), false, 1);
    assert!(e.advance(at(DAY0 + 3 * 86_400)).is_empty(), "one name");
    // First seen the same day: not past its first day.
    let (mut e, _) = dga_run(learned_settings(), true, 2);
    assert!(e.advance(at(DAY0 + 3 * 86_400)).is_empty(), "first day");
    // Still learning (the default is seven days).
    let (mut e, _) = dga_run(EngineSettings::default(), false, 3);
    assert!(e.advance(at(DAY0 + 3 * 86_400)).is_empty(), "learning");
}

#[test]
fn a_longer_learning_period_holds_back_baseline_findings() {
    let (found, _) = run_full(
        EngineSettings {
            learning_days: 20,
            ..EngineSettings::default()
        },
        true,
        14,
        None,
    );
    assert!(found.is_empty(), "{found:#?}");
}

#[test]
fn a_disabled_kind_makes_no_finding_and_the_others_stay() {
    let (found, _) = run_full(
        EngineSettings {
            disabled: AnomalyKind::mask(&[AnomalyKind::DomainVolume]),
            ..EngineSettings::default()
        },
        true,
        14,
        None,
    );
    let kinds: Vec<_> = found.iter().map(|f| f.kind).collect();
    assert_eq!(
        kinds,
        [
            AnomalyKind::Drift,
            AnomalyKind::RateSpike,
            AnomalyKind::Beacon
        ]
    );
}

#[test]
fn relearn_forgets_the_volume_baselines() {
    let (found, relearned) = run_full(EngineSettings::default(), true, 14, Some(10));
    // Every hour of the day, the two tracked domains, the daily baseline.
    assert_eq!(
        relearned,
        Some(Relearned {
            hours: 24,
            domains: 2,
            daily: 1
        })
    );
    let kinds: Vec<_> = found.iter().map(|f| f.kind).collect();
    assert!(
        !kinds.contains(&AnomalyKind::DomainVolume),
        "the burst comes 20 hours after the relearn, under {DOMAIN_SAMPLES} samples: {found:#?}"
    );
    assert!(kinds.contains(&AnomalyKind::Drift) && kinds.contains(&AnomalyKind::Beacon));
    assert_eq!(Engine::default().relearn(ip(1)), None);
}

/// One hour's queries for `name` for each count, spread over the hour.
fn hours(e: &mut Engine, from_hour: u64, counts: &[u32]) -> Vec<RawFinding> {
    let mut found = Vec::new();
    for (i, n) in counts.iter().enumerate() {
        let start = DAY0 + (from_hour + i as u64) * 3600;
        for j in 0..*n {
            let t = start + u64::from(j) * 3600 / u64::from(*n);
            found.extend(e.observe(at(t), ip(7), "api.noisy.example", false));
        }
    }
    found
}

/// A device whose domain alternates 40 and 160 queries an hour for three days, then one hour of
/// `burst` queries: the domain-volume findings.
fn burst_at(sensitivity: Sensitivity, burst: u32) -> Vec<RawFinding> {
    let mut e = Engine::new(EngineSettings {
        learning_days: 1,
        sensitivity,
        ..EngineSettings::default()
    });
    let base: Vec<u32> = (0..72).map(|h| if h % 2 == 0 { 40 } else { 160 }).collect();
    let mut found = hours(&mut e, 0, &base);
    found.extend(hours(&mut e, 72, &[burst]));
    found.extend(e.advance(at(DAY0 + 74 * 3600)));
    found.retain(|f| f.kind == AnomalyKind::DomainVolume);
    found
}

#[test]
fn a_moderate_burst_is_found_at_high_sensitivity_only() {
    assert_eq!(burst_at(Sensitivity::High, BURST).len(), 1);
    assert!(burst_at(Sensitivity::Normal, BURST).is_empty());
    assert_eq!(
        burst_at(Sensitivity::Normal, 700).len(),
        1,
        "a big one at any"
    );
}

const BURST: u32 = 330;

#[test]
fn a_clock_step_back_is_followed_and_a_slightly_late_event_is_dropped() {
    let mut e = Engine::new(EngineSettings {
        learning_days: 1,
        ..EngineSettings::default()
    });
    let base: Vec<u32> = (0..72).map(|h| if h % 2 == 0 { 40 } else { 160 }).collect();
    hours(&mut e, 0, &base);
    // The engine is in hour 71: events up to two hours late are dropped, not counted.
    assert!(minute(&mut e, ip(9), DAY0 + 69 * 3600, 0, 40).is_empty());
    // The clock steps back 3 hours: a storm is found at once, and rates go on being judged.
    let back = 68;
    assert_eq!(
        minute(&mut e, ip(9), DAY0 + back * 3600 + 600, 0, 40).len(),
        1
    );
    let mut found = hours(&mut e, back, &[40, 160, 40, 700]);
    found.extend(e.advance(at(DAY0 + (back + 5) * 3600)));
    found.retain(|f| f.kind == AnomalyKind::DomainVolume);
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn devices_first_seen_while_the_clock_is_behind_learn_again_when_it_is_right() {
    let mut e = Engine::new(EngineSettings {
        learning_days: 1,
        ..EngineSettings::default()
    });
    let mut found = Vec::new();
    // The learned device: seen every hour for three days.
    for h in 0..72 {
        found.extend(e.observe(at(DAY0 + h * 3600), ip(1), "known.example", false));
    }
    // Boot with the clock 90 days behind: a new device with random-looking names, and a beacon
    // of the old device (regular for more hours than it takes to be reported).
    let window = DAY0 + 72 * 3600 - 90 * 86_400;
    let beacon = |e: &mut Engine, from: u64, hours: u64, found: &mut Vec<RawFinding>| {
        for t in (0..hours * 12).map(|i| from + i * 300) {
            found.extend(e.observe(at(t), ip(1), "beacon.c2.example", false));
        }
    };
    found.extend(e.observe(at(window), ip(2), "known.example", false));
    beacon(&mut e, window + 60, 6, &mut found);
    // The service's tick keeps the hours rolling meanwhile.
    for h in 7..=18 {
        found.extend(e.advance(at(window + h * 3600)));
    }
    for (i, name) in BAD_NAMES.iter().enumerate() {
        found.extend(e.observe(at(window + 18 * 3600 + 60 * i as u64), ip(2), name, false));
    }
    found.extend(e.advance(at(window + 20 * 3600)));
    assert!(found.is_empty(), "{found:?}");
    // The clock is corrected, three days on. The new device learns from there: its random
    // names are not reported while its learning day lasts.
    let now = DAY0 + 3 * 86_400;
    found.extend(e.observe(at(now), ip(2), "known.example", false));
    assert_eq!(e.first_seen(ip(2)), Some(at(now)));
    for (i, name) in BAD_NAMES.iter().enumerate() {
        found.extend(e.observe(at(now + 3600 + 60 * i as u64), ip(2), name, false));
    }
    found.extend(e.advance(at(now + 3 * 3600)));
    assert!(found.is_empty(), "{found:?}");
    // The old device is not relearned, and its beacon in the window wasn't taken for a known
    // one: it is reported once it has been regular for the hours that count again.
    assert_eq!(e.first_seen(ip(1)), Some(at(DAY0)));
    beacon(&mut e, now + 3 * 3600, 6, &mut found);
    found.extend(e.advance(at(now + 10 * 3600)));
    let beacons: Vec<_> = summary(&found)
        .into_iter()
        .filter(|f| f.0 == AnomalyKind::Beacon)
        .collect();
    assert_eq!(
        beacons,
        [(AnomalyKind::Beacon, ip(1), Some("c2.example"))],
        "{found:?}"
    );
    assert!(found.iter().all(|f| f.device == ip(1)), "{found:?}");
}

#[test]
fn the_number_of_devices_and_domains_is_bounded() {
    let mut e = Engine::new(EngineSettings {
        max_devices: 1024,
        ..EngineSettings::default()
    });
    let device = |i: u32| {
        IpAddr::V4(Ipv4Addr::new(
            10,
            0,
            u8::try_from(i / 250).unwrap(),
            u8::try_from(i % 250).unwrap(),
        ))
    };
    for i in 0..2000u32 {
        e.observe(at(DAY0 + u64::from(i)), device(i), "a.example", false);
    }
    assert_eq!((e.devices(), e.evicted), (1024, 976));
    // The least recently seen went: the first 976 of them.
    assert_eq!(e.first_seen(device(0)), None);
    assert_eq!(e.first_seen(device(975)), None);
    assert!(e.first_seen(device(976)).is_some());

    let mut e = Engine::default();
    for i in 0..500 {
        let name = format!("host{i}.domain{i}.example");
        e.observe(at(DAY0 + 86_400 + i), ip(1), &name, false);
    }
    let (tracked, learned) = e.bounds(ip(1)).unwrap();
    assert_eq!((tracked, learned), (TRACKED, 128));
}

#[test]
fn registrable_domains() {
    for (name, want) in [
        ("a.b.example.com", Some("example.com")),
        ("example.com", Some("example.com")),
        ("x.co.uk", Some("x.co.uk")),
        ("www.x.co.uk", Some("x.co.uk")),
        ("co.uk", Some("co.uk")),
        ("foo.github.io", Some("github.io")),
        ("xn--bcher-kva.de", Some("xn--bcher-kva.de")),
        ("example", None),
        (".", None),
        ("", None),
        ("a..com", None),
        ("1.2.168.192.in-addr.arpa", None),
        ("8.b.d.0.1.0.0.2.ip6.arpa", None),
    ] {
        assert_eq!(registrable(name), want, "{name}");
    }
}

#[test]
fn the_score_matches_the_calibration() {
    for (label, want) in [
        ("xjwqkzpvb", 1.0),
        ("qwhdkzlmpx", 1.0),
        ("a8f3k2j9x1", 0.8),
        ("f3a9c2e8b1d7", 0.8),
        ("kjhgfdsaqw", 0.933),
        ("nqmpsfhkxt", 0.873),
        ("google", 0.0),
        ("msftconnecttest", 0.0),
        ("googlesyndication", 0.0),
        ("nflxvideo", 0.1),
        ("office365", 0.078),
        ("jsdelivr", 0.1),
        ("tiktokcdn", 0.033),
        ("redcarpetmountain", 0.004),
        ("xn--bcher-kva", 0.0),
        ("short", 0.0),
        ("myq-cloud", 0.1),
        ("akamaitechnologies", 0.004),
    ] {
        let got = dga::score(label.as_bytes());
        assert!(
            (f64::from(got) - want).abs() < 0.001,
            "{label}: {got} vs {want}"
        );
    }
    assert!(
        (dga::score(b"XJWQKZPVB") - 1.0).abs() < 1e-6,
        "case-insensitive"
    );
}

#[test]
fn finding_ids_are_stable_and_carry_the_window() {
    let id = |kind, device, domain, start, window| anomaly_id(kind, device, domain, start, window);
    let base = id(
        AnomalyKind::Dga,
        "192.0.2.1",
        Some("a.example"),
        1_790_000_000,
        3600,
    );
    assert_eq!(base.len(), 16);
    assert!(base.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(&base[..8], format!("{:08x}", 1_790_000_000u64));
    assert_eq!(
        base,
        id(
            AnomalyKind::Dga,
            "192.0.2.1",
            Some("a.example"),
            1_790_000_000,
            3600
        )
    );
    for other in [
        id(
            AnomalyKind::Beacon,
            "192.0.2.1",
            Some("a.example"),
            1_790_000_000,
            3600,
        ),
        id(
            AnomalyKind::Dga,
            "192.0.2.2",
            Some("a.example"),
            1_790_000_000,
            3600,
        ),
        id(
            AnomalyKind::Dga,
            "192.0.2.1",
            Some("b.example"),
            1_790_000_000,
            3600,
        ),
        id(AnomalyKind::Dga, "192.0.2.1", None, 1_790_000_000, 3600),
        id(
            AnomalyKind::Dga,
            "192.0.2.1",
            Some("a.example"),
            1_790_000_000,
            60,
        ),
    ] {
        assert_ne!(base[8..], other[8..]);
    }
    let later = id(
        AnomalyKind::Dga,
        "192.0.2.1",
        Some("a.example"),
        1_790_003_600,
        3600,
    );
    assert_ne!(base[..8], later[..8]);
    assert_eq!(base[8..], later[8..]);
}

#[test]
fn config_is_checked() {
    let check = |toml: &str| -> String {
        match toml::from_str::<AnomaliesConfig>(toml) {
            Ok(c) => c.validate().err().unwrap_or_default(),
            Err(e) => e.to_string(),
        }
    };
    assert_eq!(check(""), "");
    assert!(check("learning_days = 0").contains("learning_days"));
    assert!(check("learning_days = 61").contains("learning_days"));
    assert!(check("nxdomain_per_minute = 4").contains("nxdomain_per_minute"));
    assert!(check("nxdomain_percent = 101").contains("nxdomain_percent"));
    assert!(check("max_devices = 8").contains("max_devices"));
    assert!(check("ignore_domains = [\"\"]").contains("ignore_domains"));
    assert!(check("disabled_kinds = [\"bogus\"]").contains("disabled_kinds"));
    assert!(check("sensitivity = \"extreme\"").contains("sensitivity"));
    let mute = |body: &str| format!("[[mute]]\nname = \"m\"\n{body}");
    assert_eq!(check(&mute("clients = [\"tv\"]\nkinds = [\"dga\"]")), "");
    assert!(check(&mute("")).contains("anomalies.mute"), "no scope");
    assert!(check(&mute("networks = [\"192.0.2.0/33\"]")).contains("networks"));
    assert!(check(&mute("clients = [\"tv\"]\nkinds = [\"nope\"]")).contains("kinds"));
    assert!(check(&mute("clients = [\"tv\"]\nuntil = \"tomorrow\"")).contains("until"));
    let twice = format!(
        "{}\n[[mute]]\nname = \"M\"\ngroups = [\"g\"]",
        mute("clients = [\"a\"]")
    );
    assert!(check(&twice).contains("used twice"));
    assert!(check("[[mute]]\nname = \"\"\nclients = [\"a\"]").contains("name"));
}

// ---------------------------------------------------------------------------------------
// The service

const T0: i64 = 1_790_000_000_000 / 86_400_000 * 86_400_000; // a midnight in 2026

fn open(dir: &Path, config: &AnomaliesConfig) -> Arc<AnomalyService> {
    let s = AnomalyService::open(dir, config, &QueryLogConfig::default());
    s.set_clock(T0);
    s
}

fn feed(s: &AnomalyService, at_ms: i64, device: &str, name: &str, nxdomain: bool) {
    s.observe(Seen {
        at_ms,
        device: device.parse().unwrap(),
        name: name.to_owned(),
        nxdomain,
    });
}

/// A storm from `device` in the minute at `at_ms`, with the service's clock a minute later.
fn storm(s: &AnomalyService, at_ms: i64, device: &str) {
    s.set_clock(at_ms + 30_000);
    for i in 0..30 {
        feed(s, at_ms + i * 100, device, &format!("nx{i}.example"), true);
    }
    s.flush();
}

fn notes(s: &AnomalyService) -> Arc<Mutex<Vec<Note>>> {
    let got = Arc::new(Mutex::new(Vec::new()));
    let sink = got.clone();
    s.set_notify(Box::new(move |n| sink.lock().unwrap().push(n.clone())));
    got
}

#[test]
fn the_state_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AnomaliesConfig::default();
    let s = open(dir.path(), &cfg);
    // Two hours of one device: its rate baseline holds a sample after the first closes.
    for i in 0..5 {
        feed(&s, T0 + i * 60_000, "192.0.2.7", "a.example", false);
        feed(
            &s,
            T0 + HOUR_MS + i * 60_000,
            "192.0.2.7",
            "a.example",
            false,
        );
    }
    s.set_clock(T0 + 2 * HOUR_MS + 1000);
    s.flush();
    storm(&s, T0 + 2 * HOUR_MS + 5 * 60_000, "192.0.2.8");
    let first = s.first_seen("192.0.2.7".parse().unwrap());
    assert_eq!(first, Some(T0));
    s.shutdown();
    assert!(dir.path().join(STATE_FILE).exists());

    let s = open(dir.path(), &cfg);
    assert_eq!(s.first_seen("192.0.2.7".parse().unwrap()), first);
    assert_eq!(s.list().devices, 2);
    assert_eq!(s.list().findings.len(), 1);
    let done = s.relearn("192.0.2.7".parse().unwrap()).unwrap();
    assert!(done.hours >= 1, "the baselines were kept: {done:?}");
    s.shutdown();
}

#[test]
fn a_damaged_or_other_version_file_starts_fresh() {
    for text in [
        "not json at all",
        "{\"version\":2,\"engine\":{},\"findings\":[]}",
        "{\"version\":1,\"engine\":42}",
        "",
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(STATE_FILE), text).unwrap();
        let s = open(dir.path(), &AnomaliesConfig::default());
        assert_eq!(
            (s.list().devices, s.list().findings.len()),
            (0, 0),
            "{text}"
        );
        feed(&s, T0, "192.0.2.1", "a.example", false);
        s.flush();
        assert_eq!(s.list().devices, 1);
        s.shutdown();
        assert!(load(&dir.path().join(STATE_FILE)).is_some(), "saved again");
    }
}

#[test]
fn repeats_aggregate_until_acknowledged() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AnomaliesConfig::default();
    let s = open(dir.path(), &cfg);
    let sent = notes(&s);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    storm(&s, T0 + 4 * HOUR_MS, "192.0.2.9");
    let list = s.list();
    assert_eq!(list.findings.len(), 1);
    let f = &list.findings[0];
    assert_eq!((f.count, f.kind), (2, AnomalyKind::NxdomainStorm));
    assert_eq!(f.first_ms, T0 + 3 * HOUR_MS);
    assert_eq!(f.last_ms, T0 + 4 * HOUR_MS);
    assert_eq!(
        sent.lock().unwrap().len(),
        1,
        "only the first occurrence notifies"
    );
    let first_id = f.id.clone();

    let ack = Ack {
        by: "admin".into(),
        at_ms: T0,
    };
    let ids = [first_id.clone(), "nothing".into()];
    assert_eq!(s.acknowledge(&ids, Some(&ack)), 1);
    assert_eq!(s.acknowledge(&ids, Some(&ack)), 0, "already");
    storm(&s, T0 + 5 * HOUR_MS, "192.0.2.9");
    let list = s.list();
    assert_eq!(list.findings.len(), 2, "after an acknowledgement a new one");
    assert_ne!(list.findings[1].id, first_id);
    assert!(list.findings[1].is_open());
    assert_eq!(sent.lock().unwrap().len(), 2);

    // Acknowledgements survive a restart, and can be taken back.
    s.shutdown();
    let s = open(dir.path(), &cfg);
    assert_eq!(s.list().findings[0].acknowledged, Some(ack));
    assert_eq!(s.acknowledge(std::slice::from_ref(&first_id), None), 1);
    // An open finding of the same kind and device started meanwhile: they merge into one.
    let list = s.list();
    assert_eq!(list.findings.len(), 1, "{:?}", list.findings);
    let f = &list.findings[0];
    assert!(f.is_open());
    assert_eq!((f.id.as_str(), f.count), (first_id.as_str(), 3));
    assert_eq!(
        (f.first_ms, f.last_ms),
        (T0 + 3 * HOUR_MS, T0 + 5 * HOUR_MS)
    );
    s.shutdown();
}

fn muted(body: &str) -> AnomaliesConfig {
    toml::from_str(&format!("[[mute]]\nname = \"m\"\n{body}")).unwrap()
}

#[test]
fn mutes_keep_findings_but_do_not_notify() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = muted("networks = [\"192.0.2.0/24\"]\nkinds = [\"nxdomain_storm\"]");
    let s = open(dir.path(), &cfg);
    let sent = notes(&s);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    storm(&s, T0 + 3 * HOUR_MS + 600_000, "198.51.100.9");
    let findings = s.list().findings;
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].muted_by.as_deref(), Some("m"));
    assert!(!findings[0].is_open());
    assert_eq!(findings[1].muted_by, None, "another network");
    assert_eq!(sent.lock().unwrap().len(), 1, "the muted one is not sent");
    s.shutdown();

    // Another kind is not covered.
    let dir = tempfile::tempdir().unwrap();
    let s = open(
        dir.path(),
        &muted("networks = [\"192.0.2.0/24\"]\nkinds = [\"dga\"]"),
    );
    let sent = notes(&s);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    assert_eq!(s.list().findings[0].muted_by, None);
    assert_eq!(sent.lock().unwrap().len(), 1);
    s.shutdown();

    // An expired mute no longer matches; one that has not expired does, for every kind.
    for (until, want) in [
        ("2000-01-01T00:00:00Z", None),
        ("2100-01-01T00:00:00Z", Some("m")),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let s = open(
            dir.path(),
            &muted(&format!("networks = [\"192.0.2.9\"]\nuntil = \"{until}\"")),
        );
        storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
        assert_eq!(s.list().findings[0].muted_by.as_deref(), want, "{until}");
        s.shutdown();
    }
}

#[test]
fn a_mute_covers_a_client_or_a_group_by_name() {
    let m: MuteConfig = serde_json::from_str(
        "{\"name\":\"m\",\"clients\":[\"Living Room TV\"],\"groups\":[\"iot\"]}",
    )
    .unwrap();
    let who = |client: Option<&str>, group: Option<&str>| DeviceInfo {
        client: client.map(str::to_owned),
        group: group.map(str::to_owned),
        ..DeviceInfo::default()
    };
    let dev: IpAddr = "192.0.2.1".parse().unwrap();
    let kind = AnomalyKind::Drift;
    assert!(m.covers(kind, dev, &who(Some("living room tv"), None), 0));
    assert!(m.covers(kind, dev, &who(None, Some("IoT")), 0));
    assert!(!m.covers(kind, dev, &who(Some("phone"), Some("kids")), 0));
    assert!(!m.covers(kind, dev, &DeviceInfo::default(), 0));
}

#[test]
fn notifications_are_capped_per_hour() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &AnomaliesConfig::default());
    let sent = notes(&s);
    let at_ms = T0 + 3 * HOUR_MS;
    s.set_clock(at_ms + 30_000);
    for d in 1..=12 {
        for i in 0..30 {
            let name = format!("nx{i}.example");
            feed(&s, at_ms + i * 100, &format!("192.0.2.{d}"), &name, true);
        }
    }
    s.flush();
    let list = s.list();
    assert_eq!(list.findings.len(), 12);
    assert_eq!((sent.lock().unwrap().len(), list.suppressed), (10, 2));
    // The next hour counts again.
    storm(&s, T0 + 4 * HOUR_MS, "192.0.2.50");
    assert_eq!(sent.lock().unwrap().len(), 11);
    s.shutdown();
}

#[test]
fn only_a_notification_that_would_be_sent_counts_against_the_cap() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &AnomaliesConfig::default());
    let sent = notes(&s);
    let ready = Arc::new(AtomicBool::new(false));
    let flag = ready.clone();
    s.set_notify_ready(Box::new(move || flag.load(Ordering::Relaxed)));
    let at_ms = T0 + 3 * HOUR_MS;
    s.set_clock(at_ms + 30_000);
    for d in 1..=12 {
        for i in 0..30 {
            let name = format!("nx{i}.example");
            feed(&s, at_ms + i * 100, &format!("192.0.2.{d}"), &name, true);
        }
    }
    s.flush();
    let list = s.list();
    assert_eq!(list.findings.len(), 12);
    assert_eq!((sent.lock().unwrap().len(), list.suppressed), (0, 0));
    // Once an event and a channel are set up, the hour's budget is whole.
    ready.store(true, Ordering::Relaxed);
    for d in 21..=32 {
        for i in 0..30 {
            let name = format!("nx{i}.example");
            feed(
                &s,
                at_ms + 1000 + i * 100,
                &format!("192.0.2.{d}"),
                &name,
                true,
            );
        }
    }
    s.flush();
    assert_eq!((sent.lock().unwrap().len(), s.list().suppressed), (10, 2));
    s.shutdown();
}

#[test]
fn turning_anonymizing_on_replaces_addresses_with_networks() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AnomaliesConfig::default();
    let s = open(dir.path(), &cfg);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    storm(&s, T0 + 3 * HOUR_MS + 600_000, "192.0.2.77");
    storm(&s, T0 + 3 * HOUR_MS + 1_200_000, "198.51.100.5");
    assert_eq!((s.list().devices, s.list().findings.len()), (3, 3));
    let qlog = QueryLogConfig {
        anonymize_client_ip: true,
        ..QueryLogConfig::default()
    };
    assert!(!s.reconfigure(&cfg, &qlog));
    let list = s.list();
    assert_eq!(list.devices, 0, "addresses are dropped, networks relearn");
    let devices: Vec<String> = list.findings.iter().map(|f| f.device.to_string()).collect();
    assert_eq!(devices, ["192.0.2.0", "198.51.100.0"], "{devices:?}");
    assert_eq!(list.findings[0].count, 2, "the two of one network merge");
    assert_eq!(list.findings[0].first_ms, T0 + 3 * HOUR_MS);
    assert!(s.describe("192.0.2.0".parse().unwrap()).network == Some(24));
    assert!(s.describe("192.0.2.9".parse().unwrap()).network.is_none());
    // Saved at once, with no address in it.
    let saved = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
    assert!(
        !saved.contains("192.0.2.9") && !saved.contains("192.0.2.77"),
        "{saved}"
    );
    assert!(!saved.contains("198.51.100.5"));
    s.shutdown();

    // The same when the state was saved with addresses and the server starts anonymizing.
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &cfg);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    s.shutdown();
    let s = AnomalyService::open(dir.path(), &cfg, &qlog);
    let list = s.list();
    assert_eq!(list.devices, 0);
    assert_eq!(list.findings[0].device.to_string(), "192.0.2.0");
    s.shutdown();
    let saved = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
    assert!(!saved.contains("192.0.2.9"));
}

#[test]
fn a_reconfigure_between_reading_the_settings_and_applying_a_batch_is_not_missed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AnomaliesConfig::default();
    let s = open(dir.path(), &cfg);
    let qlog = QueryLogConfig {
        anonymize_client_ip: true,
        ..QueryLogConfig::default()
    };
    let (svc, once) = (s.clone(), AtomicBool::new(false));
    s.shared
        .after_settings
        .set(Box::new(move || {
            if !once.swap(true, Ordering::SeqCst) {
                svc.reconfigure(&AnomaliesConfig::default(), &qlog);
            }
        }))
        .ok()
        .unwrap();
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    let list = s.list();
    let saved = serde_json::to_string(&s.shared.lock().engine).unwrap();
    assert!(!saved.contains("192.0.2.9"), "{saved}");
    let devices: Vec<String> = list.findings.iter().map(|f| f.device.to_string()).collect();
    assert!(devices.iter().all(|d| d == "192.0.2.0"), "{devices:?}");
    s.shutdown();
}

#[test]
fn a_notification_names_the_device_and_the_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &AnomaliesConfig::default());
    let sent = notes(&s);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    let n = sent.lock().unwrap()[0].clone();
    let text = note_text(&n);
    assert!(
        text.starts_with("192.0.2.9: Many failed lookups (NXDOMAIN storm). 30 NXDOMAIN answers"),
        "{text}"
    );
    let fields = note_fields(&n);
    let get = |k: &str| fields.iter().find(|f| f.0 == k).map(|f| f.1.as_str());
    assert_eq!(get("Address"), Some("192.0.2.9"));
    assert_eq!(get("Device"), Some("192.0.2.9"));
    assert_eq!(get("Kind"), Some("Many failed lookups (NXDOMAIN storm)"));
    assert_eq!(get("Domain"), None);
    assert_eq!(get("Finding"), Some(n.finding.id.as_str()));
    let mut named = n.clone();
    named.device = DeviceInfo {
        name: Some("Living room TV".into()),
        ..DeviceInfo::default()
    };
    assert!(note_text(&named).starts_with("Living room TV (192.0.2.9): "));
    named.device = DeviceInfo {
        class: Some(DeviceClass::Tv),
        ..DeviceInfo::default()
    };
    assert!(note_text(&named).starts_with("tv 192.0.2.9: "));
    named.device = DeviceInfo {
        network: Some(24),
        ..DeviceInfo::default()
    };
    assert!(
        note_text(&named).starts_with("192.0.2.9: "),
        "no prefix on an address that is not a network"
    );
    named.finding.device = "192.0.2.0".parse().unwrap();
    assert!(note_text(&named).starts_with("network 192.0.2.0/24: "));
    s.shutdown();
}

#[test]
fn anonymized_devices_are_networks_and_ignored_names_are_skipped() {
    let dir = tempfile::tempdir().unwrap();
    let qlog = QueryLogConfig {
        anonymize_client_ip: true,
        ignored: vec!["ignored.example".into()],
        ..QueryLogConfig::default()
    };
    let s = AnomalyService::open(dir.path(), &AnomaliesConfig::default(), &qlog);
    s.set_clock(T0);
    for i in 0..40 {
        let name = format!("n{i}.ignored.example");
        feed(&s, T0 + 3 * HOUR_MS + i, "192.0.2.77", &name, true);
    }
    s.set_clock(T0 + 3 * HOUR_MS + 60_000);
    s.flush();
    assert_eq!((s.list().devices, s.list().findings.len()), (0, 0));
    storm(&s, T0 + 4 * HOUR_MS, "192.0.2.77");
    let list = s.list();
    assert_eq!(list.devices, 1);
    let network: IpAddr = "192.0.2.0".parse().unwrap();
    assert_eq!(list.findings[0].device, network);
    assert_eq!(s.describe(network).network, Some(24));
    s.shutdown();
    let saved = std::fs::read_to_string(dir.path().join(STATE_FILE)).unwrap();
    assert!(!saved.contains("192.0.2.77"), "no device address is stored");
    assert!(saved.contains("192.0.2.0"));
}

#[test]
fn a_disabled_service_observes_nothing_and_settings_apply_live() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AnomaliesConfig {
        enabled: false,
        ..AnomaliesConfig::default()
    };
    let s = open(dir.path(), &cfg);
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    assert_eq!(s.list().devices, 0);
    assert!(!s.enabled());
    let on = AnomaliesConfig::default();
    assert!(s.reconfigure(&on, &QueryLogConfig::default()));
    assert!(!s.reconfigure(&on, &QueryLogConfig::default()), "unchanged");
    storm(&s, T0 + 4 * HOUR_MS, "192.0.2.9");
    assert_eq!(s.list().findings.len(), 1);
    s.shutdown();
}

#[test]
fn old_findings_age_out() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &AnomaliesConfig::default());
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    assert_eq!(s.list().findings.len(), 1);
    // 31 days later the hour rolls over in the thread's clock: the finding is dropped.
    s.set_clock(T0 + 31 * 86_400_000);
    s.flush();
    assert!(s.list().findings.is_empty());
    s.shutdown();
}

#[test]
fn findings_are_kept_to_a_thousand() {
    let dir = tempfile::tempdir().unwrap();
    let s = open(dir.path(), &AnomaliesConfig::default());
    {
        let mut st = s.shared.lock();
        for i in 0..1000u32 {
            st.findings.push_back(Finding {
                id: format!("{i:016x}"),
                kind: AnomalyKind::Drift,
                device: ip(1),
                domain: None,
                first_ms: T0,
                last_ms: T0 + 3 * HOUR_MS,
                window_s: 60,
                count: 1,
                observed: 0.0,
                baseline: 0.0,
                spread: 0.0,
                threshold: 0.0,
                detail: String::new(),
                samples: Vec::new(),
                acknowledged: None,
                muted_by: None,
            });
        }
    }
    storm(&s, T0 + 3 * HOUR_MS, "192.0.2.9");
    let list = s.list().findings;
    assert_eq!(list.len(), 1000);
    assert_eq!(list[0].id, format!("{:016x}", 1), "the oldest went");
    assert_eq!(list[999].kind, AnomalyKind::NxdomainStorm);
    s.shutdown();
}
