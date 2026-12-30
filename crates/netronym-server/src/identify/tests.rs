//! Tests of device type recognition.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/identify/tests.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the test cases.
use std::collections::HashMap;
use std::net::IpAddr;

use netronym_filter::clients::{ClientConfig, DeviceClass, GroupConfig};

use super::catalog::{self, Catalog};
use super::score::{Inputs, Level, glob, score, vendor_matches};
use super::*;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

const ROKU: (&str, &str) = ("Roku, Inc.", "D0:4D:2C");
const APPLE: (&str, &str) = ("Apple, Inc.", "F0:EE:7A");

fn device(vendor: Option<(&str, &str)>, names: &[&str], domains: &[&str]) -> Inputs {
    Inputs {
        vendor: vendor.map(|v| v.0.to_owned()),
        mac_prefix: vendor.map(|v| v.1.to_owned()),
        names: names.iter().map(|s| (*s).to_owned()).collect(),
        domains: domains.iter().map(|d| ((*d).to_owned(), 5)).collect(),
    }
    .normalized()
}

fn guess(inp: &Inputs) -> Option<score::Guess> {
    score(Catalog::shipped().signatures(), inp)
}

// --- The catalog.

#[test]
fn the_shipped_catalog_is_valid() {
    let n = Catalog::check_shipped().unwrap();
    let cat = Catalog::load(None).unwrap();
    let sigs = cat.signatures();
    assert_eq!(sigs.len(), n);
    assert!(n >= 40, "{n} signatures");
    let ids: Vec<&str> = sigs.iter().map(|s| s.id.as_str()).collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    for s in sigs {
        assert_ne!(s.class, DeviceClass::Unknown, "{}", s.id);
        assert!(!s.domains.is_empty() && s.total_weight > 0.0, "{}", s.id);
        assert!(s.domains.len() <= 16, "{}", s.id);
        for (d, w) in &s.domains {
            assert!(d.contains('.') && !d.ends_with('.') && *d == d.to_lowercase());
            assert!(w.is_finite() && *w > 0.0);
        }
    }
}

fn parse_err(text: &str) -> String {
    catalog::parse(text, "t.toml").unwrap_err()
}

#[test]
fn the_catalog_rejects_bad_signatures() {
    let one = |body: &str| format!("[[device]]\nid = \"x\"\nname = \"X\"\n{body}\n");
    let dom = "domains = [{ name = \"a.example\", weight = 1.0 }]";
    assert!(catalog::parse(&one(dom), "t").is_ok());
    let dup = format!("{}{}", one(dom), one(dom));
    assert!(parse_err(&dup).contains("appears twice"));
    assert!(
        parse_err(&one("domains = [{ name = \"example\", weight = 1.0 }]")).contains("two labels")
    );
    assert!(
        parse_err(&one("domains = [{ name = \"a.example\", weight = 0 }]"))
            .contains("positive weight")
    );
    assert!(parse_err(&one("domains = [{ name = \"a.example\", weight = 1.0 }, { name = \"A.example.\", weight = 1.0 }]")).contains("repeated"));
    let many: Vec<String> = (0..17)
        .map(|i| format!("{{ name = \"d{i}.example\", weight = 1.0 }}"))
        .collect();
    assert!(parse_err(&one(&format!("domains = [{}]", many.join(",")))).contains("more than 16"));
    assert!(parse_err(&one(&format!("class = \"unknown\"\n{dom}"))).contains("unknown"));
    assert!(parse_err(&one("")).contains("no vendors, hostname patterns or domains"));
    assert!(parse_err(&one("vendors = [\" \"]")).contains("empty vendor"));
    assert!(parse_err(&one("hostname_patterns = [\"\"]")).contains("empty hostname pattern"));
    assert!(parse_err(&one(&format!("surprise = 1\n{dom}"))).contains("surprise"));
    assert!(parse_err("[[device]]\nid = \"Bad Id\"\nname = \"X\"\n").contains("must match"));
    assert!(parse_err("[[device]]\nid = \"x\"\n").contains("no `name`"));
}

#[test]
fn local_signatures_replace_remove_and_add() {
    let extra = r#"
[[device]]
id = "roku-player"
name = "Our Roku"
class = "tv"
domains = [{ name = "roku.com", weight = 1.0 }]
[[device]]
id = "sonos-speaker"
enabled = false
[[device]]
id = "our-thing"
name = "Our thing"
class = "appliance"
domains = [{ name = "thing.example", weight = 1.0 }]
"#;
    let shipped = Catalog::shipped().signatures().len();
    let cat = Catalog::with_local_text(extra, "local.toml").unwrap();
    let sigs = cat.signatures();
    let roku = sigs.iter().find(|s| s.id == "roku-player").unwrap();
    assert_eq!(
        (roku.name.as_str(), roku.class),
        ("Our Roku", DeviceClass::Tv)
    );
    assert!(sigs.iter().all(|s| s.id != "sonos-speaker"));
    assert!(sigs.iter().any(|s| s.id == "our-thing"));
    assert_eq!(sigs.len(), shipped);
    assert_eq!(cat.domains_of("www.thing.example."), ["thing.example"]);
    assert!(cat.signatures().windows(2).all(|w| w[0].id < w[1].id));
    assert!(
        Catalog::with_local_text(
            "[[device]]\nid = \"x\"\nname = \"x\"\ndomains = [{ name = \"a.b\", weight = 0 }]\n",
            "bad"
        )
        .is_err()
    );
}

#[test]
fn the_signatures_file_is_read_and_a_bad_one_is_only_logged() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sigs.toml");
    let good = "[[device]]\nid = \"our-thing\"\nname = \"Our thing\"\ndomains = [{ name = \"thing.example\", weight = 1.0 }]\n";
    std::fs::write(&file, good).unwrap();
    let mut cfg = RuntimeClientsConfig {
        identify_signatures: Some("sigs.toml".into()),
        ..RuntimeClientsConfig::default()
    };
    cfg.resolve(dir.path()).unwrap();
    assert_eq!(cfg.identify_signatures.as_deref(), Some(file.as_path()));
    let id = Identifier::new(&cfg);
    assert!(!id.catalog().domains_of("thing.example").is_empty());
    assert_eq!(id.load_error(), None);
    assert!(!id.reconfigure(&cfg));

    // A reload with a bad file keeps what was loaded and says why.
    std::fs::write(&file, "[[device]]\nid = \"x\"\n").unwrap();
    assert!(!id.reconfigure(&cfg));
    assert!(!id.catalog().domains_of("thing.example").is_empty());
    assert!(id.load_error().is_some_and(|e| e.contains("sigs.toml")));
    // Neither a bad nor a missing file stops the configuration from loading.
    cfg.clone().resolve(dir.path()).unwrap();
    let mut missing = RuntimeClientsConfig {
        identify_signatures: Some("nope.toml".into()),
        ..RuntimeClientsConfig::default()
    };
    missing.resolve(dir.path()).unwrap();

    // Startup with a bad or missing file: the shipped signatures, and the reason.
    for cfg in [&cfg, &missing] {
        let fresh = Identifier::new(cfg);
        assert_eq!(
            fresh.catalog().signatures(),
            Catalog::shipped().signatures()
        );
        assert!(fresh.load_error().is_some());
    }

    // Fixing the file clears the error; an empty path means none, and the domains read with the
    // old catalog are forgotten.
    std::fs::write(&file, good).unwrap();
    assert!(!id.reconfigure(&cfg));
    assert_eq!(id.load_error(), None);
    id.cache()
        .insert(ip("192.0.2.1"), (vec![("a.test".into(), 1)], 0));
    let mut none = RuntimeClientsConfig {
        identify_signatures: Some("".into()),
        ..RuntimeClientsConfig::default()
    };
    none.resolve(dir.path()).unwrap();
    assert_eq!(none.identify_signatures, None);
    assert!(id.reconfigure(&none));
    assert!(id.catalog().domains_of("thing.example").is_empty());
    assert!(id.cache().is_empty());
}

/// `store_reads` (the cache, as a pass uses it) and `reconfigure` (the catalog, then the cache)
/// run against each other: with the locks nested in opposite orders this hangs for good.
#[test]
fn passes_and_reconfigures_do_not_deadlock() {
    use std::sync::atomic::AtomicBool;
    const ROUNDS: usize = 20_000;
    let dir = tempfile::tempdir().unwrap();
    let mut cfgs = Vec::new();
    for (i, domain) in ["one.example", "two.example"].into_iter().enumerate() {
        let file = dir.path().join(format!("sigs{i}.toml"));
        std::fs::write(
            &file,
            format!("[[device]]\nid = \"d{i}\"\nname = \"D{i}\"\ndomains = [{{ name = \"{domain}\", weight = 1.0 }}]\n"),
        )
        .unwrap();
        let mut cfg = RuntimeClientsConfig {
            identify_signatures: Some(file.clone()),
            ..RuntimeClientsConfig::default()
        };
        cfg.resolve(dir.path()).unwrap();
        cfgs.push(cfg);
    }
    let id = Arc::new(Identifier::new(&cfgs[0]));
    let device = ip("192.0.2.1");
    let stop = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = std::sync::mpsc::channel();

    let reader = {
        let (id, stop, done) = (id.clone(), stop.clone(), done_tx.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let epoch = id.catalog_epoch.load(Ordering::Acquire);
                let catalog = id.catalog();
                let by_client =
                    HashMap::from([(device.to_string(), vec![("one.example".to_string(), 1_u64)])]);
                id.store_reads(&catalog, epoch, vec![device], by_client, &[device], 1);
            }
            let _ = done.send("reads");
        })
    };
    let writer = {
        let (id, stop) = (id.clone(), stop.clone());
        std::thread::spawn(move || {
            for i in 0..ROUNDS {
                assert!(id.reconfigure(&cfgs[(i + 1) % 2]));
            }
            stop.store(true, Ordering::Relaxed);
            let _ = done_tx.send("reconfigures");
        })
    };
    // Both finish, in any order, well within this: a deadlock never does.
    for _ in 0..2 {
        done_rx
            .recv_timeout(Duration::from_secs(60))
            .expect("passes and reconfigures deadlocked");
    }
    reader.join().unwrap();
    writer.join().unwrap();
}

#[tokio::test]
async fn passes_on_demand_are_shared() {
    use crate::{Config, PipelineSettings};
    let config = Config::from_toml(
        "listen = [\"127.0.0.1:5300\"]\ndata_dir = \"data\"\n",
        std::path::Path::new("/nonexistent/netronym.toml"),
    )
    .unwrap();
    let pipeline = Arc::new(Pipeline::new(
        netronym_zone::auth::AuthZones::new(),
        PipelineSettings::from_config(&config).unwrap(),
    ));
    let id = pipeline.identifier().clone();
    // Requests that come together share one pass.
    let (a, b, c) = tokio::join!(
        id.pass_now(&pipeline),
        id.pass_now(&pipeline),
        id.pass_now(&pipeline)
    );
    assert_eq!(a.as_ref().unwrap(), b.as_ref().unwrap());
    assert_eq!(a.unwrap(), c.unwrap());
    assert_eq!(id.passes(), 1);
    // A retry right after is answered from it.
    id.pass_now(&pipeline).await.unwrap();
    assert_eq!(id.passes(), 1);
}

#[test]
fn domains_match_by_suffix() {
    let c = Catalog::shipped();
    assert_eq!(c.domains_of("a.b.roku.com"), ["roku.com"]);
    assert_eq!(c.domains_of("roku.com."), ["roku.com"]);
    assert_eq!(c.domains_of("API.Roku.COM"), ["roku.com"]);
    assert!(c.domains_of("notroku.com").is_empty());
    assert!(c.domains_of("com").is_empty());
    assert!(c.domains_of("").is_empty());
}

#[test]
fn a_name_counts_for_every_nested_catalog_domain() {
    let nested = r#"
[[device]]
id = "outer"
name = "Outer"
domains = [{ name = "example.com", weight = 1.0 }]
[[device]]
id = "inner"
name = "Inner"
domains = [{ name = "push.example.com", weight = 1.0 }]
"#;
    let cat = Catalog::with_local_text(nested, "nested.toml").unwrap();
    assert_eq!(
        cat.domains_of("x.push.example.com"),
        ["push.example.com", "example.com"]
    );
    assert_eq!(cat.domains_of("www.example.com"), ["example.com"]);
    let names = vec![
        ("x.push.example.com".to_owned(), 3),
        ("www.example.com".to_owned(), 2),
    ];
    assert_eq!(
        reduce(&cat, names),
        [
            ("example.com".to_owned(), 5),
            ("push.example.com".to_owned(), 3)
        ]
    );
}

// --- Scoring.

#[test]
fn a_roku_is_likely_with_its_reasons() {
    let inp = device(Some(ROKU), &["Roku-Ultra"], &["roku.com", "rokutime.com"]);
    let g = guess(&inp).unwrap();
    assert_eq!(
        (g.product_id.as_str(), g.level),
        ("roku-player", Level::Likely)
    );
    assert_eq!(g.class, DeviceClass::Streaming);
    // 0.60 x (1.0 + 0.6) / 1.9 + 0.25 + 0.15
    assert!((g.score - 0.9053).abs() < 0.001, "{}", g.score);
    assert_eq!(g.matched_name.as_deref(), Some("Roku-Ultra"));
    assert!(g.vendor_matched && !g.vendor_mismatch);
    let r = reasons(&g);
    let kinds: Vec<_> = r.iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            ReasonKind::Domain,
            ReasonKind::Vendor,
            ReasonKind::Domain,
            ReasonKind::Name
        ]
    );
    assert_eq!(r[0].value, "roku.com");
    assert_eq!((r[0].points, r[0].queries), (0.32, Some(5)));
    assert_eq!(r[1].value, "Roku, Inc. (D0:4D:2C)");
    assert_eq!(r[1].points, 0.25);
    assert_eq!(r[3].points, 0.15);
    assert!(r.windows(2).all(|w| w[0].points >= w[1].points));
}

#[test]
fn vendor_and_name_alone_are_possibly() {
    let g = guess(&device(Some(ROKU), &["Roku-Ultra"], &[])).unwrap();
    assert_eq!(
        (g.product_id.as_str(), g.level),
        ("roku-player", Level::Possibly)
    );
    assert!((g.score - 0.40).abs() < 1e-6, "{}", g.score);
    // The vendor alone is not enough; neither are the domains of one with no vendor.
    assert!(guess(&device(Some(ROKU), &[], &[])).is_none());
    let g = guess(&device(None, &[], &["roku.com", "rokutime.com"])).unwrap();
    assert_eq!(g.product_id, "roku-player");
    assert!(g.score < 0.60 && g.level == Level::Possibly);
}

#[test]
fn a_name_is_matched_as_itself_and_as_its_first_label() {
    let sig = |names: &[&str]| {
        let g = guess(&device(Some(APPLE), names, &[])).unwrap();
        (g.product_id, g.matched_name)
    };
    // `*Watch` is end-anchored: mDNS and reverse-DNS names carry a domain after the label.
    for name in [
        "Pauls-Watch",
        "Pauls-Watch.local",
        "pauls-watch.lan.example.com.",
    ] {
        assert_eq!(
            sig(&[name]),
            ("apple-watch".to_owned(), Some(name.to_owned())),
            "{name}"
        );
    }
    // The domain alone doesn't match.
    assert!(guess(&device(Some(APPLE), &["laptop.watch.example"], &[])).is_none());
}

#[test]
fn a_known_vendor_that_is_not_the_maker_halves_the_score() {
    let tplink = ("TP-LINK TECHNOLOGIES CO.,LTD.", "34:F7:16");
    let inp = device(Some(tplink), &[], &["roku.com", "rokutime.com"]);
    let g = guess(&inp);
    assert!(g.as_ref().is_none_or(|g| g.level != Level::Likely), "{g:?}");
    // A signature that names a vendor: a different known vendor halves the score and says so.
    let cat = Catalog::with_local_text(
        "[[device]]\nid = \"zz\"\nname = \"Zed\"\nvendors = [\"zed\"]\nhostname_patterns = [\"zed*\"]\ndomains = [{ name = \"zed.example\", weight = 1.0 }]\n",
        "t",
    )
    .unwrap();
    let zed = |vendor: &str| {
        let inp = Inputs {
            vendor: Some(vendor.into()),
            names: vec!["zed-1".into()],
            domains: vec![("zed.example".into(), 7)],
            ..Inputs::default()
        };
        score(cat.signatures(), &inp).unwrap()
    };
    let maker = zed("Zed Industries");
    assert_eq!((maker.level, maker.vendor_mismatch), (Level::Likely, false));
    assert!((maker.score - 1.0).abs() < 1e-6);
    let other = zed("Other Corp");
    assert_eq!(other.product_id, "zz");
    assert!(
        other.vendor_mismatch && other.level == Level::Possibly,
        "{other:?}"
    );
    assert!((other.score - 0.375).abs() < 1e-6, "{}", other.score);
    let r = reasons(&other);
    let kinds: Vec<_> = r.iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            ReasonKind::Domain,
            ReasonKind::Name,
            ReasonKind::VendorMismatch
        ]
    );
    assert_eq!((r[0].points, r[0].queries), (0.30, Some(7)));
    assert!((r[1].points - 0.07).abs() < 0.011);
    assert_eq!((r[2].value.as_str(), r[2].points), ("Other Corp", 0.0));
}

#[test]
fn a_required_vendor_scores_zero_without_it() {
    let cat = Catalog::with_local_text(
        "[[device]]\nid = \"zz\"\nname = \"Zed\"\nvendor_required = true\nvendors = [\"zed\"]\nhostname_patterns = [\"zed*\"]\ndomains = [{ name = \"zed.example\", weight = 1.0 }]\n",
        "t",
    )
    .unwrap();
    let zz = |vendor: Option<&str>| {
        let inp = Inputs {
            vendor: vendor.map(str::to_owned),
            names: vec!["zed-1".into()],
            domains: vec![("zed.example".into(), 3)],
            ..Inputs::default()
        };
        score(cat.signatures(), &inp).filter(|g| g.product_id == "zz")
    };
    assert!(zz(None).is_none());
    assert!(zz(Some("Other Corp")).is_none());
    let g = zz(Some("Zed Industries")).unwrap();
    assert_eq!(g.level, Level::Likely);
}

#[test]
fn apple_devices_share_domains_and_the_name_decides() {
    let apple = ["apple.com", "icloud.com", "mzstatic.com"];
    let tv = guess(&device(Some(APPLE), &["Living-Room-Apple-TV"], &apple)).unwrap();
    assert_eq!(
        (tv.product_id.as_str(), tv.level),
        ("apple-appletv", Level::Likely)
    );
    let pod = guess(&device(Some(APPLE), &["Kitchen-HomePod"], &apple)).unwrap();
    assert_eq!(
        (pod.product_id.as_str(), pod.level),
        ("apple-homepod", Level::Likely)
    );
    // A private address has no vendor: no vendor score and no penalty.
    let phone = guess(&device(
        Some(("private address", "3A:11:22")),
        &["Pauls-iPhone"],
        &apple,
    ))
    .unwrap();
    assert_eq!(
        (phone.product_id.as_str(), phone.level),
        ("apple-iphone", Level::Likely)
    );
    assert_eq!(phone.vendor, None);
    assert!(!phone.vendor_mismatch);
}

#[test]
fn a_tie_with_another_class_is_only_possibly() {
    let apple_only = device(
        Some(APPLE),
        &[],
        &["apple.com", "icloud.com", "mzstatic.com"],
    );
    let g = guess(&apple_only).unwrap();
    assert_eq!(g.level, Level::Possibly, "{g:?}");
    assert!(g.runner_up.is_some());
}

#[test]
fn the_runner_up_is_reported_only_when_close() {
    let cat = Catalog::with_local_text(
        "[[device]]\nid = \"aa\"\nname = \"A\"\ndomains = [{ name = \"a.example\", weight = 1.2 }, { name = \"c.example\", weight = 0.8 }]\n\
         [[device]]\nid = \"bb\"\nname = \"B\"\ndomains = [{ name = \"a.example\", weight = 1.0 }, { name = \"b.example\", weight = 1.0 }, { name = \"d.example\", weight = 1.0 }]\n\
         [[device]]\nid = \"cc\"\nname = \"C\"\ndomains = [{ name = \"c.example\", weight = 1.0 }, { name = \"e.example\", weight = 1.0 }, { name = \"f.example\", weight = 1.0 }, { name = \"g.example\", weight = 1.0 }, { name = \"h.example\", weight = 1.0 }, { name = \"i.example\", weight = 1.0 }]\n",
        "t",
    )
    .unwrap();
    let with = |names: &[&str]| {
        let inp = Inputs {
            domains: names.iter().map(|n| ((*n).to_owned(), 1)).collect(),
            ..Inputs::default()
        }
        .normalized();
        score(cat.signatures(), &inp)
    };
    // Both of aa's domains: 0.60, far ahead of bb's 0.20.
    let g = with(&["a.example", "c.example"]).unwrap();
    assert_eq!(g.product_id, "aa");
    assert!(g.runner_up.is_none(), "{:?}", g.runner_up);
    // a and b: bb 0.40 against aa's 0.36.
    let g = with(&["a.example", "b.example"]).unwrap();
    assert_eq!(g.product_id, "bb");
    let (id, name, s) = g.runner_up.unwrap();
    assert_eq!((id.as_str(), name.as_str()), ("aa", "A"));
    assert!((s - 0.36).abs() < 1e-6);
}

#[test]
fn scoring_does_not_depend_on_the_order_of_the_inputs() {
    let a = Inputs {
        vendor: Some(ROKU.0.into()),
        mac_prefix: Some(ROKU.1.into()),
        names: vec!["b-name".into(), "Roku-Ultra".into(), "a-name".into()],
        domains: vec![
            ("rokutime.com".into(), 2),
            ("roku.com".into(), 3),
            ("roku.com".into(), 4),
            ("ravm.tv".into(), 1),
        ],
    };
    let mut b = a.clone();
    b.names.reverse();
    b.domains.reverse();
    let (a, b) = (a.normalized(), b.normalized());
    assert_eq!(a, b);
    assert_eq!(
        a.domains[1],
        ("roku.com".to_owned(), 7),
        "counts are summed"
    );
    assert_eq!(guess(&a), guess(&b));
}

#[test]
fn globs_and_vendor_words() {
    assert!(glob("roku*", "Roku-Living-Room"));
    assert!(glob("*iphone*", "Pauls-iPhone"));
    assert!(glob("c1??*", "C100-cam"));
    assert!(!glob("roku*", "MyRoku"));
    assert!(vendor_matches("ring", "Ring LLC"));
    assert!(!vendor_matches("ring", "Sage Electronic Engineering"));
    assert!(vendor_matches("tp-link", "TP-LINK"));
    assert!(vendor_matches("sony", "Sony Interactive Entertainment"));
}

// --- The pass.

fn cache_of(entries: &[(&str, i64)]) -> DomainCache {
    entries
        .iter()
        .map(|(a, at)| (ip(a), (vec![("roku.com".to_owned(), 1)], *at)))
        .collect()
}

#[test]
fn reads_are_bounded_oldest_first_and_skip_fresh_entries() {
    let now = 10_000_000_000;
    let mut cache: DomainCache = HashMap::new();
    let mut devices = Vec::new();
    for i in 0..300u32 {
        let a = IpAddr::from([10, 0, (i / 256) as u8, (i % 256) as u8]);
        devices.push(a);
        match i % 3 {
            // Not read yet.
            0 => {}
            // Read long ago: older the lower `i`.
            1 => {
                cache.insert(
                    a,
                    (
                        Vec::new(),
                        now - DOMAINS_FRESH_MS - 1000 - i64::from(300 - i),
                    ),
                );
            }
            // Fresh.
            _ => {
                cache.insert(a, (Vec::new(), now - 1000));
            }
        }
    }
    let plan = plan_reads(&cache, &devices, now);
    assert_eq!(plan.len(), LOG_READS_PER_PASS);
    assert!(
        plan.iter()
            .all(|a| !cache.get(a).is_some_and(|c| c.1 == now - 1000))
    );
    // Devices never read come before any with an old read.
    let unread = plan.iter().take_while(|a| !cache.contains_key(a)).count();
    assert_eq!(unread, 100);
    assert!(plan[unread..].iter().all(|a| cache.contains_key(a)));
    // Then the oldest read first.
    let ats: Vec<i64> = plan[unread..].iter().map(|a| cache[a].1).collect();
    assert!(ats.windows(2).all(|w| w[0] <= w[1]));

    let small = [ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3")];
    let cache = cache_of(&[
        ("192.0.2.1", now - 5),
        ("192.0.2.2", now - DOMAINS_FRESH_MS),
    ]);
    assert_eq!(
        plan_reads(&cache, &small, now),
        [ip("192.0.2.3"), ip("192.0.2.2")]
    );
}

#[test]
fn vanished_devices_are_dropped_from_the_cache() {
    let mut cache = cache_of(&[("192.0.2.1", 1), ("192.0.2.2", 1)]);
    prune_cache(&mut cache, &[ip("192.0.2.2"), ip("192.0.2.9")]);
    assert_eq!(cache.keys().copied().collect::<Vec<_>>(), [ip("192.0.2.2")]);
}

#[test]
fn only_catalog_domains_are_kept_summed_and_capped() {
    let cat = Catalog::shipped();
    let names = vec![
        ("api.roku.com.".to_owned(), 10),
        ("scribe.roku.com".to_owned(), 5),
        ("time.rokutime.com".to_owned(), 2),
        ("example.org".to_owned(), 99),
    ];
    assert_eq!(
        reduce(cat, names),
        [("roku.com".to_owned(), 15), ("rokutime.com".to_owned(), 2)]
    );

    // More catalog domains than are kept: the most asked for stay, sorted by name.
    let mut all: Vec<(String, u64)> = Vec::new();
    for s in cat.signatures() {
        for (i, (d, _)) in s.domains.iter().enumerate() {
            all.push((format!("www.{d}"), 1 + i as u64));
        }
    }
    let reduced = reduce(cat, all);
    assert_eq!(reduced.len(), MAX_DOMAINS_PER_DEVICE);
    assert!(reduced.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(
        reduced
            .iter()
            .all(|d| cat.domains_of(&d.0).contains(&d.0.as_str()))
    );
}

#[test]
fn recent_devices_are_the_latest_and_bounded() {
    let now = 100 * 86_400_000_i64;
    let row = |i: u32, seen: Option<u64>, mac: bool| RuntimeClient {
        ip: IpAddr::from([10, 1, (i / 256) as u8, (i % 256) as u8]),
        mac: mac.then(|| "aa:bb:cc:00:00:01".to_owned()),
        name: None,
        source: None,
        source_name: None,
        source_type: None,
        last_seen_ms: seen,
        first_seen_ms: seen,
        queries: 1,
    };
    let mut rows: Vec<RuntimeClient> = (0..(MAX_DEVICES as u32 + 10))
        .map(|i| row(i, Some(now as u64 - u64::from(i) * 1000), false))
        .collect();
    rows.push(row(5000, Some(1), false)); // too old, no MAC
    rows.push(row(5001, Some(1), true)); // old but has a MAC
    let devices = recent_devices(rows, now);
    assert_eq!(devices.len(), MAX_DEVICES);
    assert_eq!(devices[0].ip, ip("10.1.0.0"));
    assert!(devices.iter().all(|d| d.ip != ip("10.1.19.136")));
}

// --- What the API shows.

fn client(name: &str, kind: Option<DeviceClass>) -> ClientConfig {
    ClientConfig {
        name: name.into(),
        ids: vec!["192.0.2.1".into()],
        kind,
        ..Default::default()
    }
}

fn group(name: &str, classes: &[DeviceClass], enabled: bool) -> GroupConfig {
    GroupConfig {
        name: name.into(),
        device_classes: classes.to_vec(),
        enabled,
        ..Default::default()
    }
}

#[test]
fn suggestions_and_overrides() {
    let g = guess(&device(
        Some(ROKU),
        &["Roku-Ultra"],
        &["roku.com", "rokutime.com"],
    ))
    .unwrap();
    let groups = [
        group("off", &[DeviceClass::Streaming], false),
        group("iot", &[DeviceClass::Streaming, DeviceClass::Camera], true),
    ];
    let show =
        |clients: &[ClientConfig], client: Option<&str>, grp: Option<&str>, name: Option<&str>| {
            device_for(Some((&g, 1234)), clients, &groups, client, grp, name).unwrap()
        };

    let d = show(&[], None, None, Some("living-room.lan"));
    assert_eq!(d.product_id.as_deref(), Some("roku-player"));
    assert_eq!(
        (d.confidence, d.source),
        (Confidence::Likely, GuessSource::Inferred)
    );
    assert_eq!(d.suggested_name.as_deref(), Some("living-room"));
    assert_eq!(d.suggested_group.as_deref(), Some("iot"));
    assert_eq!(d.computed_ms, Some(1234));
    assert!(d.score > 0.9 && d.score <= 1.0);

    // Without a runtime name, the product's; unique among the clients' names.
    let d = show(
        &[client("Roku player", None), client("roku player 2", None)],
        None,
        None,
        None,
    );
    assert_eq!(d.suggested_name.as_deref(), Some("Roku player 3"));
    // Not suggested when the device is in the group already, or for a configured client.
    assert_eq!(show(&[], None, Some("iot"), None).suggested_group, None);
    let d = show(&[client("tv", None)], Some("tv"), None, None);
    assert_eq!(d.suggested_name, None);
    assert_eq!(d.suggested_group.as_deref(), Some("iot"));

    // A client's `kind` wins.
    let kinds = [client("tv", Some(DeviceClass::Camera))];
    let d = show(&kinds, Some("tv"), None, Some("x.lan"));
    assert_eq!(
        (
            d.class,
            d.confidence,
            d.source,
            d.override_client.as_deref()
        ),
        (
            DeviceClass::Camera,
            Confidence::Set,
            GuessSource::Override,
            Some("tv")
        )
    );
    assert!(d.reasons.is_empty() && d.product.is_none() && d.computed_ms.is_none());
    assert_eq!(d.score, 1.0);
    assert_eq!(d.suggested_name, None);
    assert_eq!(d.suggested_group.as_deref(), Some("iot"));
    // Without any guess, an override still shows; `unknown` suggests nothing.
    let d = device_for(None, &kinds, &groups, Some("tv"), None, None).unwrap();
    assert_eq!(d.class, DeviceClass::Camera);
    let unknown = [client("tv", Some(DeviceClass::Unknown))];
    let d = device_for(Some((&g, 1)), &unknown, &groups, Some("tv"), None, None).unwrap();
    assert_eq!((d.class, d.suggested_group), (DeviceClass::Unknown, None));
    assert!(device_for(None, &[], &groups, None, None, None).is_none());
}
