use super::*;
use crate::report::Level;
use netronym_server::config::StrategyChoice;

fn fixture() -> Source {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/adguard");
    Source::open(&dir).unwrap()
}

#[test]
fn durations() {
    assert_eq!(duration_secs("7d"), Some(604_800.0));
    assert_eq!(duration_secs("2160h"), Some(7_776_000.0));
    assert_eq!(duration_secs("23h59m"), Some(86_340.0));
    assert_eq!(duration_secs("1.5h"), Some(5_400.0));
    assert_eq!(duration_secs("30s"), Some(30.0));
    assert_eq!(duration_secs("bad"), None);
}

#[test]
fn imports_a_real_adguard_home_configuration() {
    use netronym_filter::policy::BlockingMode;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&fixture(), &path, Some(&dir.path().join("data"))).unwrap();
    let report = out.report.to_string();
    crate::output::write(&mut out, &path).unwrap();
    let cfg = netronym_server::Config::from_file(&path).unwrap();

    // DNS.
    assert_eq!(cfg.listen, ["0.0.0.0:53".parse().unwrap()]);
    assert_eq!(
        cfg.forwarding.forwarders,
        [
            "https://dns.quad9.net/dns-query",
            "tls://1.1.1.1",
            "8.8.8.8"
        ]
    );
    assert_eq!(cfg.forwarding.strategy, StrategyChoice::Parallel);
    assert_eq!(cfg.forwarding.timeout_ms, 7000);
    assert_eq!(cfg.forwarding.fallback, ["1.0.0.1"]);
    assert_eq!(cfg.forwarding.private_ptr_upstreams, ["192.0.2.1"]);
    assert_eq!(cfg.rate_limit.ipv4[0].prefix, 24);
    assert_eq!(cfg.rate_limit.ipv4[0].udp, 30 * 60);
    assert_eq!(cfg.rate_limit.bypass, ["10.2.0.1"]);
    assert_eq!(cfg.access.disallowed_clients, ["198.51.100.0/24"]);
    let names: Vec<_> = cfg
        .access
        .blocked_questions
        .iter()
        .filter_map(|q| q.name.clone())
        .collect();
    assert!(names.contains(&"bad.fixture.test".to_string()), "{names:?}");
    assert!(
        cfg.access
            .blocked_questions
            .iter()
            .any(|q| q.qtype.as_deref() == Some("ANY"))
    );
    assert_eq!(cfg.cache.minimum_ttl, 30);
    assert_eq!(cfg.cache.maximum_ttl, 86400);
    assert!(cfg.cache.serve_stale);
    assert!(cfg.ecs.enabled);

    // The domain-specific upstream is a forwarder zone.
    let store = netronym_zone::store::ZoneStore::open(cfg.zones_dir()).unwrap();
    let mut z = netronym_zone::auth::AuthZones::new();
    store.load_all(&mut z).unwrap();
    let corp = z
        .apex(&netronym_proto::Name::parse("corp.lan.").unwrap())
        .unwrap();
    assert_eq!(corp.kind, netronym_zone::options::ZoneKind::Forwarder);

    // Filtering.
    let f = &cfg.filtering;
    assert_eq!(f.update_interval_hours, 12);
    assert_eq!(f.lists.len(), 4);
    assert!(f.lists.iter().any(|l| !l.enabled));
    assert_eq!(
        f.lists
            .iter()
            .filter(|l| format!("{:?}", l.kind) == "Allow")
            .count(),
        1
    );
    let g = &f.config.global;
    assert_eq!(
        g.blocking_mode,
        Some(BlockingMode::CustomIp {
            ipv4: Some("192.0.2.250".parse().unwrap()),
            ipv6: Some("2001:db8::250".parse().unwrap()),
        })
    );
    assert_eq!(g.blocked_response_ttl, Some(60));
    assert!(g.rules.contains(&"||ads.fixture.test^".to_string()));
    assert!(
        g.rules
            .contains(&"192.0.2.77 hosts.fixture.test".to_string())
    );
    assert!(!g.rules.iter().any(|r| r.starts_with('!')));
    assert_eq!(g.rewrites.len(), 2);
    assert_eq!(
        g.blocked_services.as_ref().unwrap().ids,
        ["tiktok", "facebook"]
    );
    let ss = g.safe_search.as_ref().unwrap();
    assert!(ss.enabled && ss.google && ss.youtube && !ss.yandex);

    // Clients.
    let kids = f
        .config
        .clients
        .iter()
        .find(|c| c.name == "kids tablet")
        .unwrap();
    assert_eq!(
        kids.ids,
        ["192.168.50.10", "aa:bb:cc:dd:ee:01", "kids-tablet"]
    );
    assert!(kids.tags.contains(&"user_child".to_string()));
    assert_eq!(kids.policy.filtering, Some(true));
    assert_eq!(kids.policy.upstreams, Some(vec!["1.1.1.3".to_string()]));
    assert_eq!(kids.policy.statistics, Some(false));
    let bs = kids.policy.blocked_services.as_ref().unwrap();
    assert_eq!(bs.ids, ["youtube", "roblox"]);
    assert!(bs.pause.is_some(), "the Monday pause schedule");
    assert!(kids.policy.safe_search.as_ref().unwrap().pixabay);
    let office = f
        .config
        .clients
        .iter()
        .find(|c| c.name == "office")
        .unwrap();
    // It used the global settings, so its own (filtering off) do not apply.
    assert_eq!(office.policy.filtering, None);
    assert!(office.policy.blocked_services.is_none());

    // Logs and DHCP.
    assert_eq!(cfg.query_log.retention_days, 7);
    assert_eq!(cfg.query_log.ignored, ["ignored.fixture.test"]);
    let scope = &cfg.dhcp.scopes[0];
    assert_eq!(scope.name, "eth0");
    assert!(!scope.enabled);
    assert_eq!(scope.lease_hours, 12);
    assert_eq!(scope.domain_name.as_deref(), Some("lan"));
    assert_eq!(cfg.http.listen, ["0.0.0.0:3000".parse().unwrap()]);

    // The administrator keeps their AdGuard Home password.
    let auth = netronym_api::auth::store::AuthStore::open(&cfg.data_dir.join("auth.json")).unwrap();
    let admin = auth.check_password("admin", "fixture password").unwrap();
    assert!(admin.groups.iter().any(|g| g == "Administrators"));

    assert!(out.report.has(Level::Skipped, "safe browsing"), "{report}");
    assert!(out.report.has(Level::Approximated, "bootstrap"), "{report}");
}

#[test]
fn static_leases_from_the_data_folder() {
    let dir = tempfile::tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir_all(conf.join("../work/data")).unwrap();
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/adguard/AdGuardHome.yaml"),
        conf.join("AdGuardHome.yaml"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("work/data/leases.json"),
        r#"{"version":1,"leases":[
            {"expires":"","ip":"192.168.77.110","hostname":"nas","mac":"AA-BB-CC-DD-EE-FF","static":true},
            {"expires":"2026-12-26T00:00:00Z","ip":"192.168.77.150","hostname":"phone","mac":"aa:bb:cc:dd:ee:00","static":false}]}"#,
    )
    .unwrap();
    let src = Source::open(&conf).unwrap();
    let path = dir.path().join("netronym.toml");
    let out = import(&src, &path, None).unwrap();
    let cfg = netronym_server::Config::from_toml(&out.config, &path).unwrap();
    let res = &cfg.dhcp.scopes[0].reservations;
    assert_eq!(res.len(), 1);
    assert_eq!(res[0].mac, "aa:bb:cc:dd:ee:ff");
    assert_eq!(res[0].host_name.as_deref(), Some("nas"));
}

#[test]
fn old_and_bad_files() {
    let p = Path::new("/x/netronym.toml");
    let Err(e) = import(
        &Source {
            yaml: "schema_version: 10\n".into(),
            leases: None,
        },
        p,
        None,
    ) else {
        panic!("old schema accepted");
    };
    assert!(e.contains("migrated"), "{e}");
    assert!(
        import(
            &Source {
                yaml: "- a\n".into(),
                leases: None
            },
            p,
            None
        )
        .is_err()
    );
    assert!(
        import(
            &Source {
                yaml: ": :\n  - [".into(),
                leases: None
            },
            p,
            None
        )
        .is_err()
    );
}
