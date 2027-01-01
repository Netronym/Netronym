use super::*;
use crate::report::Level;
use netronym_server::config::StrategyChoice;

fn fixture() -> Source {
    let p =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/technitium/backup.zip");
    Source::open(&p).unwrap()
}

#[test]
fn reads_the_binary_files_technitium_wrote() {
    let src = fixture();
    let c = dns_config::parse(&src.read("dns.config").unwrap()).unwrap();
    assert_eq!(c.version, 7);
    assert_eq!(c.server_domain, "fixture.lab");
    assert_eq!(c.default_record_ttl, 1800);
    assert_eq!(c.default_ns_record_ttl, 7200);
    assert_eq!(c.default_soa_record_ttl, 600);
    assert!(c.soa_serial_date_scheme);
    assert_eq!((c.min_soa_refresh, c.min_soa_retry), (120, 60));
    assert_eq!(
        c.zone_transfer_allowed_networks[0].to_string(),
        "10.0.0.0/8"
    );
    assert_eq!(c.udp_payload_size, 1400);
    assert!(!c.dnssec_validation);
    assert!(c.ecs);
    assert_eq!(c.qpm_sample_minutes, 3);
    assert_eq!(c.qpm_udp_truncation_percent, 25);
    assert_eq!(c.client_timeout_ms, 3000);
    assert_eq!(c.listen_backlog, 200);
    assert_eq!(c.max_concurrent_resolutions_per_core, 50);
    assert_eq!(c.tsig_keys.len(), 1);
    assert_eq!(c.tsig_keys[0].name, "xfr.fixture.lab");
    assert_eq!(c.tsig_keys[0].algorithm, 5);
    assert_eq!(c.recursion, 3);
    assert_eq!(
        c.recursion_acl
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["192.168.0.0/16", "!192.168.1.1"]
    );
    assert!(!c.qname_minimization && !c.randomize_name && !c.locally_served_zones);
    assert_eq!((c.resolver_retries, c.resolver_timeout_ms), (3, 1500));
    assert_eq!(c.cache_maximum_entries, 5000);
    assert_eq!(c.cache_minimum_ttl, 30);
    assert!(!c.cache_prefetch && !c.serve_stale && !c.save_cache);
    assert!(c.blocking && !c.blocking_report);
    assert_eq!(c.blocking_type, 2);
    assert_eq!(c.custom_blocking_addresses.len(), 2);
    assert_eq!(c.blocking_answer_ttl, 60);
    assert_eq!(c.blocking_bypass[0].to_string(), "10.3.3.3");
    assert_eq!(c.forwarders.len(), 2);
    assert!(
        c.forwarders.iter().all(|f| f.protocol == Some(2)),
        "{:?}",
        c.forwarders
    );
    assert!(!c.concurrent_forwarding);
    assert_eq!(c.forwarder_timeout_ms, 2500);
    assert!(c.log_queries);
    assert_eq!(c.max_stat_file_days, 30);

    let w = webservice::parse(&src.read("webservice.config").unwrap()).unwrap();
    assert_eq!(w.http_port, 5380);

    let allowed = lists::parse_zones("a", "AZ", &src.read("allowed.config").unwrap()).unwrap();
    assert_eq!(allowed, ["allowed.fixture.test"]);
    let mut blocked = lists::parse_zones("b", "BZ", &src.read("blocked.config").unwrap()).unwrap();
    blocked.sort();
    assert_eq!(blocked, ["ads.fixture.test", "blocked.fixture.test"]);
    let bl = lists::parse_block_lists(&src.read("blocklist.config").unwrap()).unwrap();
    assert_eq!(bl.urls.len(), 2);
    assert_eq!(bl.update_interval_hours, 12);
}

#[test]
fn imports_a_backup_into_a_loading_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let out = import(&fixture(), &path, Some(&dir.path().join("data"))).unwrap();
    let cfg = netronym_server::Config::from_toml(&out.config, &path).unwrap();
    assert_eq!(cfg.server_domain.as_deref(), Some("fixture.lab"));
    assert_eq!(cfg.udp_payload_size, 1400);
    assert!(!cfg.dnssec_validation);
    assert_eq!(cfg.authoritative.default_record_ttl, 1800);
    assert_eq!(cfg.recursion.acl, ["192.168.0.0/16", "!192.168.1.1"]);
    assert!(!cfg.recursion.qname_minimization);
    assert_eq!(cfg.cache.maximum_entries, 5000);
    assert!(!cfg.cache.prefetch);
    assert_eq!(
        cfg.forwarding.forwarders,
        [
            "tls://cloudflare-dns.com:853 (1.1.1.1)",
            "tls://dns.quad9.net:853 (9.9.9.9)"
        ]
    );
    assert_eq!(cfg.forwarding.strategy, StrategyChoice::Sequential);
    assert_eq!(cfg.rate_limit.sample_minutes, 3);
    assert_eq!(cfg.tsig_keys.len(), 1);
    assert!(cfg.ecs.enabled);
    let f = &cfg.filtering;
    assert_eq!(f.update_interval_hours, 12);
    assert_eq!(f.lists.len(), 2);
    assert_eq!(f.hosts_files, Some(Vec::new()));
    assert!(
        f.config
            .global
            .rules
            .contains(&"@@||allowed.fixture.test^".to_string())
    );
    assert!(
        f.config
            .global
            .rules
            .contains(&"||blocked.fixture.test^".to_string())
    );
    assert_eq!(f.config.global.blocked_response_ttl, Some(60));
    assert_eq!(f.config.clients.len(), 1);
    assert_eq!(f.config.clients[0].ids, ["10.3.3.3"]);
    assert_eq!(f.config.clients[0].policy.filtering, Some(false));
    assert!(out.report.has(Level::Approximated, "blocking bypass"));
    // Listeners without an interface name are plain listeners.
    assert!(
        !out.report.has(Level::Approximated, "on interface"),
        "{}",
        out.report
    );
    // Technitium's [::] web listener also served IPv4.
    assert!(
        cfg.http
            .listen
            .iter()
            .any(|a| a.to_string() == "0.0.0.0:5380"),
        "{:?}",
        cfg.http.listen
    );
    assert!(out.report.has(Level::Approximated, "query logging"));
    let text = out.report.to_string();
    assert!(
        text.starts_with(&format!("{} mapped", out.report.count(Level::Mapped))),
        "{text}"
    );
}

#[test]
fn the_command_writes_the_config_and_report() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("etc/netronym.toml");
    let zip =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/technitium/backup.zip");
    let mut out = Vec::new();
    let args = |extra: &[&str]| {
        let mut v = vec![
            zip.to_string_lossy().into_owned(),
            "--data-dir".into(),
            dir.path().join("data").to_string_lossy().into_owned(),
        ];
        v.extend(extra.iter().map(|s| s.to_string()));
        v
    };
    run(&args(&[]), &path, &mut out).unwrap();
    assert!(path.exists());
    assert!(dir.path().join("etc/import-report.txt").exists());
    // Not over an existing file without --force.
    let e = run(&args(&[]), &path, &mut out).unwrap_err();
    assert!(e.contains("--force"), "{e}");
    std::fs::remove_file(&path).unwrap();
    // Nor over users and zones already there.
    let e = run(&args(&[]), &path, &mut out).unwrap_err();
    assert!(e.contains("already holds"), "{e}");
    run(&args(&["--force"]), &path, &mut out).unwrap();
    assert!(dir.path().join("data/auth.json").exists());
    assert!(dir.path().join("data/zones").read_dir().unwrap().count() >= 6);
    // A folder works too.
    let folder = dir.path().join("dns");
    std::fs::create_dir_all(&folder).unwrap();
    let Source::Zip(files) = fixture() else {
        unreachable!()
    };
    for (name, data) in files {
        let p = folder.join(&name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    let from_dir = import(&Source::open(&folder).unwrap(), &path, None).unwrap();
    let from_zip = import(&fixture(), &path, None).unwrap();
    assert_eq!(from_dir.config, from_zip.config);
    // Not Technitium.
    let empty = dir.path().join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    assert!(import(&Source::open(&empty).unwrap(), &path, None).is_err());
}

/// A version 1 dns.config: no NS/SOA TTLs, IPv6 as a bool, no later protocol fields. The
/// outgoing IPv4 source networks are `v4_sources`.
fn v1_dns_config(v4_sources: &[(&str, u8)]) -> Vec<u8> {
    use binary::Writer;
    let mut w = Writer::default();
    w.raw(b"DC").u8(1).short_string("old.lab").u8(0);
    w.u8(u8::try_from(v4_sources.len()).unwrap());
    for (a, p) in v4_sources {
        w.network(a, *p);
    }
    w.u8(0).u32(3600);
    w.short_string("").bool(false).u32(300).u32(300).u8(0).u8(0);
    w.bool(true); // automatic app update
    w.bool(true); // prefer IPv6
    w.bool(false).u16(0).u16(1232).bool(true);
    w.bool(false).u8(24).u8(56).bool(false).bool(false);
    w.u8(0).u8(0).i32(5).i32(50).u8(0);
    w.i32(2000)
        .i32(10000)
        .i32(10000)
        .i32(60000)
        .i32(100)
        .i32(100);
    w.u16(100);
    w.bool(false).bool(false).bool(false); // udp proxy, tcp proxy, http
    w.bool(false).bool(false).bool(false).bool(false); // tls, https, h3, quic
    w.i32(538).i32(538).i32(80).i32(853).i32(443).i32(853);
    w.u8(0)
        .short_string("")
        .short_string("")
        .short_string("X-Real-IP");
    w.u8(0); // tsig
    w.u8(2)
        .u8(0)
        .bool(true)
        .bool(true)
        .i32(2)
        .i32(2000)
        .i32(2)
        .i32(16);
    w.bool(true)
        .bool(true)
        .u32(259200)
        .u32(30)
        .u32(10)
        .i32(1800);
    w.i64(10000).u32(10).u32(604800).u32(300).u32(10);
    w.i32(2).i32(9).i32(5).i32(20); // prefetch, then the two pre-v6 fields
    w.bool(true).bool(true).u8(0).u8(0).u8(0).u32(30);
    w.u8(0).u8(0).bool(true).i32(2).i32(2000).i32(2);
    w.bool(false).bool(false).bool(true).i32(365);
    w.0
}

#[test]
fn older_formats_and_bad_files() {
    let data = v1_dns_config(&[]);
    let c = dns_config::parse(&data).unwrap();
    assert_eq!(c.server_domain, "old.lab");
    assert_eq!(
        (c.default_ns_record_ttl, c.default_soa_record_ttl),
        (14_400, 900)
    );
    assert_eq!(c.ipv6_mode, 2);
    assert!(c.locally_served_zones && c.cache_prefetch);
    assert_eq!(c.max_stat_file_days, 365);

    assert!(dns_config::parse(b"DC\x08").is_err());
    assert!(dns_config::parse(b"XX\x07").is_err());
    let truncated = &data[..data.len() - 3];
    assert!(dns_config::parse(truncated).is_err());
}

/// A real install's backup, when one is provided (never committed): set
/// `NETRONYM_TECHNITIUM_BACKUP` to its path. Prints the report.
#[test]
fn imports_a_real_backup_when_given() {
    let Ok(p) = std::env::var("NETRONYM_TECHNITIUM_BACKUP") else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(
        &Source::open(Path::new(&p)).unwrap(),
        &path,
        Some(&dir.path().join("data")),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    write(&mut out, &path).unwrap();
    // Everything written loads as netronymd would load it.
    let cfg = netronym_server::Config::from_file(&path).unwrap();
    let store = netronym_zone::store::ZoneStore::open(cfg.zones_dir()).unwrap();
    let mut zones = netronym_zone::auth::AuthZones::new();
    let outcomes = store.load_all(&mut zones).unwrap();
    println!("zones loaded: {}", outcomes.len());
    netronym_api::auth::store::AuthStore::open(&cfg.data_dir.join("auth.json")).unwrap();
    println!("{}", out.report);
}

#[test]
fn imports_zones_users_and_tokens() {
    use netronym_proto::{Name, Rtype};
    use netronym_zone::options::ZoneKind;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&fixture(), &path, Some(&dir.path().join("data"))).unwrap();
    assert!(
        out.report
            .has(Level::Mapped, "signed zones with their DNSSEC private keys"),
        "{}",
        out.report
    );
    assert!(
        !out.report.has(Level::Skipped, "not imported yet: zones"),
        "{}",
        out.report
    );
    assert!(
        !out.report.has(Level::Skipped, "users, roles"),
        "{}",
        out.report
    );
    write(&mut out, &path).unwrap();

    let cfg = netronym_server::Config::from_file(&path).unwrap();
    let store = netronym_zone::store::ZoneStore::open(cfg.zones_dir()).unwrap();
    let mut z = netronym_zone::auth::AuthZones::new();
    store.load_all(&mut z).unwrap();
    let n = |s: &str| Name::parse(s).unwrap();
    let records = |zone: &str| z.zone_records(&n(zone));

    let lab = z.apex(&n("fixture.lab.")).unwrap();
    assert_eq!(lab.kind, ZoneKind::Primary);
    assert_eq!(
        lab.options.notify_name_servers,
        ["192.0.2.2".parse::<std::net::IpAddr>().unwrap()]
    );
    let all = records("fixture.lab.");
    let www = all
        .iter()
        .find(|(r, _)| r.name == n("www.fixture.lab.") && r.rtype == Rtype::A)
        .unwrap();
    assert_eq!(www.0.ttl, 300);
    assert_eq!(www.1.comments, "web server");
    let off = all
        .iter()
        .find(|(r, _)| r.name == n("off.fixture.lab."))
        .unwrap();
    assert!(off.1.disabled);
    for t in [Rtype::MX, Rtype::TXT, Rtype::SRV, Rtype::CNAME, Rtype::AAAA] {
        assert!(all.iter().any(|(r, _)| r.rtype == t), "{t}");
    }
    assert_eq!(z.apex(&n("corp.lab.")).unwrap().kind, ZoneKind::Forwarder);
    assert_eq!(z.apex(&n("catalog.lab.")).unwrap().kind, ZoneKind::Catalog);
    let member = z.apex(&n("member.lab.")).unwrap();
    assert_eq!(member.options.catalog, Some(n("catalog.lab.")));
    assert!(member.data.disabled());

    // The signed zone keeps its keys, and they match the published DNSKEYs.
    let signed = z.apex(&n("signed.lab.")).unwrap();
    assert_eq!(signed.dnssec_keys.len(), 2);
    let published: Vec<_> = signed
        .data
        .get_records(Rtype::DNSKEY)
        .iter()
        .map(|r| r.rdata.clone())
        .collect();
    for k in &signed.dnssec_keys {
        assert!(
            published.contains(&netronym_proto::Rdata::Dnskey(k.dnskey())),
            "key {:?} is not published",
            k.key_type
        );
    }
    assert!(
        records("signed.lab.")
            .iter()
            .any(|(r, _)| r.rtype == Rtype::NSEC3PARAM)
    );

    // Users, roles, tokens and zone access.
    let auth = netronym_api::auth::store::AuthStore::open(&cfg.data_dir.join("auth.json")).unwrap();
    let bob = auth.check_password("bob", "bob password").unwrap();
    assert_eq!(bob.display_name, "Bob");
    assert!(
        bob.groups.iter().any(|g| g == "Zone Editors"),
        "{:?}",
        bob.groups
    );
    let admin = auth.check_password("admin", "fixture").unwrap();
    assert!(admin.groups.iter().any(|g| g == "Administrators"));
    assert!(auth.groups().iter().any(|g| g.name == "Zone Editors"));
    let access = auth.zone_access("fixture.lab").unwrap();
    assert_eq!(
        access.users.get("bob").unwrap(),
        &vec![
            netronym_api::auth::Access::View,
            netronym_api::auth::Access::Modify
        ]
    );
    let tokens: Vec<_> = auth
        .all_sessions()
        .into_iter()
        .filter(|s| s.name.as_deref() == Some("ci"))
        .collect();
    assert_eq!(tokens.len(), 1);
    assert!(
        out.report
            .has(Level::Mapped, "API tokens (they keep working)")
    );
    // Technitium's token authenticates as its owner.
    let parsed = super::auth::parse(&fixture().read("auth.config").unwrap()).unwrap();
    let raw = parsed
        .sessions
        .iter()
        .find(|s| s.name.as_deref() == Some("ci"))
        .unwrap()
        .token
        .clone();
    let who = auth
        .authenticate(&raw, "127.0.0.1".parse().unwrap(), None)
        .unwrap();
    assert_eq!(who.username, "admin");
    assert!(
        auth.authenticate("not-a-token", "127.0.0.1".parse().unwrap(), None)
            .is_none()
    );
}

/// The fixture backup plus Technitium's sample app configurations (and Blocked Services and
/// Safe Search configurations shaped like a real install's).
fn with_apps() -> Source {
    let Source::Zip(mut files) = fixture() else {
        unreachable!()
    };
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/technitium/apps");
    for (file, app) in [
        ("AdvancedBlockingApp.config", "Advanced Blocking"),
        ("DropRequestsApp.config", "Drop Requests"),
        ("QueryLogsSqliteApp.config", "Query Logs (Sqlite)"),
        ("SplitHorizonApp.config", "Split Horizon"),
    ] {
        files.insert(
            format!("apps/{app}/dnsApp.config"),
            std::fs::read(dir.join(file)).unwrap(),
        );
    }
    files.insert(
        "apps/Split Horizon/SplitHorizonApp.dll".into(),
        b"binary".to_vec(),
    );
    files.insert(
        "apps/Blocked Services/dnsApp.config".into(),
        br#"{"enableBlocking": true, "blockingAnswerTtl": 30,
            "localEndPointGroupMap": {},
            "networkGroupMap": {"192.168.10.20": "no social", "10.9.0.0/16": "office"},
            "groups": [
              {"name": "no social", "enableBlocking": true, "enabledServices": ["facebook", "tiktok", "nosuchservice"]},
              {"name": "office", "enableBlocking": true, "enabledServices": ["youtube"]}
            ]}"#
        .to_vec(),
    );
    files.insert(
        "apps/Safe Search/dnsApp.config".into(),
        br#"{"enableSafeSearch": true, "safeSearchAnswerTtl": 30,
            "networkGroupMap": {"0.0.0.0/0": "everyone", "[::]/0": "everyone"},
            "groups": [{"name": "everyone", "enableSafeSearch": true, "google": true, "bing": true,
              "youtube": false, "yandex": false, "duckduckgo": true, "ecosia": false, "pixabay": false}]}"#
        .to_vec(),
    );
    files.insert(
        "apps/DHCP Lease Notification/dnsApp.config".into(),
        br#"{"enabled": true, "pollIntervalSeconds": 60, "apiUrl": "http://localhost:5380/",
            "apiToken": "tok", "scopeConfigs": {
              "lan": {"enabled": true, "disabledProviders": []},
              "gone": {"enabled": true, "disabledProviders": []},
              "office": {"enabled": false}},
            "smtp": {"enabled": true, "smtpServer": "mail.example.com", "smtpPort": 465,
              "startTls": false, "smtpOverTls": true, "username": "u", "password": "p",
              "mailFrom": "dns@example.com", "mailFromName": "DNS", "alertTo": ["admin@example.com"],
              "subjectTemplate": "Lease in {SCOPE_NAME}",
              "bodyTemplate": "{HOST_NAME} {IP_ADDRESS} {HARDWARE_ADDRESS} {LEASE_OBTAINED} {LEASE_EXPIRES} {COMMENTS}"}}"#
            .to_vec(),
    );
    Source::Zip(files)
}

/// A URL in both the global block lists and an Advanced Blocking group is one filter list.
#[test]
fn a_list_used_globally_and_by_an_app_is_imported_once() {
    let Source::Zip(mut files) = with_apps() else {
        unreachable!()
    };
    files.insert(
        "apps/Advanced Blocking/dnsApp.config".into(),
        br#"{"enableBlocking": true, "blockListUrlUpdateIntervalHours": 24,
            "networkGroupMap": {"0.0.0.0/0": "everyone"},
            "groups": [{"name": "everyone", "enableBlocking": true, "allowed": [], "blocked": [],
              "allowListUrls": [],
              "blockListUrls": ["https://example.com/list1.txt", "https://example.com/list3.txt"],
              "adblockListUrls": ["https://example.com/list2.txt"]}]}"#
            .to_vec(),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&Source::Zip(files), &path, Some(&dir.path().join("data"))).unwrap();
    let report = out.report.to_string();
    write(&mut out, &path).unwrap();
    let cfg = netronym_server::Config::from_file(&path).unwrap();
    let urls: Vec<(u32, &str)> = cfg
        .filtering
        .lists
        .iter()
        .map(|l| (l.id, l.url.as_str()))
        .collect();
    assert_eq!(
        urls,
        [
            (1, "https://example.com/list1.txt"),
            (2, "https://example.com/list2.txt"),
            (3, "https://example.com/list3.txt"),
        ],
        "{report}"
    );
    let everyone = cfg
        .filtering
        .config
        .groups
        .iter()
        .find(|g| g.name == "everyone")
        .unwrap();
    let mut lists = everyone.policy.lists.clone().unwrap();
    lists.sort_unstable();
    assert_eq!(lists, [1, 2, 3]);
}

#[test]
fn imports_apps_dhcp_and_logging() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&with_apps(), &path, Some(&dir.path().join("data"))).unwrap();
    let report = out.report.to_string();
    write(&mut out, &path).unwrap();
    let cfg = netronym_server::Config::from_file(&path).unwrap();
    let f = &cfg.filtering;

    // The two global block lists stay global; the app's lists belong to its groups.
    assert_eq!(f.config.global.lists, Some(vec![1, 2]), "{report}");
    let group = |name: &str| {
        f.config
            .groups
            .iter()
            .find(|g| g.name == name)
            .unwrap_or_else(|| panic!("no group {name}: {report}"))
    };
    let everyone = group("everyone else");
    assert_eq!(everyone.networks, ["0.0.0.0/0", "::/0"]);
    let lists = everyone.policy.lists.clone().unwrap();
    assert_eq!(&lists[..2], &[1, 2]);
    assert_eq!(lists.len(), 3);
    assert_eq!(everyone.policy.rules, ["||example.com^", "/^ads\\./"]);
    assert_eq!(
        everyone.policy.blocking_mode,
        Some(netronym_filter::policy::BlockingMode::Nxdomain)
    );
    assert_eq!(everyone.policy.blocked_response_ttl, Some(30));
    // Safe search follows the networks into Advanced Blocking's group.
    assert!(everyone.policy.safe_search.as_ref().unwrap().google);
    let kids = group("kids");
    assert_eq!(kids.networks, ["192.168.10.20/32"]);
    assert_eq!(kids.policy.lists.clone().unwrap().len(), 3);
    // Blocked Services' group for the same network lands on kids.
    let services = &kids.policy.blocked_services.as_ref().unwrap().ids;
    assert_eq!(services, &["facebook", "tiktok"]);
    // A network only Blocked Services knows gets its own group.
    assert_eq!(group("office").networks, ["10.9.0.0/16"]);
    assert_eq!(group("bypass").policy.lists, Some(vec![1, 2]));
    // DoH/DoT host names become ClientIDs.
    let client = f
        .config
        .clients
        .iter()
        .find(|c| c.ids == ["user1"])
        .unwrap();
    assert_eq!(client.group.as_deref(), Some("kids"));
    assert!(
        out.report.has(Level::Skipped, "127.0.0.1 → bypass"),
        "{report}"
    );
    assert!(
        out.report
            .has(Level::Approximated, "its own blocking answer"),
        "{report}"
    );
    assert!(out.report.has(Level::Skipped, "nosuchservice"), "{report}");
    // DHCP Lease Notification → an e-mail channel, the templates and the scope's notify.
    let n = &cfg.notifications;
    let ch = n.channel("Email (imported)").expect(&report);
    assert!(ch.enabled);
    assert_eq!(ch.server.as_deref(), Some("mail.example.com"));
    assert_eq!(ch.port, None, "465 is the default with tls");
    assert_eq!(
        ch.security,
        Some(netronym_server::notifications::SmtpSecurity::Tls)
    );
    assert_eq!(
        (ch.username.as_deref(), ch.password.as_deref()),
        (Some("u"), Some("p"))
    );
    assert_eq!(ch.from_name.as_deref(), Some("DNS"));
    assert_eq!(ch.to, ["admin@example.com"]);
    assert_eq!(
        n.templates.dhcp_title.as_deref(),
        Some("Lease in {SCOPE_NAME}")
    );
    assert!(
        n.templates
            .dhcp_body
            .as_deref()
            .unwrap()
            .contains("{COMMENTS}")
    );
    let lan_scope = cfg.dhcp.scopes.iter().find(|s| s.name == "lan").unwrap();
    assert_eq!(format!("{:?}", lan_scope.notify), "NewLease");
    assert_eq!(lan_scope.notify_channels, ["Email (imported)"]);
    assert!(
        out.report.has(Level::Mapped, "notification channel"),
        "{report}"
    );
    assert!(
        out.report.has(Level::Approximated, "pollIntervalSeconds"),
        "{report}"
    );
    assert!(out.report.has(Level::Skipped, "scope gone"), "{report}");

    // Drop Requests → [access].
    assert_eq!(cfg.access.exempt_clients.len(), 5);
    assert_eq!(cfg.access.blocked_questions.len(), 5);
    assert!(cfg.access.blocked_questions[0].subdomains);
    assert_eq!(
        cfg.access.blocked_questions[1].qtype.as_deref(),
        Some("ANY")
    );
    // Query Logs → the built-in query log.
    assert_eq!(cfg.query_log.retention_days, 7);
    assert_eq!(cfg.query_log.max_entries, Some(10000));
    // Split Horizon is no longer supported: reported, nothing written for it.
    assert!(
        out.report.has(Level::Skipped, "no longer supported"),
        "{report}"
    );
    assert!(!cfg.data_dir.join("apps").exists());
    assert!(
        !std::fs::read_to_string(&path)
            .unwrap()
            .contains("split_horizon")
    );

    // DHCP scopes.
    let lan = cfg.dhcp.scopes.iter().find(|s| s.name == "lan").unwrap();
    assert_eq!(lan.range[0].to_string(), "192.168.77.100");
    assert_eq!(lan.lease_hours, 12);
    assert_eq!(lan.domain_name.as_deref(), Some("home.lab"));
    assert_eq!(lan.router.unwrap().to_string(), "192.168.77.1");
    assert_eq!(lan.exclusions.len(), 1);
    assert_eq!(lan.reservations.len(), 1);
    assert_eq!(lan.reservations[0].mac, "aa:bb:cc:dd:ee:ff");
    assert_eq!(lan.reservations[0].host_name.as_deref(), Some("nas"));
    assert!(cfg.dhcp.enabled);
    assert!(
        cfg.dhcp
            .scopes
            .iter()
            .any(|s| s.name == "Default" && !s.enabled)
    );
}

#[test]
fn single_sign_on_and_ldap_users_and_settings() {
    use super::binary::Writer;
    let any: std::net::IpAddr = "0.0.0.0".parse().unwrap();
    let mut w = Writer(Vec::new());
    w.raw(b"AS").u8(4);
    w.u8(1)
        .u8(1)
        .short_string("Administrators")
        .short_string("admins");
    w.u8(2);
    // An SSO user, then an LDAP user (with an empty TOTP key URI).
    w.u8(4)
        .short_string("Carol")
        .short_string("Carol")
        .u8(1)
        .short_string("sub-123");
    w.bool(false)
        .i32(1800)
        .i64(0)
        .ip(any)
        .i64(0)
        .ip(any)
        .u8(1)
        .short_string("Administrators");
    w.u8(4)
        .short_string("Dave")
        .short_string("dave")
        .u8(2)
        .u8(0)
        .bool(false);
    w.bool(true).i32(0).i64(0).ip(any).i64(0).ip(any).u8(0);
    w.i32(0).i32(0);
    w.bool(true)
        .short_string("https://id.example/realms/lab/")
        .short_string("netronym")
        .short_string("s3cret")
        .short_string("");
    w.u8(2).short_string("openid").short_string("groups");
    w.bool(true)
        .bool(true)
        .u8(1)
        .short_string("dns-admins")
        .short_string("Administrators");
    w.bool(true)
        .short_string("dc1.corp.example")
        .i32(636)
        .u8(2)
        .bool(false)
        .short_string("CN=svc,DC=corp,DC=example")
        .short_string("pw")
        .short_string("DC=corp,DC=example")
        .short_string("(sAMAccountName={0})")
        .short_string("memberOf")
        .bool(true)
        .bool(false)
        .u8(1)
        .short_string("DNS Admins")
        .short_string("Administrators");
    let c = super::auth::parse(&w.0).unwrap();
    let mut t = toml::Table::new();
    let mut r = Report::default();
    let out = super::auth::convert(&c, &mut t, &mut r);
    let carol = out.users.iter().find(|u| u.username == "carol").unwrap();
    assert_eq!(carol.source, netronym_api::auth::store::UserSource::Oidc);
    assert_eq!(carol.groups, ["Administrators"]);
    let dave = out.users.iter().find(|u| u.username == "dave").unwrap();
    assert_eq!(
        (dave.source, dave.disabled),
        (netronym_api::auth::store::UserSource::Ldap, true)
    );
    let oidc = t["http"]["oidc"].as_table().unwrap();
    assert_eq!(
        oidc["issuer"].as_str(),
        Some("https://id.example/realms/lab")
    );
    assert_eq!(oidc["scopes"].as_array().unwrap().len(), 2);
    assert_eq!(
        oidc["group_map"]["dns-admins"].as_str(),
        Some("Administrators")
    );
    let ldap = t["http"]["ldap"].as_table().unwrap();
    assert_eq!(ldap["tls"].as_str(), Some("ldaps"));
    assert_eq!(
        ldap["user_filter"].as_str(),
        Some("(sAMAccountName={username})")
    );
    assert_eq!(ldap["signup_only_mapped"].as_bool(), Some(false));
    // The settings load as netronymd reads them.
    let mut text = toml::to_string(&t).unwrap();
    text.push_str("\n[filtering]\nhosts_files = []\n");
    netronym_server::Config::from_toml(&text, std::path::Path::new("/etc/netronym/netronym.toml"))
        .unwrap();
    assert!(r.has(Level::Mapped, "single sign-on settings"));
    assert!(r.has(Level::Mapped, "LDAP settings"));
    assert!(r.has(Level::Mapped, "2 single sign-on and LDAP users"));
}

#[test]
fn geoip_databases_are_copied_and_other_files_are_not() {
    let folder = |files: Vec<(String, Vec<u8>)>| apps::AppFolder {
        name: "Geo Country".into(),
        config: Some(r#"{"groups": {"b": ["PL"], "a": ["CZ"]}}"#.into()),
        files,
    };
    let db = || {
        vec![
            ("GeoLite2-Country.mmdb".to_string(), b"x".to_vec()),
            ("notes.bin".to_string(), b"y".to_vec()),
        ]
    };
    let mut r = Report::default();
    let mut t = toml::Table::new();
    let files = apps::map(&[folder(db())], &mut t, &mut r);
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, Path::new("geoip/GeoLite2-Country.mmdb"));
    let groups = t["geoip"]["country_group"].as_array().unwrap();
    assert_eq!(groups[0]["name"].as_str(), Some("b"), "order kept");
    assert!(r.has(Level::Skipped, "notes.bin"), "{r}");

    let mut r = Report::default();
    let files = apps::map(&[folder(vec![])], &mut toml::Table::new(), &mut r);
    assert!(files.is_empty());
}

#[test]
fn record_type_apps_become_sections_channels_and_files() {
    let Source::Zip(mut files) = with_apps() else {
        unreachable!()
    };
    // Failover alerting by the same SMTP server as DHCP Lease Notification; a DNSBL folder.
    files.insert(
        "apps/Failover/dnsApp.config".into(),
        br#"{"healthChecks": [{"name": "ping", "type": "ping", "emailAlert": "a"}],
            "emailAlerts": [{"name": "a", "enabled": true, "alertTo": ["admin@example.com"],
              "smtpServer": "mail.example.com", "smtpPort": 465, "smtpOverTls": true,
              "username": "u", "password": "p", "mailFrom": "alerts@example.com"}],
            "webHooks": [], "underMaintenance": []}"#
            .to_vec(),
    );
    files.insert(
        "apps/DNS Block List (DNSBL)/dnsApp.config".into(),
        br#"{"dnsBlockLists": [{"name": "ips", "type": "ip", "blockListFile": "ips.txt"}]}"#
            .to_vec(),
    );
    files.insert(
        "apps/DNS Block List (DNSBL)/ips.txt".into(),
        b"192.0.2.1\n".to_vec(),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&Source::Zip(files), &path, Some(&dir.path().join("data"))).unwrap();
    let report = out.report.to_string();
    write(&mut out, &path).unwrap();
    let cfg = netronym_server::Config::from_file(&path).unwrap();
    // The DHCP notification's channel is reused (same server, port, security and user: the
    // recipients differ here only by being the same address).
    assert_eq!(cfg.notifications.channels.len(), 1, "{report}");
    for code in ["health_check_down", "health_check_up"] {
        assert_eq!(
            cfg.notifications.events[code].channels,
            ["Email (imported)"],
            "{report}"
        );
    }
    assert_eq!(cfg.health_checks.effective_checks().len(), 1);
    assert_eq!(cfg.dnsbl.list[0].file, "ips.txt");
    assert_eq!(
        std::fs::read(cfg.data_dir.join("dnsbl/ips.txt")).unwrap(),
        b"192.0.2.1\n"
    );
    assert!(!cfg.data_dir.join("apps").exists());
}

#[test]
fn the_apps_permission_has_no_equivalent() {
    let Source::Zip(files) = fixture() else {
        unreachable!()
    };
    let src = Source::Zip(files);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&src, &path, Some(&dir.path().join("data"))).unwrap();
    write(&mut out, &path).unwrap();
    let auth = std::fs::read_to_string(dir.path().join("data/auth.json")).unwrap();
    assert!(!auth.contains("\"apps\""), "{auth}");
}

#[test]
fn outgoing_source_addresses_map_to_the_recursion_source() {
    let net = |address: &str, prefix| binary::Network {
        address: address.parse().unwrap(),
        prefix,
    };
    let c = dns_config::DnsConfig {
        ipv4_source_addresses: vec![net("127.0.0.1", 32), net("127.0.0.2", 32)],
        ipv6_source_addresses: vec![net("2001:db8::", 64)],
        ..Default::default()
    };
    let (mut t, mut r) = (Table::new(), Report::default());
    settings::map_dns(&c, &mut t, &mut r);
    let rec = t["recursion"].as_table().unwrap();
    assert_eq!(rec["source_ipv4"].as_str(), Some("127.0.0.1"));
    assert!(!rec.contains_key("source_ipv6"));
    assert!(r.has(Level::Skipped, "after the first (1 more)"));
    assert!(r.has(Level::Skipped, "2001:db8::/64"));
}

#[test]
fn an_outgoing_source_that_is_not_on_this_host_is_skipped_and_the_import_succeeds() {
    let mut files = std::collections::BTreeMap::new();
    files.insert(
        "dns.config".to_string(),
        v1_dns_config(&[("192.0.2.7", 32)]),
    );
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("netronym.toml");
    let mut out = import(&Source::Zip(files), &path, Some(&dir.path().join("data"))).unwrap();
    assert!(
        out.report
            .has(Level::Skipped, "192.0.2.7: not an address of this host"),
        "{}",
        out.report
    );
    assert!(!out.config.contains("source_ipv4"), "{}", out.config);
    write(&mut out, &path).unwrap();
    netronym_server::Config::from_file(&path).unwrap();
}
