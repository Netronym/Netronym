use super::*;
use crate::PausedBy;

const CONFIG: &str = r#"
rules = ["||global-custom.example^", "@@||allowed-by-custom.example^"]
rewrites = [
  { domain = "nas.lan", answer = "192.168.1.10" },
  { domain = "printer.lan", answer = "192.168.1.20" },
]

[[group]]
name = "kids"
networks = ["192.168.50.0/24"]
tags = ["user_child"]
lists = [1, 2, 3]
rules = ["||games.example^"]
rewrites = [{ domain = "nas.lan", answer = "192.168.1.99" }]
safe_search = { enabled = true }
blocked_services = { ids = ["tiktok"], pause = { time_zone = "UTC", sat = ["10:00-12:00"] } }
blocking_mode = { mode = "nxdomain" }

[[group]]
name = "iot"
networks = ["192.168.60.0/24"]
filtering = false
query_log = false

[[client]]
name = "Kid Tablet"
ids = ["kid-tablet", "192.168.50.7"]
group = "kids"
tags = ["device_tablet"]
rules = ["@@||games.example^"]
blocked_services = { ids = ["youtube"] }

[[client]]
name = "Admin"
ids = ["192.168.1.2", "aa:bb:cc:dd:ee:ff"]
lists = [1]
"#;

fn lists() -> Vec<ListContent<'static>> {
    vec![
        ListContent {
            id: 1,
            kind: ListKind::Block,
            mode: ListMode::Enforce,
            enabled: true,
            text: "||ads.example^\n0.0.0.0 hosts-blocked.example",
        },
        ListContent {
            id: 2,
            kind: ListKind::Block,
            mode: ListMode::Enforce,
            enabled: true,
            text: "||adult.example^\n||only-tagged.example^$ctag=device_tablet",
        },
        ListContent {
            id: 3,
            kind: ListKind::Allow,
            mode: ListMode::Enforce,
            enabled: true,
            text: "||ads.example^",
        },
        ListContent {
            id: 4,
            kind: ListKind::Block,
            mode: ListMode::Enforce,
            enabled: false,
            text: "||disabled.example^",
        },
    ]
}

fn filtering() -> Filtering {
    let config: FilteringConfig = toml::from_str(CONFIG).unwrap();
    let mut hosts = HostsTable::default();
    hosts.add("192.168.1.30 router.lan\n0.0.0.0 ads.example");
    Filtering::new(&config, &lists(), hosts).unwrap()
}

fn at(s: &str) -> Timestamp {
    s.parse().unwrap()
}

/// A weekday, outside the kids' pause.
const WEEKDAY: &str = "2026-12-21T12:00:00Z";

fn decide(f: &Filtering, ip: &str, client_id: Option<&str>, host: &str, qtype: Rtype) -> Verdict {
    let info = ClientInfo {
        ip: Some(ip.parse().unwrap()),
        client_id,
        mac: None,
        name: None,
    };
    let eff = f.identify(&info);
    f.decide(eff, &info, host, qtype, at(WEEKDAY))
}

#[test]
fn identification_reports_the_ids_of_the_client_and_the_group() {
    let config: FilteringConfig = toml::from_str(
        r#"
[[group]]
id = "11111111-2222-4333-8444-000000000001"
name = "kids"
networks = ["192.168.50.0/24"]

[[client]]
id = "11111111-2222-4333-8444-000000000002"
name = "Tab"
ids = ["192.168.50.7"]
group = "kids"

[[client]]
name = "Loose"
ids = ["192.168.1.2"]
"#,
    )
    .unwrap();
    let f = Filtering::new(&config, &[], HostsTable::default()).unwrap();
    let who = |ip: &str| {
        let e = f.identify(&ClientInfo {
            ip: Some(ip.parse().unwrap()),
            ..ClientInfo::default()
        });
        (e.client_id.as_deref(), e.group_id.as_deref())
    };
    assert_eq!(
        who("192.168.50.7"),
        (
            Some("11111111-2222-4333-8444-000000000002"),
            Some("11111111-2222-4333-8444-000000000001")
        )
    );
    assert_eq!(
        who("192.168.50.9"),
        (None, Some("11111111-2222-4333-8444-000000000001"))
    );
    assert_eq!(who("192.168.1.2"), (None, None), "no ids assigned yet");
    assert_eq!(who("10.9.9.9"), (None, None), "the global level has none");
}

#[test]
fn identification_and_inheritance() {
    let f = filtering();
    let who = |ip: &str, id: Option<&str>, mac: Option<&[u8]>| {
        f.identify(&ClientInfo {
            ip: Some(ip.parse().unwrap()),
            client_id: id,
            mac,
            name: None,
        })
    };
    let kid = who("10.9.9.9", Some("KID-TABLET"), None);
    assert_eq!(
        (kid.client.as_deref(), kid.group.as_deref()),
        (Some("Kid Tablet"), Some("kids"))
    );
    assert_eq!(kid.tags, ["device_tablet", "user_child"]);
    assert_eq!(kid.blocking_mode, BlockingMode::Nxdomain);
    assert!(kid.safe_search.enabled);
    assert_eq!(
        kid.services
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>(),
        ["youtube"]
    );
    assert!(kid.services_pause.is_none());
    let member = who("192.168.50.8", None, None);
    assert_eq!(
        (member.client.as_deref(), member.group.as_deref()),
        (None, Some("kids"))
    );
    assert_eq!(member.services[0].id, "tiktok");
    let iot = who("192.168.60.5", None, None);
    assert!(!iot.filtering && !iot.query_log && iot.statistics);
    let admin = who(
        "172.16.0.1",
        None,
        Some(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
    );
    assert_eq!(
        (admin.client.as_deref(), admin.group.as_deref()),
        (Some("Admin"), None)
    );
    // A client without a group of its own takes the group of the network it asks from, with
    // its own settings on top; elsewhere it has its own and the global settings.
    let admin_at_iot = who(
        "192.168.60.9",
        None,
        Some(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
    );
    assert_eq!(
        (
            admin_at_iot.client.as_deref(),
            admin_at_iot.group.as_deref()
        ),
        (Some("Admin"), Some("iot"))
    );
    assert!(!admin_at_iot.filtering && !admin_at_iot.query_log);
    // An explicit group wins over the network.
    let kid_at_iot = who("192.168.60.9", Some("kid-tablet"), None);
    assert_eq!(kid_at_iot.group.as_deref(), Some("kids"));
    assert!(kid_at_iot.filtering);
    let anyone = who("8.8.8.8", None, None);
    assert_eq!(
        (
            anyone.client.as_deref(),
            anyone.group.as_deref(),
            anyone.blocked_response_ttl
        ),
        (None, None, 10)
    );
    assert_eq!(anyone.blocking_mode, BlockingMode::Default);
}

#[test]
fn decision_order() {
    let f = filtering();
    let anyone = "8.8.8.8";
    // Rewrite table, most specific level first.
    let v = decide(&f, anyone, None, "nas.lan", Rtype::A);
    assert_eq!(
        (v.reason, v.addresses[0].to_string()),
        (Reason::Rewritten, "192.168.1.10".to_string())
    );
    let v = decide(&f, "192.168.50.8", None, "nas.lan", Rtype::A);
    assert_eq!(v.addresses[0].to_string(), "192.168.1.99");
    assert_eq!(
        decide(&f, "192.168.50.8", None, "printer.lan", Rtype::A).addresses[0].to_string(),
        "192.168.1.20"
    );
    // Hosts files come before the lists: ads.example is in both.
    let v = decide(&f, anyone, None, "router.lan", Rtype::A);
    assert_eq!(
        (v.reason, v.rules[0].text.as_str()),
        (Reason::RewrittenHosts, "192.168.1.30 router.lan")
    );
    assert_eq!(
        decide(&f, anyone, None, "30.1.168.192.in-addr.arpa", Rtype::PTR).names,
        ["router.lan"]
    );
    assert_eq!(
        decide(&f, anyone, None, "ads.example", Rtype::A).reason,
        Reason::RewrittenHosts
    );
    // Lists.
    let v = decide(&f, anyone, None, "x.adult.example", Rtype::A);
    assert_eq!((v.reason, v.rules[0].list), (Reason::BlockList, 2));
    assert!(decide(&f, anyone, None, "global-custom.example", Rtype::A).is_blocked());
    assert_eq!(
        decide(&f, anyone, None, "disabled.example", Rtype::A).reason,
        Reason::NotFiltered
    );
    assert_eq!(
        decide(&f, anyone, None, "allowed-by-custom.example", Rtype::A).reason,
        Reason::AllowList
    );
    // Admin only uses list 1 (plus the global custom rules).
    assert_eq!(
        decide(&f, "192.168.1.2", None, "adult.example", Rtype::A).reason,
        Reason::NotFiltered
    );
    assert!(decide(&f, "192.168.1.2", None, "global-custom.example", Rtype::A).is_blocked());
    // Kids: group rules, the kid's own exception, $ctag, the allowlist.
    assert!(decide(&f, "192.168.50.8", None, "games.example", Rtype::A).is_blocked());
    assert_eq!(
        decide(&f, "192.168.50.7", None, "games.example", Rtype::A).reason,
        Reason::AllowList
    );
    assert!(decide(&f, "192.168.50.7", None, "only-tagged.example", Rtype::A).is_blocked());
    assert_eq!(
        decide(&f, "192.168.50.8", None, "only-tagged.example", Rtype::A).reason,
        Reason::NotFiltered
    );
    assert_eq!(
        decide(&f, "192.168.50.8", None, "games.example", Rtype::A).rules[0].list,
        GROUP_RULES
    );
    // IoT: filtering off, but nothing else configured.
    assert_eq!(
        decide(&f, "192.168.60.5", None, "global-custom.example", Rtype::A).reason,
        Reason::NotFiltered
    );
}

#[test]
fn services_safe_search_and_protection() {
    let f = filtering();
    let info = ClientInfo {
        ip: Some("192.168.50.8".parse().unwrap()),
        ..Default::default()
    };
    let eff = f.identify(&info);
    let v = f.decide(eff, &info, "www.tiktok.com", Rtype::A, at(WEEKDAY));
    assert_eq!(
        (v.reason, v.service.as_deref()),
        (Reason::BlockedService, Some("tiktok"))
    );
    assert!(v.is_blocked());
    // Saturday 11:00 UTC: paused.
    assert_eq!(
        f.decide(
            eff,
            &info,
            "www.tiktok.com",
            Rtype::A,
            at("2026-12-26T11:00:00Z")
        )
        .reason,
        Reason::NotFiltered
    );
    let kid = ClientInfo {
        client_id: Some("kid-tablet"),
        ..Default::default()
    };
    let v = f.decide(
        f.identify(&kid),
        &kid,
        "www.youtube.com",
        Rtype::A,
        at(WEEKDAY),
    );
    assert_eq!(v.service.as_deref(), Some("youtube"));
    assert_eq!(
        f.decide(
            f.identify(&kid),
            &kid,
            "www.tiktok.com",
            Rtype::A,
            at(WEEKDAY)
        )
        .reason,
        Reason::NotFiltered
    );
    let v = f.decide(eff, &info, "www.google.com", Rtype::A, at(WEEKDAY));
    assert_eq!(
        (v.reason, v.cname.as_deref()),
        (Reason::SafeSearch, Some("forcesafesearch.google.com"))
    );
    let v = f.decide(eff, &info, "www.yandex.ru", Rtype::A, at(WEEKDAY));
    assert_eq!(v.addresses[0].to_string(), "213.180.193.56");
    assert!(
        f.decide(eff, &info, "www.yandex.ru", Rtype::AAAA, at(WEEKDAY))
            .addresses
            .is_empty()
    );

    // Paused protection: the rewrite table and hosts files still answer, blocking doesn't.
    f.pause_protection(Some(at("2026-12-21T13:00:00Z")));
    assert_eq!(
        f.decide(eff, &info, "games.example", Rtype::A, at(WEEKDAY))
            .reason,
        Reason::NotFiltered
    );
    assert_eq!(
        f.decide(eff, &info, "www.tiktok.com", Rtype::A, at(WEEKDAY))
            .reason,
        Reason::NotFiltered
    );
    assert_eq!(
        f.decide(eff, &info, "nas.lan", Rtype::A, at(WEEKDAY))
            .reason,
        Reason::Rewritten
    );
    assert!(
        f.decide(
            eff,
            &info,
            "games.example",
            Rtype::A,
            at("2026-12-21T13:00:00Z")
        )
        .is_blocked()
    );
    f.pause_protection(None);
    assert!(
        f.decide(eff, &info, "games.example", Rtype::A, at(WEEKDAY))
            .is_blocked()
    );
}

#[test]
fn unknown_services_are_reported() {
    let config: FilteringConfig =
        toml::from_str(r#"blocked_services = { ids = ["youtube", "nope"] }"#).unwrap();
    assert_eq!(
        config.referenced_services().into_iter().collect::<Vec<_>>(),
        ["nope", "youtube"]
    );
    let f = Filtering::new(&config, &lists(), HostsTable::default()).unwrap();
    assert_eq!(f.missing_services(), ["nope"]);
    let v = decide(&f, "192.168.1.5", None, "www.youtube.com", Rtype::A);
    assert_eq!(v.service.as_deref(), Some("youtube"));
}

#[test]
fn a_group_blocks_a_service_of_your_own() {
    let config: FilteringConfig = toml::from_str(
        r#"
blocked_services = { ids = ["mine", "youtube"] }

[[service]]
id = "mine"
name = "My things"
rules = ["thing.example", "||other.example^"]

[[service]]
id = "youtube"
rules = ["yt-extra.example"]
"#,
    )
    .unwrap();
    let f = Filtering::new(&config, &lists(), HostsTable::default()).unwrap();
    assert!(f.missing_services().is_empty());
    for (name, service) in [
        ("www.thing.example", "mine"),
        ("other.example", "mine"),
        ("www.youtube.com", "youtube"),
        ("yt-extra.example", "youtube"),
    ] {
        let v = decide(&f, "192.168.1.5", None, name, Rtype::A);
        assert_eq!(v.service.as_deref(), Some(service), "{name}");
    }
    assert!(f.services()["mine"].custom.is_some());
    let bad: FilteringConfig = toml::from_str(
        r#"
[[service]]
id = "mine"
rules = ["@@thing.example"]
"#,
    )
    .unwrap();
    let e = Filtering::new(&bad, &lists(), HostsTable::default()).unwrap_err();
    assert!(e.contains("mine") && e.contains("@@thing.example"), "{e}");
}

#[test]
fn invalid_configurations() {
    let bad = |toml_text: &str| {
        let config: FilteringConfig = toml::from_str(toml_text).unwrap();
        Filtering::new(&config, &lists(), HostsTable::default()).unwrap_err()
    };
    assert!(bad("lists = [9]").contains("no filter list with id 9"));
    assert!(bad(r#"rules = ["||x.example^$bogus"]"#).contains("custom rule"));
    assert!(
        bad("[[client]]\nname = \"a\"\nids = [\"1.2.3.4\"]\ngroup = \"none\"").contains("no group")
    );
    assert!(bad("[[group]]\nname = \"g\"\n[[group]]\nname = \"g\"").contains("two groups"));
    assert!(bad("[[group]]\nname = \"g\"\ntags = [\"Bad\"]").contains("invalid tag"));
    assert!(
        bad(r#"rewrites = [{ domain = "a.example", answer = "no way" }]"#)
            .contains("invalid answer")
    );
    let config = FilteringConfig::default();
    assert!(config.protection && toml::from_str::<FilteringConfig>("").unwrap().protection);
    let dup = [lists()[0].clone(), lists()[0].clone()];
    assert!(
        Filtering::new(&config, &dup, HostsTable::default())
            .unwrap_err()
            .contains("twice")
    );
    let zero = [ListContent {
        id: 0,
        ..lists()[0].clone()
    }];
    assert!(
        Filtering::new(&config, &zero, HostsTable::default())
            .unwrap_err()
            .contains("out of range")
    );
}

#[test]
fn disabled_groups_and_clients_are_ignored() {
    let text = CONFIG
        .replace("name = \"kids\"\n", "name = \"kids\"\nenabled = false\n")
        .replace(
            "name = \"Admin\"\n",
            "name = \"Admin\"\nenabled = false\ncomment = \"old laptop\"\n",
        );
    let config: FilteringConfig = toml::from_str(&text).unwrap();
    let f = Filtering::new(&config, &lists(), HostsTable::default()).unwrap();
    let who = |ip: &str, id: Option<&str>| {
        f.identify(&ClientInfo {
            ip: Some(ip.parse().unwrap()),
            client_id: id,
            mac: None,
            name: None,
        })
    };
    // The tablet is still a client, without its (disabled) group.
    let kid = who("10.9.9.9", Some("kid-tablet"));
    assert_eq!(
        (kid.client.as_deref(), kid.group.as_deref()),
        (Some("Kid Tablet"), None)
    );
    assert_eq!(kid.blocking_mode, BlockingMode::Default);
    assert_eq!(
        who("192.168.50.8", None).group,
        None,
        "the kids' network is nobody's"
    );
    assert_eq!(who("192.168.1.2", None).client, None, "Admin is disabled");
    assert_eq!(who("192.168.60.5", None).group.as_deref(), Some("iot"));
}

const MAC: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];

fn decide_as(
    f: &Filtering,
    ip: &str,
    client_id: Option<&str>,
    mac: Option<&[u8]>,
    host: &str,
    now: &str,
) -> Reason {
    let info = ClientInfo {
        ip: Some(ip.parse().unwrap()),
        client_id,
        mac,
        name: None,
    };
    f.decide(f.identify(&info), &info, host, Rtype::A, at(now))
        .reason
}

#[test]
fn client_pause_covers_only_that_client() {
    let f = filtering();
    let until = "2026-12-21T13:00:00Z";
    f.pauses()
        .update(|p| p.set(PauseTarget::Client("kid tablet"), Some(at(until))));
    let tablet =
        |host: &str, now: &str| decide_as(&f, "10.9.9.9", Some("kid-tablet"), None, host, now);
    assert_eq!(tablet("www.youtube.com", WEEKDAY), Reason::NotFiltered);
    assert_eq!(tablet("www.google.com", WEEKDAY), Reason::NotFiltered);
    assert_eq!(tablet("nas.lan", WEEKDAY), Reason::Rewritten);
    assert_eq!(tablet("router.lan", WEEKDAY), Reason::RewrittenHosts);
    // Another device of the kids' group is still filtered.
    let other = |host: &str| decide_as(&f, "192.168.50.8", None, None, host, WEEKDAY);
    assert_eq!(other("games.example"), Reason::BlockList);
    assert_eq!(other("www.tiktok.com"), Reason::BlockedService);
    // The pause ends by itself.
    assert_eq!(tablet("www.youtube.com", until), Reason::BlockedService);
    assert_eq!(tablet("www.google.com", until), Reason::SafeSearch);
    // Rules for everyone apply to a client that isn't paused.
    assert_eq!(
        decide_as(&f, "8.8.8.8", None, None, "global-custom.example", WEEKDAY),
        Reason::BlockList
    );
}

#[test]
fn group_pause_covers_members_and_network() {
    let f = filtering();
    f.pauses()
        .update(|p| p.set(PauseTarget::Group("KIDS"), Some(at("2026-12-21T13:00:00Z"))));
    for (ip, id, mac) in [
        ("10.9.9.9", Some("kid-tablet"), None),
        ("192.168.50.8", None, None),
        ("192.168.50.40", None, Some(MAC)),
    ] {
        assert_eq!(
            decide_as(&f, ip, id, mac, "games.example", WEEKDAY),
            Reason::NotFiltered,
            "{ip}"
        );
        assert_eq!(
            decide_as(&f, ip, id, mac, "www.tiktok.com", WEEKDAY),
            Reason::NotFiltered,
            "{ip}"
        );
    }
    // Admin outside the kids' network, and everyone else, keep their protection.
    assert_eq!(
        decide_as(
            &f,
            "192.168.1.2",
            None,
            Some(MAC),
            "global-custom.example",
            WEEKDAY
        ),
        Reason::BlockList
    );
    assert_eq!(
        decide_as(&f, "8.8.8.8", None, None, "global-custom.example", WEEKDAY),
        Reason::BlockList
    );
    assert_eq!(
        decide_as(
            &f,
            "192.168.50.8",
            None,
            None,
            "games.example",
            "2026-12-21T13:00:00Z"
        ),
        Reason::BlockList
    );
}

#[test]
fn pause_of_and_unpaused_decision() {
    let f = filtering();
    let info = ClientInfo {
        ip: Some("10.9.9.9".parse().unwrap()),
        client_id: Some("kid-tablet"),
        ..Default::default()
    };
    let eff = f.identify(&info);
    let now = at(WEEKDAY);
    assert_eq!(f.pause_of(eff, now), None);
    f.pauses().update(|p| {
        p.set(
            PauseTarget::Client("Kid Tablet"),
            Some(at("2026-12-21T12:30:00Z")),
        );
        p.set(PauseTarget::Group("kids"), Some(at("2026-12-21T13:00:00Z")));
    });
    let pause = f.pause_of(eff, now).unwrap();
    assert_eq!(
        (pause.by, pause.until),
        (PausedBy::Group, at("2026-12-21T13:00:00Z"))
    );
    let v = f.decide(eff, &info, "www.youtube.com", Rtype::A, now);
    assert_eq!(v.reason, Reason::NotFiltered);
    let v = f.decide_unpaused(eff, &info, "www.youtube.com", Rtype::A, now);
    assert_eq!(v.reason, Reason::BlockedService);
    assert!(f.protection_at(now));
    assert!(!f.protection_for(eff, now));
}

mod trial {
    use super::*;

    const TRIAL_CONFIG: &str = r#"
rewrites = [{ domain = "rw.test", answer = "10.0.0.1" }]

[[group]]
name = "only-trial"
networks = ["192.168.70.0/24"]
lists = [2]

[[group]]
name = "only-enforced"
networks = ["192.168.71.0/24"]
lists = [1]

[[group]]
name = "unfiltered"
networks = ["192.168.72.0/24"]
filtering = false
"#;

    fn content(
        id: u32,
        kind: ListKind,
        mode: ListMode,
        text: &'static str,
    ) -> ListContent<'static> {
        ListContent {
            id,
            kind,
            mode,
            enabled: true,
            text,
        }
    }

    fn lists() -> Vec<ListContent<'static>> {
        use ListKind::{Allow, Block};
        use ListMode::{Enforce, Trial};
        vec![
            content(1, Block, Enforce, "||both.test^\n||enf.test^"),
            content(
                2,
                Block,
                Trial,
                "||both.test^\n||t.test^\n0.0.0.0 h.test\n@@||t-exc.test^\n||allowed.test^\n||rw.test^",
            ),
            content(3, Block, Trial, "||t.test^"),
            content(4, Allow, Enforce, "||allowed.test^"),
        ]
    }

    fn filtering() -> Filtering {
        let config: FilteringConfig = toml::from_str(TRIAL_CONFIG).unwrap();
        Filtering::new(&config, &lists(), HostsTable::default()).unwrap()
    }

    /// The real verdict and the trial hits.
    fn run(f: &Filtering, ip: &str, host: &str) -> (Reason, Vec<ListId>) {
        let info = ClientInfo {
            ip: Some(ip.parse().unwrap()),
            ..Default::default()
        };
        let eff = f.identify(&info);
        let now = at(WEEKDAY);
        let v = f.decide(eff, &info, host, Rtype::A, now);
        let hits = f.trial_hits(eff, &info, host, Rtype::A, now, &v);
        (v.reason, hits)
    }

    #[test]
    fn trial_lists_never_block_but_count() {
        let f = filtering();
        assert!(f.has_trial() && f.is_trial(2) && f.is_trial(3) && !f.is_trial(1));
        assert_eq!(
            run(&f, "10.0.0.1", "t.test"),
            (Reason::NotFiltered, vec![2, 3])
        );
        assert_eq!(
            run(&f, "10.0.0.1", "h.test"),
            (Reason::NotFiltered, vec![2])
        );
        assert_eq!(
            run(&f, "10.0.0.1", "x.t.test."),
            (Reason::NotFiltered, vec![2, 3])
        );
        assert_eq!(
            run(&f, "10.0.0.1", "other.test"),
            (Reason::NotFiltered, vec![])
        );
        assert_eq!(
            run(&f, "10.0.0.1", "t-exc.test"),
            (Reason::NotFiltered, vec![])
        );
    }

    #[test]
    fn an_enforced_rule_blocks_and_is_not_counted() {
        let f = filtering();
        assert_eq!(
            run(&f, "10.0.0.1", "both.test"),
            (Reason::BlockList, vec![])
        );
        assert_eq!(run(&f, "10.0.0.1", "enf.test"), (Reason::BlockList, vec![]));
    }

    #[test]
    fn selection_follows_the_clients_lists() {
        let f = filtering();
        assert_eq!(
            run(&f, "192.168.70.5", "both.test"),
            (Reason::NotFiltered, vec![2])
        );
        assert_eq!(
            run(&f, "192.168.71.5", "t.test"),
            (Reason::NotFiltered, vec![])
        );
        let info = ClientInfo {
            ip: Some("192.168.70.5".parse().unwrap()),
            ..Default::default()
        };
        let eff = f.identify(&info);
        assert_eq!((eff.trial_lists(), eff.filter_lists()), (vec![2], vec![]));
        assert!(eff.uses_trial(2) && !eff.uses_trial(3) && !eff.uses_list(2));
    }

    #[test]
    fn allowed_rewritten_paused_and_unfiltered_queries_are_not_counted() {
        let f = filtering();
        assert_eq!(
            run(&f, "10.0.0.1", "allowed.test"),
            (Reason::AllowList, vec![])
        );
        assert_eq!(run(&f, "10.0.0.1", "rw.test"), (Reason::Rewritten, vec![]));
        assert_eq!(
            run(&f, "192.168.72.5", "t.test"),
            (Reason::NotFiltered, vec![])
        );
        f.pause_protection(Some(at("2026-12-21T13:00:00Z")));
        assert_eq!(run(&f, "10.0.0.1", "t.test"), (Reason::NotFiltered, vec![]));
        f.pause_protection(None);
        assert_eq!(
            run(&f, "10.0.0.1", "t.test"),
            (Reason::NotFiltered, vec![2, 3])
        );
    }

    #[test]
    fn without_trial_lists_nothing_is_matched() {
        let config: FilteringConfig = toml::from_str(TRIAL_CONFIG).unwrap();
        let all_enforced: Vec<_> = lists()
            .into_iter()
            .map(|l| ListContent {
                mode: ListMode::Enforce,
                ..l
            })
            .filter(|l| l.kind == ListKind::Block)
            .collect();
        let f = Filtering::new(&config, &all_enforced, HostsTable::default()).unwrap();
        assert!(!f.has_trial());
        let info = ClientInfo::default();
        assert!(f.identify(&info).with_trial.is_none());
        assert_eq!(run(&f, "10.0.0.1", "t.test"), (Reason::BlockList, vec![]));
    }

    #[test]
    fn cname_checks_ignore_trial_lists() {
        let f = filtering();
        let info = ClientInfo::default();
        let eff = f.identify(&info);
        let v = f.check_rules(eff, &info, "t.test", Rtype::A, at(WEEKDAY));
        assert_eq!(v.reason, Reason::NotFiltered);
    }

    #[test]
    fn an_allowlist_cannot_be_a_trial_list() {
        let config = FilteringConfig::default();
        let bad = [content(1, ListKind::Allow, ListMode::Trial, "||a.test^")];
        let err = Filtering::new(&config, &bad, HostsTable::default()).unwrap_err();
        assert!(err.contains("allowlist"), "{err}");
    }
}

// The preview tests: `Filtering::preview` must decide like a full build of the candidate.

const PREVIEW_CONFIG: &str = r#"
rules = ["||g.test^"]

[[group]]
name = "a"
networks = ["192.0.2.0/25"]
rules = ["||ga.test^"]

[[group]]
name = "b"
networks = ["192.0.2.128/25"]
rules = ["||gb.test^"]
lists = [2]
"#;

/// A list of a candidate: whether the serving state holds it as is (`base`) or its text is
/// compiled beside it.
struct Spec {
    id: ListId,
    kind: ListKind,
    mode: ListMode,
    enabled: bool,
    text: &'static str,
    base: bool,
}

fn spec(id: ListId, kind: ListKind, enabled: bool, text: &'static str, base: bool) -> Spec {
    Spec {
        id,
        kind,
        mode: ListMode::Enforce,
        enabled,
        text,
        base,
    }
}

fn base_specs() -> Vec<Spec> {
    vec![
        spec(
            1,
            ListKind::Block,
            true,
            "||one.test^\n||shared.test^",
            true,
        ),
        spec(2, ListKind::Block, true, "||two.test^", true),
        spec(3, ListKind::Allow, true, "||allowed.test^", true),
        spec(4, ListKind::Block, false, "||four.test^", true),
    ]
}

fn preview_base() -> Filtering {
    let config: FilteringConfig = toml::from_str(PREVIEW_CONFIG).unwrap();
    let contents: Vec<_> = base_specs()
        .iter()
        .map(|s| ListContent {
            id: s.id,
            kind: s.kind,
            mode: s.mode,
            enabled: s.enabled,
            text: s.text,
        })
        .collect();
    Filtering::new(&config, &contents, HostsTable::default()).unwrap()
}

const NAMES: [&str; 10] = [
    "one.test",
    "shared.test",
    "two.test",
    "allowed.test",
    "four.test",
    "five.test",
    "g.test",
    "ga.test",
    "gb.test",
    "other.test",
];
const CLIENTS: [&str; 3] = ["192.0.2.1", "192.0.2.200", "198.51.100.1"];

/// Previews `config` with `specs` and builds it in full; both must decide alike.
fn same_as_full_build(config: &FilteringConfig, specs: &[Spec]) -> Filtering {
    let base = preview_base();
    let lists: Vec<PreviewList<'_>> = specs
        .iter()
        .map(|s| PreviewList {
            id: s.id,
            kind: s.kind,
            mode: s.mode,
            enabled: s.enabled,
            source: if s.base {
                PreviewSource::Base
            } else {
                PreviewSource::Text(s.text)
            },
        })
        .collect();
    let preview = Filtering::preview(&base, config, &lists, None).unwrap();
    let contents: Vec<_> = specs
        .iter()
        .map(|s| ListContent {
            id: s.id,
            kind: s.kind,
            mode: s.mode,
            enabled: s.enabled,
            text: s.text,
        })
        .collect();
    let full = Filtering::new(config, &contents, HostsTable::default()).unwrap();
    for client in CLIENTS {
        let info = ClientInfo {
            ip: Some(client.parse().unwrap()),
            ..Default::default()
        };
        for name in NAMES {
            let p = preview.decide_unpaused(
                preview.identify(&info),
                &info,
                name,
                Rtype::A,
                at(WEEKDAY),
            );
            let f = full.decide_unpaused(full.identify(&info), &info, name, Rtype::A, at(WEEKDAY));
            assert_eq!(p.reason, f.reason, "{name} from {client}");
            assert_eq!(
                p.rules.first().map(|r| (unalias(r.list), &r.text)),
                f.rules.first().map(|r| (unalias(r.list), &r.text)),
                "{name} from {client}"
            );
        }
    }
    preview
}

fn blocked(f: &Filtering, client: &str, name: &str) -> Reason {
    let info = ClientInfo {
        ip: Some(client.parse().unwrap()),
        ..Default::default()
    };
    f.decide_unpaused(f.identify(&info), &info, name, Rtype::A, at(WEEKDAY))
        .reason
}

fn base_config() -> FilteringConfig {
    toml::from_str(PREVIEW_CONFIG).unwrap()
}

#[test]
fn preview_new_list_with_badfilter() {
    let mut specs = base_specs();
    specs.push(spec(
        5,
        ListKind::Block,
        true,
        "||five.test^\n||one.test^$badfilter",
        false,
    ));
    let p = same_as_full_build(&base_config(), &specs);
    assert_eq!(blocked(&p, "198.51.100.1", "five.test"), Reason::BlockList);
    assert_eq!(blocked(&p, "198.51.100.1", "one.test"), Reason::NotFiltered);
    assert_eq!(blocked(&p, "192.0.2.1", "one.test"), Reason::NotFiltered);
}

#[test]
fn preview_edited_list() {
    let mut specs = base_specs();
    specs[1] = spec(2, ListKind::Block, true, "||other.test^", false);
    let p = same_as_full_build(&base_config(), &specs);
    assert_eq!(blocked(&p, "192.0.2.200", "two.test"), Reason::NotFiltered);
    assert_eq!(blocked(&p, "192.0.2.200", "other.test"), Reason::BlockList);
}

#[test]
fn preview_removed_group_shifts_ids() {
    let mut config = base_config();
    config.groups.remove(0);
    let p = same_as_full_build(&config, &base_specs());
    assert_eq!(blocked(&p, "192.0.2.200", "gb.test"), Reason::BlockList);
    assert_eq!(blocked(&p, "192.0.2.1", "ga.test"), Reason::NotFiltered);
}

#[test]
fn preview_enabled_and_disabled_lists() {
    let mut specs = base_specs();
    specs[3] = spec(4, ListKind::Block, true, "||four.test^", false);
    specs[0] = spec(
        1,
        ListKind::Block,
        false,
        "||one.test^\n||shared.test^",
        true,
    );
    let p = same_as_full_build(&base_config(), &specs);
    assert_eq!(blocked(&p, "198.51.100.1", "four.test"), Reason::BlockList);
    assert_eq!(blocked(&p, "198.51.100.1", "one.test"), Reason::NotFiltered);
}

#[test]
fn preview_list_changes_kind() {
    let mut specs = base_specs();
    specs[1] = spec(2, ListKind::Allow, true, "||two.test^", false);
    let p = same_as_full_build(&base_config(), &specs);
    assert_eq!(blocked(&p, "192.0.2.200", "two.test"), Reason::AllowList);
}

#[test]
fn preview_list_changes_mode() {
    let mut specs = base_specs();
    specs[1].mode = ListMode::Trial;
    let p = same_as_full_build(&base_config(), &specs);
    assert_eq!(blocked(&p, "192.0.2.200", "two.test"), Reason::NotFiltered);
    assert!(p.is_trial(2));
}

#[test]
fn preview_rejects_a_base_list_the_serving_state_lacks() {
    let base = preview_base();
    let lists = [PreviewList {
        id: 4,
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        source: PreviewSource::Base,
    }];
    let err = Filtering::preview(&base, &base_config(), &lists, None).unwrap_err();
    assert!(err.contains("list 4"), "{err}");
}

#[test]
fn identify_logged_uses_the_logged_name_for_unknown_addresses() {
    let config: FilteringConfig = toml::from_str(
        r#"
[[group]]
name = "a"
networks = ["192.0.2.0/25"]

[[client]]
name = "Laptop"
ids = ["laptop-id"]

[[client]]
name = "Fixed"
ids = ["192.0.2.9"]
"#,
    )
    .unwrap();
    let f = Filtering::new(&config, &[], HostsTable::default()).unwrap();
    let info = ClientInfo {
        ip: Some("192.0.2.1".parse().unwrap()),
        ..Default::default()
    };
    let named = f.identify_logged(&info, Some("laptop"));
    assert_eq!(named.client.as_deref(), Some("Laptop"));
    assert_eq!(named.group.as_deref(), Some("a"));
    assert_eq!(f.identify_logged(&info, Some("nobody")).client, None);
    assert_eq!(f.identify_logged(&info, None).client, None);
    let fixed = ClientInfo {
        ip: Some("192.0.2.9".parse().unwrap()),
        ..Default::default()
    };
    assert_eq!(
        f.identify_logged(&fixed, Some("laptop")).client.as_deref(),
        Some("Fixed")
    );
}

#[test]
fn rules_owner_and_unalias() {
    let base = preview_base();
    let lists: Vec<_> = base_specs()
        .iter()
        .map(|s| PreviewList {
            id: s.id,
            kind: s.kind,
            mode: s.mode,
            enabled: s.enabled,
            source: PreviewSource::Base,
        })
        .collect();
    let p = Filtering::preview(&base, &base_config(), &lists, None).unwrap();
    assert_eq!(
        p.rules_owner(PREVIEW_ALIAS | GROUP_RULES),
        Some(("group", "a"))
    );
    assert_eq!(base.rules_owner(GROUP_RULES + 1), Some(("group", "b")));
    assert_eq!(p.rules_owner(PREVIEW_ALIAS | GLOBAL_RULES), None);
    assert_eq!(unalias(SERVICES_LIST), SERVICES_LIST);
    assert_eq!(unalias(PREVIEW_ALIAS | 7), 7);
}

#[test]
fn device_classes_are_claimed_once_by_enabled_groups() {
    let build = |extra: &str| {
        let text =
            format!("[[group]]\nname = \"iot\"\ndevice_classes = [\"camera\", \"plug\"]\n{extra}");
        let config: FilteringConfig = toml::from_str(&text).unwrap();
        Filtering::new(&config, &[], HostsTable::default()).map(|_| ())
    };
    assert!(build("").is_ok());
    let err = build("[[group]]\nname = \"cams\"\ndevice_classes = [\"camera\"]\n").unwrap_err();
    assert_eq!(
        err,
        "device class \"camera\" is claimed by groups \"iot\" and \"cams\""
    );
    // A disabled group claims nothing.
    assert!(
        build("[[group]]\nname = \"cams\"\nenabled = false\ndevice_classes = [\"camera\"]\n")
            .is_ok()
    );
    let err = build("[[group]]\nname = \"x\"\ndevice_classes = [\"unknown\"]\n").unwrap_err();
    assert!(err.contains("`unknown`"), "{err}");
}

#[test]
fn client_kind_round_trips() {
    let text = "[[client]]\nname = \"tv\"\nids = [\"192.168.1.9\"]\nkind = \"streaming\"\n\n[[group]]\nname = \"g\"\ndevice_classes = [\"tv\"]\n";
    let config: FilteringConfig = toml::from_str(text).unwrap();
    assert_eq!(config.clients[0].kind, Some(DeviceClass::Streaming));
    let back: FilteringConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
    assert_eq!(back.clients[0].kind, Some(DeviceClass::Streaming));
    assert_eq!(back.groups[0].device_classes, vec![DeviceClass::Tv]);
    assert!(
        toml::from_str::<FilteringConfig>(
            "[[client]]\nname = \"a\"\nids = [\"1.1.1.1\"]\nkind = \"toaster\"\n"
        )
        .is_err()
    );
}
