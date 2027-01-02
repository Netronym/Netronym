use super::*;

fn entry(t: i64, client: &str, qname: &str, kind: Kind) -> Entry {
    Entry {
        time_ms: t,
        client: client.parse().unwrap(),
        client_name: None,
        persistent: false,
        dns_client_id: None,
        group: None,
        client_id: None,
        group_id: None,
        protocol: "udp".into(),
        qname: qname.into(),
        qtype: "A".into(),
        rcode: if kind == Kind::Refused {
            "REFUSED".into()
        } else {
            "NOERROR".into()
        },
        kind,
        reason: (kind == Kind::Blocked).then(|| "block_list".into()),
        rule: (kind == Kind::Blocked).then(|| "||ads.test^".into()),
        list: None,
        also_lists: Vec::new(),
        upstream: None,
        dnssec: None,
        service: None,
        answer: Some("A 192.0.2.1".into()),
        elapsed_us: 2000,
        log: true,
        count: true,
    }
}

#[test]
fn records_searches_and_summarizes() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    s.record(entry(
        now - 1000,
        "192.0.2.1",
        "www.example",
        Kind::Recursive,
    ));
    s.record(entry(now - 900, "192.0.2.1", "www.example", Kind::Cached));
    s.record(entry(now - 800, "192.0.2.2", "ads.test", Kind::Blocked));
    s.record(Entry {
        client_name: Some("Tablet".into()),
        ..entry(now - 700, "192.0.2.3", "100%_sure.test", Kind::Refused)
    });
    s.record(Entry {
        log: false,
        ..entry(now - 600, "192.0.2.4", "private.test", Kind::Recursive)
    });
    s.record(Entry {
        count: false,
        ..entry(now - 500, "192.0.2.5", "uncounted.test", Kind::Recursive)
    });
    s.flush();

    let all = s.search(&Search::default()).unwrap();
    let names: Vec<&str> = all.entries.iter().map(|e| e.qname.as_str()).collect();
    assert_eq!(
        names,
        [
            "uncounted.test",
            "100%_sure.test",
            "ads.test",
            "www.example",
            "www.example"
        ]
    );
    assert_eq!(all.next, None);
    let blocked = s
        .search(&Search {
            kind: Some("blocked".into()),
            ..Search::default()
        })
        .unwrap();
    assert_eq!(blocked.entries.len(), 1);
    assert_eq!(blocked.entries[0].rule.as_deref(), Some("||ads.test^"));
    // LIKE wildcards in the name are literal.
    let pct = s
        .search(&Search {
            name: Some("0%_s".into()),
            ..Search::default()
        })
        .unwrap();
    assert_eq!(pct.entries.len(), 1);
    assert_eq!(
        s.search(&Search {
            name: Some("0_".into()),
            ..Search::default()
        })
        .unwrap()
        .entries
        .len(),
        0
    );
    let by_name = s
        .search(&Search {
            client: Some("Tablet".into()),
            ..Search::default()
        })
        .unwrap();
    assert_eq!(by_name.entries[0].client, "192.0.2.3");
    // Wildcards: `*` any characters, `?` one; a whole-value match.
    let clients = |pattern: &str| -> Vec<String> {
        let mut c: Vec<String> = s
            .search(&Search {
                client: Some(pattern.into()),
                ..Search::default()
            })
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.client)
            .collect();
        c.sort();
        c.dedup();
        c
    };
    // 192.0.2.4's query is not logged (the fixture's private entry).
    assert_eq!(
        clients("192.0.2.*"),
        ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.5"]
    );
    assert_eq!(clients("192.0.2.?"), clients("192.0.2.*"));
    assert!(
        clients("192.0.2.").is_empty(),
        "without a wildcard: exactly"
    );
    assert_eq!(clients("tab*"), ["192.0.2.3"], "names too, any case");
    assert!(clients("10.*").is_empty());
    let names = |pattern: &str| -> Vec<String> {
        s.search(&Search {
            name: Some(pattern.into()),
            ..Search::default()
        })
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.qname)
        .collect()
    };
    assert_eq!(
        names("*.test"),
        ["uncounted.test", "100%_sure.test", "ads.test"]
    );
    assert_eq!(names("ads.*"), ["ads.test"]);
    assert!(names("ads*.example").is_empty());
    assert_eq!(names("100%_*"), ["100%_sure.test"], "% and _ stay literal");
    assert!(names("1000*").is_empty());
    // Paging.
    let p1 = s
        .search(&Search {
            limit: Some(2),
            ..Search::default()
        })
        .unwrap();
    assert_eq!(p1.entries.len(), 2);
    let p2 = s
        .search(&Search {
            limit: Some(2),
            before: p1.next,
            ..Search::default()
        })
        .unwrap();
    assert_eq!(p2.entries[0].qname, "ads.test");
    assert!(
        s.search(&Search {
            kind: Some("nope".into()),
            ..Search::default()
        })
        .is_err()
    );

    let sum = s.summary(Span::Hour).unwrap();
    assert_eq!(sum.totals.total, 5);
    assert_eq!(
        (
            sum.totals.blocked,
            sum.totals.cached,
            sum.totals.recursive,
            sum.totals.refused
        ),
        (1, 1, 2, 1)
    );
    assert_eq!(sum.series.len(), 60);
    assert_eq!(sum.series.iter().map(|p| p.total).sum::<u64>(), 5);
    assert_eq!(
        sum.top_domains[0],
        Top {
            name: "www.example".into(),
            count: 2
        }
    );
    assert_eq!(sum.top_blocked[0].name, "ads.test");
    assert!(sum.top_clients.iter().any(|t| t.name == "Tablet"));
    assert_eq!(sum.clients, 4);
    assert!((sum.average_ms - 2.0).abs() < 1e-9);
    let day = s.summary(Span::Day).unwrap();
    assert_eq!((day.totals.total, day.series.len()), (5, 24));

    // The hour survives a restart.
    s.shutdown();
    drop(s);
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    assert_eq!(s.summary(Span::Day).unwrap().totals.total, 5);
    assert_eq!(s.search(&Search::default()).unwrap().entries.len(), 5);

    s.clear_log();
    assert!(s.search(&Search::default()).unwrap().entries.is_empty());
    s.clear_stats();
    assert_eq!(s.summary(Span::Day).unwrap().totals.total, 0);
}

#[test]
fn settings_and_retention() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(
        dir.path(),
        Settings {
            query_log: QueryLogConfig {
                ignored: vec!["lan".into()],
                ..QueryLogConfig::default()
            },
            ..Settings::default()
        },
    )
    .unwrap();
    let now = now_ms();
    s.record(entry(now, "192.0.2.1", "nas.lan", Kind::Authoritative));
    s.record(entry(now, "192.0.2.1", "plan", Kind::Recursive));
    s.flush();
    let names: Vec<String> = s
        .search(&Search::default())
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.qname)
        .collect();
    assert_eq!(names, ["plan"]);
    assert_eq!(s.summary(Span::Hour).unwrap().totals.total, 1);

    assert!(s.reconfigure(Settings {
        query_log: QueryLogConfig {
            enabled: false,
            ..QueryLogConfig::default()
        },
        ..Settings::default()
    }));
    s.record(entry(now, "192.0.2.1", "after.test", Kind::Recursive));
    s.flush();
    assert_eq!(s.search(&Search::default()).unwrap().entries.len(), 1);
    assert_eq!(s.summary(Span::Hour).unwrap().totals.total, 2);
    assert!(!s.reconfigure(s.settings()));

    // Retention and the entry limit.
    let conn = store::open(s.path()).unwrap();
    let mut c = store::open(s.path()).unwrap();
    let old: Vec<Box<Entry>> = (0..5)
        .map(|i| {
            Box::new(entry(
                now - 40 * DAY_MS + i,
                "192.0.2.9",
                "old.test",
                Kind::Recursive,
            ))
        })
        .collect();
    store::insert(&mut c, &old).unwrap();
    store::save_hour(
        &conn,
        floor(now - 100 * DAY_MS, HOUR_MS),
        &Counts::default(),
    )
    .unwrap();
    let mut settings = Settings::default();
    store::clean(&conn, &settings, now).unwrap();
    assert_eq!(s.search(&Search::default()).unwrap().entries.len(), 1);
    assert!(store::hours(&conn, 0, now - DAY_MS).unwrap().is_empty());
    let recent: Vec<Box<Entry>> = (0..5)
        .map(|i| Box::new(entry(now + i, "192.0.2.9", "new.test", Kind::Recursive)))
        .collect();
    store::insert(&mut c, &recent).unwrap();
    settings.query_log.max_entries = Some(3);
    store::clean(&conn, &settings, now).unwrap();
    assert_eq!(s.search(&Search::default()).unwrap().entries.len(), 3);
}

#[test]
fn top_lists_stay_bounded() {
    let mut c = Counts::default();
    for i in 0..30_000 {
        c.add(&entry(
            0,
            "192.0.2.1",
            &format!("n{i}.test"),
            Kind::Recursive,
        ));
    }
    c.add(&entry(0, "192.0.2.1", "n29999.test", Kind::Recursive));
    assert!(c.domains.len() <= 20_000);
    assert_eq!(counts::top(&c.domains, 1)[0].name, "n29999.test");
    c.compact(10);
    assert_eq!(c.domains.len(), 10);
    assert_eq!(c.total, 30_001);
}

#[test]
fn upstream_dnssec_protocol_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    s.record(Entry {
        upstream: Some("9.9.9.9".into()),
        dnssec: Some(true),
        ..entry(now - 300, "192.0.2.1", "signed.test", Kind::Recursive)
    });
    s.record(Entry {
        upstream: Some("https://dns.example/dns-query".into()),
        dnssec: Some(false),
        protocol: "tls".into(),
        ..entry(now - 200, "192.0.2.1", "plain.test", Kind::Recursive)
    });
    s.record(entry(now - 100, "192.0.2.2", "ads.test", Kind::Blocked));
    s.flush();
    let names = |q: Search| -> Vec<String> {
        s.search(&q)
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.qname)
            .collect()
    };
    assert_eq!(
        names(Search {
            dnssec: Some("validated".into()),
            ..Search::default()
        }),
        ["signed.test"]
    );
    assert_eq!(
        names(Search {
            dnssec: Some("unvalidated".into()),
            ..Search::default()
        }),
        ["plain.test"]
    );
    assert_eq!(
        names(Search {
            upstream: Some("dns.example".into()),
            ..Search::default()
        }),
        ["plain.test"]
    );
    assert_eq!(
        names(Search {
            protocol: Some("TLS".into()),
            ..Search::default()
        }),
        ["plain.test"]
    );
    assert!(
        s.search(&Search {
            dnssec: Some("maybe".into()),
            ..Search::default()
        })
        .is_err()
    );
    let first = s.search(&Search::default()).unwrap().entries;
    assert_eq!(first[0].upstream, None);
    assert_eq!(first[2].dnssec, Some(true));
    assert_eq!(
        names(Search {
            after: Some(first[2].id),
            ..Search::default()
        }),
        ["ads.test", "plain.test"]
    );
    let all = s.export(&Search::default(), 2).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(s.export(&Search::default(), 100).unwrap().len(), 3);
    // The command line reads the same log beside the server.
    let r = LogReader::open(dir.path()).unwrap();
    assert_eq!(r.search(&Search::default()).unwrap().entries.len(), 3);
}

#[test]
fn anonymized_clients() {
    assert_eq!(
        anonymize("192.0.2.77".parse().unwrap()),
        "192.0.2.0".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        anonymize("2001:db8:1:2:3:4:5:6".parse().unwrap()),
        "2001:db8:1::".parse::<IpAddr>().unwrap()
    );
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();
    settings.query_log.anonymize_client_ip = true;
    let s = Stats::open(dir.path(), settings).unwrap();
    s.record(entry(
        now_ms(),
        "192.0.2.77",
        "www.example",
        Kind::Recursive,
    ));
    s.flush();
    assert_eq!(
        s.search(&Search::default()).unwrap().entries[0].client,
        "192.0.2.0"
    );
    let sum = s.summary(Span::Hour).unwrap();
    assert_eq!(sum.top_clients[0].name, "192.0.2.0");
}

#[test]
fn blocked_clients_upstreams_ranges_and_activity() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    s.record(entry(now - 3000, "192.0.2.1", "ads.test", Kind::Blocked));
    s.record(entry(now - 2000, "192.0.2.1", "ads.test", Kind::Blocked));
    s.record(entry(now - 1500, "192.0.2.2", "ads.test", Kind::Blocked));
    s.record(Entry {
        upstream: Some("9.9.9.9".into()),
        elapsed_us: 4000,
        ..entry(now - 1000, "192.0.2.2", "a.test", Kind::Recursive)
    });
    s.record(Entry {
        upstream: Some("9.9.9.9".into()),
        elapsed_us: 2000,
        ..entry(now - 900, "192.0.2.2", "b.test", Kind::Recursive)
    });
    s.record(Entry {
        upstream: Some("1.1.1.1".into()),
        elapsed_us: 1000,
        ..entry(now - 800, "192.0.2.2", "c.test", Kind::Recursive)
    });
    s.flush();
    let sum = s.summary(Span::Hour).unwrap();
    assert_eq!(
        sum.top_blocked_clients,
        [
            Top {
                name: "192.0.2.1".into(),
                count: 2
            },
            Top {
                name: "192.0.2.2".into(),
                count: 1
            }
        ]
    );
    assert_eq!(sum.top_upstreams.len(), 2);
    assert_eq!(
        (
            sum.top_upstreams[0].name.as_str(),
            sum.top_upstreams[0].count
        ),
        ("9.9.9.9", 2)
    );
    assert!((sum.top_upstreams[0].average_ms - 3.0).abs() < 1e-9);
    assert_eq!(
        s.summary_with(Span::Hour, 1).unwrap().top_upstreams.len(),
        1
    );
    // Ranges come from the saved hours plus the hour in progress.
    let range = s.summary_between(now - 2 * 3_600_000, now, 10).unwrap();
    assert_eq!(range.totals.total, 6);
    assert_eq!(range.series.len(), 3);
    assert!(s.summary_between(now, now - 1, 10).is_err());
    let long = s.summary_between(now - 30 * 86_400_000, now, 10).unwrap();
    assert_eq!(long.series.len(), 31, "per day beyond a week");
    let a = s.client_activity(0, 100).unwrap();
    assert_eq!(a.len(), 2);
    assert_eq!(
        (a[0].client.as_str(), a[0].queries, a[0].blocked),
        ("192.0.2.2", 4, 1)
    );
    assert_eq!(
        (a[1].client.as_str(), a[1].queries, a[1].blocked),
        ("192.0.2.1", 2, 2)
    );
    assert!(a[1].first_ms < a[1].last_ms);
}

#[test]
fn snapshots_for_backups() {
    let dir = tempfile::tempdir().unwrap();
    let out = tempfile::tempdir().unwrap();
    assert!(!snapshot(dir.path(), &out.path().join("none.db"), true).unwrap());
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.record(entry(
        now_ms() - 1000,
        "192.0.2.1",
        "www.example",
        Kind::Recursive,
    ));
    s.flush();
    let full = out.path().join("full.db");
    assert!(snapshot(dir.path(), &full, true).unwrap());
    let c = rusqlite::Connection::open(&full).unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM queries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 1);
    let trimmed = out.path().join("stats.db");
    assert!(snapshot(dir.path(), &trimmed, false).unwrap());
    let c = rusqlite::Connection::open(&trimmed).unwrap();
    let n: i64 = c
        .query_row("SELECT COUNT(*) FROM queries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(n, 0);
    let tables: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'stats_hours'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(tables, 1, "the statistics stay");
    let hours = |c: &rusqlite::Connection| -> i64 {
        c.query_row("SELECT COUNT(*) FROM client_hours", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(hours(&c), 0, "the per-client totals go with the queries");
    let c = rusqlite::Connection::open(&full).unwrap();
    assert_eq!(hours(&c), 1);
}

#[test]
fn a_restored_log_never_lowers_the_next_id() {
    let rec = |s: &Stats, n: usize| {
        for _ in 0..n {
            s.record(entry(
                now_ms() - 1000,
                "192.0.2.1",
                "a.example",
                Kind::Recursive,
            ));
        }
        s.flush();
    };
    let (current, older, out) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let (a, b) = (
        Stats::open(current.path(), Settings::default()).unwrap(),
        Stats::open(older.path(), Settings::default()).unwrap(),
    );
    rec(&a, 3);
    rec(&b, 1);
    let copy = out.path().join("older.db");
    assert!(snapshot(older.path(), &copy, true).unwrap());
    let cur = current.path().join("querylog.db");
    carry_id_floor(&cur, &copy).unwrap();
    let c = rusqlite::Connection::open(&copy).unwrap();
    assert_eq!(
        store::newest_id(&c).unwrap(),
        3,
        "raised to the current log's"
    );

    // The other way round, the restored log keeps its own.
    rec(&b, 4);
    let newer = out.path().join("newer.db");
    assert!(snapshot(older.path(), &newer, true).unwrap());
    carry_id_floor(&cur, &newer).unwrap();
    let c = rusqlite::Connection::open(&newer).unwrap();
    assert_eq!(store::newest_id(&c).unwrap(), 5);
    assert!(carry_id_floor(&out.path().join("none.db"), &newer).is_ok());
}

#[test]
fn identity_round_trips_and_the_client_filter_matches_the_client_id() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let mut named = entry(1_000, "192.0.2.1", "one.test", Kind::Recursive);
    named.client_name = Some("Laptop".into());
    named.persistent = true;
    let mut with_id = entry(1_001, "192.0.2.2", "two.test", Kind::Recursive);
    with_id.client_name = Some("runtime-host".into());
    with_id.dns_client_id = Some("kid-phone".into());
    s.record(named);
    s.record(with_id);
    s.record(entry(1_002, "192.0.2.3", "three.test", Kind::Recursive));
    s.flush();
    let rows = s.search(&Search::default()).unwrap().entries;
    let two = rows.iter().find(|r| r.qname == "two.test").unwrap();
    assert_eq!(two.dns_client_id.as_deref(), Some("kid-phone"));
    assert!(!two.persistent);
    assert!(
        rows.iter()
            .find(|r| r.qname == "one.test")
            .unwrap()
            .persistent
    );
    let by = |c: &str| -> Vec<String> {
        s.search(&Search {
            client: Some(c.into()),
            ..Search::default()
        })
        .unwrap()
        .entries
        .into_iter()
        .map(|e| e.qname)
        .collect()
    };
    assert_eq!(by("kid-phone"), ["two.test"]);
    assert_eq!(by("kid-*"), ["two.test"]);
    let m = Search {
        client: Some("kid-phone".into()),
        ..Search::default()
    }
    .matcher()
    .unwrap();
    assert_eq!(
        rows.iter().filter(|r| m.matches(r)).count(),
        1,
        "the live matcher agrees"
    );
}

#[test]
fn a_log_from_an_older_build_gets_the_new_columns() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    {
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE queries (
                id INTEGER PRIMARY KEY, time INTEGER NOT NULL, client TEXT NOT NULL,
                client_name TEXT, grp TEXT, protocol TEXT NOT NULL, qname TEXT NOT NULL,
                qtype TEXT NOT NULL, rcode TEXT NOT NULL, kind TEXT NOT NULL, reason TEXT,
                rule TEXT, list INTEGER, service TEXT, answer TEXT,
                elapsed_us INTEGER NOT NULL, upstream TEXT, dnssec INTEGER);
             INSERT INTO queries (id, time, client, client_name, protocol, qname, qtype, rcode,
                kind, elapsed_us)
             VALUES (7, 1000, '192.0.2.1', 'Old', 'udp', 'old.test', 'A', 'NOERROR',
                'recursive', 5);",
        )
        .unwrap();
    }
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let mut e = entry(2_000, "192.0.2.2", "new.test", Kind::Recursive);
    e.dns_client_id = Some("id-1".into());
    s.record(e);
    s.flush();
    let rows = s.search(&Search::default()).unwrap().entries;
    assert_eq!(rows.len(), 2);
    let old = rows.iter().find(|r| r.qname == "old.test").unwrap();
    assert_eq!(old.client_name.as_deref(), Some("Old"));
    assert!(!old.persistent && old.dns_client_id.is_none());
    // A row from a node that does not send `persistent` (a peer not yet upgraded) still reads.
    let mut json = serde_json::to_value(old).unwrap();
    json.as_object_mut().unwrap().remove("persistent");
    let read: LogRow = serde_json::from_value(json).unwrap();
    assert!(!read.persistent);
    assert_eq!(
        rows.iter()
            .find(|r| r.qname == "new.test")
            .unwrap()
            .dns_client_id
            .as_deref(),
        Some("id-1")
    );
}

#[test]
fn searches_by_group() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    for (n, (qname, group)) in [
        ("one.test", Some("Kids")),
        ("two.test", Some("kids-2")),
        ("three.test", Some("100%")),
        ("four.test", None),
    ]
    .into_iter()
    .enumerate()
    {
        let mut e = entry(1_000 + n as i64, "192.0.2.1", qname, Kind::Recursive);
        e.group = group.map(Into::into);
        s.record(e);
    }
    s.flush();
    let groups = |pattern: &str| -> Vec<String> {
        let mut v: Vec<String> = s
            .search(&Search {
                group: Some(pattern.into()),
                ..Search::default()
            })
            .unwrap()
            .entries
            .into_iter()
            .map(|e| e.qname)
            .collect();
        v.sort();
        v
    };
    assert_eq!(groups("Kids"), ["one.test"]);
    assert_eq!(groups("kids"), ["one.test"], "any case");
    assert_eq!(groups("kid*"), ["one.test", "two.test"]);
    assert_eq!(groups("kids-?"), ["two.test"]);
    assert!(groups("1%").is_empty(), "% is literal without wildcards");
    assert_eq!(groups("100%"), ["three.test"]);
    assert_eq!(groups("1*"), ["three.test"]);
    assert!(groups("nope*").is_empty());
    assert_eq!(groups("").len(), 4, "empty is ignored");
    assert_eq!(groups("  ").len(), 4);
}

#[test]
fn client_names_count_within_the_window_and_the_row_limit() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    s.record(entry(
        now - 90_000,
        "192.0.2.1",
        "old.test",
        Kind::Recursive,
    ));
    for _ in 0..3 {
        s.record(entry(now - 5000, "192.0.2.1", "a.test", Kind::Recursive));
    }
    s.record(entry(now - 4000, "192.0.2.1", "b.test", Kind::Blocked));
    s.record(entry(
        now - 4000,
        "192.0.2.2",
        "other.test",
        Kind::Recursive,
    ));
    s.flush();
    let clients = [
        "192.0.2.1".to_string(),
        "192.0.2.2".to_string(),
        "192.0.2.3".to_string(),
    ];
    let sorted = |mut v: Vec<(String, u64)>| {
        v.sort();
        v
    };

    let got = s.client_names(&clients, now - 10_000, 5000).unwrap();
    assert_eq!(
        sorted(got["192.0.2.1"].clone()),
        [("a.test".to_string(), 3), ("b.test".to_string(), 1)],
        "the old row is outside the window"
    );
    assert_eq!(got["192.0.2.2"], [("other.test".to_string(), 1)]);
    assert!(got["192.0.2.3"].is_empty());

    // Only the latest rows count: b.test and one a.test.
    let got = s.client_names(&clients[..1], now - 10_000, 2).unwrap();
    assert_eq!(
        sorted(got["192.0.2.1"].clone()),
        [("a.test".to_string(), 1), ("b.test".to_string(), 1)]
    );
}

#[test]
fn client_names_walks_only_the_window_of_the_client_index() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    for i in 0..50 {
        s.record(entry(
            now - 1_000_000 + i,
            "192.0.2.1",
            "old.test",
            Kind::Recursive,
        ));
    }
    s.record(entry(now - 1000, "192.0.2.1", "new.test", Kind::Recursive));
    s.flush();
    let since = now - 10_000;
    let conn = store::open_read_only(&s.path).unwrap();
    let min_id = store::first_id_since(&conn, since).unwrap().unwrap();
    assert_eq!(min_id, 51, "the 50 old rows are below the window");
    assert_eq!(store::first_id_since(&conn, now + 10_000).unwrap(), None);

    // The first id is read from the time index, not found by scanning the old rows.
    let first_plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", store::FIRST_ID_SINCE_SQL))
        .unwrap()
        .query_map(rusqlite::params![since], |r| r.get::<_, String>(3))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        first_plan
            .iter()
            .any(|p| p.contains("COVERING INDEX queries_time") && p.contains("time>?")),
        "{first_plan:?}"
    );

    // The planner bounds the walk of the (client, id) index by the id, not just by the client.
    let plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", store::CLIENT_NAMES_SQL))
        .unwrap()
        .query_map(rusqlite::params!["192.0.2.1", since, 5000, min_id], |r| {
            r.get::<_, String>(3)
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|p| p.contains("queries_client") && p.contains("client=? AND id>?")),
        "{plan:?}"
    );

    let got = s
        .client_names(&["192.0.2.1".to_string()], since, 5000)
        .unwrap();
    assert_eq!(got["192.0.2.1"], [("new.test".to_string(), 1)]);
    let got = s
        .client_names(&["192.0.2.1".to_string()], now + 10_000, 5000)
        .unwrap();
    assert!(got["192.0.2.1"].is_empty());
}

#[test]
fn replay_reads_the_decided_kinds_newest_first() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    for (i, kind) in [
        Kind::Authoritative,
        Kind::Recursive,
        Kind::Cached,
        Kind::Blocked,
        Kind::Rewritten,
        Kind::Refused,
        Kind::Dropped,
    ]
    .into_iter()
    .enumerate()
    {
        s.record(entry(
            now - 5000 + i as i64 * 100,
            "192.0.2.1",
            &format!("{}.test", kind.as_str()),
            kind,
        ));
    }
    s.record(entry(
        now - 90_000,
        "192.0.2.1",
        "old.test",
        Kind::Recursive,
    ));
    s.record(Entry {
        client_name: Some("Tablet".into()),
        ..entry(now - 4000, "192.0.2.2", "named.test", Kind::Recursive)
    });
    s.flush();

    let mut names = Vec::new();
    let read = s
        .replay(now - 10_000, now, 100, |r| {
            names.push((r.qname, r.client_name));
            true
        })
        .unwrap();
    let expected = [
        "named.test",
        "rewritten.test",
        "blocked.test",
        "cached.test",
        "recursive.test",
    ];
    assert_eq!(read, 5);
    assert_eq!(
        names.iter().map(|n| n.0.as_str()).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(names[0].1.as_deref(), Some("Tablet"));

    let mut n = 0;
    assert_eq!(
        s.replay(now - 10_000, now, 2, |_| {
            n += 1;
            true
        })
        .unwrap(),
        2
    );
    assert_eq!(n, 2);
    let mut n = 0;
    assert_eq!(
        s.replay(now - 10_000, now, 100, |_| {
            n += 1;
            n < 3
        })
        .unwrap(),
        3
    );
    assert_eq!(n, 3);
}

fn decided(t: i64, rule: &str, list: Option<u32>, also: &[u32]) -> Entry {
    Entry {
        rule: Some(rule.into()),
        list,
        also_lists: also.to_vec(),
        ..entry(t, "192.0.2.1", "ads.test", Kind::Blocked)
    }
}

#[test]
fn counts_credit_every_holder_and_the_sole_one() {
    let mut c = Counts::default();
    c.add(&decided(0, "||a^", Some(1), &[2]));
    assert_eq!(c.lists[&1], ListCount { hits: 1, sole: 0 });
    assert_eq!(c.lists[&2], ListCount { hits: 1, sole: 0 });
    c.add(&decided(0, "||b^", Some(1), &[]));
    c.add(&decided(0, "||c^", None, &[]));
    assert_eq!(c.lists[&1], ListCount { hits: 2, sole: 1 });
    assert_eq!(c.lists.len(), 2);
    let mut sum = Counts::default();
    sum.merge(&c);
    sum.merge(&c);
    assert_eq!(sum.lists[&1], ListCount { hits: 4, sole: 2 });
}

#[test]
fn list_hours_are_saved_loaded_summed_cleaned_and_cleared() {
    let dir = tempfile::tempdir().unwrap();
    let before = floor(now_ms(), HOUR_MS);
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let conn = store::open(s.path()).unwrap();
    let hour = |ago: i64| floor(now - ago * HOUR_MS, HOUR_MS);
    let counts = |hits, sole| {
        let mut c = Counts::default();
        c.lists.insert(1, ListCount { hits, sole });
        c
    };
    store::save_hour(&conn, hour(3), &counts(5, 2)).unwrap();
    store::save_hour(&conn, hour(30), &counts(100, 100)).unwrap();
    let (_, loaded) = store::load_hour(&conn, hour(3)).unwrap().unwrap();
    assert_eq!(loaded.lists, counts(5, 2).lists);

    s.record(decided(now, "||a^", Some(1), &[2]));
    s.record(decided(now, "||b^", Some(1), &[]));
    s.flush();
    let h = s.list_hits(now - 6 * HOUR_MS).unwrap();
    assert_eq!(h.lists[&1], ListCount { hits: 7, sole: 3 });
    assert_eq!(h.lists[&2], ListCount { hits: 1, sole: 0 });
    let since = h.counted_since_ms.unwrap();
    assert!((before..=floor(now_ms(), HOUR_MS)).contains(&since));
    let all = s.list_hits(now - 40 * HOUR_MS).unwrap();
    assert_eq!(all.lists[&1].hits, 107);

    let mut settings = Settings::default();
    settings.statistics.retention_days = 1;
    store::clean(&conn, &settings, now).unwrap();
    assert_eq!(
        store::list_hits(&conn, 0, Some(floor(now, HOUR_MS)))
            .unwrap()
            .get(&1)
            .map(|c| c.hits),
        Some(5)
    );

    s.clear_stats();
    let h = s.list_hits(0).unwrap();
    assert!(h.lists.is_empty());
    assert!(h.counted_since_ms.unwrap() >= before);
}

#[test]
fn list_hits_are_unknown_with_statistics_off() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();
    settings.statistics.enabled = false;
    let s = Stats::open(dir.path(), settings).unwrap();
    assert_eq!(s.list_hits(0).unwrap().counted_since_ms, None);
}

#[test]
fn list_hits_restart_when_statistics_are_turned_back_on() {
    let dir = tempfile::tempdir().unwrap();
    let mut off = Settings::default();
    off.statistics.enabled = false;
    let s = Stats::open(dir.path(), off.clone()).unwrap();
    let now_hour = floor(now_ms(), HOUR_MS);
    let conn = store::open(s.path()).unwrap();
    let old = now_hour - 10 * HOUR_MS;
    conn.execute(
        "INSERT OR REPLACE INTO stats_meta (key, value) VALUES ('list_hits_since', ?1)",
        [old],
    )
    .unwrap();
    assert_eq!(store::list_hits_since(&conn).unwrap(), Some(old));
    // Still off: nothing changes.
    s.reconfigure(Settings {
        query_log: QueryLogConfig {
            enabled: false,
            ..off.query_log.clone()
        },
        ..off
    });
    s.flush();
    assert_eq!(store::list_hits_since(&conn).unwrap(), Some(old));
    // On again: counting starts now, not at the old start.
    s.reconfigure(Settings::default());
    s.flush();
    let h = s.list_hits(0).unwrap();
    assert!(h.counted_since_ms.unwrap() >= now_hour);
}

#[test]
fn forgotten_lists_lose_their_hits() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let conn = store::open(s.path()).unwrap();
    let mut c = Counts::default();
    c.lists.insert(1, ListCount { hits: 5, sole: 5 });
    c.lists.insert(2, ListCount { hits: 3, sole: 0 });
    store::save_hour(&conn, floor(now - 3 * HOUR_MS, HOUR_MS), &c).unwrap();
    s.record(decided(now, "||a^", Some(1), &[2]));
    s.flush();
    let h = s.list_hits(now - 6 * HOUR_MS).unwrap();
    assert_eq!(h.lists[&1].hits, 6);

    s.forget_lists(vec![1]);
    s.flush();
    let h = s.list_hits(now - 6 * HOUR_MS).unwrap();
    assert!(!h.lists.contains_key(&1), "{:?}", h.lists);
    assert_eq!(h.lists[&2].hits, 4);
    // Hits for the id counted from now on are its own.
    s.record(decided(now, "||b^", Some(1), &[]));
    s.flush();
    assert_eq!(
        s.list_hits(now - 6 * HOUR_MS).unwrap().lists[&1],
        ListCount { hits: 1, sole: 1 }
    );
}

#[test]
fn rule_hits_group_by_rule() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    for _ in 0..3 {
        s.record(decided(now, "||a^", Some(1), &[2]));
    }
    s.record(decided(now, "||b^", Some(2), &[]));
    s.record(decided(now - 3 * DAY_MS, "||old^", Some(2), &[]));
    s.record(entry(now, "192.0.2.1", "fine.test", Kind::Recursive));
    s.flush();
    let rows = s.rule_hits(now - DAY_MS, 10).unwrap();
    assert_eq!(
        rows,
        [
            RuleHits {
                rule: "||a^".into(),
                list: 1,
                count: 3
            },
            RuleHits {
                rule: "||b^".into(),
                list: 2,
                count: 1
            }
        ]
    );
    assert_eq!(s.rule_hits(now - DAY_MS, 1).unwrap().len(), 1);
}

#[test]
fn insert_returns_increasing_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = store::open(&dir.path().join("q.db")).unwrap();
    let batch: Vec<Box<Entry>> = (0..3)
        .map(|i| Box::new(entry(i, "192.0.2.1", "a.test", Kind::Recursive)))
        .collect();
    let first = store::insert(&mut c, &batch).unwrap();
    let second = store::insert(&mut c, &batch).unwrap();
    assert_eq!(first.len(), 3);
    assert!(first.windows(2).all(|w| w[0] < w[1]));
    assert!(second[0] > first[2]);
}

#[test]
fn matcher_agrees_with_search() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let names = [
        "www.example.com",
        "WWW.Example.org",
        "ads.test",
        "100%_sure.test",
        "a_b.test",
        "mail.google.com",
        "x.y.z.local",
    ];
    let kinds = [
        Kind::Recursive,
        Kind::Cached,
        Kind::Blocked,
        Kind::Rewritten,
        Kind::Refused,
        Kind::Authoritative,
        Kind::Dropped,
    ];
    for i in 0..30usize {
        let mut e = entry(
            1_000 + i as i64,
            ["192.0.2.1", "192.0.2.22", "2001:db8::5"][i % 3],
            names[i % names.len()],
            kinds[i % kinds.len()],
        );
        e.client_name = [None, Some("Laptop"), Some("kid_phone")][i % 3].map(Into::into);
        e.dns_client_id = [None, None, Some("Kid-Phone")][(i + 1) % 3].map(Into::into);
        e.group = [None, Some("Kids"), Some("lab-1"), Some("100%")][i % 4].map(Into::into);
        e.qtype = ["A", "AAAA", "MX"][i % 3].into();
        e.protocol = ["udp", "tcp", "tls", "https"][i % 4].into();
        e.upstream = [None, Some("9.9.9.9"), Some("dns.google")][i % 3].map(Into::into);
        e.dnssec = [None, Some(true), Some(false)][i % 3];
        if i % 5 == 0 {
            e.reason = Some("allow_list".into());
        }
        s.record(e);
    }
    s.flush();
    let all = s.search(&Search::default()).unwrap().entries;
    assert_eq!(all.len(), 30);
    fn set(k: &str, v: &str) -> Search {
        let v = Some(v.to_string());
        let mut s = Search::default();
        match k {
            "client" => s.client = v,
            "group" => s.group = v,
            "name" => s.name = v,
            "qtype" => s.qtype = v,
            "rcode" => s.rcode = v,
            "kind" => s.kind = v,
            "protocol" => s.protocol = v,
            "upstream" => s.upstream = v,
            "dnssec" => s.dnssec = v,
            _ => unreachable!(),
        }
        s
    }
    let table = [
        ("client", "192.0.2.1"),
        ("client", "192.0.2.*"),
        ("client", "192.0.2.?"),
        ("client", "laptop"),
        ("client", "Laptop"),
        ("client", "*top"),
        ("client", "kid_*"),
        ("client", "Kid-Phone"),
        ("client", "kid-*"),
        ("client", " 2001:db8::5 "),
        ("group", "kids"),
        ("group", "KIDS"),
        ("group", "lab-*"),
        ("group", "1%"),
        ("group", "100%"),
        ("name", "example"),
        ("name", "EXAMPLE.COM."),
        ("name", "*.google.com"),
        ("name", "%"),
        ("name", "a_b"),
        ("name", "?.y.*"),
        ("qtype", "aaaa"),
        ("rcode", "refused"),
        ("protocol", "TLS"),
        ("upstream", "google"),
        ("upstream", "9.9.9.?"),
        ("dnssec", "validated"),
        ("dnssec", "unvalidated"),
        ("kind", "filtered"),
        ("kind", "allowed"),
        ("kind", "cached"),
        ("kind", ""),
        ("client", ""),
    ];
    for (k, v) in table {
        let q = set(k, v);
        let want: Vec<i64> = s.search(&q).unwrap().entries.iter().map(|e| e.id).collect();
        let m = q.matcher().unwrap();
        let got: Vec<i64> = all.iter().filter(|r| m.matches(r)).map(|r| r.id).collect();
        assert_eq!(got, want, "{k}={v:?}");
    }
    let mixed = Search {
        client: Some("192.0.2.*".into()),
        kind: Some("filtered".into()),
        qtype: Some("a".into()),
        before: Some(5),
        limit: Some(1),
        ..Search::default()
    };
    let m = mixed.matcher().unwrap();
    let unpaged = Search {
        before: None,
        limit: Some(1000),
        ..mixed
    };
    let want: Vec<i64> = s
        .search(&unpaged)
        .unwrap()
        .entries
        .iter()
        .map(|e| e.id)
        .collect();
    let got: Vec<i64> = all.iter().filter(|r| m.matches(r)).map(|r| r.id).collect();
    assert_eq!(got, want);
    assert!(!want.is_empty());
    assert!(set("kind", "bogus").matcher().is_err());
    assert!(set("dnssec", "bogus").matcher().is_err());
}

#[derive(Default)]
struct TestSink {
    wanted: std::sync::atomic::AtomicBool,
    rows: Mutex<Vec<LogRow>>,
    calls: std::sync::atomic::AtomicUsize,
}

impl LiveSink for TestSink {
    fn wanted(&self) -> bool {
        self.wanted.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn publish(&self, rows: Vec<LogRow>) {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.rows.lock().unwrap().extend(rows);
    }
    fn cleared(&self) {}
}

fn sink_setup(settings: Settings) -> (tempfile::TempDir, Arc<Stats>, Arc<TestSink>) {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), settings).unwrap();
    let sink = Arc::new(TestSink::default());
    sink.wanted.store(true, std::sync::atomic::Ordering::SeqCst);
    s.set_live_sink(sink.clone());
    (dir, s, sink)
}

#[test]
fn the_sink_gets_the_stored_rows() {
    let mut settings = Settings::default();
    settings.query_log.anonymize_client_ip = true;
    settings.query_log.ignored = vec!["secret.test".into()];
    let (_d, s, sink) = sink_setup(settings);
    s.record(entry(1, "192.0.2.77", "a.test", Kind::Recursive));
    s.record(entry(2, "192.0.2.78", "secret.test", Kind::Recursive));
    s.record(Entry {
        log: false,
        ..entry(3, "192.0.2.79", "private.test", Kind::Recursive)
    });
    s.record(entry(4, "192.0.2.80", "b.test", Kind::Blocked));
    s.flush();
    let stored = s.search(&Search::default()).unwrap().entries;
    let mut want = stored.clone();
    want.reverse();
    let got = sink.rows.lock().unwrap().clone();
    assert_eq!(got, want);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].client, "192.0.2.0");
}

#[test]
fn the_sink_is_silent_when_unwanted_or_the_log_is_off() {
    let (_d, s, sink) = sink_setup(Settings::default());
    sink.wanted
        .store(false, std::sync::atomic::Ordering::SeqCst);
    s.record(entry(1, "192.0.2.1", "a.test", Kind::Recursive));
    s.flush();
    assert_eq!(sink.calls.load(std::sync::atomic::Ordering::SeqCst), 0);

    let mut off = Settings::default();
    off.query_log.enabled = false;
    let (_d, s, sink) = sink_setup(off);
    s.record(entry(1, "192.0.2.1", "a.test", Kind::Recursive));
    s.flush();
    assert_eq!(sink.calls.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn like_follows_sqlite() {
    use store::like as l;
    assert!(l("a%c", "ABC"));
    assert!(l("a_c", "abc"));
    assert!(!l("a_c", "ac"));
    assert!(l("%", ""));
    assert!(l("100\\%", "100%"));
    assert!(!l("100\\%", "1000"));
    assert!(l("%b%b", "abcb"));
    assert!(!l("%b%b", "abc"));
    assert!(l("é_", "éx"));
}

#[test]
fn ids_continue_above_the_old_ones_after_a_clear_and_a_restart() {
    use std::sync::Mutex as M;
    #[derive(Default)]
    struct Spy(M<Vec<String>>);
    impl LiveSink for Spy {
        fn wanted(&self) -> bool {
            true
        }
        fn publish(&self, rows: Vec<LogRow>) {
            let ids: Vec<String> = rows.iter().map(|r| r.id.to_string()).collect();
            self.0.lock().unwrap().push(ids.join(","));
        }
        fn cleared(&self) {
            self.0.lock().unwrap().push("cleared".into());
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let spy = Arc::new(Spy::default());
    s.set_live_sink(spy.clone());
    let now = now_ms();
    for i in 0..3 {
        s.record(entry(now - i, "192.0.2.1", "a.test", Kind::Recursive));
    }
    s.flush();
    let old_max = s.search(&Search::default()).unwrap().entries[0].id;
    assert_eq!(old_max, 3);

    s.clear_log();
    s.record(entry(now, "192.0.2.1", "b.test", Kind::Recursive));
    s.flush();
    let rows = s.search(&Search::default()).unwrap().entries;
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].id > old_max,
        "ids go on above {old_max}: {}",
        rows[0].id
    );
    assert_eq!(rows[0].id, 4);
    assert_eq!(*spy.0.lock().unwrap(), ["1,2,3", "cleared", "4"]);

    // Also when the log is empty at a restart.
    s.clear_log();
    s.shutdown();
    drop(s);
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.record(entry(now, "192.0.2.1", "c.test", Kind::Recursive));
    s.flush();
    assert_eq!(s.search(&Search::default()).unwrap().entries[0].id, 5);
}

fn flow(c: &FlowReport, group: Option<&str>, kind: Kind) -> Vec<FlowCount> {
    c.flows
        .iter()
        .filter(|f| f.group.as_deref() == group && f.kind == kind)
        .cloned()
        .collect()
}

#[test]
fn flows_are_counted_and_survive_the_hour() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let earlier = floor(now, HOUR_MS) - HOUR_MS / 2;
    s.record(Entry {
        group: Some("kids".into()),
        rcode: "NXDOMAIN".into(),
        ..entry(earlier, "192.0.2.1", "ads.test", Kind::Blocked)
    });
    s.record(Entry {
        upstream: Some("1.1.1.1:53".into()),
        ..entry(earlier + 1, "192.0.2.1", "a.test", Kind::Recursive)
    });
    s.record(Entry {
        upstream: Some("1.1.1.1:53".into()),
        ..entry(now - 3, "192.0.2.1", "a.test", Kind::Recursive)
    });
    s.record(Entry {
        upstream: Some("1.1.1.1:53".into()),
        ..entry(now - 2, "192.0.2.1", "a.test", Kind::Cached)
    });
    s.record(Entry {
        rcode: "NOERROR".into(),
        ..entry(now - 1, "192.0.2.1", "d.test", Kind::Dropped)
    });
    s.flush();

    let r = s.flows(Span::Day).unwrap();
    assert!(r.enabled);
    assert_eq!(r.total, 5);
    assert_eq!(r.other, 0);
    assert_eq!(
        flow(&r, Some("kids"), Kind::Blocked),
        [FlowCount {
            group: Some("kids".into()),
            kind: Kind::Blocked,
            upstream: None,
            rcode: Some("NXDOMAIN".into()),
            count: 1,
        }]
    );
    let rec = flow(&r, None, Kind::Recursive);
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].upstream.as_deref(), Some("1.1.1.1:53"));
    assert_eq!(rec[0].count, 2, "both hours");
    let cached = flow(&r, None, Kind::Cached);
    assert_eq!(cached[0].upstream, None, "only recursive answers have one");
    assert_eq!(cached[0].rcode.as_deref(), Some("NOERROR"));
    let dropped = flow(&r, None, Kind::Dropped);
    assert_eq!(dropped[0].rcode, None);
    assert_eq!(r.flows[0].count, 2, "most queries first");
}

#[test]
fn cut_flows_without_an_upstream_keep_it_empty() {
    let now = now_ms();
    let mut c = Counts::default();
    c.add(&entry(now, "192.0.2.1", "ads.test", Kind::Blocked));
    for i in 0..20_000 {
        for _ in 0..2 {
            c.add(&Entry {
                upstream: Some(format!("10.{}.{}.1:53", i / 250, i % 250)),
                ..entry(now, "192.0.2.1", "a.test", Kind::Recursive)
            });
        }
    }
    assert!(c.flows.len() < 20_001, "the list was cut");
    assert_eq!(c.flows.values().sum::<u64>(), 40_001, "no query is lost");
    assert_eq!(
        c.flows["\tblocked\t\tNOERROR"], 1,
        "the empty upstream stays"
    );
    assert!(!c.flows.contains_key("\tblocked\t*\tNOERROR"));
    assert!(c.flows.contains_key("\trecursive\t*\tNOERROR"));
}

#[test]
fn cut_flows_are_folded_into_other_upstreams() {
    let now = now_ms();
    let mut c = Counts::default();
    for i in 0..20_001 {
        c.add(&Entry {
            upstream: Some(format!("10.{}.{}.1:53", i / 250, i % 250)),
            ..entry(now, "192.0.2.1", "a.test", Kind::Recursive)
        });
    }
    assert!(c.flows.len() < 20_001, "the list was cut");
    assert_eq!(c.flows.values().sum::<u64>(), 20_001, "no query is lost");
    let other = c.flows["\trecursive\t*\tNOERROR"];
    assert_eq!(other, 20_001 - (c.flows.len() as u64 - 1));

    let mut more = Counts::default();
    more.merge(&c);
    more.compact(100);
    assert!(more.flows.len() <= 101);
    assert_eq!(more.flows.values().sum::<u64>(), 20_001);

    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let conn = store::open(s.path()).unwrap();
    store::save_hour(&conn, floor(now, HOUR_MS) - HOUR_MS, &more).unwrap();
    let r = s.flows(Span::Day).unwrap();
    assert_eq!(r.total, 20_001);
    assert_eq!(
        r.flows.iter().map(|f| f.count).sum::<u64>() + r.other,
        20_001
    );
    assert!(r.flows.iter().any(|f| f.upstream.as_deref() == Some("*")));
}

#[test]
fn heatmap_network_client_name() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let cur = floor(now, HOUR_MS);
    s.record(entry(
        cur - 3 * HOUR_MS,
        "192.0.2.1",
        "a.test",
        Kind::Recursive,
    ));
    s.record(entry(
        cur - 3 * HOUR_MS,
        "192.0.2.2",
        "ads.test",
        Kind::Blocked,
    ));
    s.record(entry(cur - HOUR_MS, "192.0.2.2", "b.test", Kind::Recursive));
    s.record(entry(now, "192.0.2.1", "a.test", Kind::Recursive));
    s.record(entry(now, "192.0.2.1", "ads.test", Kind::Blocked));
    s.flush();

    let h = s.heatmap(HeatScope::Network, None, 1).unwrap();
    assert!(h.enabled && h.key.is_none());
    assert_eq!((h.hours, h.queries.len(), h.blocked.len()), (24, 24, 24));
    assert_eq!(h.start_ms, cur - 23 * HOUR_MS);
    let at = |ago: usize| 23 - ago;
    assert_eq!(h.queries[at(0)], Some(2));
    assert_eq!(h.blocked[at(0)], Some(1));
    assert_eq!(h.queries[at(1)], Some(1));
    assert_eq!(h.queries[at(2)], None, "no row stored for the hour");
    assert_eq!((h.queries[at(3)], h.blocked[at(3)]), (Some(2), Some(1)));

    let c = s.heatmap(HeatScope::Client, Some("192.0.2.1"), 1).unwrap();
    assert_eq!(c.key.as_deref(), Some("192.0.2.1"));
    assert_eq!((c.queries[at(0)], c.blocked[at(0)]), (Some(2), Some(1)));
    assert_eq!(
        (c.queries[at(1)], c.blocked[at(1)]),
        (Some(0), Some(0)),
        "absent from an hour with a row"
    );
    assert_eq!((c.queries[at(3)], c.blocked[at(3)]), (Some(1), Some(0)));
    assert_eq!(c.queries[at(2)], None);

    let n = s.heatmap(HeatScope::Name, Some("ads.test"), 2).unwrap();
    assert_eq!(n.hours, 48);
    assert_eq!((n.queries[47], n.blocked[47]), (Some(1), Some(1)));
    assert_eq!((n.queries[47 - 3], n.blocked[47 - 3]), (Some(1), Some(1)));
    assert_eq!(n.queries[47 - 1], Some(0));
    assert_eq!(n.queries[0], None);
}

#[test]
fn heatmap_unknown_when_the_list_was_cut() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let cur = floor(now_ms(), HOUR_MS);
    let conn = store::open(s.path()).unwrap();
    let mut c = Counts {
        total: 1_500,
        blocked: 7,
        ..Counts::default()
    };
    for i in 0..1_000 {
        c.clients.insert(format!("10.0.{}.{}", i / 250, i % 250), 1);
    }
    store::save_hour(&conn, cur - 2 * HOUR_MS, &c).unwrap();
    let k = s.heatmap(HeatScope::Client, Some("192.0.2.1"), 1).unwrap();
    assert_eq!(k.queries[21], None, "the key may have been cut");
    assert_eq!(k.blocked[21], Some(0), "that list is short");
    let present = s.heatmap(HeatScope::Client, Some("10.0.0.3"), 1).unwrap();
    assert_eq!(present.queries[21], Some(1));
    let net = s.heatmap(HeatScope::Network, None, 1).unwrap();
    assert_eq!((net.queries[21], net.blocked[21]), (Some(1_500), Some(7)));
}

#[test]
fn client_bins_bins_and_truncates() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let base = now - 3 * HOUR_MS;
    let bin = HOUR_MS;
    let slow = |t, q: &str| Entry {
        elapsed_us: 600_000,
        ..entry(t, "192.0.2.1", q, Kind::Recursive)
    };
    s.record(entry(base + 10, "192.0.2.1", "a.test", Kind::Recursive));
    s.record(entry(base + 20, "192.0.2.1", "a.test", Kind::Blocked));
    s.record(entry(base + 30, "192.0.2.2", "a.test", Kind::Recursive));
    s.record(slow(base + bin + 10, "b.test"));
    s.record(entry(
        base + bin + 20,
        "192.0.2.1",
        "a.test",
        Kind::Recursive,
    ));
    s.record(entry(base + bin + 30, "192.0.2.1", "a.test", Kind::Blocked));
    s.record(entry(
        base + bin + 40,
        "192.0.2.1",
        "a.test",
        Kind::Recursive,
    ));
    s.record(entry(
        base + 2 * bin + 10,
        "192.0.2.1",
        "a.test",
        Kind::Recursive,
    ));
    s.record(entry(
        base + 2 * bin + 20,
        "192.0.2.2",
        "b.test",
        Kind::Recursive,
    ));
    s.record(entry(
        base + 2 * bin + 30,
        "192.0.2.1",
        "b.test",
        Kind::Recursive,
    ));
    s.flush();

    let t = s.timeline_rows("192.0.2.1", base, bin, 100).unwrap();
    let mut rows = t.rows.clone();
    rows.sort();
    assert_eq!(
        rows,
        [
            ("a.test".to_string(), 0, 2, 1, 0),
            ("a.test".to_string(), 1, 3, 1, 0),
            ("a.test".to_string(), 2, 1, 0, 0),
            ("b.test".to_string(), 1, 1, 0, 1),
            ("b.test".to_string(), 2, 1, 0, 0),
        ]
    );
    assert_eq!(t.read, 8);
    assert_eq!(t.covered_from_ms, None);
    assert!(t.oldest_ms.is_some_and(|o| o <= base + 10));

    let cut = s.timeline_rows("192.0.2.1", base, bin, 4).unwrap();
    assert_eq!(cut.read, 4);
    assert_eq!(
        cut.covered_from_ms,
        Some(base + bin + 30),
        "the fourth newest row"
    );
    assert!(
        s.timeline_rows("192.0.2.1", now + HOUR_MS, bin, 100)
            .unwrap()
            .rows
            .is_empty()
    );

    let conn = store::open_read_only(s.path()).unwrap();
    let plan: Vec<String> = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {}", store::CLIENT_BINS_SQL))
        .unwrap()
        .query_map(
            rusqlite::params!["192.0.2.1", base, 100, 1, bin, store::SLOW_US],
            |r| r.get::<_, String>(3),
        )
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(
        plan.iter()
            .any(|p| p.contains("queries_client") && p.contains("client=? AND id>?")),
        "{plan:?}"
    );
}

#[test]
fn counts_by_client_and_group_id() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    let earlier = floor(now, HOUR_MS) - HOUR_MS / 2;
    let who = |t, kind, client: Option<&str>, group: Option<&str>| Entry {
        client_id: client.map(Arc::from),
        group_id: group.map(Arc::from),
        ..entry(t, "192.0.2.1", "a.test", kind)
    };
    s.record(who(earlier, Kind::Blocked, Some("c1"), Some("g1")));
    s.record(who(earlier + 1, Kind::Recursive, Some("c1"), Some("g1")));
    s.record(who(now - 2, Kind::Recursive, None, Some("g1")));
    s.record(who(now - 1, Kind::Blocked, Some("c2"), None));
    s.flush();

    let c = s.span_counts(Span::Day).unwrap();
    let get = |t: &Tally, k: &str| t.get(k).copied().unwrap_or(0);
    assert_eq!(get(&c.client_ids, "c1"), 2);
    assert_eq!(get(&c.blocked_client_ids, "c1"), 1);
    assert_eq!(get(&c.client_ids, "c2"), 1);
    assert_eq!(get(&c.group_ids, "g1"), 3);
    assert_eq!(get(&c.blocked_group_ids, "g1"), 1);
    assert_eq!(get(&c.blocked_group_ids, "g2"), 0);

    let (between, since, until) = s.counts_between(earlier, now).unwrap();
    assert_eq!(get(&between.group_ids, "g1"), 3);
    assert!(since <= earlier && until > now);
    assert!(s.counts_between(now, earlier).is_err());

    // Hours saved before the fields existed still parse.
    let old: Counts = serde_json::from_str(r#"{"total": 3, "clients": {"a": 3}}"#).unwrap();
    assert_eq!((old.total, old.client_ids.len()), (3, 0));
    let mut merged = Counts::default();
    merged.merge(&c);
    merged.merge(&c);
    assert_eq!(get(&merged.group_ids, "g1"), 6);
    let round: Counts = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
    assert_eq!(get(&round.client_ids, "c1"), 2);
}

/// The query the rollup replaced, as a reference (ordered like the new one).
const ACTIVITY_REFERENCE_SQL: &str = "SELECT client,
        (SELECT q2.client_name FROM queries q2 WHERE q2.client = q.client
         ORDER BY q2.id DESC LIMIT 1),
        COUNT(*), SUM(kind = 'blocked'), MIN(time), MAX(time)
     FROM queries q WHERE time >= ?1 GROUP BY client ORDER BY MAX(time) DESC, client LIMIT ?2";

fn reference_activity(c: &rusqlite::Connection, since: i64, limit: u32) -> Vec<ClientActivity> {
    let mut st = c.prepare(ACTIVITY_REFERENCE_SQL).unwrap();
    st.query_map(rusqlite::params![since, limit], |r| {
        Ok(ClientActivity {
            client: r.get(0)?,
            client_name: r.get(1)?,
            queries: r.get::<_, i64>(2)? as u64,
            blocked: r.get::<_, Option<i64>>(3)?.unwrap_or(0) as u64,
            first_ms: r.get(4)?,
            last_ms: r.get(5)?,
        })
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// `n` pseudo-random entries over `hours` hours from `start`, in time order, with 20 clients
/// whose names change and sometimes go missing; equal times happen.
fn fixture(start: i64, hours: i64, n: usize) -> Vec<Entry> {
    let mut x: u64 = 0x2545_F491_4F6C_DD1D;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut times: Vec<i64> = (0..n)
        .map(|_| start + (next() % (hours * HOUR_MS) as u64) as i64 / 1000 * 1000)
        .collect();
    times.sort_unstable();
    times
        .into_iter()
        .map(|t| {
            let c = next() % 20;
            let kind = if next() % 4 == 0 {
                Kind::Blocked
            } else {
                Kind::Recursive
            };
            let mut e = entry(t, &format!("192.0.2.{}", c + 1), "a.test", kind);
            e.client_name = match next() % 3 {
                0 => None,
                1 => Some(format!("name-{c}-a")),
                _ => Some(format!("name-{c}-b")),
            };
            e
        })
        .collect()
}

fn insert_all(c: &mut rusqlite::Connection, rows: &[Entry]) {
    for part in rows.chunks(500) {
        let part: Vec<Box<Entry>> = part.iter().cloned().map(Box::new).collect();
        store::insert(c, &part).unwrap();
    }
}

fn rollup_rows(c: &rusqlite::Connection) -> i64 {
    c.query_row("SELECT COUNT(*) FROM client_hours", [], |r| r.get(0))
        .unwrap()
}

fn same_activity(c: &rusqlite::Connection, sinces: &[i64]) {
    for &since in sinces {
        for limit in [1, 5, 10_000] {
            assert_eq!(
                store::client_activity(c, since, limit).unwrap(),
                reference_activity(c, since, limit),
                "since {since}, limit {limit}"
            );
        }
    }
}

type RollRow = (i64, String, i64, i64, i64, i64, Option<String>);

/// The per-client hours straight from the log.
fn direct_hours(c: &rusqlite::Connection) -> Vec<RollRow> {
    let mut st = c
        .prepare(
            "SELECT (time - time % 3600000), client, COUNT(*), SUM(kind = 'blocked'), MIN(time),
                    MAX(time),
                    (SELECT q2.client_name FROM queries q2 WHERE q2.client = q.client
                     AND q2.time - q2.time % 3600000 = q.time - q.time % 3600000
                     ORDER BY q2.time DESC, q2.id DESC LIMIT 1)
             FROM queries q GROUP BY 1, 2 ORDER BY 1, 2",
        )
        .unwrap();
    st.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
        ))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The rollup, as stored.
fn rolled_hours(c: &rusqlite::Connection) -> Vec<RollRow> {
    let mut st = c
        .prepare(
            "SELECT hour, client, queries, blocked, first_ms, last_ms, last_name
             FROM client_hours ORDER BY 1, 2",
        )
        .unwrap();
    st.query_map([], |r| {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
        ))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

#[test]
fn client_hours_follow_inserts() {
    let dir = tempfile::tempdir().unwrap();
    let mut settings = Settings::default();
    let s = Stats::open(dir.path(), settings.clone()).unwrap();
    let base = floor(now_ms(), HOUR_MS) - 5 * HOUR_MS;
    for i in 0..30 {
        let kind = if i % 4 == 0 {
            Kind::Blocked
        } else {
            Kind::Recursive
        };
        let mut e = entry(
            base + i * 20 * 60_000 + 7,
            &format!("192.0.2.{}", i % 3 + 1),
            "a.test",
            kind,
        );
        e.client_name = (i % 5 != 0).then(|| format!("name-{}", i / 7));
        s.record(e);
    }
    s.flush();
    settings.query_log.anonymize_client_ip = true;
    assert!(s.reconfigure(settings));
    for i in 0..6 {
        s.record(entry(
            base + 4 * HOUR_MS + i * 1000,
            "198.51.100.77",
            "a.test",
            Kind::Blocked,
        ));
    }
    s.flush();

    let c = store::open_read_only(s.path()).unwrap();
    let direct = direct_hours(&c);
    let rolled = rolled_hours(&c);
    assert!(rolled.len() > 6);
    assert!(rolled.iter().any(|r| r.1 == "198.51.100.0" && r.2 == 6));
    assert_eq!(rolled, direct);
}

#[test]
fn client_activity_matches_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = store::open(&dir.path().join("querylog.db")).unwrap();
    let start = floor(1_800_000_000_000, HOUR_MS) + 17 * 60_000;
    let rows = fixture(start, 30, 5000);
    insert_all(&mut c, &rows);
    let last = rows.last().unwrap().time_ms;
    same_activity(
        &c,
        &[
            0,
            start - 1,
            start + 1,
            floor(start, HOUR_MS) + 5 * HOUR_MS,
            floor(start, HOUR_MS) + 5 * HOUR_MS + 1,
            start + 12 * HOUR_MS + 1_234_567,
            floor(last, HOUR_MS),
            last,
            last + 1,
            last + 10 * HOUR_MS,
        ],
    );
    assert!(
        store::client_activity(&c, last + 1, 100)
            .unwrap()
            .is_empty()
    );
    assert_eq!(store::client_activity(&c, 0, 100).unwrap().len(), 20);

    // Many rows share a second: the name of the later row wins, and equal times sort by address.
    let dir = tempfile::tempdir().unwrap();
    let mut c = store::open(&dir.path().join("querylog.db")).unwrap();
    let rows = fixture(start, 2, 3000);
    insert_all(&mut c, &rows);
    same_activity(
        &c,
        &[0, start, floor(start, HOUR_MS) + HOUR_MS, start + 1_800_000],
    );
}

#[test]
fn client_activity_plan() {
    let dir = tempfile::tempdir().unwrap();
    let c = store::open(&dir.path().join("querylog.db")).unwrap();
    let plan = |sql: &str, n: usize| -> Vec<String> {
        let params: Vec<i64> = vec![0; n];
        c.prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
            .unwrap()
            .query_map(rusqlite::params_from_iter(params), |r| {
                r.get::<_, String>(3)
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    let hours = plan(store::ACTIVITY_HOURS_SQL, 1);
    assert!(
        hours
            .iter()
            .any(|p| p.contains("client_hours") && p.contains("hour>?")),
        "{hours:?}"
    );
    assert!(!hours.iter().any(|p| p.contains("SCAN")), "{hours:?}");
    let head = plan(store::ACTIVITY_HEAD_SQL, 2);
    assert!(
        head.iter()
            .any(|p| p.contains("queries_time") && p.contains("time>? AND time<?")),
        "{head:?}"
    );
    assert!(!head.iter().any(|p| p.contains("SCAN")), "{head:?}");
    assert!(!head.iter().any(|p| p.contains("TEMP B-TREE")), "{head:?}");
}

/// Turns a log into what v0.3.1 left: no `client_hours`.
fn as_before_the_rollup(path: &Path) {
    let c = rusqlite::Connection::open(path).unwrap();
    c.execute_batch(
        "DROP TABLE client_hours;
         DELETE FROM stats_meta WHERE key IN ('client_hours_below', 'client_hours_id');",
    )
    .unwrap();
}

fn mark(c: &rusqlite::Connection) -> Option<i64> {
    c.query_row(
        "SELECT value FROM stats_meta WHERE key = 'client_hours_below'",
        [],
        |r| r.get(0),
    )
    .ok()
}

#[test]
fn old_logs_are_backfilled() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    let rows = fixture(1_800_000_000_000, 30, 5000);
    {
        let mut c = store::open(&path).unwrap();
        insert_all(&mut c, &rows);
    }
    as_before_the_rollup(&path);
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.flush();
    let c = store::open_read_only(&path).unwrap();
    assert_eq!(mark(&c), None);
    same_activity(&c, &[0, rows[2500].time_ms, rows[4000].time_ms]);
    assert_eq!(s.client_activity(0, 100).unwrap().len(), 20);
    drop(s);

    // Stopped half way (the mark says where), then picked up by the next start.
    as_before_the_rollup(&path);
    {
        let mut w = store::open(&path).unwrap();
        assert_eq!(mark(&w), Some(5001));
        let (read, steps) = store::backfill_chunks(&mut w, 700, 3).unwrap().unwrap();
        assert_eq!((read, steps), (2100, 3));
        assert_eq!(mark(&w), Some(5001 - 2100));
        assert!(rollup_rows(&w) > 0);
    }
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.flush();
    assert_eq!(mark(&c), None);
    same_activity(&c, &[0, rows[100].time_ms, rows[4000].time_ms]);
    drop(s);

    // A log with no rows has nothing to build.
    let empty = tempfile::tempdir().unwrap();
    let s = Stats::open(empty.path(), Settings::default()).unwrap();
    s.flush();
    let c = store::open_read_only(s.path()).unwrap();
    assert_eq!((mark(&c), rollup_rows(&c)), (None, 0));
}

#[test]
fn a_long_build_leaves_the_writer_serving() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    let rows = fixture(1_800_000_000_000, 48, 200_000);
    {
        let mut c = store::open(&path).unwrap();
        insert_all(&mut c, &rows);
    }
    as_before_the_rollup(&path);
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    // The first pass builds a few chunks only: a flush is answered before the build ends.
    s.flush();
    let c = store::open_read_only(&path).unwrap();
    assert!(mark(&c).is_some(), "built in one pass");
    let started = std::time::Instant::now();
    while mark(&c).is_some() {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(60),
            "never finished"
        );
        s.flush();
    }
    same_activity(&c, &[0, rows[50_000].time_ms, rows[150_000].time_ms]);

    // An older build that emptied the log leaves no clients behind.
    drop(s);
    {
        let w = store::open(&path).unwrap();
        w.execute("DELETE FROM queries", []).unwrap();
    }
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.flush();
    assert_eq!(rollup_rows(&c), 0);
    assert!(s.client_activity(0, 100).unwrap().is_empty());
}

#[test]
fn pruning_keeps_client_hours_exact() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = store::open(&dir.path().join("querylog.db")).unwrap();
    let now = 1_800_000_000_000 + 23 * 60_000 + 4_567;
    let rows = fixture(now - 72 * HOUR_MS, 72, 5000);
    insert_all(&mut c, &rows);
    let mut settings = Settings::default();
    settings.query_log.retention_days = 1;
    store::clean(&c, &settings, now).unwrap();
    let kept: i64 = c
        .query_row("SELECT COUNT(*) FROM queries", [], |r| r.get(0))
        .unwrap();
    assert!((1000..4000).contains(&kept), "{kept}");
    assert!(
        c.query_row("SELECT MIN(time) >= ?1 FROM queries", [now - DAY_MS], |r| {
            r.get::<_, bool>(0)
        })
        .unwrap()
    );
    same_activity(&c, &[0, now - 30 * HOUR_MS, now - 10 * HOUR_MS]);

    settings.query_log.max_entries = Some(700);
    store::clean(&c, &settings, now).unwrap();
    assert_eq!(
        c.query_row("SELECT COUNT(*) FROM queries", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        700
    );
    same_activity(&c, &[0, now - 30 * HOUR_MS, now - 3 * HOUR_MS]);

    settings.query_log.max_entries = None;
    store::clean(&c, &settings, now + 3 * DAY_MS).unwrap();
    assert_eq!(rollup_rows(&c), 0, "an emptied log leaves no totals");
}

/// A row as an older build stored it: in the log, not in the rollup.
fn insert_unrolled(c: &rusqlite::Connection, id: i64, time: i64, client: &str) {
    c.execute(
        "INSERT INTO queries (id, time, client, protocol, qname, qtype, rcode, kind, elapsed_us)
         VALUES (?1, ?2, ?3, 'udp', 'a.test', 'A', 'NOERROR', 'recursive', 1)",
        rusqlite::params![id, time, client],
    )
    .unwrap();
}

fn state(c: &rusqlite::Connection, key: &str) -> Option<i64> {
    c.query_row("SELECT value FROM stats_meta WHERE key = ?1", [key], |r| {
        r.get(0)
    })
    .ok()
}

#[test]
fn pruning_by_id_with_a_clock_step() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = store::open(&dir.path().join("querylog.db")).unwrap();
    let base = floor(1_800_000_000_000, HOUR_MS);
    let mut rows = vec![entry(
        base + 10 * HOUR_MS + 5,
        "192.0.2.9",
        "a.test",
        Kind::Recursive,
    )];
    rows.extend(fixture(base, 3, 300));
    rows.push(entry(
        base - 5 * HOUR_MS + 9,
        "192.0.2.8",
        "a.test",
        Kind::Blocked,
    ));
    insert_all(&mut c, &rows);
    assert_eq!(rolled_hours(&c), direct_hours(&c));
    assert!(rolled_hours(&c).iter().any(|r| r.0 == base + 10 * HOUR_MS));

    let mut settings = Settings::default();
    settings.query_log.max_entries = Some(100);
    store::clean(&c, &settings, base + 20 * HOUR_MS).unwrap();
    let left: i64 = c
        .query_row("SELECT COUNT(*) FROM queries", [], |r| r.get(0))
        .unwrap();
    assert_eq!(left, 100);
    let rolled = rolled_hours(&c);
    assert!(
        rolled.iter().all(|r| r.0 != base + 10 * HOUR_MS),
        "the future-dated row is gone, and so is its hour"
    );
    assert!(rolled.iter().any(|r| r.0 == base - 5 * HOUR_MS));
    assert_eq!(rolled, direct_hours(&c));
}

#[test]
fn pruning_while_the_build_is_unfinished() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    let now = 1_800_000_000_000 + 23 * 60_000 + 4_567;
    let rows = fixture(now - 30 * HOUR_MS, 30, 5000);
    {
        let mut c = store::open(&path).unwrap();
        insert_all(&mut c, &rows);
    }
    as_before_the_rollup(&path);
    let mut c = store::open(&path).unwrap();
    store::backfill_chunks(&mut c, 700, 3).unwrap().unwrap();
    let below = mark(&c).unwrap();
    assert_eq!(below, 5001 - 2100);

    // The oldest hour kept holds rows below the mark, which are not in the rollup yet.
    let mut settings = Settings::default();
    settings.query_log.retention_days = 1;
    settings.query_log.max_entries = Some(3500);
    store::clean(&c, &settings, now).unwrap();
    let oldest: i64 = c
        .query_row("SELECT MIN(id) FROM queries", [], |r| r.get(0))
        .unwrap();
    assert!(oldest < below);
    assert_eq!(mark(&c), Some(below));
    store::backfill_client_hours(&mut c).unwrap().unwrap();
    assert_eq!(mark(&c), None);
    assert_eq!(rolled_hours(&c), direct_hours(&c));
    same_activity(&c, &[0, now - 20 * HOUR_MS, now - 5 * HOUR_MS]);
}

#[test]
fn a_rollup_without_state_is_rebuilt() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    let rows = fixture(1_800_000_000_000, 30, 3000);
    {
        let mut c = store::open(&path).unwrap();
        insert_all(&mut c, &rows);
        assert_eq!(state(&c, "client_hours_id"), Some(3000));
        assert_eq!(mark(&c), None);
    }
    // The table exists (half done, or from a build that did not finish), but nothing says what
    // it holds.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "DELETE FROM stats_meta WHERE key IN ('client_hours_below', 'client_hours_id')",
        )
        .unwrap();
    let mut c = store::open(&path).unwrap();
    assert_eq!(mark(&c), Some(3001));
    assert_eq!(rollup_rows(&c), 0);
    store::backfill_client_hours(&mut c).unwrap().unwrap();
    assert_eq!(rolled_hours(&c), direct_hours(&c));
    drop(c);

    // A consistent rollup is left alone.
    let c = store::open(&path).unwrap();
    assert_eq!(mark(&c), None);
    assert!(rollup_rows(&c) > 0);
}

#[test]
fn rows_from_an_older_build_are_rolled_up_again() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("querylog.db");
    let base = 1_800_000_000_000;
    {
        let mut c = store::open(&path).unwrap();
        insert_all(&mut c, &fixture(base, 10, 1000));
        // Downgrade: the older build adds rows and knows nothing of the rollup.
        insert_unrolled(&c, 1001, base + 11 * HOUR_MS, "192.0.2.50");
        insert_unrolled(&c, 1002, base + 11 * HOUR_MS + 1, "192.0.2.51");
        assert_ne!(rolled_hours(&c), direct_hours(&c));
    }
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.flush();
    let c = store::open_read_only(&path).unwrap();
    assert_eq!(mark(&c), None);
    assert_eq!(rolled_hours(&c), direct_hours(&c));
    assert_eq!(state(&c, "client_hours_id"), Some(1002));
    same_activity(&c, &[0, base + 11 * HOUR_MS]);
}

#[test]
fn clearing() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    s.record(entry(now - 2000, "192.0.2.1", "a.test", Kind::Recursive));
    s.record(entry(now - 1000, "192.0.2.2", "b.test", Kind::Blocked));
    s.flush();
    let before = s.client_activity(0, 100).unwrap();
    assert_eq!(before.len(), 2);
    s.clear_stats();
    assert_eq!(s.client_activity(0, 100).unwrap(), before);
    s.clear_log();
    assert!(s.client_activity(0, 100).unwrap().is_empty());
    let c = store::open_read_only(s.path()).unwrap();
    assert_eq!(rollup_rows(&c), 0);
}

#[test]
fn span_counts_never_read_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    let now = now_ms();
    for i in 0..4 {
        s.record(entry(
            now - 2000 + i,
            "192.0.2.1",
            "a.test",
            Kind::Recursive,
        ));
    }
    s.record(entry(now - 1000, "192.0.2.2", "b.test", Kind::Blocked));
    s.flush();
    store::open(s.path())
        .unwrap()
        .execute("DELETE FROM queries", [])
        .unwrap();
    for span in [Span::Day, Span::Week, Span::Month] {
        let c = s.span_counts(span).unwrap();
        assert_eq!(c.total, 5, "{span:?}");
        assert_eq!(c.clients.len(), 2);
        assert_eq!(s.span_counts_in(span).unwrap().0.total, 5);
    }
}

#[test]
fn reader_not_held_by_a_long_read() {
    let dir = tempfile::tempdir().unwrap();
    let s = Stats::open(dir.path(), Settings::default()).unwrap();
    s.record(entry(
        now_ms() - 1000,
        "192.0.2.1",
        "a.test",
        Kind::Recursive,
    ));
    s.flush();
    let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let holder = s.clone();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            let r = holder.reader().unwrap();
            r.execute_batch("BEGIN").unwrap();
            r.query_row("SELECT COUNT(*) FROM queries", [], |r| r.get::<_, i64>(0))
                .unwrap();
            held_tx.send(()).unwrap();
            let got = done_rx.recv_timeout(Duration::from_secs(5));
            r.execute_batch("ROLLBACK").unwrap();
            assert!(got.is_ok(), "reads waited for the reader that was held");
        });
        held_rx.recv().unwrap();
        let t = Instant::now();
        s.summary(Span::Day).unwrap();
        s.span_counts(Span::Week).unwrap();
        s.search(&Search::default()).unwrap();
        assert_eq!(s.client_activity(0, 100).unwrap().len(), 1);
        assert!(t.elapsed() < Duration::from_secs(2));
        done_tx.send(()).unwrap();
    });
}
