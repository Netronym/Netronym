use serde_json::{Value, json};

use super::*;

fn paths(ops: &[Op]) -> Vec<&str> {
    ops.iter().map(|o| o.path.as_str()).collect()
}

fn log(dir: &Path, c: AuditConfig) -> Arc<AuditLog> {
    AuditLog::open(dir, &c).unwrap()
}

fn entry(log: &AuditLog, who: &str, action: &str, target: &str) {
    log.record(
        Actor::new(ActorKind::User, who, Via::Api),
        action,
        target,
        vec![Change::Note { text: "x".into() }],
        Map::new(),
    );
}

#[test]
fn diffs_nest_and_match_arrays_by_identity() {
    let old = json!({"cache": {"max_entries": 10, "ttl": 5}, "same": 1,
        "client": [{"name": "laptop", "groups": ["a"], "ip": "1"}, {"name": "tv", "ip": "2"}],
        "upstreams": ["a", "b", "c"], "mixed": [{"x": 1}, 2]});
    let new = json!({"cache": {"max_entries": 20}, "same": 1,
        "client": [{"name": "laptop", "groups": ["a", "b"], "ip": "1"}, {"name": "phone", "ip": "3"}],
        "upstreams": ["c", "d", "a"], "mixed": [{"x": 1}], "added": true});
    let ops = diff(&old, &new);
    assert_eq!(
        paths(&ops),
        [
            "added",
            "cache.max_entries",
            "cache.ttl",
            "client[laptop].groups",
            "client[tv]",
            "client[phone]",
            "mixed",
            "upstreams"
        ]
    );
    assert_eq!(ops[1].old, Some(json!(10)));
    assert_eq!(ops[1].new, Some(json!(20)));
    assert_eq!(ops[2].old, Some(json!(5)));
    assert_eq!(ops[2].new, None);
    assert_eq!(ops[3].added, [json!("b")]);
    assert!(ops[3].removed.is_empty());
    assert_eq!(
        ops[6].old,
        Some(json!([{"x": 1}, 2])),
        "unequal lengths: whole values"
    );
    assert_eq!(ops[7].added, [json!("d")]);
    assert_eq!(ops[7].removed, [json!("b")]);
    assert!(diff(&old, &old).is_empty());

    let ops = diff(&json!({"l": ["a", "b"]}), &json!({"l": ["b", "a"]}));
    assert_eq!(ops.len(), 1);
    assert!(ops[0].reordered && ops[0].added.is_empty() && ops[0].removed.is_empty());

    let ops = diff_at(
        "filtering",
        &json!({"g": [{"id": 1, "v": 1}]}),
        &json!({"g": [{"id": 1, "v": 2}]}),
    );
    assert_eq!(paths(&ops), ["filtering.g[1].v"]);
    let ops = diff(&json!({"u": [{"name": "a.b"}]}), &json!({"u": []}));
    assert_eq!(paths(&ops), ["u[\"a.b\"]"], "ambiguous keys are quoted");
}

#[test]
fn changed_secrets_show_as_changed_and_never_as_values() {
    let settings = |proxy: &str, channel: &str, header: &str, tsig: &str| {
        json!({
            "proxy": {"password": proxy, "host": "h"},
            "notifications": {"channel": [{"name": "n", "token": channel, "headers": {"X": header}}]},
            "tsig_key": [{"name": "k", "secret": tsig}],
            "cache": {"max_entries": 1},
        })
    };
    let fp = |mut v: Value| {
        fingerprint_secrets(&mut v);
        v
    };
    let old = fp(settings("p1", "t1", "h1", "s1"));
    let new = fp(settings("p2", "t1", "h2", "s2"));
    assert!(!old.to_string().contains("p1") && !old.to_string().contains("s1"));
    let mut ops = diff(&old, &new);
    mask(&mut ops);
    assert_eq!(
        paths(&ops),
        [
            "notifications.channel[n].headers.X",
            "proxy.password",
            "tsig_key[k].secret"
        ]
    );
    for op in &ops {
        assert!(op.secret, "{op:?}");
        assert_eq!(op.old, Some(json!("********")));
        assert_eq!(op.new, Some(json!("********")));
    }
    assert!(!serde_json::to_string(&ops).unwrap().contains('#'));
    // Unchanged secrets are no difference.
    let same = fp(settings("p1", "t1", "h1", "s1"));
    assert!(diff(&old, &same).is_empty());
    // A secret added shows no value either.
    let mut ops = diff(
        &json!({"a": 1}),
        &fp(json!({"a": 1, "proxy": {"password": "new"}})),
    );
    mask(&mut ops);
    assert_eq!(ops[0].new, Some(json!({"password": "********"})));
    assert!(!ops[0].secret);
}

#[test]
fn sizes_are_capped_with_a_count() {
    let big = "x".repeat(20 << 10);
    let (ops, truncated) = cap(vec![Op {
        path: "a".into(),
        old: Some(json!(big)),
        new: Some(json!("small")),
        ..Op::default()
    }]);
    assert_eq!((truncated, ops.len()), (0, 1));
    assert_eq!(ops[0].old, Some(json!("(too large to show)")));
    assert_eq!(ops[0].new, Some(json!("(too large to show)")));

    let many: Vec<Op> = (0..200)
        .map(|i| Op {
            path: format!("p{i}"),
            old: Some(json!("y".repeat(1000))),
            new: Some(json!("z".repeat(1000))),
            ..Op::default()
        })
        .collect();
    let (ops, truncated) = cap(many);
    assert!(
        ops.len() < 40 && ops.len() + truncated == 200,
        "{} {truncated}",
        ops.len()
    );
    let total: usize = ops
        .iter()
        .map(|o| serde_json::to_string(o).unwrap().len())
        .sum();
    assert!(total <= 64 << 10);

    let lines: Vec<String> = (0..700).map(|i| format!("r{i}")).collect();
    let (added, removed, left_out) = records(&lines, &lines[..3]);
    assert_eq!((added.len(), removed.len(), left_out), (500, 3, 200));
}

#[test]
fn the_store_filters_pages_prunes_and_refuses_edits() {
    let dir = tempfile::tempdir().unwrap();
    let log = log(dir.path(), AuditConfig::default());
    entry(&log, "alice", "settings.update", "");
    entry(&log, "bob", "zones.records.add", "Example.com");
    entry(&log, "alice", "zones.records.delete", "example.org");
    entry(&log, "alice", "cluster.sync", "");
    let mut t = Actor::new(ActorKind::User, "carol", Via::Web);
    t.token = Some("homeassistant".into());
    log.record(t, "filtering.clients.create", "laptop", vec![], Map::new());

    let q = |f: &dyn Fn(&mut Query)| {
        let mut q = Query {
            include_sync: true,
            ..Query::default()
        };
        f(&mut q);
        log.query(&q).unwrap()
    };
    let actions = |p: &Page| {
        p.entries
            .iter()
            .map(|e| e.action.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(q(&|_| {}).entries.len(), 5);
    assert_eq!(
        q(&|_| {}).entries[0].action,
        "filtering.clients.create",
        "newest first"
    );
    assert_eq!(actions(&q(&|q| q.actor = Some("ALI".into()))).len(), 3);
    assert_eq!(
        q(&|q| q.actor = Some("homeassistant".into())).entries.len(),
        1,
        "token name"
    );
    assert_eq!(
        q(&|q| q.actor = Some("a*e".into())).entries.len(),
        3,
        "pattern"
    );
    assert_eq!(
        actions(&q(&|q| q.action = Some("zones.,settings.update".into()))),
        [
            "zones.records.delete",
            "zones.records.add",
            "settings.update"
        ]
    );
    assert_eq!(
        q(&|q| q.action = Some("zones.records.a?d".into()))
            .entries
            .len(),
        1
    );
    assert_eq!(
        q(&|q| q.action = Some("zones".into())).entries.len(),
        0,
        "exact"
    );
    assert_eq!(
        q(&|q| q.target = Some("example".into())).entries.len(),
        2,
        "substring"
    );
    assert_eq!(
        q(&|q| q.target = Some("example.*".into())).entries.len(),
        2,
        "pattern"
    );
    assert_eq!(q(&|q| q.via = Some(Via::Web)).entries.len(), 1);
    assert_eq!(q(&|q| q.include_sync = false).entries.len(), 4);
    let now = now_ms();
    assert_eq!(q(&|q| q.since_ms = Some(now + 10_000)).entries.len(), 0);
    assert_eq!(q(&|q| q.until_ms = Some(now - 10_000)).entries.len(), 0);

    let first = q(&|q| q.limit = 2);
    assert_eq!(first.entries.len(), 2);
    let next = first.next.unwrap();
    let second = q(&|q| {
        q.limit = 2;
        q.before = Some(next);
    });
    assert_eq!(second.entries.len(), 2);
    assert!(second.entries[0].id < first.entries[1].id);
    let third = q(&|q| {
        q.limit = 2;
        q.before = second.next;
    });
    assert_eq!((third.entries.len(), third.next), (1, None));

    // The trigger refuses changes to entries.
    let c = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    let e = c
        .execute("UPDATE entries SET actor = 'mallory'", [])
        .unwrap_err();
    assert!(e.to_string().contains("cannot be changed"), "{e}");
}

#[test]
fn retention_removes_old_and_surplus_entries() {
    let dir = tempfile::tempdir().unwrap();
    let c = AuditConfig {
        retention_days: 1,
        max_entries: 100,
        ..AuditConfig::default()
    };
    {
        let log = log(dir.path(), c.clone());
        entry(&log, "a", "x.one", "");
        entry(&log, "a", "x.two", "");
    }
    // Age the first entry (the trigger guards updates, not a restore of an old file).
    let conn = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    conn.execute_batch("DROP TRIGGER entries_append_only; UPDATE entries SET time = time - 3*86400000 WHERE action = 'x.one';")
        .unwrap();
    drop(conn);
    let log2 = self::log(dir.path(), c.clone());
    let page = log2
        .query(&Query {
            include_sync: true,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(page.entries.len(), 1, "opening prunes by age");
    assert_eq!(page.entries[0].action, "x.two");

    for i in 0..130 {
        entry(&log2, "a", &format!("n.{i}"), "");
    }
    // The count is enforced when pruning runs: on a reconfiguration, here.
    assert!(log2.reconfigure(&AuditConfig {
        max_entries: 100,
        retention_days: 2,
        ..c
    }));
    let page = log2
        .query(&Query {
            include_sync: true,
            limit: 1000,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(page.entries.len(), 100);
    assert_eq!(page.entries[0].action, "n.129");
}

#[test]
fn merging_adds_unknown_entries_once_and_backups_are_copies() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let (la, lb) = (
        log(a.path(), AuditConfig::default()),
        log(b.path(), AuditConfig::default()),
    );
    entry(&la, "alice", "a.one", "");
    entry(&la, "alice", "a.two", "");
    la.set_snapshot("config", &json!({"x": 1}));
    let copy = b.path().join("copy.db");
    assert!(la.backup_copy(&copy).unwrap());
    assert!(backup_copy_file(a.path(), &b.path().join("copy2.db")).unwrap());
    assert!(!backup_copy_file(b.path().join("nothing").as_path(), &copy).unwrap());

    entry(&lb, "bob", "b.one", "");
    assert_eq!(merge_into(&b.path().join(FILE), &copy).unwrap(), 2);
    assert_eq!(
        merge_into(&b.path().join(FILE), &copy).unwrap(),
        0,
        "the same uid once"
    );
    let page = lb
        .query(&Query {
            include_sync: true,
            ..Query::default()
        })
        .unwrap();
    assert_eq!(page.entries.len(), 3);
    assert!(lb.snapshot("config").is_none(), "snapshots are not merged");
    assert!(merge_into(&b.path().join(FILE), &b.path().join("copy2.db")).is_ok());
    std::fs::write(b.path().join("junk"), b"not a database at all, really not").unwrap();
    assert!(merge_into(&b.path().join(FILE), &b.path().join("junk")).is_err());

    assert_eq!(la.snapshot("config"), Some(json!({"x": 1})));
    assert_eq!(la.snapshot("missing"), None);
}

#[tokio::test]
async fn contexts_follow_blocking_work_and_nest() {
    assert!(current().is_none());
    let outer = Context::new("outer", "t", vec![]);
    let seen = scope(outer.clone(), async {
        let inner_seen = spawn_blocking(|| current().map(|c| c.action.clone()))
            .await
            .unwrap();
        let nested = Context::new("inner", "", vec![]);
        let nested_seen = scope(nested, async { current().map(|c| c.action.clone()) }).await;
        (inner_seen, nested_seen, current().map(|c| c.action.clone()))
    })
    .await;
    assert_eq!(
        seen,
        (
            Some("outer".into()),
            Some("inner".into()),
            Some("outer".into())
        )
    );
    assert!(spawn_blocking(|| current().is_none()).await.unwrap());

    let a = Context::new("a", "", vec![]);
    let b = Context::new("b", "", vec![]);
    with_context(a.clone(), || {
        assert_eq!(current().unwrap().action, "a");
        with_context(b, || assert_eq!(current().unwrap().action, "b"));
        assert_eq!(current().unwrap().action, "a");
    });
    assert!(current().is_none());
}

#[test]
fn changes_without_a_context_are_standalone_and_disabled_logs_stay_silent() {
    let dir = tempfile::tempdir().unwrap();
    let log = log(dir.path(), AuditConfig::default());
    let settings = |path: &str| Change::Settings {
        ops: vec![Op {
            path: path.into(),
            new: Some(json!(1)),
            ..Op::default()
        }],
        truncated: 0,
    };
    log.change(settings("cache.max_entries"), "settings.changed");
    let all = |log: &AuditLog| {
        log.query(&Query {
            include_sync: true,
            ..Query::default()
        })
        .unwrap()
        .entries
    };
    let e = all(&log);
    assert_eq!(e.len(), 1);
    assert_eq!(
        (e[0].action.as_str(), e[0].actor.kind, e[0].actor.via),
        ("settings.changed", ActorKind::System, Via::Startup)
    );

    let ctx = Context::new("settings.update", "", vec![]);
    ctx.set_actor(Actor::new(ActorKind::User, "alice", Via::Web));
    with_context(ctx.clone(), || log.change(settings("cache.ttl"), "x"));
    assert!(ctx.has_changes());
    log.finish(&ctx, false);
    let e = all(&log);
    assert_eq!(
        (e[0].action.as_str(), e[0].actor.name.as_str()),
        ("settings.update", "alice")
    );
    // Nothing to write, nothing written (unless asked).
    log.finish(&Context::new("empty", "", vec![]), false);
    assert_eq!(all(&log).len(), 2);
    log.finish(&Context::new("always", "", vec![]), true);
    assert_eq!(all(&log).len(), 3);

    let off = AuditConfig {
        enabled: false,
        ..AuditConfig::default()
    };
    assert!(log.reconfigure(&off));
    assert!(!log.dns_updates());
    log.change(settings("cache.max_entries"), "settings.changed");
    log.finish(&Context::new("always", "", vec![]), true);
    assert_eq!(all(&log).len(), 3, "disabled: nothing written");
    // Turning the history off is itself recorded.
    log.change(settings("audit.enabled"), "settings.changed");
    assert_eq!(all(&log).len(), 4);
    assert_eq!(all(&log)[0].action, "settings.changed");
}

#[test]
fn the_audit_section_is_validated_and_names_are_made_safe() {
    assert!(AuditConfig::default().validate().is_ok());
    assert!(
        AuditConfig {
            max_entries: 99,
            ..AuditConfig::default()
        }
        .validate()
        .is_err()
    );
    assert!(
        AuditConfig {
            max_entries: 10_000_001,
            ..AuditConfig::default()
        }
        .validate()
        .is_err()
    );
    assert_eq!(
        sanitize_name("li/ly sh!@x.y").as_deref(),
        Some("lilysh@x.y")
    );
    assert_eq!(sanitize_name("///"), None);
    assert_eq!(sanitize_name(&"a".repeat(100)).unwrap().len(), 64);
}

fn all(log: &AuditLog) -> Vec<Entry> {
    log.query(&Query {
        include_sync: true,
        limit: 1000,
        ..Query::default()
    })
    .unwrap()
    .entries
}

#[test]
fn restored_older_entries_list_and_prune_by_time() {
    let a = tempfile::tempdir().unwrap();
    let b = tempfile::tempdir().unwrap();
    let la = log(
        a.path(),
        AuditConfig {
            retention_days: 0,
            max_entries: 100,
            ..AuditConfig::default()
        },
    );
    {
        let lb = log(b.path(), AuditConfig::default());
        entry(&lb, "old", "b.one", "");
        entry(&lb, "old", "b.two", "");
    }
    let conn = rusqlite::Connection::open(b.path().join(FILE)).unwrap();
    conn.execute_batch(
        "DROP TRIGGER entries_append_only; UPDATE entries SET time = time - 10*86400000;",
    )
    .unwrap();
    drop(conn);
    entry(&la, "new", "a.one", "");
    entry(&la, "new", "a.two", "");
    assert_eq!(
        merge_into(&a.path().join(FILE), &b.path().join(FILE)).unwrap(),
        2
    );

    // The merged entries have the newest ids but are the oldest.
    let listed = all(&la);
    let names: Vec<&str> = listed.iter().map(|e| e.action.as_str()).collect();
    assert_eq!(names, ["a.two", "a.one", "b.two", "b.one"]);
    assert!(listed[3].id > listed[0].id);

    // Paging by `before` walks the same order, one at a time.
    let mut seen = Vec::new();
    let mut before = None;
    loop {
        let page = la
            .query(&Query {
                include_sync: true,
                limit: 1,
                before,
                ..Query::default()
            })
            .unwrap();
        seen.extend(page.entries.iter().map(|e| e.action.clone()));
        match page.next {
            Some(n) => before = Some(n),
            None => break,
        }
    }
    assert_eq!(seen, names);

    // Retention keeps the newest by time, not by id.
    la.reconfigure(&AuditConfig {
        retention_days: 0,
        max_entries: 2,
        ..AuditConfig::default()
    });
    let kept: Vec<String> = all(&la).into_iter().map(|e| e.action).collect();
    assert_eq!(kept, ["a.two", "a.one"]);
}

#[test]
fn an_unreadable_row_is_skipped_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    let log = log(dir.path(), AuditConfig::default());
    entry(&log, "a", "x.one", "");
    let conn = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    conn.execute(
        "INSERT INTO entries (uid, time, actor_kind, actor, via, action, target, changes, details)
         VALUES ('bad', ?1, 'user', 'a', 'api', 'x.bad', '', 'not json', '{}')",
        [now_ms() + 1],
    )
    .unwrap();
    entry(&log, "a", "x.two", "");
    let names: Vec<String> = all(&log).into_iter().map(|e| e.action).collect();
    assert_eq!(names, ["x.two", "x.one"]);
}

#[test]
fn searching_and_recording_do_not_wait_for_each_other() {
    let dir = tempfile::tempdir().unwrap();
    let log = log(dir.path(), AuditConfig::default());
    entry(&log, "a", "x.one", "");
    // Runs `f` on another thread; false when it hasn't finished in 5 seconds.
    let finished = |f: Box<dyn FnOnce() + Send>| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            f();
            let _ = tx.send(());
        });
        rx.recv_timeout(std::time::Duration::from_secs(5)).is_ok()
    };
    {
        let _searching = log.reader.lock().unwrap();
        let l = log.clone();
        assert!(
            finished(Box::new(move || entry(&l, "a", "x.two", ""))),
            "a write waited"
        );
    }
    {
        let _writing = log.lock();
        let l = log.clone();
        assert!(
            finished(Box::new(move || assert_eq!(all(&l).len(), 2))),
            "a search waited"
        );
    }
}

#[test]
fn list_url_fingerprints_are_keyed_and_the_key_is_private() {
    let url = "https://user:hunter2@lists.example/l.txt?token=abc";
    let key = UrlKey::new([1; 32]);
    let one = fingerprint_url(url, &key);
    assert_eq!(one, fingerprint_url(url, &key), "stable for a key");
    assert_ne!(one, fingerprint_url(url, &UrlKey::new([2; 32])));
    assert_ne!(
        one,
        fingerprint_url("https://user:other@lists.example/l.txt?token=abc", &key)
    );
    let (shown, mac) = one.split_once('\u{1f}').unwrap();
    assert_eq!(shown, "https://********@lists.example/l.txt?********");
    assert_eq!(mac.len(), 16);
    assert!(!one.contains("hunter2") && !one.contains("abc"));
    // Without a key nothing is kept but the redacted URL.
    assert_eq!(fingerprint_url(url, &UrlKey::none()), shown);

    // The key is made on first use, kept, and readable by the server's user only.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(KEY_FILE);
    let a = log(dir.path(), AuditConfig::default());
    assert!(!path.exists(), "made when first needed");
    let made = fingerprint_url(url, a.url_key());
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(bytes.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    assert_eq!(made, fingerprint_url(url, &UrlKey::load(dir.path())));
    assert!(
        !std::fs::read(dir.path().join(FILE))
            .unwrap()
            .windows(32)
            .any(|w| w == bytes.as_slice())
    );
    // A key that lost its content is replaced, and shows a different fingerprint.
    std::fs::write(&path, b"short").unwrap();
    assert_eq!(std::fs::read(&path).unwrap().len(), 5);
    assert_ne!(made, fingerprint_url(url, &UrlKey::load(dir.path())));
    assert_eq!(std::fs::read(&path).unwrap().len(), 32);
    // A key that cannot be read (here a directory in its place) is left alone.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert_ne!(
        fingerprint_url(url, &UrlKey::load(dir.path())),
        fingerprint_url(url, &UrlKey::none())
    );
    assert!(path.is_dir(), "an unreadable key is not deleted");
}

#[test]
fn entries_recorded_with_full_list_urls_read_back_redacted() {
    let dir = tempfile::tempdir().unwrap();
    let log = log(dir.path(), AuditConfig::default());
    let raw = "https://user:hunter2@lists.example/l.txt?token=abc";
    let ops = json!([
        {"path": "filtering.filter_list[1].url", "old": raw, "new": "https://u:p@b.example/x?k=v"},
        {"path": "filtering.filter_list[2]", "new": {"id": 2, "url": raw}},
        {"path": "filtering.filter_list", "added": [raw], "removed": []},
        {"path": "filtering.filter_list[1].mirrors", "old": [raw], "new": [raw, "https://u:p@c.example/y?k=v"]},
        {"path": "filtering.filter_list[1].mirrors[0]", "old": raw, "new": "https://u:p@d.example/z?k=v"},
        {"path": "filtering.filter_list[3]", "new": {"id": 3, "url": "https://e.example/", "mirrors": [raw]}},
        {"path": "filtering.rewrites", "new": "https://x.example/p?q=1"},
    ]);
    let changes = json!([{"kind": "filtering", "ops": ops}]);
    // What 0.3.0 wrote: directly, as the application no longer can.
    let conn = rusqlite::Connection::open(dir.path().join(FILE)).unwrap();
    conn.execute(
        "INSERT INTO entries (uid, time, actor_kind, actor, via, action, target, changes, details)
         VALUES ('old', ?1, 'user', 'a', 'api', 'filtering.lists.update', '', ?2, '{}')",
        rusqlite::params![now_ms(), changes.to_string()],
    )
    .unwrap();
    let shown = serde_json::to_string(&all(&log)).unwrap();
    assert!(
        !shown.contains("hunter2") && !shown.contains("abc") && !shown.contains("u:p@"),
        "{shown}"
    );
    assert!(shown.contains("https://********@lists.example/l.txt?********"));
    assert!(shown.contains("https://********@b.example/x?********"));
    assert!(shown.contains("https://********@c.example/y?********"));
    assert!(shown.contains("https://********@d.example/z?********"));
    // Other paths are left as they are.
    assert!(shown.contains("https://x.example/p?q=1"), "{shown}");
}
