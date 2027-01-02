use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use netronym_client::{Ipv6Mode, SystemResolver, TlsSettings};
use netronym_filter::{ClientInfo, Reason};
use netronym_proto::Rtype;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

/// A tiny HTTP/1.1 server: `/list` serves the current body with an ETag (304 when it matches),
/// `/slow` the body after 400 ms, `/html` a captive-portal page, anything else 404. Counts
/// requests.
struct Server {
    base: String,
    body: Arc<Mutex<String>>,
    requests: Arc<AtomicUsize>,
}

async fn server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let body = Arc::new(Mutex::new(
        "! Title: Test list\n||ads.example^\n".to_string(),
    ));
    let requests = Arc::new(AtomicUsize::new(0));
    let (b, r) = (body.clone(), requests.clone());
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (b, r) = (b.clone(), r.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                r.fetch_add(1, Ordering::SeqCst);
                let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                let target = req.split_whitespace().nth(1).unwrap_or("/");
                let path = target.split('?').next().unwrap_or("/").to_string();
                if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                }
                let current = b.lock().unwrap().clone();
                let etag = format!("\"{}\"", current.len());
                let resp = match path.as_str() {
                    "/list" if req.contains(&format!("if-none-match: {etag}")) => {
                        "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n".to_string()
                    }
                    "/list" | "/slow" => format!(
                        "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{current}",
                        current.len()
                    ),
                    "/html" => {
                        let page = "<!DOCTYPE html><html>login</html>";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{page}",
                            page.len()
                        )
                    }
                    _ => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_string(),
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Server {
        base,
        body,
        requests,
    }
}

fn http() -> HttpSettings {
    HttpSettings {
        tls: TlsSettings::system(),
        resolver: Arc::new(SystemResolver),
        ipv6_mode: Ipv6Mode::Disabled,
        proxy: None,
        timeout: Duration::from_secs(5),
        max_size: 1 << 20,
        user_agent: "test".into(),
    }
}

fn section(toml_text: &str) -> FilteringSection {
    let config =
        crate::Config::from_toml(toml_text, Path::new("/etc/netronym/netronym.toml")).unwrap();
    config.filtering
}

#[test]
fn configuration() {
    let s = section(
        r#"
[filtering]
update_interval_hours = 12
hosts_files = ["hosts.local"]
rules = ["||custom.example^"]
[[filtering.filter_list]]
id = 1
url = "https://example.com/list.txt"
[[filtering.filter_list]]
id = 2
url = "lists/local.txt"
kind = "allow"
enabled = false
[[filtering.group]]
name = "kids"
networks = ["192.168.50.0/24"]
lists = [1]
[[filtering.client]]
name = "tv"
ids = ["192.168.1.50"]
group = "kids"
"#,
    );
    assert_eq!(s.update_interval_hours, 12);
    assert_eq!(
        s.hosts_paths(),
        [PathBuf::from("/etc/netronym/hosts.local")]
    );
    assert_eq!(s.lists[1].url, "/etc/netronym/lists/local.txt");
    assert_eq!(
        (s.lists[1].kind, s.lists[1].enabled),
        (ListKind::Allow, false)
    );
    assert_eq!(s.config.global.rules, ["||custom.example^"]);
    assert_eq!(s.config.groups[0].policy.lists, Some(vec![1]));
    assert_eq!(s.config.clients[0].group.as_deref(), Some("kids"));
    let defaults = section("");
    assert_eq!(
        (defaults.update_interval_hours, defaults.max_list_size_mb),
        (24, 256)
    );
    assert!(defaults.config.protection);
    for bad in [
        "[filtering]\nbogus = 1",
        "[filtering]\n[[filtering.group]]\nname = \"g\"\nbogus = 1",
        "[filtering]\n[[filtering.client]]\nname = \"c\"\nids = [\"1.2.3.4\"]\nbogus = 1",
        "[[filtering.filter_list]]\nid = 1\nurl = \"x\"\nbogus = 1",
    ] {
        assert!(
            crate::Config::from_toml(bad, Path::new("/x.toml")).is_err(),
            "{bad}"
        );
    }
    let dup = section(
        "[[filtering.filter_list]]\nid = 1\nurl = \"a\"\n[[filtering.filter_list]]\nid = 1\nurl = \"b\"",
    );
    assert!(
        ListStore::new(Path::new("/tmp"), &dup)
            .unwrap_err()
            .contains("twice")
    );
    let ftp = section("[[filtering.filter_list]]\nid = 1\nurl = \"ftp://x/y\"");
    assert!(ListStore::new(Path::new("/tmp"), &ftp).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn lists_download_a_few_at_a_time_in_order() {
    let srv = server().await;
    let dir = tempfile::tempdir().unwrap();
    let lists: String = (1..=4)
        .map(|i| {
            format!(
                "[[filtering.filter_list]]\nid = {i}\nurl = \"{}/slow?{i}\"\n",
                srv.base
            )
        })
        .collect();
    let s = section(&format!("[filtering]\nhosts_files = []\n{lists}"));
    let service =
        Arc::new(FilterService::new(dir.path(), s, netronym_proto::Name::root()).unwrap());
    let started = std::time::Instant::now();
    let report = service.refresh(&http(), true).await;
    let ids: Vec<u32> = report.iter().map(|(id, _)| *id).collect();
    assert_eq!(ids, [1, 2, 3, 4]);
    assert!(
        report
            .iter()
            .all(|(_, o)| matches!(o, RefreshOutcome::Updated { .. })),
        "{report:?}"
    );
    // One at a time would take 1.6 s.
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn refresh_cycle() {
    let srv = server().await;
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("local.txt");
    std::fs::write(&local, "0.0.0.0 local-blocked.example\n").unwrap();
    let s = section(&format!(
        r#"
[filtering]
hosts_files = []
[[filtering.filter_list]]
id = 1
url = "{base}/list"
[[filtering.filter_list]]
id = 2
url = "{base}/html"
[[filtering.filter_list]]
id = 3
url = "{local}"
[[filtering.filter_list]]
id = 4
url = "{base}/missing"
enabled = false
"#,
        base = srv.base,
        local = local.display()
    ));
    let service =
        Arc::new(FilterService::new(dir.path(), s, netronym_proto::Name::root()).unwrap());
    let blocked = |svc: &FilterService, host: &str| {
        let f = svc.current();
        let info = ClientInfo::default();
        f.decide(
            f.identify(&info),
            &info,
            host,
            Rtype::A,
            jiff::Timestamp::now(),
        )
        .reason
            == Reason::BlockList
    };
    assert!(!blocked(&service, "ads.example"));

    let report = service.refresh(&http(), false).await;
    assert_eq!(report[0], (1, RefreshOutcome::Updated { rule_lines: 1 }));
    assert!(matches!(&report[1], (2, RefreshOutcome::Failed(e)) if e.contains("HTML")));
    assert_eq!(report[2], (3, RefreshOutcome::Updated { rule_lines: 1 }));
    assert_eq!(report.len(), 3, "disabled lists are not refreshed");
    assert!(blocked(&service, "ads.example") && blocked(&service, "local-blocked.example"));
    let meta = service.store().meta(1).unwrap();
    assert_eq!(
        (
            meta.title.as_deref(),
            meta.etag.as_deref(),
            meta.error.as_deref()
        ),
        (Some("Test list"), Some("\"34\""), None)
    );
    assert!(
        service
            .store()
            .meta(2)
            .unwrap()
            .error
            .unwrap()
            .contains("HTML")
    );

    // Not due: no request at all (the failed list waits an hour before retrying).
    let before = srv.requests.load(Ordering::SeqCst);
    let report = service.refresh(&http(), false).await;
    assert!(
        report.iter().all(|(_, o)| *o == RefreshOutcome::Skipped),
        "{report:?}"
    );
    assert_eq!(srv.requests.load(Ordering::SeqCst), before);

    // Forced: the ETag gives 304.
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Unchanged
    );

    // New content, then a failure: the copy stays.
    *srv.body.lock().unwrap() = "||other.example^\n||more.example^\n".to_string();
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 2 }
    );
    assert!(blocked(&service, "other.example") && !blocked(&service, "ads.example"));
    *srv.body.lock().unwrap() = "<html>portal".to_string();
    assert!(matches!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Failed(_)
    ));
    assert!(blocked(&service, "other.example"));
    let meta = service.store().meta(1).unwrap();
    assert!(meta.error.is_some() && meta.rule_lines == 2);

    // Pauses survive a rebuild (in memory), and when saved, a restart.
    let until = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    service.current().pause_protection(Some(until));
    service.rebuild();
    assert_eq!(
        service.current().paused_until().map(|t| t.as_second()),
        Some(until.as_second())
    );
    service.current().pause_protection(None);
    let until2 = until + jiff::SignedDuration::from_mins(5);
    service.set_pause(PauseTarget::Global, Some(until)).unwrap();
    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until2))
        .unwrap();
    let pauses_file = dir.path().join("pauses.json");
    assert!(pauses_file.exists());
    let fresh =
        FilterService::new(dir.path(), service.section(), netronym_proto::Name::root()).unwrap();
    assert_eq!(
        fresh.current().paused_until().map(|t| t.as_second()),
        Some(until.as_second())
    );
    assert_eq!(
        fresh.pauses().clients["Tablet"].as_second(),
        until2.as_second()
    );
    assert!(!blocked(&fresh, "other.example"));
    fresh.set_pause(PauseTarget::Global, None).unwrap();
    assert!(blocked(&fresh, "other.example"));
    fresh
        .set_pause(PauseTarget::Client("tablet"), None)
        .unwrap();
    assert!(!pauses_file.exists());

    // A changed URL starts over without the old validators.
    let mut moved = service.section();
    moved.lists[0].url = format!("{}/list?v=2", srv.base);
    let moved =
        Arc::new(FilterService::new(dir.path(), moved, netronym_proto::Name::root()).unwrap());
    *srv.body.lock().unwrap() = "||other.example^\n||more.example^\n".to_string();
    assert!(
        moved
            .store()
            .meta(1)
            .is_some_and(|m| m.source != moved.store().lists()[0].url)
    );
    assert!(matches!(
        moved.refresh(&http(), false).await[0].1,
        RefreshOutcome::Updated { .. }
    ));
}

#[tokio::test]
async fn a_failed_list_keeps_its_url_secrets_out_of_the_error() {
    let srv = server().await;
    let dir = tempfile::tempdir().unwrap();
    let url = srv.base.replacen("http://", "http://u:pw@", 1) + "/missing?token=T";
    let s = section(&format!(
        "[filtering]\nhosts_files = []\n[[filtering.filter_list]]\nid = 1\nurl = \"{url}\"\n"
    ));
    let service =
        Arc::new(FilterService::new(dir.path(), s.clone(), netronym_proto::Name::root()).unwrap());
    let report = service.refresh(&http(), false).await;
    let RefreshOutcome::Failed(e) = &report[0].1 else {
        panic!("{report:?}")
    };
    let stored = service.store().meta(1).unwrap().error.unwrap();
    for text in [e, &stored] {
        assert!(text.contains("404"), "{text}");
        assert!(
            !text.contains("u:pw") && !text.contains("token=T"),
            "{text}"
        );
    }
    let label = list_label(&s.lists[0]);
    assert!(
        label.contains("********@") && label.ends_with("/missing?********"),
        "{label}"
    );
    let named = FilterListConfig {
        name: Some("Mine".into()),
        ..s.lists[0].clone()
    };
    assert_eq!(list_label(&named), "Mine");
    let path = FilterListConfig {
        url: "/etc/list.txt".into(),
        ..named
    };
    assert_eq!(
        list_label(&FilterListConfig { name: None, ..path }),
        "/etc/list.txt"
    );
    let bad = FilterListConfig {
        url: "ftp://u:pw@h.example/l?k=1".into(),
        ..s.lists[0].clone()
    };
    let err = check_list_url(&bad).unwrap_err();
    assert!(!err.contains("pw") && !err.contains("k=1"), "{err}");
}

#[test]
fn special_domains_and_rewrite_ptrs() {
    let s = section(
        r#"
[filtering]
hosts_files = []
block_firefox_doh = true
block_icloud_private_relay = true
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }, { domain = "*.lan", answer = "192.168.1.99" }]
"#,
    );
    let dir = tempfile::tempdir().unwrap();
    let store = ListStore::new(dir.path(), &s).unwrap();
    let f = build(&s, &store).unwrap();
    let info = ClientInfo::default();
    let eff = f.identify(&info);
    let now = jiff::Timestamp::now();
    for name in [
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    ] {
        let v = f.decide(eff, &info, name, Rtype::A, now);
        assert_ne!(v.reason, Reason::NotFiltered, "{name}");
    }
    let v = f.decide(eff, &info, "10.1.168.192.in-addr.arpa", Rtype::PTR, now);
    assert_eq!(
        (v.reason, v.names.clone()),
        (Reason::Rewritten, vec!["nas.lan".to_string()])
    );
    // Wildcard rewrites do not answer PTR queries.
    let v = f.decide(eff, &info, "99.1.168.192.in-addr.arpa", Rtype::PTR, now);
    assert_eq!(v.reason, Reason::NotFiltered);
    let off = section("[filtering]\nhosts_files = []\n");
    let f = build(&off, &store).unwrap();
    let eff = f.identify(&info);
    assert_eq!(
        f.decide(eff, &info, "use-application-dns.net", Rtype::A, now)
            .reason,
        Reason::NotFiltered
    );
}

fn plain_service(dir: &Path) -> FilterService {
    FilterService::new(
        dir,
        section("[filtering]\nhosts_files = []"),
        netronym_proto::Name::root(),
    )
    .unwrap()
}

#[test]
fn pauses_file_problems_do_not_stop_the_service() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("pauses.json");
    std::fs::write(&file, "not json").unwrap();
    assert!(plain_service(dir.path()).pauses().is_empty());
    let later = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    std::fs::write(
        &file,
        format!(r#"{{"clients":{{"Old":"2020-01-01T00:00:00Z","New":"{later}"}}}}"#),
    )
    .unwrap();
    let pauses = plain_service(dir.path()).pauses();
    assert_eq!(pauses.clients.keys().collect::<Vec<_>>(), ["New"]);
}

#[test]
fn replace_pauses_reports_changes() {
    let dir = tempfile::tempdir().unwrap();
    let service = plain_service(dir.path());
    let file = dir.path().join("pauses.json");
    let mut p = Pauses::default();
    assert!(!service.replace_pauses(p.clone()).unwrap());
    assert!(!file.exists());
    p.set(
        PauseTarget::Group("Kids"),
        Some(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)),
    );
    assert!(service.replace_pauses(p.clone()).unwrap());
    assert!(file.exists());
    let written = std::fs::metadata(&file).unwrap().modified().unwrap();
    assert!(!service.replace_pauses(p).unwrap());
    assert_eq!(
        std::fs::metadata(&file).unwrap().modified().unwrap(),
        written
    );
    assert!(service.replace_pauses(Pauses::default()).unwrap());
    assert!(!file.exists());
}

#[test]
fn a_reconfiguration_keeps_client_pauses() {
    let dir = tempfile::tempdir().unwrap();
    let service = plain_service(dir.path());
    let until = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until))
        .unwrap();
    service
        .rename_pause(PauseTarget::Client("Tablet"), "Pad")
        .unwrap();
    let mut changed = service.section();
    changed.config.global.rules = vec!["||x.example^".into()];
    assert!(service.reconfigure(changed).unwrap());
    let kept = service.current().pauses().get();
    assert_eq!(kept.clients.keys().collect::<Vec<_>>(), ["Pad"]);
    assert!(
        service
            .pause_until(PauseTarget::Client("pad"), jiff::Timestamp::now())
            .is_some()
    );
}

fn lists_section(extra: &str) -> FilteringSection {
    section(&format!(
        r#"[filtering]
hosts_files = []
[[filtering.filter_list]]
id = 1
name = "one"
url = "https://lists.example/one.txt"
[[filtering.filter_list]]
id = 2
url = "https://lists.example/two.txt"
enabled = false
{extra}"#
    ))
}

#[test]
fn preview_needs_only_changed_lists() {
    let current = lists_section("");
    let needs = |edit: &dyn Fn(&mut FilteringSection)| {
        let mut c = current.clone();
        edit(&mut c);
        preview_needs(&current, &c)
    };
    assert!(needs(&|_| {}).is_empty());
    assert!(
        needs(&|c| {
            c.lists[0].mode = ListMode::Trial;
            c.lists[0].name = Some("renamed".into());
            c.lists[0].comment = Some("note".into());
        })
        .is_empty()
    );
    assert!(needs(&|c| c.lists[0].enabled = false).is_empty());
    assert!(needs(&|c| drop(c.lists.remove(0))).is_empty());
    assert_eq!(
        needs(&|c| c.lists[0].url = "https://lists.example/other.txt".into()),
        BTreeMap::from([(1, ListNeed::Fetch)])
    );
    assert_eq!(
        needs(&|c| c.lists[1].enabled = true),
        BTreeMap::from([(2, ListNeed::Stored)])
    );
    assert_eq!(
        needs(&|c| c.lists[0].kind = ListKind::Allow),
        BTreeMap::from([(1, ListNeed::Stored)])
    );
    let mut added = current.lists[0].clone();
    added.id = 3;
    assert_eq!(
        needs(&|c| c.lists.push(added.clone())),
        BTreeMap::from([(3, ListNeed::Fetch)])
    );
    added.enabled = false;
    assert!(needs(&|c| c.lists.push(added.clone())).is_empty());
}

#[test]
fn only_one_preview_runs_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let service = plain_service(dir.path());
    let first = service.try_preview().expect("a free slot");
    assert!(service.try_preview().is_none());
    drop(first);
    assert!(service.try_preview().is_some());
}

#[tokio::test]
async fn a_cancelled_preview_is_waited_for_but_a_wanted_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let service = plain_service(dir.path());
    let held = service.try_preview().unwrap();
    let wait = Duration::from_secs(3);

    let started = std::time::Instant::now();
    assert!(service.preview_slot(wait).await.is_none());
    assert!(started.elapsed() < Duration::from_millis(500));

    held.cancel_flag().store(true, Ordering::Relaxed);
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(held);
    });
    let slot = service.preview_slot(wait).await.expect("handed over");

    // Cancelled but never letting go: the wait ends.
    slot.cancel_flag().store(true, Ordering::Relaxed);
    let started = std::time::Instant::now();
    assert!(
        service
            .preview_slot(Duration::from_millis(300))
            .await
            .is_none()
    );
    assert!(started.elapsed() >= Duration::from_millis(300));
    drop(slot);
    assert!(service.try_preview().is_some());
}

#[test]
fn the_serving_section_and_state_are_read_as_a_pair() {
    let dir = tempfile::tempdir().unwrap();
    let with = |name: &str| {
        section(&format!(
            "[filtering]\nhosts_files = []\nrules = [\"||{name}.test^\"]"
        ))
    };
    let service =
        Arc::new(FilterService::new(dir.path(), with("a"), netronym_proto::Name::root()).unwrap());
    let flipper = {
        let service = service.clone();
        std::thread::spawn(move || {
            for i in 0..300 {
                service
                    .reconfigure(with(if i % 2 == 0 { "b" } else { "a" }))
                    .unwrap();
            }
        })
    };
    let blocks = |f: &Filtering, name: &str| {
        let info = ClientInfo::default();
        let eff = f.identify(&info);
        f.decide_unpaused(eff, &info, name, Rtype::A, Timestamp::now())
            .reason
            == Reason::BlockList
    };
    while !flipper.is_finished() {
        let (sec, f) = service.serving();
        let rule = &sec.config.global.rules[0];
        assert_eq!(blocks(&f, "a.test"), rule == "||a.test^");
        assert_eq!(blocks(&f, "b.test"), rule == "||b.test^");
    }
    flipper.join().unwrap();
}

#[test]
fn a_preview_compiles_beside_the_serving_state_and_stores_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("extra.txt");
    std::fs::write(&list, "||extra.test^\n").unwrap();
    let service = plain_service(dir.path());
    let current = service.section();
    let mut candidate = current.clone();
    candidate.lists.push(FilterListConfig {
        id: 7,
        name: None,
        url: list.to_string_lossy().into_owned(),
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        comment: None,
        stale_after_days: None,
        mirrors: None,
    });
    let needs = preview_needs(&current, &candidate);
    assert_eq!(needs, BTreeMap::from([(7, ListNeed::Fetch)]));
    let text = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(service.store().fetch_text(&candidate.lists[0], &http()))
        .unwrap();
    assert_eq!(text.trim(), "||extra.test^");
    let texts = BTreeMap::from([(7, text)]);
    let base = service.current();
    let f = build_preview(&base, &current, &candidate, &texts).unwrap();
    let info = ClientInfo::default();
    let eff = f.identify(&info);
    let v = f.decide_unpaused(eff, &info, "extra.test", Rtype::A, Timestamp::now());
    assert_eq!(v.reason, Reason::BlockList);
    let eff = base.identify(&info);
    let v = base.decide_unpaused(eff, &info, "extra.test", Rtype::A, Timestamp::now());
    assert_eq!(v.reason, Reason::NotFiltered);
    assert!(!dir.path().join("filters").exists());
}

#[test]
fn changing_only_stale_after_days_keeps_the_compiled_lists() {
    let dir = tempfile::tempdir().unwrap();
    let service =
        FilterService::new(dir.path(), lists_section(""), netronym_proto::Name::root()).unwrap();
    let before = service.current();
    let mut changed = service.section();
    changed.stale_after_days = 10;
    changed.lists[0].stale_after_days = Some(0);
    assert!(service.reconfigure(changed).unwrap());
    assert!(Arc::ptr_eq(&before, &service.current()));
    let section = service.section();
    assert_eq!(section.stale_after_days, 10);
    assert_eq!(section.lists[0].stale_after_days, Some(0));
    let mut changed = section;
    changed.lists[1].enabled = true;
    assert!(service.reconfigure(changed).unwrap());
    assert!(!Arc::ptr_eq(&before, &service.current()));
}

#[test]
fn enabling_a_list_notes_when_its_rules_came_into_use() {
    let dir = tempfile::tempdir().unwrap();
    let service =
        FilterService::new(dir.path(), lists_section(""), netronym_proto::Name::root()).unwrap();
    let store = service.store();
    let two = service.section().lists[1].clone();
    let one = service.section().lists[0].clone();
    for l in [&one, &two] {
        std::fs::create_dir_all(dir.path().join("filters")).unwrap();
        store.save_meta(
            l.id,
            &ListMeta {
                source: l.url.clone(),
                updated: 1000,
                checked: 1000,
                ..Default::default()
            },
        );
    }
    drop(store);
    let mut changed = service.section();
    changed.lists[1].enabled = true;
    assert!(service.reconfigure(changed).unwrap());
    let store = service.store();
    assert!(store.meta(2).unwrap().loaded_since > 1_000_000);
    assert_eq!(store.meta(1).unwrap().loaded_since, 0);
}

#[test]
fn a_stored_error_is_shown_without_the_urls_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let store = ListStore::new(dir.path(), &lists_section("")).unwrap();
    std::fs::create_dir_all(dir.path().join("filters")).unwrap();
    store.save_meta(
        1,
        &ListMeta {
            error: Some("GET https://u:pw@h.example/l.txt?key=K failed: timed out".into()),
            ..Default::default()
        },
    );
    let shown = store.meta(1).unwrap().error.unwrap();
    assert_eq!(
        shown,
        "GET https://********@h.example/l.txt?******** failed: timed out"
    );
}

#[test]
fn concurrent_writes_of_one_lists_files_do_not_mix() {
    let dir = tempfile::tempdir().unwrap();
    let store = ListStore::new(dir.path(), &lists_section("")).unwrap();
    let (text, meta) = ("||a.test^\n".repeat(50), "{\"source\":\"x\"}\n".repeat(50));
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                for _ in 0..300 {
                    store
                        .write_atomic(&store.text_path(1), text.as_bytes())
                        .unwrap();
                    store
                        .write_atomic(&store.meta_path(1), meta.as_bytes())
                        .unwrap();
                    let seen = std::fs::read_to_string(store.text_path(1)).unwrap();
                    assert_eq!(seen, text);
                }
            });
        }
    });
}

#[test]
fn a_failed_write_leaves_no_temporary_file() {
    let dir = tempfile::tempdir().unwrap();
    let store = ListStore::new(dir.path(), &lists_section("")).unwrap();
    // The target is a directory, so the rename fails after the temporary file is written.
    let target = store.text_path(1);
    std::fs::create_dir_all(&target).unwrap();
    assert!(store.write_atomic(&target, b"x").is_err());
    let names: Vec<_> = std::fs::read_dir(&store.dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["1.txt"], "{names:?}");
    std::fs::remove_dir(&target).unwrap();
    store.write_atomic(&target, b"ok").unwrap();
    assert_eq!(std::fs::read(&target).unwrap(), b"ok");
}

// The lock is held across awaits on purpose: it stands for a rebuild that takes a long time.
#[allow(clippy::await_holding_lock)]
#[tokio::test]
async fn an_async_rebuild_leaves_the_runtime_free() {
    let dir = tempfile::tempdir().unwrap();
    let service = Arc::new(plain_service(dir.path()));
    // A rebuild in progress, held on a lock the test owns. One runtime thread only: a rebuild
    // run on it would stop the sleep below (and, here, deadlock on the lock).
    let held = service.rebuilding.lock().unwrap();
    let rebuild = tokio::spawn({
        let service = service.clone();
        async move { service.rebuild_async().await }
    });
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::time::sleep(Duration::from_millis(50)),
    )
    .await
    .expect("the runtime keeps running timers while a rebuild is under way");
    assert!(!rebuild.is_finished());
    drop(held);
    tokio::time::timeout(Duration::from_secs(10), rebuild)
        .await
        .expect("the rebuild finishes")
        .unwrap();
}

use crate::events::{EventHub, EventKind, PauseCause, ProtectionCause};

fn with_hub(service: FilterService) -> (Arc<FilterService>, Arc<EventHub>) {
    let hub = Arc::new(EventHub::new());
    service.set_events(hub.clone());
    (Arc::new(service), hub)
}

#[test]
fn the_revision_changes_with_configuration_and_pauses_only() {
    let dir = tempfile::tempdir().unwrap();
    let (service, hub) = with_hub(plain_service(dir.path()));
    let (mut rx, _) = hub.subscribe_events(None);
    let r0 = service.revision();
    assert!(r0 > 1_600_000_000_000, "the startup time in milliseconds");

    let same = service.section();
    assert!(!service.reconfigure(same).unwrap());
    assert_eq!(service.revision(), r0);
    assert!(rx.try_recv().is_err());

    let mut changed = service.section();
    changed.config.global.rules = vec!["||x.example^".into()];
    assert!(service.reconfigure(changed).unwrap());
    let r1 = service.revision();
    assert_eq!(r1, r0 + 1);
    let EventKind::Filtering(f) = &rx.try_recv().unwrap().kind else {
        panic!("a filtering event")
    };
    assert_eq!(f.revision, r1);
    assert!(rx.try_recv().is_err(), "the switch did not move");

    let mut thresholds = service.section();
    thresholds.stale_after_days = 3;
    assert!(service.reconfigure(thresholds).unwrap());
    assert_eq!(service.revision(), r1 + 1);
    assert!(matches!(
        rx.try_recv().unwrap().kind,
        EventKind::Filtering(_)
    ));

    let r2 = service.revision();
    let until = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until))
        .unwrap();
    assert_eq!(service.revision(), r2 + 1);
    let EventKind::Pause(p) = &rx.try_recv().unwrap().kind else {
        panic!("a pause event")
    };
    assert_eq!((p.name.as_str(), p.cause), ("Tablet", PauseCause::Pause));
    assert!(p.paused_until.is_some());
    assert_eq!(p.revision, r2 + 1);

    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until))
        .unwrap();
    assert_eq!(service.revision(), r2 + 1, "a no-op pause changes nothing");
    assert!(rx.try_recv().is_err());

    service.set_pause(PauseTarget::Global, Some(until)).unwrap();
    let EventKind::Protection(p) = &rx.try_recv().unwrap().kind else {
        panic!("a protection event")
    };
    assert!(p.protection && !p.active && p.cause == ProtectionCause::Pause);
    assert_eq!(p.revision, service.revision());
}

#[test]
fn a_no_op_pause_edit_does_not_bump_for_an_ended_pause() {
    let dir = tempfile::tempdir().unwrap();
    let (service, hub) = with_hub(plain_service(dir.path()));
    let mut ended = Pauses::default();
    ended.set(
        PauseTarget::Client("Old"),
        Some(jiff::Timestamp::now() - jiff::SignedDuration::from_hours(1)),
    );
    assert!(service.replace_pauses(ended).unwrap());
    let (mut rx, _) = hub.subscribe_events(None);
    let rev = service.revision();

    // Resuming a client that is not paused changes nothing; the ended pause is not "a change".
    service
        .set_pause(PauseTarget::Client("Tablet"), None)
        .unwrap();
    assert_eq!(service.revision(), rev);
    assert!(rx.try_recv().is_err());
    assert!(
        service.pauses().clients.contains_key("Old"),
        "left for the expiry watcher"
    );

    // A real edit still drops the ended pause with it.
    let until = jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1);
    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until))
        .unwrap();
    assert_eq!(service.revision(), rev + 1);
    assert!(!service.pauses().clients.contains_key("Old"));
}

#[test]
fn a_protection_switch_is_announced_before_the_configuration_change() {
    let dir = tempfile::tempdir().unwrap();
    let (service, hub) = with_hub(plain_service(dir.path()));
    let (mut rx, _) = hub.subscribe_events(None);
    let mut off = service.section();
    off.config.protection = false;
    assert!(service.reconfigure(off).unwrap());
    let EventKind::Protection(p) = &rx.try_recv().unwrap().kind else {
        panic!("protection first")
    };
    assert!(!p.protection && !p.active && p.cause == ProtectionCause::Switch);
    assert_eq!(p.revision, service.revision());
    assert!(matches!(
        rx.try_recv().unwrap().kind,
        EventKind::Filtering(_)
    ));
}

#[tokio::test]
async fn an_ended_pause_is_announced_as_expired() {
    let dir = tempfile::tempdir().unwrap();
    let (service, hub) = with_hub(plain_service(dir.path()));
    let (mut rx, _) = hub.subscribe_events(None);
    let _watch = service.spawn_pause_expiry();
    let before = service.revision();
    let now = jiff::Timestamp::now().as_second();
    let until = jiff::Timestamp::from_second(now + 2).unwrap();
    service
        .set_pause(PauseTarget::Client("Tablet"), Some(until))
        .unwrap();
    let EventKind::Pause(p) = &rx.try_recv().unwrap().kind else {
        panic!("the pause starting")
    };
    assert_eq!(p.cause, PauseCause::Pause);
    let ev = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let ev = rx.recv().await.unwrap();
            if matches!(&ev.kind, EventKind::Pause(p) if p.cause == PauseCause::Expired) {
                return ev;
            }
        }
    })
    .await
    .expect("an expiry event");
    let EventKind::Pause(p) = &ev.kind else {
        unreachable!()
    };
    assert_eq!(p.name, "Tablet");
    assert!(p.paused_until.is_none());
    assert!(service.revision() > before + 1);
    assert_eq!(p.revision, service.revision());
}

#[test]
fn ids_are_assigned_where_missing_invalid_or_repeated() {
    let keep = "0b7c9a52-1d3e-4f60-8a71-5c2d9e8f4b10";
    let mut s = section(&format!(
        r#"
[[filtering.group]]
id = "{keep}"
name = "Kids"

[[filtering.group]]
name = "Guests"

[[filtering.client]]
id = "x"
name = "A"
ids = ["10.0.0.1"]

[[filtering.client]]
id = "{}"
name = "B"
ids = ["10.0.0.2"]
"#,
        keep.to_uppercase()
    ));
    assert_eq!(assign_ids(&mut s), 3);
    assert_eq!(s.config.groups[0].id, keep);
    let all: Vec<&str> = s
        .config
        .groups
        .iter()
        .map(|g| g.id.as_str())
        .chain(s.config.clients.iter().map(|c| c.id.as_str()))
        .collect();
    assert!(all.iter().all(|i| netronym_filter::is_object_id(i)));
    let unique: std::collections::HashSet<_> = all.iter().collect();
    assert_eq!(unique.len(), 4);
    assert_eq!(assign_ids(&mut s), 0);
}

// ---------------------------------------------------------------------------------------------
// Mirrors

/// A server whose answers the test sets per path: `(status, body)`; an `ETag` is the body's
/// length and a matching `If-None-Match` gets 304. Counts requests per path.
struct Routes {
    base: String,
    routes: Arc<Mutex<BTreeMap<String, (u16, String)>>>,
    hits: Arc<Mutex<BTreeMap<String, usize>>>,
}

impl Routes {
    async fn start() -> Routes {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let routes: Arc<Mutex<BTreeMap<String, (u16, String)>>> = Arc::default();
        let hits: Arc<Mutex<BTreeMap<String, usize>>> = Arc::default();
        let (r, h) = (routes.clone(), hits.clone());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                let (r, h) = (r.clone(), h.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    let target = req.split_whitespace().nth(1).unwrap_or("/");
                    let path = target.split('?').next().unwrap_or("/").to_string();
                    *h.lock().unwrap().entry(path.clone()).or_default() += 1;
                    let (status, body) = r
                        .lock()
                        .unwrap()
                        .get(&path)
                        .cloned()
                        .unwrap_or((404, String::new()));
                    let etag = format!("\"{}\"", body.len());
                    let resp = if status == 200 && req.contains(&format!("if-none-match: {etag}")) {
                        "HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n".to_string()
                    } else {
                        format!(
                            "HTTP/1.1 {status} X\r\nETag: {etag}\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        Routes { base, routes, hits }
    }

    fn set(&self, path: &str, status: u16, body: &str) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.into(), (status, body.into()));
    }

    fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }
}

/// Makes list 1 due at the next ordinary (not forced) refresh.
fn make_due(service: &FilterService) {
    let store = service.store();
    let mut meta = store.meta(1).unwrap();
    meta.checked = 0;
    meta.error = None;
    store.save_meta(1, &meta);
}

fn rules(n: usize) -> String {
    (0..n).map(|i| format!("||r{i}.example^\n")).collect()
}

/// A service with one list at `{base}/url` and the given extra TOML lines.
fn mirror_service(dir: &Path, url: &str, extra: &str) -> Arc<FilterService> {
    let s = section(&format!(
        "[filtering]\nhosts_files = []\n[[filtering.filter_list]]\nid = 1\nurl = \"{url}\"\n{extra}\n"
    ));
    Arc::new(FilterService::new(dir, s, netronym_proto::Name::root()).unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mirror_gives_the_list_while_its_own_address_fails_and_the_list_goes_back() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/mirror", 200, &rules(10));
    srv.set("/url", 500, "");
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!("mirrors = [\"{}\"]", srv.url("/mirror")),
    );
    let store = service.store();
    // No stored copy: any mirror copy is taken.
    let report = service.refresh(&http(), true).await;
    assert_eq!(report[0].1, RefreshOutcome::Updated { rule_lines: 10 });
    let meta = store.meta(1).unwrap();
    assert_eq!(meta.error, None);
    assert_eq!(
        meta.served_from.as_deref(),
        Some(srv.url("/mirror").as_str())
    );
    assert!(meta.fallback_since > 0);
    assert!(meta.url_error.unwrap().contains("500"));
    assert_eq!(
        store
            .stored_text(1, &srv.url("/url"))
            .unwrap()
            .lines()
            .count(),
        10
    );

    // A forced refresh asks `url` again, and the mirror with its validators (304).
    let before = srv.hits("/mirror");
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Unchanged
    );
    assert_eq!(srv.hits("/mirror"), before + 1);
    assert_eq!(
        store.meta(1).unwrap().served_from.as_deref(),
        Some(srv.url("/mirror").as_str())
    );

    // The list's own address works again: it takes the list back, whatever the mirror says.
    srv.set("/url", 200, &rules(12));
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 12 }
    );
    let meta = store.meta(1).unwrap();
    assert_eq!(
        (
            meta.served_from,
            meta.fallback_since,
            meta.url_error,
            meta.url_rule_lines
        ),
        (None, 0, None, 12)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_the_mirror_that_serves_the_list_sends_it_back_to_its_own_address() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/mirror", 200, &rules(10));
    srv.set("/url", 500, "");
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!("mirrors = [\"{}\"]", srv.url("/mirror")),
    );
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 10 }
    );
    let store = service.store();
    assert!(store.meta(1).unwrap().served_from.is_some());
    // Another mirror, not the serving one: the state goes, the list is due at once.
    let text = format!(
        "[filtering]\nhosts_files = []\n[[filtering.filter_list]]\nid = 1\nurl = \"{}\"\nmirrors = [\"{}\"]\n",
        srv.url("/url"),
        srv.url("/other")
    );
    assert!(service.reconfigure(section(&text)).unwrap());
    let meta = service.store().meta(1).unwrap();
    assert_eq!(
        (
            meta.served_from,
            meta.fallback_since,
            meta.url_error,
            meta.etag
        ),
        (None, 0, None, None)
    );
    assert_eq!(meta.checked, 0);
    srv.set("/url", 200, &rules(11));
    assert_eq!(
        service.refresh(&http(), false).await[0].1,
        RefreshOutcome::Updated { rule_lines: 11 }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mirror_copy_that_is_much_smaller_or_older_is_kept_out() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    let dated = |day: &str, n| format!("! Last modified: {day} 00:00 UTC\n{}", rules(n));
    srv.set("/url", 200, &dated("2026-06-10", 10));
    srv.set("/mirror", 200, "");
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!("mirrors = [\"{}\"]", srv.url("/mirror")),
    );
    let store = service.store();
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 10 }
    );
    srv.set("/url", 503, "");

    // Fewer than half of the rules from the list's own address.
    srv.set("/mirror", 200, &dated("2026-06-10", 4));
    make_due(&service);
    let out = service.refresh(&http(), false).await[0].1.clone();
    let RefreshOutcome::Failed(e) = out else {
        panic!("kept out: {out:?}");
    };
    assert!(
        e.contains("4 rules against 10") && e.contains("Refresh takes it") && e.contains("503"),
        "{e}"
    );
    let meta = store.meta(1).unwrap();
    assert_eq!((meta.rule_lines, meta.served_from.as_deref()), (10, None));
    assert_eq!(meta.error.as_deref(), Some(e.as_str()));

    // Older by more than 48 hours: kept out, even with force.
    srv.set("/mirror", 200, &dated("2026-06-01", 10));
    make_due(&service);
    let RefreshOutcome::Failed(e) = service.refresh(&http(), true).await[0].1.clone() else {
        panic!("older");
    };
    assert!(e.contains("older than the one in use"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn refresh_with_force_takes_a_mirror_copy_of_another_size() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/url", 200, &rules(10));
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!("mirrors = [\"{}\"]", srv.url("/mirror")),
    );
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 10 }
    );
    srv.set("/url", 500, "");
    srv.set("/mirror", 200, &rules(3));
    // The updater's refresh (not forced) keeps it out once the failure is due again.
    let store = service.store();
    let forced = store.refresh(&http(), true, Some(&[1])).await;
    assert_eq!(forced[0].1, RefreshOutcome::Updated { rule_lines: 3 });
    assert_eq!(
        store.meta(1).unwrap().served_from.as_deref(),
        Some(srv.url("/mirror").as_str())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_first_mirror_passes_on_to_the_next() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/url", 404, "");
    srv.set("/html", 200, "<!DOCTYPE html><html>portal</html>");
    srv.set("/empty", 200, "! nothing\n");
    srv.set("/good", 200, &rules(2));
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!(
            "mirrors = [\"{}\", \"{}\", \"{}\"]",
            srv.url("/html"),
            srv.url("/empty"),
            srv.url("/good")
        ),
    );
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 2 }
    );
    assert_eq!(
        service.store().meta(1).unwrap().served_from.as_deref(),
        Some(srv.url("/good").as_str())
    );
    // Every address fails: one error naming the hosts, the previous copy stays.
    srv.set("/good", 500, "");
    let RefreshOutcome::Failed(e) = service.refresh(&http(), true).await[0].1.clone() else {
        panic!("all fail");
    };
    assert!(
        e.contains("404")
            && e.contains("mirror 127.0.0.1:")
            && e.contains("HTML")
            && e.contains("no rules"),
        "{e}"
    );
    assert_eq!(service.store().meta(1).unwrap().rule_lines, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_mirror_is_tried_for_a_size_limit_a_304_or_without_mirrors() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/url", 200, &rules(50));
    srv.set("/mirror", 200, &rules(50));
    let service = mirror_service(
        dir.path(),
        &srv.url("/url"),
        &format!("mirrors = [\"{}\"]", srv.url("/mirror")),
    );
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { rule_lines: 50 }
    );
    // 304: the list is current.
    assert_eq!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Unchanged
    );
    assert_eq!(srv.hits("/mirror"), 0);
    // Over the size limit: another address would be as large.
    srv.set("/url", 200, &rules(200));
    let small = HttpSettings {
        max_size: 100,
        ..http()
    };
    let RefreshOutcome::Failed(e) = service.refresh(&small, true).await[0].1.clone() else {
        panic!("too large");
    };
    assert!(e.contains("limit"), "{e}");
    assert_eq!(srv.hits("/mirror"), 0);
    // `mirrors = []` turns mirrors off.
    let off = mirror_service(dir.path(), &srv.url("/gone"), "mirrors = []");
    assert!(matches!(
        off.refresh(&http(), true).await[0].1,
        RefreshOutcome::Failed(_)
    ));
    assert_eq!(srv.hits("/mirror"), 0);
    // A local file has none either.
    let local = mirror_service(dir.path(), "/no/such/file.txt", "");
    assert!(matches!(
        local.refresh(&http(), true).await[0].1,
        RefreshOutcome::Failed(_)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn errors_and_state_about_mirrors_hide_credentials() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    let secret_url = srv
        .url("/url")
        .replacen("http://", "http://user:hunter2@", 1)
        + "?token=SECRET";
    let secret_mirror = srv
        .url("/mirror")
        .replacen("http://", "http://user:hunter2@", 1)
        + "?token=SECRET";
    srv.set("/url", 500, "");
    srv.set("/mirror", 500, "");
    let service = mirror_service(
        dir.path(),
        &secret_url,
        &format!("mirrors = [\"{secret_mirror}\"]"),
    );
    let RefreshOutcome::Failed(e) = service.refresh(&http(), true).await[0].1.clone() else {
        panic!("both fail");
    };
    assert!(!e.contains("hunter2") && !e.contains("SECRET"), "{e}");
    srv.set("/mirror", 200, &rules(3));
    assert!(matches!(
        service.refresh(&http(), true).await[0].1,
        RefreshOutcome::Updated { .. }
    ));
    let meta = service.store().meta(1).unwrap();
    let text = serde_json::to_string(&meta.url_error).unwrap();
    assert!(
        !text.contains("hunter2") && !text.contains("SECRET"),
        "{text}"
    );
    assert_eq!(
        mirrors::host_of(meta.served_from.as_deref().unwrap()),
        srv.base.trim_start_matches("http://")
    );
}

#[test]
fn mirrors_are_validated_when_the_store_opens() {
    let bad = section(
        "[[filtering.filter_list]]\nid = 1\nurl = \"https://a.test/l\"\nmirrors = [\"ftp://b.test/l\"]",
    );
    assert!(
        ListStore::new(Path::new("/tmp"), &bad)
            .unwrap_err()
            .contains("mirrors")
    );
    let ok = section(
        "[filtering]\ncatalog_mirrors = false\n[[filtering.filter_list]]\nid = 1\nurl = \"https://a.test/l\"\nmirrors = [\"https://b.test/l\"]",
    );
    assert!(ListStore::new(Path::new("/tmp"), &ok).is_ok());
    assert!(!ok.catalog_mirrors);
    let toml = toml::to_string(&ok).unwrap();
    assert!(
        toml.contains("catalog_mirrors = false")
            && toml.contains("mirrors = [\"https://b.test/l\"]"),
        "{toml}"
    );
    assert!(
        !toml::to_string(&section(""))
            .unwrap()
            .contains("catalog_mirrors")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_copy_from_a_derived_address_must_be_plain_block_rules() {
    let srv = Routes::start().await;
    let dir = tempfile::tempdir().unwrap();
    srv.set("/url", 500, "");
    srv.set("/exception", 200, "||ads.example^\n@@||good.example^\n");
    srv.set(
        "/rewrite",
        200,
        "||ads.example^\n||bank.example^$dnsrewrite=192.0.2.1\n",
    );
    srv.set(
        "/plain",
        200,
        &format!("{}||top^$denyallow=good.top\n", rules(3)),
    );
    let service = mirror_service(dir.path(), &srv.url("/url"), "");
    let store = service.store();
    let l = store.lists()[0].clone();
    let family = |path: &str| mirrors::Address {
        url: srv.url(path),
        origin: mirrors::AddressOrigin::Family,
    };
    let catalog = |path: &str| mirrors::Address {
        origin: mirrors::AddressOrigin::Catalog,
        ..family(path)
    };
    let mut meta = ListMeta {
        source: l.url.clone(),
        checked: 1,
        ..Default::default()
    };
    let out = store
        .try_mirrors(
            &l,
            &mut meta,
            &[family("/exception")],
            &Validators::default(),
            "boom",
            false,
            false,
            &http(),
        )
        .await;
    let RefreshOutcome::Failed(e) = out else {
        panic!("an exception rule in a copy from a derived address");
    };
    assert!(
        e.contains("plain block rules") && e.contains("line 2") && e.contains("an exception rule"),
        "{e}"
    );
    assert_eq!(meta.served_from, None);
    // The same goes for the catalog's other address of the list (not only for a family).
    for (path, what) in [
        ("/exception", "an exception rule"),
        ("/rewrite", "modifier"),
    ] {
        let mut m = ListMeta {
            source: l.url.clone(),
            checked: 1,
            ..Default::default()
        };
        let out = store
            .try_mirrors(
                &l,
                &mut m,
                &[catalog(path)],
                &Validators::default(),
                "boom",
                false,
                false,
                &http(),
            )
            .await;
        let RefreshOutcome::Failed(e) = out else {
            panic!("{path} from a catalog address");
        };
        assert!(e.contains("plain block rules") && e.contains(what), "{e}");
        assert_eq!(m.served_from, None);
    }
    // The same copy from an address the user named is fine.
    let named = mirrors::Address {
        origin: mirrors::AddressOrigin::Config,
        ..family("/exception")
    };
    let out = store
        .try_mirrors(
            &l,
            &mut meta,
            &[named],
            &Validators::default(),
            "boom",
            false,
            false,
            &http(),
        )
        .await;
    assert_eq!(out, RefreshOutcome::Updated { rule_lines: 2 });
    let mut meta = ListMeta {
        source: l.url.clone(),
        checked: 1,
        ..Default::default()
    };
    let out = store
        .try_mirrors(
            &l,
            &mut meta,
            &[family("/plain")],
            &Validators::default(),
            "boom",
            false,
            false,
            &http(),
        )
        .await;
    assert_eq!(out, RefreshOutcome::Updated { rule_lines: 4 });
    assert_eq!(meta.served_from, Some(srv.url("/plain")));
}
