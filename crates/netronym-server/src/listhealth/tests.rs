use std::path::Path;

use netronym_filter::Engine;
use netronym_filter::filtering::GROUP_RULES;
use netronym_stats::ListCount;

use super::*;

const NOW: i64 = 1_800_000_000_000;
const DAY: u64 = 86_400;

fn section(extra: &str) -> FilteringSection {
    let text = format!(
        r#"[filtering]
hosts_files = []
[[filtering.filter_list]]
id = 1
name = "one"
url = "https://lists.example/1.txt"
[[filtering.filter_list]]
id = 2
url = "https://lists.example/2.txt"
[[filtering.filter_list]]
id = 3
url = "https://lists.example/3.txt"
mode = "trial"
[[filtering.filter_list]]
id = 4
url = "/etc/local-4.txt"
{extra}"#
    );
    crate::Config::from_toml(&text, Path::new("/etc/netronym/netronym.toml"))
        .unwrap()
        .filtering
}

fn meta(dir: &Path, id: u32, source: &str, checked: u64, updated: u64, loaded_since: u64) {
    std::fs::create_dir_all(dir.join("filters")).unwrap();
    let m = ListMeta {
        source: source.into(),
        checked,
        updated,
        loaded_since,
        ..Default::default()
    };
    std::fs::write(
        dir.join("filters").join(format!("{id}.json")),
        serde_json::to_vec(&m).unwrap(),
    )
    .unwrap();
}

fn filter() -> Filter {
    let ten = "||a^\n||b^\n||c^\n||d^\n||e^\n||f^\n||g^\n||h^\n||i^\n||j^";
    Filter {
        allow: Engine::default(),
        block: Engine::new([
            (1, ten),
            (
                2,
                "||a^\n||b^\n||c^\n||d^\n||e^\n||f^\n||g^\n||h^\n||i^\n||k^",
            ),
            (3, "||a^\n||z^"),
            (GROUP_RULES + 1, "||j^"),
        ]),
    }
}

fn hits(pairs: &[(u32, u64, u64)], counted_days_ago: Option<i64>) -> ListHits {
    ListHits {
        lists: pairs
            .iter()
            .map(|&(id, hits, sole)| (id, ListCount { hits, sole }))
            .collect(),
        counted_since_ms: counted_days_ago.map(|d| NOW - d * 86_400_000),
    }
}

#[test]
fn stale_since_rules() {
    let s = section("");
    let remote = &s.lists[0];
    let local = &s.lists[3];
    let m = |checked, updated| ListMeta {
        source: remote.url.clone(),
        checked,
        updated,
        ..Default::default()
    };
    let at = 100 * DAY;
    assert_eq!(
        stale_since(&s, remote, Some(&m(at, at - 30 * DAY))),
        Some(at - 30 * DAY)
    );
    assert_eq!(
        stale_since(&s, remote, Some(&m(at, at - 30 * DAY + 1))),
        None
    );
    assert_eq!(stale_since(&s, remote, None), None);
    let local_meta = ListMeta {
        source: local.url.clone(),
        ..m(at, at - 60 * DAY)
    };
    assert_eq!(stale_since(&s, local, Some(&local_meta)), None);
    let old = m(at, at - 60 * DAY);
    let failed = ListMeta {
        error: Some("boom".into()),
        ..old.clone()
    };
    assert_eq!(stale_since(&s, remote, Some(&failed)), None);
    let moved = ListMeta {
        source: "https://elsewhere.example/".into(),
        ..old.clone()
    };
    assert_eq!(stale_since(&s, remote, Some(&moved)), None);
    let mut disabled = remote.clone();
    disabled.enabled = false;
    assert_eq!(stale_since(&s, &disabled, Some(&old)), None);

    let mut never = remote.clone();
    never.stale_after_days = Some(0);
    assert_eq!(stale_since(&s, &never, Some(&old)), None);
    let mut longer = remote.clone();
    longer.stale_after_days = Some(90);
    assert_eq!(stale_since(&s, &longer, Some(&old)), None);
    let mut shorter = remote.clone();
    shorter.stale_after_days = Some(10);
    assert_eq!(
        stale_since(&s, &shorter, Some(&m(at, at - 10 * DAY))),
        Some(at - 10 * DAY)
    );
    let off = section("").lists[0].clone();
    let mut global_off = s.clone();
    global_off.stale_after_days = 0;
    assert_eq!(stale_since(&global_off, &off, Some(&old)), None);
}

#[test]
fn stale_lists_are_named() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let now = jiff::Timestamp::now().as_second() as u64;
    meta(dir.path(), 1, &s.lists[0].url, now, now - 40 * DAY, 0);
    meta(dir.path(), 2, &s.lists[1].url, now, now - 5 * DAY, 0);
    let store = ListStore::new(dir.path(), &s).unwrap();
    assert_eq!(
        stale_lists(&s, &store),
        [("one".to_string(), now - 40 * DAY)]
    );
}

#[test]
fn compute_counts_overlap_and_idleness() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let long_ago = (NOW / 1000) as u64 - 30 * DAY;
    for l in &s.lists {
        meta(dir.path(), l.id, &l.url, long_ago, long_ago, long_ago);
    }
    let store = ListStore::new(dir.path(), &s).unwrap();
    let f = filter();
    let h = compute(&s, &store, &f, &hits(&[(2, 3, 1)], Some(20)), true, 7, NOW);
    assert_eq!((h.days, h.lists.len()), (7, 4));
    let (one, two, trial, local) = (&h.lists[0], &h.lists[1], &h.lists[2], &h.lists[3]);

    assert!(one.loaded);
    // The custom rule counts as another holder of ||j^.
    assert_eq!((one.rules, one.unique_rules), (10, 0));
    assert_eq!(
        one.overlaps,
        [
            ListOverlap {
                list_id: 2,
                rules: 9
            },
            ListOverlap {
                list_id: 3,
                rules: 1
            }
        ]
    );
    assert_eq!(
        one.covered_by,
        Some(ListCover {
            list_id: 2,
            percent: 90
        })
    );
    assert_eq!(
        two.covered_by,
        Some(ListCover {
            list_id: 1,
            percent: 90
        })
    );
    assert_eq!(two.unique_rules, 1);
    assert_eq!((two.hits, two.sole_hits), (3, 1));
    assert!(trial.covered_by.is_none() && trial.overlaps.len() == 2);

    assert!(one.idle && !two.idle);
    assert!(!trial.idle, "trial lists are never idle");
    assert!(!local.loaded && !local.idle && local.rules == 0);
    assert_eq!(one.stale_after_days, 30);
    assert_eq!(local.stale_after_days, 0);
    assert_eq!(h.stale_after_days, 30);
    assert!(h.counted_since.is_some());

    // Counting began inside the window.
    let h = compute(&s, &store, &f, &hits(&[], Some(3)), true, 7, NOW);
    assert!(!h.lists[0].idle);
    // Counting is off.
    let h = compute(&s, &store, &f, &hits(&[], None), false, 7, NOW);
    assert!(!h.lists[0].idle && h.counted_since.is_none());
    // The list came into use inside the window.
    let late = (NOW / 1000) as u64 - DAY;
    meta(dir.path(), 1, &s.lists[0].url, late, long_ago, late);
    let h = compute(&s, &store, &f, &hits(&[], Some(20)), true, 7, NOW);
    assert!(!h.lists[0].idle);
    assert_eq!(h.lists[0].loaded_since.unwrap().as_second() as u64, late);
    // Without loaded_since the last change counts.
    meta(dir.path(), 1, &s.lists[0].url, late, long_ago, 0);
    let h = compute(&s, &store, &f, &hits(&[], Some(20)), true, 7, NOW);
    assert!(h.lists[0].idle);
}

#[test]
fn trial_lists_neither_cover_nor_take_unique_rules() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let long_ago = (NOW / 1000) as u64 - 30 * DAY;
    for l in &s.lists {
        meta(dir.path(), l.id, &l.url, long_ago, long_ago, long_ago);
    }
    let store = ListStore::new(dir.path(), &s).unwrap();
    // List 3 is a trial holding every rule of the enforced lists 1 and 2.
    let rules = "||a^\n||b^\n||c^\n||d^";
    let f = Filter {
        allow: Engine::default(),
        block: Engine::new([
            (1, rules),
            (2, "||x^\n||y^"),
            (3, "||a^\n||b^\n||c^\n||d^\n||x^\n||y^"),
        ]),
    };
    let h = compute(&s, &store, &f, &hits(&[], Some(20)), true, 7, NOW);
    let (one, two, trial) = (&h.lists[0], &h.lists[1], &h.lists[2]);
    assert_eq!((one.rules, one.unique_rules), (4, 4));
    assert_eq!((two.rules, two.unique_rules), (2, 2));
    assert!(one.covered_by.is_none() && two.covered_by.is_none());
    assert_eq!(
        one.overlaps,
        [ListOverlap {
            list_id: 3,
            rules: 4
        }]
    );
    // The trial list's rules are all held by enforced lists.
    assert_eq!(trial.unique_rules, 0);

    // An enforced list covers another as before.
    let f = Filter {
        allow: Engine::default(),
        block: Engine::new([(1, rules), (2, "||a^\n||b^\n||c^\n||d^")]),
    };
    let h = compute(&s, &store, &f, &hits(&[], Some(20)), true, 7, NOW);
    assert_eq!(h.lists[0].covered_by.as_ref().map(|c| c.list_id), Some(2));
    assert_eq!(h.lists[0].unique_rules, 0);
}

#[test]
fn compute_marks_stale_lists() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let t = (NOW / 1000) as u64;
    meta(
        dir.path(),
        1,
        &s.lists[0].url,
        t,
        t - 40 * DAY,
        t - 40 * DAY,
    );
    let store = ListStore::new(dir.path(), &s).unwrap();
    let h = compute(&s, &store, &filter(), &hits(&[], None), true, 7, NOW);
    assert_eq!(
        h.lists[0].stale_since.unwrap().as_second() as u64,
        t - 40 * DAY
    );
    assert!(h.lists[1].stale_since.is_none());
}

#[test]
fn merge_adds_hits_and_keeps_idle_only_when_idle_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let long_ago = (NOW / 1000) as u64 - 30 * DAY;
    for l in &s.lists {
        meta(dir.path(), l.id, &l.url, long_ago, long_ago, long_ago);
    }
    let store = ListStore::new(dir.path(), &s).unwrap();
    let f = filter();
    let local = compute(&s, &store, &f, &hits(&[(2, 3, 1)], Some(20)), true, 7, NOW);
    let other = compute(
        &s,
        &store,
        &f,
        &hits(&[(2, 4, 2), (1, 1, 1)], Some(10)),
        true,
        7,
        NOW,
    );
    let third = compute(&s, &store, &f, &hits(&[], Some(15)), true, 7, NOW);
    assert!(local.lists[0].idle && third.lists[0].idle && !other.lists[0].idle);
    let m = merge(local.clone(), vec![other.clone(), third.clone()]);
    assert_eq!((m.lists[1].hits, m.lists[1].sole_hits), (7, 3));
    assert!(!m.lists[0].idle);
    assert_eq!(m.counted_since, other.counted_since);
    let m = merge(local.clone(), vec![third.clone()]);
    assert!(m.lists[0].idle);
    let mut missing = third;
    missing.lists.remove(0);
    assert!(!merge(local, vec![missing]).lists[0].idle);
}

#[test]
fn top_rules_credit_every_holder() {
    let s = section("");
    let f = filter();
    let row = |rule: &str, list, count| RuleHits {
        rule: rule.into(),
        list,
        count,
    };
    let rows = vec![
        row("||a^", 1, 9),
        row("||k^", 2, 7),
        row("||gone^", 2, 5),
        row("||gone^^", 1, 4),
        row("||b^", 1, 3),
    ];
    let two = top_rules(&f, &s.lists[1], rows.clone(), 10);
    let texts: Vec<_> = two.iter().map(|r| (r.rule.as_str(), r.count)).collect();
    assert_eq!(
        texts,
        [("||a^", 9), ("||k^", 7), ("||gone^", 5), ("||b^", 3)]
    );
    assert_eq!(top_rules(&f, &s.lists[1], rows, 2).len(), 2);
}

#[test]
fn merge_top_sums_nodes() {
    let rc = |rule: &str, count| RuleCount {
        rule: rule.into(),
        count,
    };
    let m = merge_top(
        vec![
            vec![rc("||a^", 2), rc("||b^", 5)],
            vec![rc("||a^", 4), rc("||c^", 1)],
        ],
        2,
    );
    assert_eq!(m, [rc("||a^", 6), rc("||b^", 5)]);
}

#[test]
fn a_copy_from_a_mirror_shows_in_the_health() {
    let dir = tempfile::tempdir().unwrap();
    let s = section("");
    let store = ListStore::new(dir.path(), &s).unwrap();
    std::fs::create_dir_all(dir.path().join("filters")).unwrap();
    let m = ListMeta {
        source: "https://lists.example/1.txt".into(),
        served_from: Some("https://user:pw@mirror.example:8443/x/1.txt?key=SECRET".into()),
        fallback_since: NOW as u64 / 1000 - DAY,
        url_error: Some("[lists.example] returned HTTP status 500".into()),
        ..Default::default()
    };
    std::fs::write(
        dir.path().join("filters/1.json"),
        serde_json::to_vec(&m).unwrap(),
    )
    .unwrap();
    let h = compute(&s, &store, &filter(), &hits(&[], None), true, 7, NOW);
    let one = &h.lists[0];
    assert_eq!(one.served_from.as_deref(), Some("mirror.example:8443"));
    assert_eq!(
        one.served_since.map(|t| t.as_second()),
        Some(NOW / 1000 - DAY as i64)
    );
    assert!(one.url_error.as_deref().unwrap().contains("500"));
    let two = &h.lists[1];
    assert_eq!(
        (&two.served_from, &two.served_since, &two.url_error),
        (&None, &None, &None)
    );
}
