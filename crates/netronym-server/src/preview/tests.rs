//! Tests of change previews.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/simulate/tests.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the test cases.
use netronym_filter::{
    FilteringConfig, HostsTable, ListContent, ListKind, ListMode, PreviewList, PreviewSource,
};

use super::*;

fn passed() -> Outcome {
    Outcome::Passed("not filtered".into())
}

fn blocked(by: &str) -> Outcome {
    Outcome::Blocked(format!("blocked by {by}"))
}

fn answered(mechanism: &str, answer: &str) -> Outcome {
    Outcome::Answered {
        label: format!("{mechanism}: {answer}"),
        answer: answer.into(),
    }
}

#[test]
fn classification() {
    use Class::*;
    assert_eq!(classify(&passed(), &blocked("a")), Some(NewlyBlocked));
    assert_eq!(classify(&blocked("a"), &passed()), Some(NewlyAllowed));
    assert_eq!(
        classify(&blocked("a"), &answered("DNS rewrite", "10.0.0.1")),
        Some(NewlyAllowed)
    );
    assert_eq!(
        classify(&answered("DNS rewrite", "10.0.0.1"), &blocked("a")),
        Some(NewlyBlocked)
    );
    assert_eq!(
        classify(&passed(), &answered("DNS rewrite", "10.0.0.1")),
        Some(ChangedAnswer)
    );
    assert_eq!(
        classify(
            &answered("DNS rewrite", "10.0.0.1"),
            &answered("DNS rewrite", "10.0.0.2")
        ),
        Some(ChangedAnswer)
    );
    assert_eq!(
        classify(
            &answered("DNS rewrite", "10.0.0.1"),
            &answered("hosts file", "10.0.0.1")
        ),
        None,
        "the same answer from another mechanism"
    );
    assert_eq!(classify(&blocked("a"), &blocked("b")), None);
    assert_eq!(
        classify(&Outcome::Passed("allowed by @@||x^".into()), &passed()),
        None
    );
}

fn config(text: &str) -> FilteringConfig {
    toml::from_str(text).unwrap()
}

fn section(config: &FilteringConfig) -> FilteringSection {
    FilteringSection {
        config: config.clone(),
        ..FilteringSection::default()
    }
}

fn serving(config: &FilteringConfig) -> Filtering {
    let lists = [ListContent {
        id: 1,
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        text: "||listed.test^",
    }];
    Filtering::new(config, &lists, HostsTable::default()).unwrap()
}

fn list_one() -> [PreviewList<'static>; 1] {
    [PreviewList {
        id: 1,
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        source: PreviewSource::Base,
    }]
}

/// The preview of `candidate` over `base` (with list 1 as in `serving`) for `rows`.
fn report(
    base: &Filtering,
    base_config: &FilteringConfig,
    candidate: &FilteringConfig,
    rename: Option<(&str, &str)>,
    rows: &[ReplayRow],
) -> PreviewReport {
    let cand = Filtering::preview(base, candidate, &list_one(), None).unwrap();
    let (bs, cs) = (section(base_config), section(candidate));
    let extras = |_: IpAddr| (None, None);
    let mut r = Replayer::new(
        base,
        &bs,
        &cand,
        &cs,
        &extras,
        rename.map(|(a, b)| (a.to_string(), b.to_string())),
    );
    for row in rows {
        r.row(row);
    }
    r.finish()
}

fn row(id: i64, time: &str, client: &str, name: Option<&str>, qname: &str) -> ReplayRow {
    ReplayRow {
        id,
        time_ms: time.parse::<Timestamp>().unwrap().as_millisecond(),
        client: client.into(),
        client_name: name.map(String::from),
        persistent: name.is_some(),
        dns_client_id: None,
        qname: qname.into(),
        qtype: "A".into(),
    }
}

const NOON: &str = "2026-12-21T12:00:00Z";

#[test]
fn a_new_rule_blocks_what_it_matches() {
    let base_config = config("");
    let candidate = config("rules = [\"||new.test^\"]");
    let rows = [
        row(4, NOON, "192.0.2.1", None, "new.test"),
        row(3, NOON, "192.0.2.2", None, "new.test"),
        row(2, NOON, "192.0.2.1", None, "new.test"),
        row(1, NOON, "192.0.2.1", None, "other.test"),
    ];
    let r = report(
        &serving(&base_config),
        &base_config,
        &candidate,
        None,
        &rows,
    );
    assert_eq!(r.queries, 4);
    assert_eq!(r.unchanged, 1);
    assert_eq!(r.decided, 3, "the same client and name is decided once");
    assert_eq!(r.newly_blocked.queries, 3);
    assert_eq!(r.newly_blocked.names, 1);
    assert_eq!(r.newly_blocked.clients, 2);
    assert_eq!(r.newly_allowed.queries + r.changed_answer.queries, 0);
    let ids: Vec<i64> = r.newly_blocked.samples.iter().map(|s| s.id).collect();
    assert_eq!(ids, [4, 3, 2], "newest first, as the rows arrive");
    let n = &r.newly_blocked.top_names[0];
    assert_eq!((n.name.as_str(), n.queries, n.clients), ("new.test", 3, 2));
    assert_eq!(n.before, "not filtered");
    assert_eq!(n.after, "blocked by ||new.test^ (custom rules)");
    let clients: Vec<(&str, u64)> = r
        .newly_blocked
        .top_clients
        .iter()
        .map(|c| (c.client.as_str(), c.queries))
        .collect();
    assert_eq!(clients, [("192.0.2.1", 2), ("192.0.2.2", 1)]);
}

#[test]
fn removing_a_list_allows_its_names() {
    let base_config = config("");
    let base = serving(&base_config);
    let cand = Filtering::preview(&base, &base_config, &[], None).unwrap();
    let mut bs = section(&base_config);
    bs.lists.push(crate::filterlists::FilterListConfig {
        id: 1,
        name: Some("Listed".into()),
        url: "https://lists.example/l.txt".into(),
        kind: ListKind::Block,
        mode: ListMode::Enforce,
        enabled: true,
        comment: None,
        stale_after_days: None,
        mirrors: None,
    });
    let cs = section(&base_config);
    let extras = |_: IpAddr| (None, None);
    let mut r = Replayer::new(&base, &bs, &cand, &cs, &extras, None);
    r.row(&row(1, NOON, "192.0.2.1", None, "listed.test"));
    let r = r.finish();
    assert_eq!(r.newly_allowed.queries, 1);
    assert_eq!(
        r.newly_allowed.top_names[0].before,
        "blocked by ||listed.test^ (Listed)"
    );
}

#[test]
fn tallies_are_bounded_but_counts_go_on() {
    let base_config = config("");
    let candidate = config("rules = [\"||test^\"]");
    let rows: Vec<ReplayRow> = (0..=MAX_NAMES as i64)
        .map(|i| row(i, NOON, "192.0.2.1", None, &format!("n{i}.test")))
        .collect();
    let r = report(
        &serving(&base_config),
        &base_config,
        &candidate,
        None,
        &rows,
    );
    assert_eq!(r.newly_blocked.queries, MAX_NAMES as u64 + 1);
    assert!(r.newly_blocked.names_capped);
    assert_eq!(r.newly_blocked.names, MAX_NAMES as u64);
    assert!(!r.newly_blocked.clients_capped);
    assert_eq!(r.newly_blocked.top_names.len(), TOP_NAMES);
    assert_eq!(r.newly_blocked.samples.len(), SAMPLES);
    // Equal counts sort by name.
    assert_eq!(r.newly_blocked.top_names[0].name, "n0.test");
}

const LAPTOP: &str = r#"
[[client]]
name = "laptop"
ids = ["laptop-id"]
rules = ["||a.test^"]
"#;

#[test]
fn clients_logged_by_name_keep_their_rules() {
    let base_config = config(LAPTOP);
    let base = serving(&base_config);
    let rows = [
        row(2, NOON, "192.0.2.50", Some("laptop"), "a.test"),
        row(1, NOON, "192.0.2.50", Some("laptop"), "b.test"),
    ];
    let with_b = LAPTOP.replace("[\"||a.test^\"]", "[\"||a.test^\", \"||b.test^\"]");

    let r = report(&base, &base_config, &config(&with_b), None, &rows);
    assert_eq!(r.newly_blocked.queries, 1, "only b.test is new");
    assert_eq!(r.newly_allowed.queries, 0);
    assert_eq!(r.unchanged, 1);
    assert_eq!(
        r.newly_blocked.top_clients[0].client_name.as_deref(),
        Some("laptop")
    );

    // Renamed by the change: the rename map finds it again.
    let renamed = with_b.replace("name = \"laptop\"", "name = \"Laptop 2\"");
    let r = report(
        &base,
        &base_config,
        &config(&renamed),
        Some(("laptop", "Laptop 2")),
        &rows,
    );
    assert_eq!(r.newly_blocked.queries, 1);
    assert_eq!(r.newly_allowed.queries, 0);
    assert_eq!(
        r.newly_blocked.top_clients[0].client_name.as_deref(),
        Some("Laptop 2")
    );
    let r = report(&base, &base_config, &config(&renamed), None, &rows);
    assert_eq!(r.newly_allowed.queries, 1, "without the map it is lost");

    // Deleted by the change: the address alone identifies it.
    let r = report(&base, &base_config, &config(""), None, &rows);
    assert_eq!(r.newly_allowed.queries, 1);
    assert_eq!(r.newly_blocked.queries, 0);
}

#[test]
fn the_services_schedule_is_evaluated_at_the_rows_time() {
    let base_config = config("");
    let candidate = config(
        r#"blocked_services = { ids = ["youtube"], pause = { time_zone = "UTC", mon = ["00:00-12:00"] } }"#,
    );
    let rows = [
        row(2, "2026-12-21T14:00:00Z", "192.0.2.1", None, "youtube.com"),
        row(1, "2026-12-21T10:00:00Z", "192.0.2.1", None, "youtube.com"),
    ];
    let r = report(
        &serving(&base_config),
        &base_config,
        &candidate,
        None,
        &rows,
    );
    assert_eq!(r.decided, 2, "the schedule state is part of the question");
    assert_eq!(r.unchanged, 1, "paused at 10:00");
    assert_eq!(r.newly_blocked.queries, 1);
    assert_eq!(r.newly_blocked.samples[0].id, 2);
    assert_eq!(r.newly_blocked.samples[0].after, "blocked service youtube");
}

#[test]
fn pauses_do_not_hide_differences() {
    let base_config = config("");
    let base = serving(&base_config);
    base.pause_protection(Some("2099-01-01T00:00:00Z".parse().unwrap()));
    let candidate = config("rules = [\"||new.test^\"]");
    let rows = [row(1, NOON, "192.0.2.1", None, "new.test")];
    let r = report(&base, &base_config, &candidate, None, &rows);
    assert_eq!(r.newly_blocked.queries, 1);
}

#[test]
fn unreadable_rows_are_skipped() {
    let base_config = config("");
    let candidate = config("rules = [\"||new.test^\"]");
    let rows = [
        row(2, NOON, "not-an-address", None, "new.test"),
        ReplayRow {
            qtype: "NOPE!".into(),
            ..row(1, NOON, "192.0.2.1", None, "new.test")
        },
    ];
    let r = report(
        &serving(&base_config),
        &base_config,
        &candidate,
        None,
        &rows,
    );
    assert_eq!((r.queries, r.skipped, r.unchanged), (2, 2, 0));
}

#[tokio::test]
async fn a_replay_queues_no_lookups_for_historical_addresses() {
    let base_config = config(
        r#"
[[client]]
name = "tv"
ids = ["host:tv.lan", "aa:bb:cc:dd:ee:ff"]
rules = ["||a.test^"]
"#,
    );
    let base = serving(&base_config);
    let candidate = config("rules = [\"||new.test^\"]");
    let cand = Filtering::preview(&base, &candidate, &list_one(), None).unwrap();
    assert!(base.uses_mac() && base.uses_host_names());
    let clients = ClientDirectory::default();
    let mut queued = clients.watch_asks();
    let extras = replay_extras(&clients, &base, true, true);
    let (bs, cs) = (section(&base_config), section(&candidate));
    let mut r = Replayer::new(&base, &bs, &cand, &cs, &extras, None);
    r.row(&row(1, NOON, "192.168.70.20", None, "new.test"));
    r.row(&row(2, NOON, "192.168.70.21", None, "new.test"));
    assert_eq!(queued(), 0);
    assert_eq!(r.finish().queries, 2);
}
