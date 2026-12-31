//! Forwarder strategies, circuit breakers and backups against local UDP servers.
//!
//! Adapted from TelltaleDNS `crates/telltale-upstream/src/group.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the scenarios of its group tests (failover within the
//! query budget, a dead member skipped once its breaker is open, backups used only when every
//! member is down, everyone asked when everything is down).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use netronym_client::health::Outcome;
use netronym_client::{
    Breaker, ClientSettings, ConnectionPool, DnsClient, HealthRegistry, HealthSnapshot,
    NameServerAddress, Strategy, UpstreamOptions,
};
use netronym_proto::{Name, Question, Rtype};
use support::*;

fn q() -> Question {
    Question::new(Name::parse("www.example.").unwrap(), Rtype::A)
}

fn settings(
    registry: &Arc<HealthRegistry>,
    strategy: Strategy,
    timeout_ms: u64,
    retries: u32,
) -> ClientSettings {
    ClientSettings {
        timeout: Duration::from_millis(timeout_ms),
        retries,
        strategy,
        health: Some(registry.clone()),
        pool: Arc::new(ConnectionPool::default()),
        ..ClientSettings::default()
    }
}

fn member(addr: std::net::SocketAddr, backup: bool) -> (NameServerAddress, UpstreamOptions) {
    (
        NameServerAddress::parse(&format!("udp://{addr}")).unwrap(),
        UpstreamOptions { weight: 1, backup },
    )
}

fn stats(registry: &HealthRegistry, addr: std::net::SocketAddr) -> HealthSnapshot {
    let key = format!("udp://{addr}");
    registry
        .snapshot(Instant::now())
        .into_iter()
        .find(|s| s.key == key)
        .unwrap()
}

fn silent() -> Handler {
    handler(|_| None)
}

#[tokio::test]
async fn failover_stays_within_the_query_budget() {
    let registry = Arc::new(HealthRegistry::new());
    let (dead, dead_seen) = udp_server("127.0.0.1:0", silent()).await;
    let (live, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = DnsClient::with_upstreams(
        vec![member(dead, false), member(live, false)],
        settings(&registry, Strategy::Fastest, 400, 3),
    );
    let now = Instant::now();
    let dead_entry = c.upstreams()[0].entry().unwrap();
    let live_entry = c.upstreams()[1].entry().unwrap();
    dead_entry.health.record(
        Outcome::Answer { rcode_ok: true },
        Duration::from_millis(5),
        now,
    );
    live_entry.health.record(
        Outcome::Answer { rcode_ok: true },
        Duration::from_millis(50),
        now,
    );
    // Fastest explores 5% of the time and then asks the live one first: go on until the dead
    // one was tried.
    let mut tried = false;
    for _ in 0..40 {
        let started = Instant::now();
        let r = c.resolve(q()).await.unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(r.server.unwrap().original(), format!("udp://{live}"));
        if dead_seen.count() > 0 {
            tried = true;
            break;
        }
    }
    assert!(tried);
    // The hedged-over attempt runs to its own timeout, which the dead one does not survive.
    until(|| stats(&registry, dead).total_timeouts > 0).await;
    assert_eq!(stats(&registry, dead).total_timeouts, 1);
}

async fn until(mut done: impl FnMut() -> bool) {
    for _ in 0..500 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("gave up waiting");
}

fn seed_ewma(c: &DnsClient, index: usize, ms: u64) {
    c.upstreams()[index].entry().unwrap().health.record(
        Outcome::Answer { rcode_ok: true },
        Duration::from_millis(ms),
        Instant::now(),
    );
}

/// A client whose first pick is `first` (weight 100 against 1), seeded as fast: the adaptive
/// cutoff of its attempt is 100 ms.
fn weighted(
    registry: &Arc<HealthRegistry>,
    first: std::net::SocketAddr,
    second: std::net::SocketAddr,
) -> DnsClient {
    weighted_with(registry, first, second, 2000, 1)
}

fn weighted_with(
    registry: &Arc<HealthRegistry>,
    first: std::net::SocketAddr,
    second: std::net::SocketAddr,
    timeout_ms: u64,
    retries: u32,
) -> DnsClient {
    let c = DnsClient::with_upstreams(
        vec![
            (
                NameServerAddress::parse(&format!("udp://{first}")).unwrap(),
                UpstreamOptions {
                    weight: 100,
                    backup: false,
                },
            ),
            member(second, false),
        ],
        settings(registry, Strategy::Weighted, timeout_ms, retries),
    );
    seed_ewma(&c, 0, 5);
    c
}

const SLOW: Duration = Duration::from_millis(300);

#[tokio::test]
async fn adaptive_cutoffs_do_not_trip_the_breaker_of_a_slow_but_alive_upstream() {
    let registry = Arc::new(HealthRegistry::new());
    let (slow, _) = slow_udp_server("127.0.0.1:0", SLOW, answering()).await;
    let (fast, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = weighted(&registry, slow, fast);
    // Three queries that all hit the 100 ms cutoff of the slow one (the cutoff follows the
    // average, which the slow answers raise: run them together).
    let (a, b, d) = tokio::join!(c.resolve(q()), c.resolve(q()), c.resolve(q()));
    for r in [a, b, d] {
        assert_eq!(
            r.unwrap().server.unwrap().original(),
            format!("udp://{fast}")
        );
    }
    until(|| stats(&registry, slow).window_answers >= 4).await;
    let s = stats(&registry, slow);
    assert_eq!(s.breaker, Breaker::Closed);
    assert_eq!((s.total_timeouts, s.consecutive_failures), (0, 0));
    // The slow answers are in the average (it was 5 ms).
    assert!(s.ewma.unwrap() > Duration::from_millis(100), "{:?}", s.ewma);
    assert_eq!(stats(&registry, fast).window_wins, 3);
}

#[tokio::test]
async fn a_hedged_answer_from_the_slow_upstream_is_taken_when_it_arrives_first() {
    let registry = Arc::new(HealthRegistry::new());
    let (slow, _) = slow_udp_server("127.0.0.1:0", SLOW, answering()).await;
    let (silent_one, silent_seen) = udp_server("127.0.0.1:0", silent()).await;
    let c = weighted(&registry, slow, silent_one);
    let started = Instant::now();
    let r = c.resolve(q()).await.unwrap();
    assert_eq!(r.server.unwrap().original(), format!("udp://{slow}"));
    assert!(started.elapsed() < Duration::from_secs(1));
    // The next candidate was started beside it, not instead of it.
    assert_eq!(silent_seen.count(), 1);
    let s = stats(&registry, slow);
    assert_eq!((s.total_timeouts, s.window_wins), (0, 1));
    assert_eq!(s.breaker, Breaker::Closed);
}

#[tokio::test]
async fn an_open_breaker_keeps_queries_away_from_a_dead_member() {
    let registry = Arc::new(HealthRegistry::new());
    let (dead, dead_seen) = udp_server("127.0.0.1:0", silent()).await;
    let (live, live_seen) = udp_server("127.0.0.1:0", answering()).await;
    let c = DnsClient::with_upstreams(
        vec![member(dead, false), member(live, false)],
        settings(&registry, Strategy::Sequential, 200, 1),
    );
    for _ in 0..3 {
        c.resolve(q()).await.unwrap();
    }
    assert_eq!(stats(&registry, dead).breaker, Breaker::Open);
    let before = dead_seen.count();
    let started = Instant::now();
    let r = c.resolve(q()).await.unwrap();
    assert_eq!(dead_seen.count(), before);
    assert!(started.elapsed() < Duration::from_millis(150));
    assert_eq!(r.server.unwrap().original(), format!("udp://{live}"));
    assert_eq!(live_seen.count(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn datagram_loss_on_a_live_upstream_does_not_open_its_breaker() {
    let registry = Arc::new(HealthRegistry::new());
    // 5% of the queries lose their first two datagrams (the request and its EDNS-less
    // fallback); a third, which the retry budget sends, gets through.
    let datagrams = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
    let lossy = handler(move |m| {
        let name = qname(&m).to_string().to_lowercase();
        let n = {
            let mut d = datagrams.lock().unwrap();
            let n = d.entry(name.clone()).or_default();
            *n += 1;
            *n
        };
        let doomed = name
            .trim_start_matches('n')
            .split('.')
            .next()
            .and_then(|i| i.parse::<usize>().ok())
            .is_some_and(|i| i % 20 == 0);
        (!(doomed && n <= 2)).then(|| answer(&m))
    });
    let (flaky, _) = udp_server("127.0.0.1:0", lossy).await;
    let (steady, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = Arc::new(weighted_with(&registry, flaky, steady, 300, 2));
    let next = Arc::new(AtomicUsize::new(0));
    for _ in 0..10 {
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..50 {
            let c = c.clone();
            let next = next.clone();
            let i = next.fetch_add(1, Ordering::SeqCst);
            set.spawn(async move {
                let name = Name::parse(&format!("n{i}.example.")).unwrap();
                c.resolve(Question::new(name, Rtype::A)).await.unwrap()
            });
        }
        while let Some(r) = set.join_next().await {
            r.unwrap();
        }
        assert_eq!(stats(&registry, flaky).breaker, Breaker::Closed);
    }
    // Let the attempts that were hedged over finish.
    tokio::time::sleep(Duration::from_millis(800)).await;
    let s = stats(&registry, flaky);
    assert_eq!(s.breaker, Breaker::Closed);
    assert_eq!(s.total_timeouts, 0, "lost datagrams are retried");
    assert!(s.window_answers > 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_upstream_hedged_over_in_parallel_queries_still_opens_its_breaker() {
    let registry = Arc::new(HealthRegistry::new());
    let (dead, _) = udp_server("127.0.0.1:0", silent()).await;
    let (live, _) = udp_server("127.0.0.1:0", answering()).await;
    let c = Arc::new(weighted_with(&registry, dead, live, 200, 1));
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..20 {
        let c = c.clone();
        set.spawn(async move { c.resolve(q()).await.unwrap() });
    }
    while let Some(r) = set.join_next().await {
        r.unwrap();
    }
    until(|| stats(&registry, dead).breaker == Breaker::Open).await;
}

#[tokio::test]
async fn backups_answer_only_once_every_member_is_open() {
    let registry = Arc::new(HealthRegistry::new());
    let (a, _) = udp_server("127.0.0.1:0", silent()).await;
    let (b, _) = udp_server("127.0.0.1:0", silent()).await;
    let (backup, backup_seen) = udp_server("127.0.0.1:0", answering()).await;
    let c = DnsClient::with_upstreams(
        vec![member(a, false), member(b, false), member(backup, true)],
        settings(&registry, Strategy::Sequential, 100, 1),
    );
    for _ in 0..3 {
        assert!(c.resolve(q()).await.is_err());
        assert_eq!(backup_seen.count(), 0);
    }
    assert_eq!(stats(&registry, a).breaker, Breaker::Open);
    assert_eq!(stats(&registry, b).breaker, Breaker::Open);
    let r = c.resolve(q()).await.unwrap();
    assert_eq!(r.server.unwrap().original(), format!("udp://{backup}"));
    assert_eq!(backup_seen.count(), 1);
}

#[tokio::test]
async fn everyone_is_asked_when_every_breaker_is_open() {
    let registry = Arc::new(HealthRegistry::new());
    let alive = Arc::new(AtomicBool::new(false));
    let serve =
        |alive: Arc<AtomicBool>| handler(move |m| alive.load(Ordering::SeqCst).then(|| answer(&m)));
    let (a, a_seen) = udp_server("127.0.0.1:0", serve(alive.clone())).await;
    let (b, b_seen) = udp_server("127.0.0.1:0", serve(alive.clone())).await;
    let c = DnsClient::with_upstreams(
        vec![member(a, false), member(b, false)],
        settings(&registry, Strategy::Sequential, 100, 1),
    );
    for _ in 0..3 {
        assert!(c.resolve(q()).await.is_err());
    }
    assert!(c.all_benched(Instant::now()));
    let sent = a_seen.count() + b_seen.count();
    alive.store(true, Ordering::SeqCst);
    let r = c.resolve(q()).await.unwrap();
    assert!(a_seen.count() + b_seen.count() > sent, "a request went out");
    assert!(r.server.is_some());
    // The answer closed the breaker of the one that gave it.
    assert!(!c.all_benched(Instant::now()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answering_member_gets_the_win() {
    let registry = Arc::new(HealthRegistry::new());
    let (fast, _) = udp_server("127.0.0.1:0", answering()).await;
    let (silent_one, _) = udp_server("127.0.0.1:0", silent()).await;
    let c = DnsClient::with_upstreams(
        vec![member(silent_one, false), member(fast, false)],
        settings(&registry, Strategy::Parallel, 500, 1),
    );
    c.resolve(q()).await.unwrap();
    assert_eq!(stats(&registry, fast).window_wins, 1);
    assert_eq!(stats(&registry, silent_one).window_wins, 0);
    assert_eq!(registry.total_wins(), 1);
}
