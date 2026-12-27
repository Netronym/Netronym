//! Allocation and time profile of the query hot path, in-process.
//!
//!   cargo run --release -p netronym-server --example hotpath -- [auth|nx|blocked|all] [N]
//!
//! Builds a pipeline with a 10,000-record zone, a 100,000-domain block list and the query log
//! (as defaults have them), sends N queries per scenario through `Pipeline::handle`, and prints
//! the allocations and bytes per query (dhat) and the time per query. `dhat-heap.json` in the
//! current folder has the allocation call stacks (view at
//! https://nnethercote.github.io/dh_view/dh_view.html).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Instant;

use netronym_proto::{Message, Name, Question, Rtype};
use netronym_server::filterlists::{FilterService, FilteringSection};
use netronym_server::pipeline::{Pipeline, PipelineSettings, Protocol, RequestContext};
use netronym_zone::auth::AuthZones;
use netronym_zone::zone_file::{ParseOptions, parse_str};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

const NAMES: usize = 10_000;
const BLOCKED: usize = 100_000;

fn queries(scenario: &str, n: usize) -> Vec<Vec<u8>> {
    let mut rng = fastrand::Rng::with_seed(1);
    (0..n)
        .map(|i| {
            let name = match scenario {
                "auth" => format!("h{}.bench.test.", rng.usize(..NAMES)),
                "nx" => format!("missing{}.bench.test.", rng.usize(..NAMES)),
                _ => {
                    let d = rng.usize(..BLOCKED);
                    format!("ad{d}.tracker{}.example.", d % 977)
                }
            };
            let mut q = Message::query(
                i as u16,
                Question::new(Name::parse(&name).unwrap(), Rtype::A),
            );
            q.header.rd = true;
            q.edns = Some(Default::default());
            q.to_wire().unwrap()
        })
        .collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let which = args.next().unwrap_or_else(|| "all".into());
    let n: usize = args.next().and_then(|s| s.parse().ok()).unwrap_or(50_000);
    let dir = tempfile::tempdir().unwrap();

    let mut zone = String::from(
        "@ 3600 SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ 3600 NS ns1\nns1 3600 A 192.0.2.1\n",
    );
    for i in 0..NAMES {
        zone.push_str(&format!(
            "h{i} 3600 A 10.0.{}.{}\n",
            (i >> 8) & 255,
            i & 255
        ));
    }
    let origin = Name::parse("bench.test.").unwrap();
    let opts = ParseOptions {
        origin: Some(origin.clone()),
        default_ttl: 3600,
    };
    let mut zones = AuthZones::new();
    zones
        .load_primary(&origin, parse_str(&zone, &opts).unwrap())
        .unwrap();

    let list = dir.path().join("block.txt");
    let mut text = String::new();
    for d in 0..BLOCKED {
        text.push_str(&format!("0.0.0.0 ad{d}.tracker{}.example\n", d % 977));
    }
    std::fs::write(&list, text).unwrap();
    let section: FilteringSection = toml::from_str(&format!(
        "[[filter_list]]\nid = 1\nurl = {:?}\n",
        list.to_string_lossy()
    ))
    .unwrap();

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let pipeline = rt.block_on(async {
        // One client sends everything: the default per-client rate limit would drop most of it.
        let mut settings = PipelineSettings::default();
        settings.rate_limit.bypass = vec!["192.0.2.100".into()];
        let p = Pipeline::new(zones, settings);
        let filters =
            FilterService::new(dir.path(), section, Name::parse("ns.bench.").unwrap()).unwrap();
        p.set_filters(Arc::new(filters));
        let stats = netronym_stats::Stats::open(dir.path(), Default::default()).unwrap();
        p.set_stats(stats);
        p
    });
    let ctx = RequestContext {
        remote: "192.0.2.100:5353".parse().unwrap(),
        local: "192.0.2.53:53".parse().unwrap(),
        protocol: Protocol::Udp,
        client_id: None,
    };

    let scenarios: Vec<&str> = match which.as_str() {
        "all" => vec!["auth", "nx", "blocked"],
        s => vec![s],
    };
    let _profiler = dhat::Profiler::new_heap();
    for sc in scenarios {
        let qs = queries(sc, n);
        // Warm up (first touches, lazily built state).
        rt.block_on(async {
            for q in qs.iter().take(1000) {
                pipeline.handle(&ctx, q).await;
            }
        });
        let before = dhat::HeapStats::get();
        let t = Instant::now();
        let mut answered = 0usize;
        rt.block_on(async {
            for q in &qs {
                answered += usize::from(pipeline.handle(&ctx, q).await.is_some());
            }
        });
        let el = t.elapsed();
        let after = dhat::HeapStats::get();
        assert_eq!(answered, n, "{sc}: every query is answered");
        println!(
            "{sc:8} {:6.2} allocations/query {:8.0} bytes/query {:6.2} µs/query (with dhat)",
            (after.total_blocks - before.total_blocks) as f64 / n as f64,
            (after.total_bytes - before.total_bytes) as f64 / n as f64,
            el.as_secs_f64() * 1e6 / n as f64,
        );
    }
}
