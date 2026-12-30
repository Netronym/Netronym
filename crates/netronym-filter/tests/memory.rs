//! Memory and time to build the engine from real lists: `NRM_LISTS=dir cargo test -p
//! netronym-filter --release --test memory -- --ignored --nocapture` (dir holding `N.txt`).
#![allow(clippy::unwrap_used, clippy::expect_used, unsafe_code)]

use netronym_filter::Engine;

fn status(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| {
            l.strip_prefix(key)
                .map(|v| v.trim().trim_end_matches(" kB").parse::<u64>().unwrap())
        })
        .unwrap_or(0)
        / 1024
}

#[test]
#[ignore = "needs NRM_LISTS"]
fn build_from_real_lists() {
    let dir = std::env::var("NRM_LISTS").expect("NRM_LISTS");
    let mut lists = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().is_some_and(|e| e == "txt")
            && let Some(id) = p
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| s.parse::<u32>().ok())
        {
            lists.push((id, std::fs::read_to_string(&p).unwrap()));
        }
    }
    lists.sort();
    let text_mb: usize = lists.iter().map(|(_, t)| t.len()).sum::<usize>() >> 20;
    let before = status("VmRSS:");
    let started = std::time::Instant::now();
    let engine = Engine::new(lists.iter().map(|(id, t)| (*id, t.as_str())));
    let took = started.elapsed();
    drop(lists);
    println!(
        "lists text {text_mb} MiB; rules {}; built in {took:.1?}; RSS {} MiB -> {} MiB (peak {} MiB) after dropping the text",
        engine.rule_count(),
        before,
        status("VmRSS:"),
        status("VmHWM:"),
    );
}

mod counting {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub static LIVE: AtomicUsize = AtomicUsize::new(0);
    pub struct Counting;
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            LIVE.fetch_add(l.size(), Ordering::Relaxed);
            unsafe { System.alloc(l) }
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
            unsafe { System.dealloc(p, l) }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            LIVE.fetch_add(n, Ordering::Relaxed);
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
            unsafe { System.realloc(p, l, n) }
        }
    }
}

#[global_allocator]
static A: counting::Counting = counting::Counting;

/// Live heap bytes after each of several rebuilds of the whole filtering state: a leak grows.
#[test]
#[ignore = "needs NRM_LISTS"]
fn rebuilds_do_not_leak() {
    use netronym_filter::{Filtering, FilteringConfig, ListContent, ListKind, ListMode};
    let dir = std::env::var("NRM_LISTS").expect("NRM_LISTS");
    let mut texts = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let p = entry.unwrap().path();
        if let Some(id) = p
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u32>().ok())
            && p.extension().is_some_and(|e| e == "txt")
        {
            texts.push((id, std::fs::read_to_string(&p).unwrap()));
        }
    }
    let live = || counting::LIVE.load(std::sync::atomic::Ordering::Relaxed) >> 20;
    let mut current = None;
    let mut seen = Vec::new();
    for _ in 0..6 {
        let contents: Vec<ListContent<'_>> = texts
            .iter()
            .map(|(id, t)| ListContent {
                id: *id,
                kind: ListKind::Block,
                mode: ListMode::Enforce,
                enabled: true,
                text: t,
            })
            .collect();
        let f = Filtering::new(&FilteringConfig::default(), &contents, Default::default()).unwrap();
        current = Some(f);
        drop(contents);
        seen.push(live());
    }
    drop(current);
    println!(
        "live MiB after each rebuild: {seen:?}; after dropping: {}",
        live()
    );
    assert!(seen[5] <= seen[1] + 16, "{seen:?}");
}
