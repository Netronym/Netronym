//! Compares netronym-filter with AdGuard Home on the corpora in `tests/xcheck/` (rules) and
//! `tests/xcheck-full/` (the whole decision).
//!
//! `tests/xcheck/adguard.txt` is AdGuard Home's output (regenerate it with
//! `scripts/filter-xcheck.sh`). Where Netronym differs on purpose, `tests/xcheck/differences.txt`
//! holds Netronym's line, each after a comment saying why (see also `docs/DIFFERENCES.md`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "xcheck/format.rs"]
mod format;

use std::collections::HashMap;
use std::path::Path;

#[test]
fn same_decisions_as_adguard_home() {
    compare("tests/xcheck", format::run);
}

/// The whole decision: rewrite table, hosts file, rules, blocked services, safe search.
#[test]
fn same_full_decisions_as_adguard_home() {
    compare("tests/xcheck-full", format::run_full);
}

fn compare(corpus: &str, run: fn(&Path) -> Vec<String>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(corpus);
    let ours = run(&dir);
    let adguard = std::fs::read_to_string(dir.join("adguard.txt")).expect("adguard.txt");
    let differences =
        std::fs::read_to_string(dir.join("differences.txt")).expect("differences.txt");
    let key = |l: &str| l.split(" => ").next().unwrap_or_default().to_string();
    let intended: HashMap<String, &str> = differences
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| (key(l), l))
        .collect();
    let adguard: Vec<&str> = adguard.lines().collect();
    assert_eq!(ours.len(), adguard.len(), "query count");
    let mut failures = Vec::new();
    for (ours, theirs) in ours.iter().zip(&adguard) {
        let expected = intended.get(&key(ours)).copied().unwrap_or(theirs);
        if intended.contains_key(&key(ours)) && expected == *theirs {
            failures.push(format!(
                "listed as a difference but AdGuard Home agrees: {ours}"
            ));
        } else if ours != expected {
            failures.push(format!("ours:     {ours}\nexpected: {expected}"));
        }
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
