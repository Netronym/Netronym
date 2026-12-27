//! Times building an engine from rule list files and matching every name they mention (plus a
//! subdomain and a look-alike of each): `cargo run --release -p netronym-filter --example bench
//! -- list.txt...`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Instant;

use netronym_filter::{Engine, Request};
use netronym_proto::Rtype;

fn main() {
    let texts: Vec<String> = std::env::args()
        .skip(1)
        .map(|p| std::fs::read_to_string(p).expect("list"))
        .collect();
    let t = Instant::now();
    let engine = Engine::new(
        texts
            .iter()
            .enumerate()
            .map(|(i, t)| (i as u32 + 1, t.as_str())),
    );
    println!("built {} rules in {:?}", engine.rule_count(), t.elapsed());
    let mut names = Vec::new();
    for text in &texts {
        for line in text.lines() {
            let host = line
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_'))
                .rfind(|w| w.contains('.') && w.len() > 3);
            if let Some(h) = host {
                names.push(h.trim_matches('.').to_ascii_lowercase());
                names.push(format!("sub.{h}"));
                names.push(format!("x{h}"));
            }
        }
    }
    let t = Instant::now();
    let mut blocked = 0usize;
    for n in &names {
        if engine.matches(&Request::new(n, Rtype::A)).matched() {
            blocked += 1;
        }
    }
    let el = t.elapsed();
    println!(
        "{} lookups ({} matched) in {:?}: {:.2} µs each",
        names.len(),
        blocked,
        el,
        el.as_secs_f64() * 1e6 / names.len() as f64
    );
}
