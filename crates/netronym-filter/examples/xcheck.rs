//! Prints netronym-filter's decisions for a cross-check corpus directory (see
//! `scripts/filter-xcheck.sh`): `cargo run -p netronym-filter --example xcheck -- [--full] <dir>`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "../tests/xcheck/format.rs"]
mod format;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (full, dir) = match args.as_slice() {
        [flag, dir] if flag == "--full" => (true, dir),
        [dir] => (false, dir),
        _ => panic!("usage: xcheck [--full] <corpus dir>"),
    };
    let dir = std::path::Path::new(dir);
    let lines = if full {
        format::run_full(dir)
    } else {
        format::run(dir)
    };
    for line in lines {
        println!("{line}");
    }
}
