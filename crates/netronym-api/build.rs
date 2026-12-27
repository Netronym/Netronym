//! Points the embedded web UI at `web/dist`, or at a placeholder page when the UI has not been
//! built (`scripts/web.sh build`), so the Rust crates build without Node.

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let dist = manifest.join("../../web/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    println!(
        "cargo:rerun-if-changed={}",
        dist.join("index.html").display()
    );
    let dir = if dist.join("index.html").exists() {
        dist
    } else {
        let out =
            PathBuf::from(std::env::var("OUT_DIR").unwrap_or_default()).join("web-placeholder");
        let _ = std::fs::create_dir_all(&out);
        let _ = std::fs::write(
            out.join("index.html"),
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Netronym</title></head>\
             <body style=\"font-family:sans-serif;max-width:40em;margin:4em auto\">\
             <h1>Netronym</h1><p>This build has no web UI. Build it with \
             <code>scripts/web.sh install &amp;&amp; scripts/web.sh build</code>, then rebuild \
             netronymd. The API is at <a href=\"/api/v1/openapi.json\">/api/v1</a>.</p></body></html>",
        );
        out
    };
    println!("cargo:rustc-env=NETRONYM_WEB_DIR={}", dir.display());
}
