#![no_main]

use libfuzzer_sys::fuzz_target;
use netronym_proto::Name;
use netronym_zone::zone_file::{ParseOptions, parse_str};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let opts = ParseOptions {
        origin: Some(Name::parse("example.com.").expect("origin")),
        default_ttl: 3600,
    };
    if let Ok(entries) = parse_str(s, &opts) {
        // Records written back as absolute presentation lines must parse to the same records.
        let text: String = entries.iter().map(|e| format!("{}\n", e.record)).collect();
        let back = parse_str(&text, &ParseOptions::default()).expect("written zone must parse");
        let a: Vec<_> = entries.iter().map(|e| &e.record).collect();
        let b: Vec<_> = back.iter().map(|e| &e.record).collect();
        assert_eq!(a, b, "{text}");
    }
});
