#![no_main]

use libfuzzer_sys::fuzz_target;
use netronym_proto::{Name, ResourceRecord};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let origin = Name::parse("example.com.").expect("origin");
    if let Ok(rr) = ResourceRecord::parse(s, &origin, 3600) {
        // Display output must parse back to the same record.
        let shown = rr.to_string();
        let back = ResourceRecord::parse(&shown, &Name::root(), 0).expect("display output must parse");
        assert_eq!(back, rr, "{shown}");
    }
});
