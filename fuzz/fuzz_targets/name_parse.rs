#![no_main]

use libfuzzer_sys::fuzz_target;
use netronym_proto::Name;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(n) = Name::parse(s) {
            let shown = n.to_string();
            let back = Name::parse(&shown).expect("display output must parse");
            assert_eq!(back.as_wire(), n.as_wire());
        }
        let _ = Name::from_api_str(s);
    }
});
