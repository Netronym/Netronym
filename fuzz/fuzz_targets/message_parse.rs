#![no_main]

use libfuzzer_sys::fuzz_target;
use netronym_proto::Message;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Message::from_wire(data) {
        // Anything we accept must re-encode, and the re-encoding must parse to the same message.
        let wire = m.to_wire().expect("re-encode");
        let again = Message::from_wire(&wire).expect("re-parse");
        assert_eq!(again, m);
    }
});
