//! Property tests: arbitrary input never panics, and generated values round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use netronym_proto::{Message, Name, Question, Rtype};
use proptest::prelude::*;

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = Message::from_wire(&bytes);
    }

    #[test]
    fn mutated_messages_never_panic(idx in 0usize..64, val in any::<u8>()) {
        let mut m = Message::query(1, Question::new(Name::parse("a.example.com").unwrap(), Rtype::A));
        m.edns = Some(Default::default());
        let mut wire = m.to_wire().unwrap();
        let i = idx % wire.len();
        wire[i] = val;
        if let Ok(parsed) = Message::from_wire(&wire) {
            // Whatever parses must re-encode and parse back identically.
            let again = Message::from_wire(&parsed.to_wire().unwrap()).unwrap();
            prop_assert_eq!(again, parsed);
        }
    }

    #[test]
    fn names_round_trip(labels in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..20), 0..8)) {
        let name = Name::from_labels(&labels).unwrap();
        let shown = name.to_string();
        let parsed = Name::parse(&shown).unwrap();
        prop_assert_eq!(parsed.as_wire(), name.as_wire());
    }
}
