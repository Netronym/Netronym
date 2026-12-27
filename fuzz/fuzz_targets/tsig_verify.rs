#![no_main]

// Arbitrary messages into TSIG verification (server and client side): nothing may panic. An
// unsigned message that parses is signed and must then verify.
use libfuzzer_sys::fuzz_target;
use netronym_proto::tsig::{ResponseVerifier, SignedMessage, TsigAlgorithm, TsigKey, TsigKeys, sign_request, verify_request};
use netronym_proto::Name;

const NOW: u64 = 1_798_027_200;

fuzz_target!(|data: &[u8]| {
    let key = TsigKey::new(Name::parse("key.example.").expect("name"), TsigAlgorithm::HmacSha256, b"secret".to_vec());
    let keys: TsigKeys = [key.clone()].into_iter().collect();
    match SignedMessage::parse(data) {
        Ok(Some(signed)) => {
            let _ = verify_request(data, &signed, &keys, NOW);
            let _ = ResponseVerifier::new(key, vec![1; 32]).verify(data, NOW);
        }
        Ok(None) => {
            // Sign what the message encodes to (the input may carry trailing bytes).
            let Ok(m) = netronym_proto::Message::from_wire(data) else { return };
            let Ok(clean) = m.to_wire() else { return };
            // Re-encoding can reorder records (OPT before TSIG); only sign unsigned messages.
            if !matches!(SignedMessage::parse(&clean), Ok(None)) {
                return;
            }
            let (wire, mac) = sign_request(&clean, &key, 300, NOW).expect("encoded message can be signed");
            let signed = SignedMessage::parse(&wire).expect("signed parses").expect("is signed");
            let v = verify_request(&wire, &signed, &keys, NOW).expect("own signature verifies");
            assert_eq!(v.request_mac, mac);
        }
        Err(_) => {}
    }
});
