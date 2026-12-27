#![no_main]

// Arbitrary messages: the authority section's NSEC/NSEC3 records are checked as proofs for the
// question (and as a wildcard proof); nothing may panic and the NSEC3 hashing budget holds.
use libfuzzer_sys::fuzz_target;
use netronym_dnssec::denial::{MAX_NSEC3_HASHES, Nsec3Budget, nsec_proof, nsec3_proof};
use netronym_proto::Message;

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Message::from_wire(data) else { return };
    let Some(q) = m.questions.first() else { return };
    let mut budget = Nsec3Budget::default();
    for wildcard in [false, true] {
        let _ = nsec_proof(&m.authority, &q.name, q.qtype, wildcard);
    }
    let _ = nsec3_proof(&m.authority, &q.name, q.qtype, None, &mut budget);
    if let Some(parent) = q.name.parent() {
        let _ = nsec3_proof(
            &m.authority,
            &q.name,
            q.qtype,
            Some((&q.name, &parent)),
            &mut budget,
        );
    }
    assert!(budget.remaining_hashes <= MAX_NSEC3_HASHES);
});
