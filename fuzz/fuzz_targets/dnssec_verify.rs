#![no_main]

// Arbitrary messages: every RRSIG is checked against the message's DNSKEYs and every DNSKEY
// against its DS records; nothing may panic, and the crypto failure budget is never exceeded.
use libfuzzer_sys::fuzz_target;
use netronym_dnssec::{CryptoBudget, dnskey_matches_ds, verify_rrsig};
use netronym_proto::{Message, Rdata, ResourceRecord};

fuzz_target!(|data: &[u8]| {
    let Ok(m) = Message::from_wire(data) else { return };
    let all: Vec<ResourceRecord> = m
        .answers
        .iter()
        .chain(&m.authority)
        .chain(&m.additional)
        .cloned()
        .collect();
    let keys: Vec<ResourceRecord> = all
        .iter()
        .filter(|r| matches!(r.rdata, Rdata::Dnskey(_)))
        .cloned()
        .collect();
    let mut budget = CryptoBudget::default();
    for r in &all {
        if let Rdata::Rrsig(sig) = &r.rdata {
            let rrset: Vec<ResourceRecord> = all
                .iter()
                .filter(|x| x.name == r.name && x.rtype == sig.type_covered)
                .cloned()
                .collect();
            let _ = verify_rrsig(sig, &rrset, &keys, 1_700_000_000, &mut budget);
            assert!(budget.remaining_failures <= netronym_dnssec::rrsig::MAX_CRYPTO_FAILURES);
        }
    }
    for k in &keys {
        let Rdata::Dnskey(key) = &k.rdata else { continue };
        for d in &all {
            if let Rdata::Ds(ds) = &d.rdata {
                let _ = dnskey_matches_ds(&k.name, key, ds);
            }
        }
    }
});
