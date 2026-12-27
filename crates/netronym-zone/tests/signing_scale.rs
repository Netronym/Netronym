//! Timing of online signing on a large zone. Run with
//! `scripts/cargo.sh test --release -p netronym-zone --test signing_scale -- --ignored --nocapture`.
#![allow(clippy::unwrap_used)]

use std::time::Instant;

use netronym_dnssec::{Algorithm, SigningKey};
use netronym_proto::{Name, ResourceRecord};
use netronym_zone::auth::AuthZones;
use netronym_zone::auth::signing::{KeyType, NxProof, ZoneKey};
use netronym_zone::options::{ZoneKind, ZoneOptions};
use netronym_zone::record::RecordInfo;

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 300).unwrap()
}

#[test]
#[ignore = "timing run"]
fn large_zone_signing_and_edits() {
    for (n, proof) in [
        (20_000usize, NxProof::Nsec),
        (20_000, NxProof::nsec3(0, 0).unwrap()),
        (200_000, NxProof::Nsec),
        (200_000, NxProof::nsec3(0, 0).unwrap()),
    ] {
        let zone = Name::parse("big.example.").unwrap();
        let mut z = AuthZones::new();
        let mut records: Vec<(ResourceRecord, RecordInfo)> = vec![
            (
                rr("big.example. 300 SOA ns1.big.example. h.big.example. 1 900 300 604800 300"),
                RecordInfo::new(),
            ),
            (
                rr("big.example. 300 NS ns1.big.example."),
                RecordInfo::new(),
            ),
        ];
        records.extend((0..n).map(|i| {
            (
                rr(&format!("h{i}.big.example. 300 A 192.0.2.{}", i % 250)),
                RecordInfo::new(),
            )
        }));
        z.load_zone(
            &zone,
            ZoneKind::Primary,
            false,
            ZoneOptions::defaults_for(ZoneKind::Primary),
            records,
            Vec::new(),
            0,
        )
        .unwrap();
        let t = Instant::now();
        let keys = vec![ZoneKey::new(
            SigningKey::generate(Algorithm::ED25519).unwrap(),
            KeyType::Combined,
        )];
        z.sign_zone(&zone, keys, 3600, proof.clone()).unwrap();
        let sign = t.elapsed();
        let t = Instant::now();
        for i in 0..50 {
            z.add_record(
                &zone,
                rr(&format!("new{i}.big.example. 300 A 192.0.2.1")),
                RecordInfo::new(),
            )
            .unwrap();
        }
        let edit = t.elapsed() / 50;
        println!(
            "{n} names, {}: sign {sign:?}, one record added {edit:?}",
            if matches!(proof, NxProof::Nsec) {
                "NSEC"
            } else {
                "NSEC3"
            }
        );
    }
}
