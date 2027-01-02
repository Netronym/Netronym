use std::collections::BTreeSet;

use netronym_dnssec::denial::{Nsec3Budget, Proof, nsec_proof, nsec3_proof};
use netronym_dnssec::rrsig::{CryptoBudget, verify_rrset};
use netronym_dnssec::zone::{Denial, ZoneSigning};
use netronym_proto::edns::Edns;
use netronym_proto::{Message, Question, Rcode};

use super::*;
use crate::options::{ZoneKind, ZoneOptions};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn zn() -> Name {
    n("example.")
}

const RECORDS: &[&str] = &[
    "example. 900 SOA ns1.example. h.example. 10 900 300 604800 600",
    "example. 3600 NS ns1.example.",
    "example. 300 MX 10 mail.example.",
    "ns1.example. 3600 A 192.0.2.1",
    "mail.example. 300 A 192.0.2.2",
    "www.example. 300 A 192.0.2.10",
    "www.example. 300 A 192.0.2.11",
    "alias.example. 300 CNAME www.example.",
    "*.wild.example. 300 TXT \"wildcard\"",
    "deep.a.b.example. 300 A 192.0.2.3",
    "secure.example. 3600 NS ns.secure.example.",
    "secure.example. 3600 DS 12345 13 2 0011223344556677889900112233445566778899001122334455667788990011",
    "ns.secure.example. 3600 A 192.0.2.4",
    "insecure.example. 3600 NS ns.other.",
];

fn zone() -> AuthZones {
    let mut z = AuthZones::new();
    let records = RECORDS.iter().map(|s| (rr(s), RecordInfo::new())).collect();
    z.load_zone(
        &zn(),
        ZoneKind::Primary,
        false,
        ZoneOptions::defaults_for(ZoneKind::Primary),
        records,
        Vec::new(),
        0,
    )
    .unwrap();
    z
}

fn keys(alg: Algorithm) -> Vec<ZoneKey> {
    // Random keys: two with the same 16-bit tag (1 in 65,536) are refused, so draw again.
    loop {
        let keys = vec![
            ZoneKey::new(
                SigningKey::generate_with_size(alg, 1024).unwrap(),
                KeyType::KeySigning,
            ),
            ZoneKey::new(
                SigningKey::generate_with_size(alg, 1024).unwrap(),
                KeyType::ZoneSigning,
            ),
        ];
        if keys[0].key_tag() != keys[1].key_tag() {
            return keys;
        }
    }
}

fn signed(proof: NxProof) -> AuthZones {
    let mut z = zone();
    z.sign_zone(&zn(), keys(Algorithm::ED25519), 3600, proof)
        .unwrap();
    z
}

fn nsec3() -> NxProof {
    NxProof::Nsec3 {
        iterations: 3,
        salt: vec![0xab, 0xcd],
    }
}

fn all_records(z: &AuthZones) -> Vec<ResourceRecord> {
    z.zone_records(&zn()).into_iter().map(|(r, _)| r).collect()
}

fn delegations(records: &[ResourceRecord]) -> Vec<Name> {
    records
        .iter()
        .filter(|r| r.rtype == Rtype::NS && r.name != zn())
        .map(|r| r.name.clone())
        .collect()
}

/// Every authoritative RRset verifies with the zone's DNSKEYs; data at delegations (except DS)
/// and glue carry no RRSIG.
fn check_signatures(z: &AuthZones) {
    let records = all_records(z);
    let dnskeys: Vec<ResourceRecord> = records
        .iter()
        .filter(|r| r.rtype == Rtype::DNSKEY)
        .cloned()
        .collect();
    assert!(!dnskeys.is_empty());
    let cuts = delegations(&records);
    let now = now_secs();
    let mut seen = BTreeSet::new();
    for r in records.iter().filter(|r| r.rtype != Rtype::RRSIG) {
        if !seen.insert((r.name.to_string(), r.rtype)) {
            continue;
        }
        let rrset: Vec<ResourceRecord> = records
            .iter()
            .filter(|x| x.name == r.name && x.rtype == r.rtype)
            .cloned()
            .collect();
        let sigs: Vec<ResourceRecord> = records
            .iter()
            .filter(|x| {
                x.name == r.name && matches!(&x.rdata, Rdata::Rrsig(s) if s.type_covered == r.rtype)
            })
            .cloned()
            .collect();
        let occluded = cuts
            .iter()
            .any(|c| r.name != *c && r.name.is_subdomain_of(c));
        // At a delegation point only the DS (and the chain record) is authoritative (RFC 4035
        // section 2.2); NS and any other data there are not signed.
        let at_cut_unsigned =
            cuts.contains(&r.name) && !matches!(r.rtype, Rtype::DS | Rtype::NSEC | Rtype::NSEC3);
        if occluded || at_cut_unsigned {
            assert!(sigs.is_empty(), "{r} must not be signed");
            continue;
        }
        assert_eq!(
            verify_rrset(&rrset, &sigs, &dnskeys, now, &mut CryptoBudget::default()),
            Ok(()),
            "{r}"
        );
    }
    // No RRSIG covers a type that is not there.
    for s in records.iter().filter(|r| r.rtype == Rtype::RRSIG) {
        let Rdata::Rrsig(sig) = &s.rdata else {
            continue;
        };
        assert!(
            records
                .iter()
                .any(|r| r.name == s.name && r.rtype == sig.type_covered),
            "stray {s}"
        );
    }
}

/// The NSEC/NSEC3 chain equals the one the offline signer builds for the same data.
fn check_chain(z: &AuthZones) {
    let records = all_records(z);
    let data: Vec<ResourceRecord> = records
        .iter()
        .filter(|r| !matches!(r.rtype, Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3))
        .filter(|r| !matches!(r.rtype, Rtype::DNSKEY | Rtype::NSEC3PARAM))
        .cloned()
        .collect();
    let minimum = z.apex(&zn()).unwrap().soa_data().unwrap().minimum;
    let denial = match z.nsec3_params(&zn()) {
        None => Denial::Nsec,
        Some((iterations, salt)) => Denial::Nsec3 {
            iterations,
            salt,
            opt_out: false,
        },
    };
    let key = SigningKey::generate(Algorithm::ED25519).unwrap();
    let offline = netronym_dnssec::zone::sign_zone(
        &zn(),
        &data,
        &key,
        &ZoneSigning {
            denial,
            inception: 0,
            expiration: 1,
            ttl: minimum,
        },
    )
    .unwrap();
    let chain = |rs: &[ResourceRecord]| -> BTreeSet<String> {
        rs.iter()
            .filter(|r| matches!(r.rtype, Rtype::NSEC | Rtype::NSEC3))
            .map(|r| r.to_string().to_lowercase())
            .collect()
    };
    assert_eq!(chain(&records), chain(&offline));
}

/// Replays the IXFR history over the zone as it was before the changes.
fn check_history(before: &[ResourceRecord], z: &AuthZones, from: usize) {
    let mut set: BTreeSet<String> = before.iter().map(ToString::to_string).collect();
    let history = &z.apex(&zn()).unwrap().history[from..];
    let mut soa_count = 0;
    for h in history {
        if h.record.rtype == Rtype::SOA {
            soa_count += 1;
        }
        let line = h.record.to_string();
        if soa_count % 2 == 1 {
            assert!(
                set.remove(&line),
                "history deletes a missing record: {line}"
            );
        } else {
            assert!(
                set.insert(line.clone()),
                "history adds a present record: {line}"
            );
        }
    }
    let after: BTreeSet<String> = all_records(z).iter().map(ToString::to_string).collect();
    assert_eq!(set, after);
}

fn check(z: &AuthZones) {
    check_signatures(z);
    check_chain(z);
}

fn ask(z: &AuthZones, name: &str, t: Rtype) -> Message {
    let mut q = Message::query(1, Question::new(n(name), t));
    q.edns = Some(Edns {
        dnssec_ok: true,
        ..Edns::default()
    });
    z.query(&q, false).unwrap()
}

fn proves(z: &AuthZones, name: &str, t: Rtype) -> Proof {
    let m = ask(z, name, t);
    match z.nsec3_params(&zn()) {
        None => nsec_proof(&m.authority, &n(name), t, false),
        Some(_) => nsec3_proof(&m.authority, &n(name), t, None, &mut Nsec3Budget::default()),
    }
}

#[test]
fn sign_with_nsec_and_nsec3() {
    for proof in [NxProof::Nsec, nsec3()] {
        let before = all_records(&zone());
        let z = signed(proof);
        check(&z);
        check_history(&before, &z, 0);
        let a = z.apex(&zn()).unwrap();
        assert_ne!(a.dnssec_status, DnssecStatus::Unsigned);
        let states: Vec<(KeyType, KeyState)> = a
            .dnssec_keys
            .iter()
            .map(|k| (k.key_type, k.state))
            .collect();
        assert_eq!(
            states,
            [
                (KeyType::KeySigning, KeyState::Published),
                (KeyType::ZoneSigning, KeyState::Active)
            ]
        );
        // The KSK is published for the largest TTL plus SOA REFRESH + RETRY.
        let ksk = &a.dnssec_keys[0];
        assert_eq!(
            ksk.state_transition_by - ksk.state_changed_on,
            3600 + 900 + 300
        );
        assert_eq!(proves(&z, "nope.example.", Rtype::A), Proof::NxDomain);
        assert_eq!(proves(&z, "www.example.", Rtype::MX), Proof::NoData);
        assert_eq!(proves(&z, "b.example.", Rtype::A), Proof::NoData);
        assert_eq!(
            proves(&z, "insecure.example.", Rtype::DS),
            Proof::InsecureDelegation
        );
        assert_eq!(ask(&z, "nope.example.", Rtype::A).rcode, Rcode::NXDOMAIN);
    }
}

#[test]
fn every_algorithm_signs() {
    for alg in [
        Algorithm::RSASHA1,
        Algorithm::RSASHA1_NSEC3_SHA1,
        Algorithm::RSASHA256,
        Algorithm::RSASHA512,
        Algorithm::ECDSAP256SHA256,
        Algorithm::ECDSAP384SHA384,
        Algorithm::ED25519,
        Algorithm::ED448,
    ] {
        let mut z = zone();
        z.sign_zone(&zn(), keys(alg), 3600, NxProof::Nsec).unwrap();
        check_signatures(&z);
    }
}

#[test]
fn record_changes_keep_the_zone_signed() {
    for proof in [NxProof::Nsec, nsec3()] {
        let mut z = signed(proof);
        let before = all_records(&z);
        let from = z.apex(&zn()).unwrap().history.len();
        let serial = z.apex(&zn()).unwrap().soa_data().unwrap().serial;

        // A new name (and a new empty non-terminal).
        assert!(
            z.add_record(
                &zn(),
                rr("new.x.example. 300 A 192.0.2.50"),
                RecordInfo::new()
            )
            .unwrap()
        );
        check(&z);
        assert_eq!(
            z.apex(&zn()).unwrap().soa_data().unwrap().serial,
            serial + 1,
            "one serial increment per change"
        );
        // A changed RRset.
        z.add_record(
            &zn(),
            rr("www.example. 300 A 192.0.2.12"),
            RecordInfo::new(),
        )
        .unwrap();
        check(&z);
        // A new delegation with glue, then its DS.
        z.add_record(
            &zn(),
            rr("child.example. 3600 NS ns.child.example."),
            RecordInfo::new(),
        )
        .unwrap();
        z.add_record(
            &zn(),
            rr("ns.child.example. 3600 A 192.0.2.60"),
            RecordInfo::new(),
        )
        .unwrap();
        check(&z);
        z.add_record(
            &zn(),
            rr("child.example. 3600 DS 1 13 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"),
            RecordInfo::new(),
        )
        .unwrap();
        check(&z);
        // Removals, down to an empty name.
        z.delete_record(
            &zn(),
            &n("new.x.example."),
            Rtype::A,
            &rr("new.x.example. 300 A 192.0.2.50").rdata,
        )
        .unwrap();
        check(&z);
        z.delete_records(&zn(), &n("child.example."), Rtype::NS)
            .unwrap();
        check(&z);
        // SOA changes (the minimum is the NSEC/NSEC3 TTL).
        z.set_records(
            &zn(),
            vec![(
                rr("example. 900 SOA ns1.example. h.example. 10 900 300 604800 120"),
                RecordInfo::new(),
            )],
        )
        .unwrap();
        check(&z);
        assert!(
            all_records(&z)
                .iter()
                .filter(|r| matches!(r.rtype, Rtype::NSEC | Rtype::NSEC3))
                .all(|r| r.ttl == 120)
        );
        // A dynamic update.
        assert!(
            z.apply_update(&zn(), &[rr("dyn.example. 60 A 192.0.2.99")], &[], "ddns")
                .unwrap()
        );
        check(&z);
        check_history(&before, &z, from);
        // Unsupported in signed zones.
        assert!(
            z.add_record(
                &zn(),
                rr("x.example. 300 ANAME www.example."),
                RecordInfo::new()
            )
            .is_err()
        );
    }
}

#[test]
fn proof_conversions_and_unsigning() {
    let mut z = signed(NxProof::Nsec);
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    z.convert_to_nsec3(&zn(), 5, 8).unwrap();
    assert_eq!(
        z.apex(&zn()).unwrap().dnssec_status,
        DnssecStatus::SignedWithNsec3
    );
    check(&z);
    assert!(z.convert_to_nsec3(&zn(), 5, 8).is_err());
    z.update_nsec3_parameters(&zn(), 0, 0).unwrap();
    assert_eq!(z.nsec3_params(&zn()), Some((0, Vec::new())));
    check(&z);
    z.convert_to_nsec(&zn()).unwrap();
    assert_eq!(
        z.apex(&zn()).unwrap().dnssec_status,
        DnssecStatus::SignedWithNsec
    );
    check(&z);
    assert!(
        !all_records(&z).iter().any(|r| r.rtype == Rtype::NSEC3),
        "no NSEC3 left"
    );
    check_history(&before, &z, from);
    assert!(z.update_nsec3_parameters(&zn(), 51, 0).is_err());

    z.update_dnskey_ttl(&zn(), 7200).unwrap_err();
    // The KSK must be Ready first.
    let now = now_secs() + 1_000_000;
    assert_eq!(z.plan_key_timer(&zn(), now).ksk_now_ready.len(), 1);
    z.update_dnskey_ttl(&zn(), 7200).unwrap();
    assert!(
        all_records(&z)
            .iter()
            .filter(|r| r.rtype == Rtype::DNSKEY)
            .all(|r| r.ttl == 7200)
    );
    check_signatures(&z);

    let from = z.apex(&zn()).unwrap().history.len();
    let before = all_records(&z);
    z.unsign_zone(&zn()).unwrap();
    assert!(all_records(&z).iter().all(|r| !is_dnssec_type(r.rtype)));
    assert!(cds_tags(&z).is_empty());
    assert_eq!(z.apex(&zn()).unwrap().dnssec_status, DnssecStatus::Unsigned);
    assert!(z.unsign_zone(&zn()).is_err());
    check_history(&before, &z, from);
    let original: BTreeSet<String> = all_records(&zone())
        .iter()
        .filter(|r| r.rtype != Rtype::SOA)
        .map(ToString::to_string)
        .collect();
    let now: BTreeSet<String> = all_records(&z)
        .iter()
        .filter(|r| r.rtype != Rtype::SOA)
        .map(ToString::to_string)
        .collect();
    assert_eq!(original, now);
}

#[test]
fn signatures_are_refreshed() {
    let mut z = signed(NxProof::Nsec);
    assert!(!z.refresh_signatures(&zn(), now_secs()).unwrap());
    // Validity is twice SOA EXPIRE; refresh once a third of it is left.
    let later = now_secs() + 2 * 604_800 * 2 / 3 + 3600 * 2;
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    assert!(z.refresh_signatures(&zn(), later).unwrap());
    check_history(&before, &z, from);
    for r in all_records(&z) {
        if let Rdata::Rrsig(s) = &r.rdata {
            assert!(u64::from(s.expiration) > later, "{r}");
        }
    }
    check_signatures(&z);
}

#[test]
fn signing_is_refused_when_it_cannot_work() {
    let mut z = signed(NxProof::Nsec);
    assert!(
        z.sign_zone(&zn(), keys(Algorithm::ED25519), 3600, NxProof::Nsec)
            .is_err()
    );
    let mut z = zone();
    z.add_record(
        &zn(),
        rr("an.example. 300 ANAME www.example."),
        RecordInfo::new(),
    )
    .unwrap();
    let before = all_records(&z);
    assert!(
        z.sign_zone(&zn(), keys(Algorithm::ED25519), 3600, NxProof::Nsec)
            .is_err()
    );
    assert_eq!(all_records(&z), before, "nothing changed");
    let mut z = zone();
    let only_ksk = vec![keys(Algorithm::ED25519).remove(0)];
    assert!(z.sign_zone(&zn(), only_ksk, 3600, NxProof::Nsec).is_err());
    assert!(
        z.sign_zone(
            &zn(),
            keys(Algorithm::ED25519),
            3600,
            NxProof::Nsec3 {
                iterations: 51,
                salt: Vec::new()
            }
        )
        .is_err()
    );
    // Apex CDS/CDNSKEY belong to the signer of a zone signed here, and block signing.
    let cds = rr("example. 3600 CDS 0 0 0 00");
    let mut unsigned = zone();
    unsigned
        .add_record(&zn(), cds.clone(), RecordInfo::new())
        .unwrap();
    let err = unsigned
        .sign_zone(&zn(), keys(Algorithm::ED25519), 3600, NxProof::Nsec)
        .unwrap_err();
    assert!(err.to_string().contains("CDS"), "{err}");
    let mut signed_z = signed(NxProof::Nsec);
    assert!(signed_z.add_record(&zn(), cds, RecordInfo::new()).is_err());
    assert!(
        signed_z
            .delete_records(&zn(), &zn(), Rtype::CDNSKEY)
            .is_err()
    );
    // RFC 5155 section 2: RSASHA1 predates NSEC3.
    assert!(
        z.sign_zone(&zn(), keys(Algorithm::RSASHA1), 3600, nsec3())
            .is_err()
    );
    z.sign_zone(&zn(), keys(Algorithm::RSASHA1), 3600, NxProof::Nsec)
        .unwrap();
    assert!(z.convert_to_nsec3(&zn(), 0, 0).is_err());
    let mut z = zone();
    z.sign_zone(&zn(), keys(Algorithm::RSASHA1_NSEC3_SHA1), 3600, nsec3())
        .unwrap();
    check(&z);
}

#[test]
fn ds_records_for_the_parent() {
    let z = signed(NxProof::Nsec);
    let ds = z.ds_records(&zn(), 3600);
    assert_eq!(ds.len(), 2, "SHA-256 and SHA-384 for the one KSK");
    let ksk = z.apex(&zn()).unwrap().dnssec_keys[0].dnskey();
    for r in &ds {
        let Rdata::Ds(d) = &r.rdata else { panic!() };
        assert!(netronym_dnssec::digest::dnskey_matches_ds(&zn(), &ksk, d));
    }
}

/// Key tags that signed RRsets of `rtype` (`None`: every type the ZSKs sign).
fn signers(z: &AuthZones, rtype: Option<Rtype>) -> BTreeSet<u16> {
    let ksk_signed = |t: Rtype| matches!(t, Rtype::DNSKEY | Rtype::CDS | Rtype::CDNSKEY);
    all_records(z)
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Rrsig(s)
                if rtype.map_or(!ksk_signed(s.type_covered), |t| s.type_covered == t) =>
            {
                Some(s.key_tag)
            }
            _ => None,
        })
        .collect()
}

fn dnskey_tags(z: &AuthZones) -> BTreeSet<u16> {
    all_records(z)
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Dnskey(k) => Some(k.key_tag()),
            _ => None,
        })
        .collect()
}

/// Key tags announced in the CDS and CDNSKEY RRsets (they must agree).
fn cds_tags(z: &AuthZones) -> BTreeSet<u16> {
    let records = all_records(z);
    let cds: BTreeSet<u16> = records
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Cds(d) => Some(d.key_tag),
            _ => None,
        })
        .collect();
    let cdnskey: BTreeSet<u16> = records
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Cdnskey(k) => Some(k.key_tag()),
            _ => None,
        })
        .collect();
    assert_eq!(cds, cdnskey);
    cds
}

fn tag_of(z: &AuthZones, t: KeyType, state: KeyState) -> u16 {
    z.apex(&zn())
        .unwrap()
        .dnssec_keys
        .iter()
        .find(|k| k.key_type == t && k.state == state)
        .unwrap_or_else(|| panic!("no {t:?} in state {state:?}"))
        .key_tag()
}

fn states(z: &AuthZones) -> Vec<(KeyType, KeyState, bool)> {
    let mut v: Vec<_> = z
        .apex(&zn())
        .unwrap()
        .dnssec_keys
        .iter()
        .map(|k| (k.key_type, k.state, k.retiring))
        .collect();
    v.sort_by_key(|(t, s, r)| (t.as_str(), *s, *r));
    v
}

/// One timer pass at `now`, with the parent publishing DS records for `ds_for`.
fn tick(z: &mut AuthZones, now: u64, ds_for: &[u16]) -> KeyTimerPlan {
    let plan = z.plan_key_timer(&zn(), now);
    let ds: Vec<_> = z
        .ds_records(&zn(), 3600)
        .into_iter()
        .filter_map(|r| match r.rdata {
            Rdata::Ds(d) if ds_for.contains(&d.key_tag) => Some(d),
            _ => None,
        })
        .collect();
    let published = z.keys_with_ds(&zn(), &plan.ksk_to_activate, &ds);
    let parent = ParentTimings {
        ds_ttl: 3600,
        propagation: 1200,
    };
    let report = z.run_key_timer(&zn(), &plan, &published, parent, now);
    assert!(
        !report.messages.iter().any(|m| m.contains("failed")),
        "{:?}",
        report.messages
    );
    plan
}

#[test]
fn key_lifecycle_and_rollovers() {
    use KeyState::*;
    use KeyType::*;
    let mut z = signed(nsec3());
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    let day = 86_400;
    let mut t = now_secs() + 60;
    let ksk1 = tag_of(&z, KeySigning, Published);
    let zsk1 = tag_of(&z, ZoneSigning, Active);
    z.set_key_rollover_days(&zn(), zsk1, 30).unwrap();

    // KSK: Published until its time is up, then Ready; Active only once the parent has the DS.
    assert!(tick(&mut z, t, &[]).is_empty());
    assert!(
        cds_tags(&z).is_empty(),
        "no CDS while the KSK is only published"
    );
    t += 30 * 60 * 60;
    let plan = tick(&mut z, t, &[]);
    assert_eq!(plan.ksk_now_ready, [ksk1]);
    assert_eq!(states(&z)[0], (KeySigning, Ready, false));
    assert_eq!(
        cds_tags(&z),
        BTreeSet::from([ksk1]),
        "CDS/CDNSKEY announce the ready KSK"
    );
    assert_eq!(signers(&z, Some(Rtype::CDS)), BTreeSet::from([ksk1]));
    check(&z);
    t += 900;
    tick(&mut z, t, &[ksk1]);
    assert_eq!(states(&z)[0], (KeySigning, Active, false));
    check(&z);

    // ZSK automatic rollover after 30 days: a new ZSK is published, then activated, then the
    // old one retires (its signatures go) and is unpublished.
    t += 31 * day;
    let plan = tick(&mut z, t, &[]);
    assert_eq!(plan.zsk_to_rollover, [zsk1]);
    let zsk2 = tag_of(&z, ZoneSigning, Published);
    assert_eq!(dnskey_tags(&z), BTreeSet::from([ksk1, zsk1, zsk2]));
    assert_eq!(
        signers(&z, None),
        BTreeSet::from([zsk1]),
        "the new ZSK does not sign yet"
    );
    check(&z);
    t += 3600 + 900 + 300 + 1;
    let plan = tick(&mut z, t, &[]);
    assert_eq!(
        (plan.zsk_to_activate.clone(), plan.zsk_to_retire.clone()),
        (vec![zsk2], vec![zsk1])
    );
    assert_eq!(
        signers(&z, None),
        BTreeSet::from([zsk2]),
        "only the new ZSK signs"
    );
    assert_eq!(z.key(&zn(), zsk1).unwrap().state, Retired);
    check(&z);
    t += 3600 + 1200 + 1;
    let plan = tick(&mut z, t, &[]);
    assert_eq!(plan.to_unpublish, [zsk1]);
    assert_eq!(dnskey_tags(&z), BTreeSet::from([ksk1, zsk2]));
    check(&z);

    // Manual KSK rollover: the successor is published, becomes Ready, and when the parent
    // switches to its DS it becomes Active and the old KSK retires, is revoked (REVOKE flag,
    // RFC 5011) and finally unpublished.
    let ksk2 = z.rollover_key(&zn(), ksk1).unwrap();
    assert!(z.rollover_key(&zn(), ksk1).is_err(), "already retiring");
    assert_eq!(
        signers(&z, Some(Rtype::DNSKEY)),
        BTreeSet::from([ksk1, ksk2])
    );
    check(&z);
    t += 3600 + 1200 + 1;
    let plan = tick(&mut z, t, &[ksk1]);
    assert_eq!(plan.ksk_now_ready, [ksk2]);
    assert_eq!(plan.ksk_to_retire, [ksk1]);
    assert_eq!(
        cds_tags(&z),
        BTreeSet::from([ksk2]),
        "CDS switches the parent to the successor"
    );
    assert_eq!(
        z.key(&zn(), ksk1).unwrap().state,
        Active,
        "no successor active yet"
    );
    t += 900;
    tick(&mut z, t, &[ksk2]);
    assert_eq!(z.key(&zn(), ksk2).unwrap().state, Active);
    assert_eq!(z.key(&zn(), ksk1).unwrap().state, Retired);
    t += 3600 + 1200 + 1;
    let plan = tick(&mut z, t, &[ksk2]);
    assert_eq!(plan.ksk_to_revoke, [ksk1]);
    let revoked = tag_of(&z, KeySigning, Revoked);
    assert_ne!(revoked, ksk1, "the REVOKE flag changes the key tag");
    assert!(dnskey_tags(&z).contains(&revoked) && !dnskey_tags(&z).contains(&ksk1));
    assert_eq!(
        signers(&z, Some(Rtype::DNSKEY)),
        BTreeSet::from([revoked, ksk2])
    );
    assert_eq!(
        signers(&z, Some(Rtype::CDS)),
        BTreeSet::from([ksk2]),
        "a revoked key signs only the DNSKEY RRset"
    );
    check(&z);
    t += 3600 + 1;
    let plan = tick(&mut z, t, &[ksk2]);
    assert_eq!(plan.to_unpublish, [revoked]);
    assert_eq!(dnskey_tags(&z), BTreeSet::from([ksk2, zsk2]));
    assert_eq!(cds_tags(&z), BTreeSet::from([ksk2]));
    assert_eq!(
        states(&z),
        [(KeySigning, Active, false), (ZoneSigning, Active, false)]
    );
    check(&z);
    check_history(&before, &z, from);
}

#[test]
fn manual_key_management() {
    let mut z = signed(NxProof::Nsec);
    let ksk = z.apex(&zn()).unwrap().dnssec_keys[0].key_tag();
    let zsk = z.apex(&zn()).unwrap().dnssec_keys[1].key_tag();
    // Nothing to retire into.
    let parent = ParentTimings::default();
    assert!(z.retire_key(&zn(), zsk, parent).is_err());
    assert!(
        z.retire_key(&zn(), ksk, parent).is_err(),
        "Published KSK cannot retire"
    );
    assert!(z.activate_ksk(&zn(), zsk).is_err());
    assert!(z.activate_ksk(&zn(), ksk).is_err(), "not Ready yet");
    assert!(
        z.publish_generated_keys(&zn()).is_err(),
        "nothing generated"
    );

    // A generated key can be deleted until it is published.
    let extra = z
        .generate_key(
            &zn(),
            KeyType::ZoneSigning,
            Algorithm::ECDSAP256SHA256,
            None,
            0,
        )
        .unwrap();
    let before = all_records(&z);
    assert_eq!(all_records(&z), before, "generating publishes nothing");
    z.delete_key(&zn(), extra).unwrap();
    assert!(z.delete_key(&zn(), zsk).is_err(), "published keys stay");

    // An algorithm rollover by hand: a second ECDSA ZSK and KSK, then retire the Ed25519 pair.
    let zsk2 = z
        .generate_key(
            &zn(),
            KeyType::ZoneSigning,
            Algorithm::ECDSAP256SHA256,
            None,
            0,
        )
        .unwrap();
    let ksk2 = z
        .generate_key(
            &zn(),
            KeyType::KeySigning,
            Algorithm::ECDSAP256SHA256,
            None,
            0,
        )
        .unwrap();
    assert_eq!(z.publish_generated_keys(&zn()).unwrap(), [zsk2, ksk2]);
    check(&z);
    let t = now_secs() + 30 * 86_400;
    let plan = z.plan_key_timer(&zn(), t);
    z.run_key_timer(&zn(), &plan, &[], parent, t);
    assert_eq!(z.key(&zn(), zsk2).unwrap().state, KeyState::Active);
    check(&z);
    z.activate_ksk(&zn(), ksk).unwrap();
    z.activate_ksk(&zn(), ksk2).unwrap();
    z.retire_key(&zn(), zsk, parent).unwrap();
    z.retire_key(&zn(), ksk, parent).unwrap();
    assert_eq!(signers(&z, None), BTreeSet::from([zsk2]));
    check(&z);
}

#[test]
fn combined_signing_key_lifecycle() {
    use KeyState::*;
    let mut z = zone();
    let csk = ZoneKey::new(
        SigningKey::generate(Algorithm::ECDSAP256SHA256).unwrap(),
        KeyType::Combined,
    );
    z.sign_zone(&zn(), vec![csk], 3600, NxProof::Nsec).unwrap();
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    check(&z);
    let csk1 = tag_of(&z, KeyType::Combined, Published);
    assert_eq!(
        signers(&z, None),
        BTreeSet::from([csk1]),
        "the CSK signs the data from the start"
    );
    assert_eq!(signers(&z, Some(Rtype::DNSKEY)), BTreeSet::from([csk1]));
    z.set_key_rollover_days(&zn(), csk1, 90).unwrap();

    let mut t = now_secs() + 30 * 3600;
    tick(&mut z, t, &[csk1]);
    assert_eq!(z.key(&zn(), csk1).unwrap().state, Active);
    assert_eq!(cds_tags(&z), BTreeSet::from([csk1]));
    check(&z);

    // Automatic rollover after 90 days: the successor is published, then signs next to the old
    // CSK once ready, takes over the DS, and the old one retires, is revoked and goes.
    t += 91 * 86_400;
    let plan = tick(&mut z, t, &[csk1]);
    assert_eq!(plan.ksk_to_rollover, [csk1]);
    let csk2 = tag_of(&z, KeyType::Combined, Published);
    assert_eq!(signers(&z, None), BTreeSet::from([csk1]));
    check(&z);
    t += 3600 + 900 + 300 + 1;
    tick(&mut z, t, &[csk1]);
    assert_eq!(z.key(&zn(), csk2).unwrap().state, Ready);
    assert_eq!(
        signers(&z, None),
        BTreeSet::from([csk1, csk2]),
        "both sign while the DS changes"
    );
    assert_eq!(cds_tags(&z), BTreeSet::from([csk2]));
    check(&z);
    t += 900;
    tick(&mut z, t, &[csk2]);
    assert_eq!(z.key(&zn(), csk2).unwrap().state, Active);
    assert_eq!(z.key(&zn(), csk1).unwrap().state, Retired);
    assert_eq!(signers(&z, None), BTreeSet::from([csk2]));
    check(&z);
    t += 3600 + 1200 + 1;
    tick(&mut z, t, &[csk2]);
    let revoked = tag_of(&z, KeyType::Combined, Revoked);
    check(&z);
    t += 3600 + 1;
    let plan = tick(&mut z, t, &[csk2]);
    assert_eq!(plan.to_unpublish, [revoked]);
    assert_eq!(states(&z), [(KeyType::Combined, Active, false)]);
    assert_eq!(dnskey_tags(&z), BTreeSet::from([csk2]));
    check(&z);
    check_history(&before, &z, from);
}

#[test]
fn automatic_ksk_rollover_and_signature_jitter() {
    let mut z = signed(NxProof::Nsec);
    let ksk = z.apex(&zn()).unwrap().dnssec_keys[0].key_tag();
    let t = now_secs() + 30 * 3600;
    tick(&mut z, t, &[ksk]);
    z.set_key_rollover_days(&zn(), ksk, 1).unwrap();
    let plan = tick(&mut z, t + 2 * 86_400, &[ksk]);
    assert_eq!(plan.ksk_to_rollover, [ksk]);
    assert!(z.key(&zn(), ksk).unwrap().retiring);
    check(&z);

    // Signatures made together expire at different times.
    let expirations: BTreeSet<u32> = all_records(&z)
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Rrsig(s) => Some(s.expiration),
            _ => None,
        })
        .collect();
    assert!(expirations.len() > 3, "{expirations:?}");
}

#[test]
fn safe_unsigning_with_delete_cds() {
    let mut z = signed(NxProof::Nsec);
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    let ksk = z.apex(&zn()).unwrap().dnssec_keys[0].key_tag();
    let zsk = z.apex(&zn()).unwrap().dnssec_keys[1].key_tag();
    let mut t = now_secs() + 30 * 3600;
    tick(&mut z, t, &[ksk]);
    assert_eq!(cds_tags(&z), BTreeSet::from([ksk]));

    // Cancelled once: the CDS go back to the key.
    z.begin_unsign(&zn()).unwrap();
    assert!(z.begin_unsign(&zn()).is_err(), "already unsigning");
    z.cancel_unsign(&zn()).unwrap();
    assert_eq!(cds_tags(&z), BTreeSet::from([ksk]));

    z.begin_unsign(&zn()).unwrap();
    let cds: Vec<String> = all_records(&z)
        .iter()
        .filter(|r| matches!(r.rtype, Rtype::CDS | Rtype::CDNSKEY))
        .map(|r| r.rdata.to_string())
        .collect();
    assert_eq!(cds, ["0 0 0 00", "0 3 0 AA=="], "RFC 8078 delete records");
    check(&z);
    assert!(
        z.rollover_key(&zn(), zsk).is_err(),
        "no key changes while unsigning"
    );
    assert!(z.plan_key_timer(&zn(), t + 400 * 86_400).is_empty());

    // The parent still has the DS: keep waiting, remembering how long it may be cached.
    let parent = ParentTimings {
        ds_ttl: 3600,
        propagation: 1200,
    };
    assert_eq!(
        z.run_unsign_timer(&zn(), Some(true), parent, t).unwrap(),
        UnsignProgress::Waiting
    );
    assert_eq!(
        z.run_unsign_timer(&zn(), None, parent, t).unwrap(),
        UnsignProgress::Waiting
    );
    t += 600;
    assert_eq!(
        z.run_unsign_timer(&zn(), Some(false), ParentTimings::default(), t)
            .unwrap(),
        UnsignProgress::DsGone {
            unsign_at: t + 4800
        }
    );
    check(&z);
    assert_eq!(
        z.run_unsign_timer(&zn(), Some(false), ParentTimings::default(), t + 4800)
            .unwrap(),
        UnsignProgress::Unsigned
    );
    assert!(
        all_records(&z)
            .iter()
            .all(|r| !is_dnssec_type(r.rtype) && !matches!(r.rtype, Rtype::CDS | Rtype::CDNSKEY))
    );
    assert!(!z.signs(&zn()) && !z.unsign_pending(&zn()));
    check_history(&before, &z, from);
}

/// Random edits (names appearing and going, deep names creating empty non-terminals, zone cuts
/// appearing over existing names and going again, glue, DS, wildcards): after each one the
/// signatures verify and the chain equals the one built from scratch.
#[test]
fn random_edits_keep_the_chain_exact() {
    let seeds: u64 = std::env::var("NETRONYM_RANDOM_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    for s0 in 0..seeds {
        let mut seed: u64 = 0x5eed_1234_abcd_0001 ^ (s0 << 17);
        let mut rnd = |n: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % n
        };
        for proof in [NxProof::Nsec, nsec3()] {
            let mut z = signed(proof);
            let before = all_records(&z);
            let from = z.apex(&zn()).unwrap().history.len();
            let labels = ["a", "b", "c", "x", "y", "*"];
            for step in 0..150 {
                let depth = 1 + rnd(3) as usize;
                let name: String = (0..depth)
                    .map(|_| labels[rnd(labels.len() as u64) as usize])
                    .collect::<Vec<_>>()
                    .join(".");
                if name.contains("*.") || name.starts_with("*.") && depth > 1 && rnd(2) == 0 {
                    continue;
                }
                let owner = format!("{name}.example.");
                let r = match rnd(5) {
                    0 => rr(&format!("{owner} 300 NS ns.other.")),
                    1 => rr(&format!("{owner} 300 TXT \"t{}\"", rnd(3))),
                    2 => rr(&format!(
                        "{owner} 300 DS 1 13 2 00112233445566778899001122334455667788990011223344556677889900{:02X}",
                        rnd(4)
                    )),
                    _ => rr(&format!("{owner} 300 A 192.0.2.{}", rnd(4))),
                };
                let present = z
                    .get_rrset(&zn(), &r.name, r.rtype)
                    .is_some_and(|s| s.records().iter().any(|x| x.rdata == r.rdata));
                let result = if present && rnd(3) > 0 {
                    z.delete_record(&zn(), &r.name, r.rtype, &r.rdata)
                        .map(|_| ())
                } else {
                    z.add_record(&zn(), r.clone(), RecordInfo::new())
                        .map(|_| ())
                };
                // Some edits are refused (a DS needs a delegation, CNAME conflicts...); the zone must
                // be intact either way.
                let _ = result;
                if step % 5 == 0 || step == 149 {
                    check(&z);
                }
            }
            check(&z);
            check_history(&before, &z, from);
        }
    }
}

#[test]
fn published_zonemd_follows_every_change() {
    use crate::auth::{ParentDs, ZonemdOutcome};
    let publish = |z: &mut AuthZones, on: bool| {
        let mut o = z.apex(&zn()).unwrap().options.clone();
        o.publish_zonemd = on;
        z.set_zone_options(&zn(), o).unwrap();
    };
    let edits = |z: &mut AuthZones| {
        z.add_record(
            &zn(),
            rr("zmd.example. 300 A 192.0.2.77"),
            RecordInfo::new(),
        )
        .unwrap();
        z.add_record(
            &zn(),
            rr("sub2.example. 300 NS ns.sub2.example."),
            RecordInfo::new(),
        )
        .unwrap();
        let r = rr("www.example. 300 A 192.0.2.10");
        z.delete_record(&zn(), &r.name, r.rtype, &r.rdata).unwrap();
    };
    let serial = |z: &AuthZones| z.apex(&zn()).unwrap().soa_data().unwrap().serial;
    let zonemd_serial =
        |z: &AuthZones| match &z.get_rrset(&zn(), &zn(), Rtype::ZONEMD).unwrap().records()[0].rdata
        {
            Rdata::Zonemd(m) => m.serial,
            _ => unreachable!(),
        };

    // Unsigned zone.
    let mut z = zone();
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    publish(&mut z, true);
    assert_eq!(z.validate_zonemd(&zn()), ZonemdOutcome::Valid);
    edits(&mut z);
    assert_eq!(z.validate_zonemd(&zn()), ZonemdOutcome::Valid);
    assert_eq!(zonemd_serial(&z), serial(&z));
    assert!(
        z.add_record(&zn(), rr("example. 300 ZONEMD 1 1 1 00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0011223344556677"), RecordInfo::new())
            .is_err(),
        "the published ZONEMD is not edited by hand"
    );
    check_history(&before, &z, from);

    // Signed zone: the ZONEMD is signed and in the chain; the keys match the DS.
    let mut z = signed(nsec3());
    let before = all_records(&z);
    let from = z.apex(&zn()).unwrap().history.len();
    publish(&mut z, true);
    check(&z);
    edits(&mut z);
    check(&z);
    let ds: Vec<_> = z
        .ds_records(&zn(), 3600)
        .into_iter()
        .filter_map(|r| match r.rdata {
            Rdata::Ds(d) => Some(d),
            _ => None,
        })
        .collect();
    assert_eq!(
        z.validate_zonemd_with(&zn(), &ParentDs::Secure(ds)),
        ZonemdOutcome::Valid
    );
    // Stopping removes it, and the chain no longer lists the type.
    publish(&mut z, false);
    assert!(z.get_rrset(&zn(), &zn(), Rtype::ZONEMD).is_none());
    check(&z);
    check_history(&before, &z, from);
}

#[test]
fn signing_records_are_not_captured_for_the_history() {
    let mut z = signed(nsec3());
    z.begin_capture();
    z.add_record(
        &zn(),
        rr("new.example. 300 A 192.0.2.50"),
        RecordInfo::new(),
    )
    .unwrap();
    let captured = z.take_capture();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].added, ["new.example. 300 IN A 192.0.2.50"]);
    assert!(captured[0].removed.is_empty());
}
