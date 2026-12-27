//! Denial-of-existence proofs from signed zones, checked with the validator's proof logic.

use netronym_dnssec::denial::{Nsec3Budget, Proof, nsec_proof, nsec3_proof};
use netronym_dnssec::rrsig::{CryptoBudget, verify_rrset, wildcard_next_closer};
use netronym_dnssec::zone::{Denial, ZoneSigning, sign_zone};
use netronym_dnssec::{Algorithm, SigningKey};
use netronym_proto::edns::Edns;
use netronym_proto::{Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype};

use super::AuthZones;
use crate::zone_file::{ParseOptions, ZoneFileEntry, parse_str};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

const ZONE: &str = "
@ SOA ns1 hostmaster 1 7200 3600 1209600 300
@ NS ns1
ns1 A 192.0.2.1
www A 192.0.2.2
*.w TXT \"wildcard\"
a.b.c A 192.0.2.3
secure NS ns.secure
secure DS 12345 13 2 0011223344556677889900112233445566778899001122334455667788990011
ns.secure A 192.0.2.4
insecure NS ns.insecure
ns.insecure A 192.0.2.5
";

fn signed(denial: Denial) -> (AuthZones, Vec<ResourceRecord>) {
    let origin = n("example.");
    let records: Vec<ResourceRecord> = parse_str(
        ZONE,
        &ParseOptions {
            origin: Some(origin.clone()),
            default_ttl: 3600,
        },
    )
    .unwrap()
    .into_iter()
    .map(|e| e.record)
    .collect();
    let key = SigningKey::generate(Algorithm::ED25519).unwrap();
    let params = ZoneSigning {
        denial,
        inception: 1_600_000_000,
        expiration: 1_800_000_000,
        ttl: 3600,
    };
    let signed = sign_zone(&origin, &records, &key, &params).unwrap();
    let dnskeys: Vec<ResourceRecord> = signed
        .iter()
        .filter(|r| r.rtype == Rtype::DNSKEY)
        .cloned()
        .collect();
    let mut z = AuthZones::new();
    z.load_primary(
        &origin,
        signed
            .into_iter()
            .map(|record| ZoneFileEntry {
                record,
                comment: None,
            })
            .collect(),
    )
    .unwrap();
    (z, dnskeys)
}

fn ask(z: &AuthZones, name: &str, t: Rtype) -> Message {
    let mut q = Message::query(1, Question::new(n(name), t));
    q.edns = Some(Edns {
        dnssec_ok: true,
        ..Edns::default()
    });
    z.query(&q, false).unwrap()
}

/// Every non-RRSIG RRset in `records` must carry a valid signature.
fn all_signed(records: &[ResourceRecord], dnskeys: &[ResourceRecord]) {
    for r in records.iter().filter(|r| r.rtype != Rtype::RRSIG) {
        let rrset: Vec<ResourceRecord> = records
            .iter()
            .filter(|x| x.name == r.name && x.rtype == r.rtype)
            .cloned()
            .collect();
        assert_eq!(
            verify_rrset(
                &rrset,
                records,
                dnskeys,
                1_700_000_000,
                &mut CryptoBudget::default()
            ),
            Ok(()),
            "{r}"
        );
    }
}

fn proof(denial: &Denial, m: &Message, name: &str, t: Rtype) -> Proof {
    match denial {
        Denial::Nsec => nsec_proof(&m.authority, &n(name), t, false),
        Denial::Nsec3 { .. } => {
            nsec3_proof(&m.authority, &n(name), t, None, &mut Nsec3Budget::default())
        }
    }
}

fn check(denial: Denial) {
    let (z, keys) = signed(denial.clone());

    let m = ask(&z, "nope.example.", Rtype::A);
    assert_eq!(m.rcode, Rcode::NXDOMAIN);
    all_signed(&m.authority, &keys);
    assert_eq!(
        proof(&denial, &m, "nope.example.", Rtype::A),
        Proof::NxDomain
    );

    let m = ask(&z, "www.example.", Rtype::MX);
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(m.answers.is_empty());
    all_signed(&m.authority, &keys);
    assert_eq!(proof(&denial, &m, "www.example.", Rtype::MX), Proof::NoData);

    // Empty non-terminal.
    let m = ask(&z, "b.c.example.", Rtype::A);
    assert_eq!(m.rcode, Rcode::NOERROR);
    all_signed(&m.authority, &keys);
    assert_eq!(proof(&denial, &m, "b.c.example.", Rtype::A), Proof::NoData);

    // Wildcard expansion: the name must not exist.
    let m = ask(&z, "x.w.example.", Rtype::TXT);
    assert_eq!(m.answers.len(), 2, "{m:?}");
    all_signed(&m.answers, &keys);
    let sig = m
        .answers
        .iter()
        .find_map(|r| match &r.rdata {
            Rdata::Rrsig(s) => Some((r.name.clone(), s.clone())),
            _ => None,
        })
        .unwrap();
    let next = wildcard_next_closer(&sig.0, &sig.1).unwrap();
    let p = match &denial {
        Denial::Nsec => nsec_proof(&m.authority, &n("x.w.example."), Rtype::TXT, true),
        Denial::Nsec3 { .. } => nsec3_proof(
            &m.authority,
            &n("x.w.example."),
            Rtype::TXT,
            Some((&next, &n("example."))),
            &mut Nsec3Budget::default(),
        ),
    };
    assert_eq!(p, Proof::NxDomain);

    // Wildcard NODATA.
    let m = ask(&z, "x.w.example.", Rtype::A);
    assert!(m.answers.is_empty());
    all_signed(&m.authority, &keys);
    assert_eq!(proof(&denial, &m, "x.w.example.", Rtype::A), Proof::NoData);

    // Referrals: signed delegation carries DS, unsigned delegation proves there is none.
    let m = ask(&z, "host.secure.example.", Rtype::A);
    assert!(m.authority.iter().any(|r| r.rtype == Rtype::DS));
    all_signed(
        &m.authority
            .iter()
            .filter(|r| r.rtype != Rtype::NS)
            .cloned()
            .collect::<Vec<_>>(),
        &keys,
    );
    let m = ask(&z, "host.insecure.example.", Rtype::A);
    let authority: Vec<ResourceRecord> = m
        .authority
        .iter()
        .filter(|r| r.rtype != Rtype::NS)
        .cloned()
        .collect();
    all_signed(&authority, &keys);
    assert_eq!(
        proof(&denial, &m, "insecure.example.", Rtype::DS),
        Proof::InsecureDelegation
    );

    // DS query for the unsigned delegation.
    let m = ask(&z, "insecure.example.", Rtype::DS);
    all_signed(&m.authority, &keys);
    assert_eq!(
        proof(&denial, &m, "insecure.example.", Rtype::DS),
        Proof::InsecureDelegation
    );
}

#[test]
fn nsec_proofs_from_signed_zone() {
    check(Denial::Nsec);
}

#[test]
fn nsec3_proofs_from_signed_zone() {
    check(Denial::Nsec3 {
        iterations: 0,
        salt: Vec::new(),
        opt_out: false,
    });
    check(Denial::Nsec3 {
        iterations: 5,
        salt: vec![0xab, 0xcd],
        opt_out: false,
    });
}
