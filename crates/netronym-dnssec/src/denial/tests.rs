use super::*;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

/// The NSEC3 chain of the RFC 5155 appendix A zone (opt-out set on every record, as published),
/// with `flags` substituted.
fn appendix_a(flags: u8) -> Vec<ResourceRecord> {
    [
        (
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
            "MX DNSKEY NS SOA NSEC3PARAM RRSIG",
        ),
        (
            "2t7b4g4vsa5smi47k61mv5bv1a22bojr",
            "2vptu5timamqttgl4luu9kg21e0aor3s",
            "A RRSIG",
        ),
        (
            "2vptu5timamqttgl4luu9kg21e0aor3s",
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            "MX RRSIG",
        ),
        (
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            "b4um86eghhds6nea196smvmlo4ors995",
            "NS DS RRSIG",
        ),
        (
            "b4um86eghhds6nea196smvmlo4ors995",
            "gjeqe526plbf1g8mklp59enfd789njgi",
            "MX RRSIG",
        ),
        (
            "gjeqe526plbf1g8mklp59enfd789njgi",
            "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
            "HINFO A AAAA RRSIG",
        ),
        (
            "ji6neoaepv8b5o6k4ev33abha8ht9fgc",
            "k8udemvp1j2f7eg6jebps17vp3n8i58h",
            "",
        ),
        (
            "k8udemvp1j2f7eg6jebps17vp3n8i58h",
            "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            "",
        ),
        (
            "kohar7mbb8dc2ce8a9qvl8hon4k53uhi",
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            "A RRSIG",
        ),
        (
            "q04jkcevqvmu85r014c7dkba38o0ji5r",
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            "A RRSIG",
        ),
        (
            "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
            "t644ebqk9bibcna874givr6joj62mlhv",
            "MX RRSIG",
        ),
        (
            "t644ebqk9bibcna874givr6joj62mlhv",
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
            "HINFO A AAAA RRSIG",
        ),
    ]
    .iter()
    .map(|(owner, next, types)| {
        rr(&format!(
            "{owner}.example. 3600 IN NSEC3 1 {flags} 12 aabbccdd {next} {types}"
        ))
    })
    .collect()
}

/// The records an appendix B response carries.
fn pick(all: &[ResourceRecord], owners: &[&str]) -> Vec<ResourceRecord> {
    owners
        .iter()
        .map(|o| {
            all.iter()
                .find(|r| r.name == n(&format!("{o}.example.")))
                .unwrap()
                .clone()
        })
        .collect()
}

fn proof3(records: &[ResourceRecord], name: &str, t: Rtype) -> Proof {
    nsec3_proof(records, &n(name), t, None, &mut Nsec3Budget::default())
}

#[test]
fn rfc5155_b1_name_error() {
    let owners = [
        "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
        "b4um86eghhds6nea196smvmlo4ors995",
        "35mthgpgcu1qg68fab165klnsnk3dpvl",
    ];
    let published = pick(&appendix_a(1), &owners);
    assert_eq!(
        proof3(&published, "a.c.x.w.example.", Rtype::A),
        Proof::OptOut,
        "the next closer name is covered by an opt-out NSEC3"
    );
    let strict = pick(&appendix_a(0), &owners);
    assert_eq!(
        proof3(&strict, "a.c.x.w.example.", Rtype::A),
        Proof::NxDomain
    );
    // Without the record covering the wildcard there is no proof.
    let partial = pick(&appendix_a(0), &owners[..1]);
    assert_eq!(
        proof3(&partial, "a.c.x.w.example.", Rtype::A),
        Proof::NoProof
    );
}

#[test]
fn rfc5155_b2_no_data() {
    let r = pick(&appendix_a(1), &["2t7b4g4vsa5smi47k61mv5bv1a22bojr"]);
    assert_eq!(proof3(&r, "ns1.example.", Rtype::MX), Proof::NoData);
    assert_eq!(proof3(&r, "ns1.example.", Rtype::A), Proof::RecordSetExists);
    // B.2.1: an empty non-terminal.
    let r = pick(&appendix_a(1), &["ji6neoaepv8b5o6k4ev33abha8ht9fgc"]);
    assert_eq!(proof3(&r, "y.w.example.", Rtype::A), Proof::NoData);
}

#[test]
fn rfc5155_b3_opt_out_referral() {
    let r = pick(
        &appendix_a(1),
        &[
            "35mthgpgcu1qg68fab165klnsnk3dpvl",
            "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
        ],
    );
    assert_eq!(proof3(&r, "mc.c.example.", Rtype::DS), Proof::OptOut);
}

#[test]
fn rfc5155_b4_b5_wildcards() {
    let all = appendix_a(1);
    let r = pick(&all, &["q04jkcevqvmu85r014c7dkba38o0ji5r"]);
    let (next, zone) = (n("z.w.example."), n("example."));
    let wild = |r: &[ResourceRecord], t| {
        nsec3_proof(
            r,
            &n("a.z.w.example."),
            t,
            Some((&next, &zone)),
            &mut Nsec3Budget::default(),
        )
    };
    assert_eq!(wild(&r, Rtype::MX), Proof::OptOut);
    let strict = pick(&appendix_a(0), &["q04jkcevqvmu85r014c7dkba38o0ji5r"]);
    assert_eq!(wild(&strict, Rtype::MX), Proof::NxDomain);

    // B.5: the wildcard exists but not with AAAA.
    let owners = [
        "k8udemvp1j2f7eg6jebps17vp3n8i58h",
        "q04jkcevqvmu85r014c7dkba38o0ji5r",
        "r53bq7cc2uvmubfu5ocmm6pers9tk9en",
    ];
    assert_eq!(
        proof3(&pick(&all, &owners), "a.z.w.example.", Rtype::AAAA),
        Proof::OptOut
    );
    assert_eq!(
        proof3(
            &pick(&appendix_a(0), &owners),
            "a.z.w.example.",
            Rtype::AAAA
        ),
        Proof::NoData
    );
}

#[test]
fn rfc5155_b6_ds_no_data() {
    let r = pick(&appendix_a(1), &["0p9mhaveqvm6t7vbl5lop2u3t2rp3tom"]);
    assert_eq!(proof3(&r, "example.", Rtype::DS), Proof::NoData);
}

#[test]
fn nsec3_limits() {
    let mut r = pick(&appendix_a(0), &["2t7b4g4vsa5smi47k61mv5bv1a22bojr"]);
    if let Rdata::Nsec3(x) = &mut r[0].rdata {
        x.iterations = 101;
    }
    assert_eq!(
        proof3(&r, "ns1.example.", Rtype::MX),
        Proof::UnsupportedNsec3Iterations
    );
    let r = pick(&appendix_a(0), &["2t7b4g4vsa5smi47k61mv5bv1a22bojr"]);
    let mut budget = Nsec3Budget {
        remaining_hashes: 2,
    };
    // Walking up from a deep name needs a hash per label.
    assert_eq!(
        nsec3_proof(&r, &n("a.b.c.ns1.example."), Rtype::A, None, &mut budget),
        Proof::TooManyNsec3Hashes
    );
}

#[test]
fn nsec3_insecure_delegation() {
    // A delegation without DS and without opt-out.
    let label = hashed_owner_label(&n("sub.example."), 1, 0, &[]).unwrap();
    let r = vec![rr(&format!(
        "{label}.example. 3600 IN NSEC3 1 0 0 - 0p9mhaveqvm6t7vbl5lop2u3t2rp3tom NS"
    ))];
    assert_eq!(
        proof3(&r, "sub.example.", Rtype::DS),
        Proof::InsecureDelegation
    );
    // The parent-side NSEC3 cannot prove anything about other types below the cut.
    assert_eq!(proof3(&r, "sub.example.", Rtype::A), Proof::NoProof);
}

#[test]
fn coverage_wraps_at_the_end_of_the_chain() {
    let (a, z) = (n("a.example."), n("z.example."));
    assert!(is_covered(&a, &z, &n("m.example.")));
    assert!(!is_covered(&a, &z, &n("zz.example.")));
    // Last NSEC: owner after next.
    assert!(is_covered(&z, &n("example."), &n("zz.example.")));
    assert!(!is_covered(&z, &n("example."), &n("m.example.")));
}

#[test]
fn nsec_wildcard_source() {
    assert_eq!(
        nsec_wildcard_for(&n("a.example."), &n("d.x.example."), &n("b.x.example.")),
        n("*.x.example.")
    );
    assert_eq!(
        nsec_wildcard_for(&n("example."), &n("z.org."), &n("y.example.")),
        n("*.example.")
    );
}

#[test]
fn nsec_proofs() {
    // The RFC 4035 appendix A zone's NSEC chain.
    let chain = vec![
        rr("example. 3600 IN NSEC a.example. NS SOA MX RRSIG NSEC DNSKEY"),
        rr("a.example. 3600 IN NSEC ai.example. NS DS RRSIG NSEC"),
        rr("ai.example. 3600 IN NSEC b.example. A HINFO AAAA RRSIG NSEC"),
        rr("b.example. 3600 IN NSEC ns1.example. NS RRSIG NSEC"),
        rr("ns1.example. 3600 IN NSEC ns2.example. A RRSIG NSEC"),
        rr("ns2.example. 3600 IN NSEC *.w.example. A RRSIG NSEC"),
        rr("*.w.example. 3600 IN NSEC x.w.example. MX RRSIG NSEC"),
        rr("x.w.example. 3600 IN NSEC x.y.w.example. MX RRSIG NSEC"),
        rr("x.y.w.example. 3600 IN NSEC xx.example. MX RRSIG NSEC"),
        rr("xx.example. 3600 IN NSEC example. A HINFO AAAA RRSIG NSEC"),
    ];
    let p = |name: &str, t| nsec_proof(&chain, &n(name), t, false);
    assert_eq!(p("ml.example.", Rtype::A), Proof::NxDomain);
    assert_eq!(p("ns1.example.", Rtype::MX), Proof::NoData);
    assert_eq!(p("ns1.example.", Rtype::A), Proof::RecordSetExists);
    // y.w.example is an empty non-terminal.
    assert_eq!(p("y.w.example.", Rtype::A), Proof::NoData);
    // a.example is a signed delegation, b.example an unsigned one.
    assert_eq!(p("a.example.", Rtype::DS), Proof::RecordSetExists);
    assert_eq!(p("b.example.", Rtype::DS), Proof::InsecureDelegation);
    assert_eq!(
        nsec_proof(&chain[3..4], &n("b.example."), Rtype::A, false),
        Proof::NoProof,
        "ancestor delegation NSEC"
    );
    // a.z.w.example: covered, and the wildcard *.w.example exists with MX only.
    assert_eq!(p("a.z.w.example.", Rtype::AAAA), Proof::NoData);
    assert_eq!(p("a.z.w.example.", Rtype::MX), Proof::RecordSetExists);
    // Wildcard answer validation only needs the name to be covered.
    assert_eq!(
        nsec_proof(&chain[8..9], &n("a.z.w.example."), Rtype::MX, true),
        Proof::NxDomain
    );
    // Only the covering NSEC, no wildcard proof.
    assert_eq!(
        nsec_proof(&chain[4..5], &n("ns15.example."), Rtype::A, false),
        Proof::NoProof
    );
}
