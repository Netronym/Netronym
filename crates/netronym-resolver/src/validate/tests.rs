use super::*;
use netronym_dnssec::{SigningKey, sign_rrset};
use netronym_proto::rdata::Dnskey;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 3600).unwrap()
}

fn now() -> u32 {
    now_secs() as u32
}

struct Zone {
    key: SigningKey,
    dnskey: ResourceRecord,
    tag: u16,
    origin: Name,
}

impl Zone {
    fn new(origin: &str, seed: u8) -> Zone {
        let key = SigningKey::ed25519_from_seed(&[seed; 32]).unwrap();
        let data = key.dnskey(Dnskey::FLAG_ZONE | Dnskey::FLAG_SEP);
        let tag = data.key_tag();
        Zone {
            dnskey: ResourceRecord::new(n(origin), 3600, Rdata::Dnskey(data)),
            key,
            tag,
            origin: n(origin),
        }
    }

    fn sign(&self, rrset: &[ResourceRecord]) -> ResourceRecord {
        sign_rrset(
            rrset,
            &self.key,
            self.tag,
            &self.origin,
            now() - 60,
            now() + 3600,
        )
        .unwrap()
    }

    /// `rrset` followed by its RRSIG.
    fn signed(&self, rrset: Vec<ResourceRecord>) -> Vec<ResourceRecord> {
        let sig = self.sign(&rrset);
        let mut v = rrset;
        v.push(sig);
        v
    }
}

fn response(q: &str, t: Rtype, answers: Vec<ResourceRecord>) -> Message {
    Message {
        header: Header {
            qr: true,
            ..Header::default()
        },
        questions: vec![Question::new(n(q), t)],
        answers,
        ..Message::default()
    }
}

async fn check(m: &mut Message, keys: &[ResourceRecord]) -> (Result<(), String>, Vec<u16>) {
    let mut errors = Vec::new();
    let ctx = ResolverContext::default();
    let r = validate_signatures(m, keys, &[], &mut errors, &ctx).await;
    (r, errors.iter().map(|e| e.info_code).collect())
}

#[tokio::test]
async fn signatures_give_statuses() {
    let z = Zone::new("example.", 1);
    let mut m = response(
        "www.example.",
        Rtype::A,
        z.signed(vec![rr("www.example. 300 IN A 192.0.2.1")]),
    );
    m.additional = vec![rr("ns.example. 300 IN A 192.0.2.53")];
    let (r, _) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert_eq!(r, Ok(()));
    assert!(m.answers.iter().all(|r| r.dnssec == DnssecStatus::Secure));
    assert_eq!(
        m.additional[0].dnssec,
        DnssecStatus::Indeterminate,
        "unsigned additional data"
    );

    // A corrupted signature: bogus, EDE 6.
    let mut m = response(
        "www.example.",
        Rtype::A,
        z.signed(vec![rr("www.example. 300 IN A 192.0.2.1")]),
    );
    if let Rdata::Rrsig(s) = &mut m.answers[1].rdata {
        s.signature[3] ^= 1;
    }
    let (r, codes) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert!(r.is_err());
    assert_eq!(codes, [ede::DNSSEC_BOGUS]);
    assert_eq!(m.answers[0].dnssec, DnssecStatus::Bogus);

    // No RRSIG: EDE 10.
    let mut m = response(
        "www.example.",
        Rtype::A,
        vec![rr("www.example. 300 IN A 192.0.2.1")],
    );
    let (r, codes) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert!(r.is_err());
    assert_eq!(codes, [ede::RRSIGS_MISSING]);

    // Signed by another key: DNSKEY missing, EDE 9.
    let other = Zone::new("example.", 2);
    let mut m = response(
        "www.example.",
        Rtype::A,
        other.signed(vec![rr("www.example. 300 IN A 192.0.2.1")]),
    );
    let (r, codes) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert!(r.is_err());
    assert_eq!(codes, [ede::DNSKEY_MISSING]);

    // Only keys with unsupported algorithms: insecure.
    let mut dsa = z.dnskey.clone();
    if let Rdata::Dnskey(k) = &mut dsa.rdata {
        k.algorithm = 3;
    }
    let mut m = response(
        "www.example.",
        Rtype::A,
        vec![rr("www.example. 300 IN A 192.0.2.1")],
    );
    let (r, _) = check(&mut m, &[dsa]).await;
    assert_eq!(r, Ok(()));
    assert_eq!(m.answers[0].dnssec, DnssecStatus::Insecure);
}

#[tokio::test]
async fn cname_synthesized_from_signed_dname() {
    let z = Zone::new("example.", 1);
    let mut answers = z.signed(vec![rr("old.example. 300 IN DNAME new.example.")]);
    answers.push(rr("www.old.example. 300 IN CNAME www.new.example."));
    answers.extend(z.signed(vec![rr("www.new.example. 300 IN A 192.0.2.1")]));
    let mut m = response("www.old.example.", Rtype::A, answers);
    let (r, _) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert_eq!(r, Ok(()));
    assert!(m.answers.iter().all(|r| r.dnssec == DnssecStatus::Secure));

    // A CNAME that does not follow from the DNAME stays unsigned.
    let mut answers = z.signed(vec![rr("old.example. 300 IN DNAME new.example.")]);
    answers.push(rr("www.old.example. 300 IN CNAME evil.example."));
    let mut m = response("www.old.example.", Rtype::A, answers);
    let (r, _) = check(&mut m, std::slice::from_ref(&z.dnskey)).await;
    assert!(r.is_err());
}

#[test]
fn signers_and_sanitizing() {
    let z = Zone::new("example.", 1);
    let mut m = response(
        "www.sub.example.",
        Rtype::A,
        z.signed(vec![rr("www.sub.example. 300 IN A 192.0.2.1")]),
    );
    m.authority = vec![rr("sub.example. 300 IN NS ns.other.")];
    assert_eq!(signers_names(&m), [n("example.")]);
    // An unsigned record stands for its own zone.
    m.answers.push(rr("x.other. 300 IN A 192.0.2.2"));
    assert_eq!(signers_names(&m), [n("example."), n("x.other.")]);
    // An empty answer: the question's name.
    let empty = response("nope.example.", Rtype::A, Vec::new());
    assert_eq!(signers_names(&empty), [n("nope.example.")]);

    let mut s = m.clone();
    s.answers[0].dnssec = DnssecStatus::Secure;
    s.answers[2].dnssec = DnssecStatus::Indeterminate;
    s.authority[0].dnssec = DnssecStatus::Indeterminate;
    let s = sanitize_after_validation(s);
    assert_eq!(s.answers.len(), 2);
    assert_eq!(s.authority.len(), 1, "referral NS stays");
}

#[test]
fn ds_from_responses() {
    let ctx = ResolverContext::default();
    let owner = n("sub.example.");
    let ds = rr(
        "sub.example. 300 IN DS 1 13 2 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    );
    let m = response("sub.example.", Rtype::DS, vec![ds.clone()]);
    let r = try_get_ds(&m, &owner, &ctx);
    assert!(r.found);
    assert_eq!(r.ds.unwrap().len(), 1);

    // Only an unknown digest type: treated as unsigned (RFC 4035 section 5.2), EDE 2.
    let mut odd = ds.clone();
    if let Rdata::Ds(d) = &mut odd.rdata {
        d.digest_type = 200;
    }
    let r = try_get_ds(
        &response("sub.example.", Rtype::DS, vec![odd]),
        &owner,
        &ctx,
    );
    assert!(r.found && r.ds.is_none());
    assert_eq!(r.errors[0].info_code, ede::UNSUPPORTED_DS_DIGEST_TYPE);

    let mut nx = response("sub.example.", Rtype::DS, Vec::new());
    nx.rcode = Rcode::NXDOMAIN;
    let r = try_get_ds(&nx, &owner, &ctx);
    assert!(r.found && r.ds.is_none());

    // A referral whose NS were proven to be an unsigned delegation.
    let mut referral = response("www.sub.example.", Rtype::A, Vec::new());
    let mut ns = rr("sub.example. 300 IN NS ns.other.");
    ns.dnssec = DnssecStatus::Insecure;
    referral.authority = vec![ns];
    let r = try_get_ds(&referral, &owner, &ctx);
    assert!(r.found && r.ds.is_none());

    // A referral with neither DS nor proof.
    referral.authority[0].dnssec = DnssecStatus::Indeterminate;
    assert!(!try_get_ds(&referral, &owner, &ctx).found);
}

#[test]
fn keytrap_validation_limit() {
    let ctx = ResolverContext::default();
    let mut go = 0;
    let mut yields = 0;
    loop {
        match ctx.take_validation() {
            ValidationStep::Go => go += 1,
            ValidationStep::Yield => yields += 1,
            ValidationStep::Exhausted => break,
        }
    }
    // 8 validations per suspension, 16 suspensions.
    assert_eq!(go + yields, 128);
    assert_eq!(yields, 15);
}
