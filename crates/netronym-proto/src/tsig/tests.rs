use super::*;
use crate::{Opcode, Question};

const NOW: u64 = 1_798_027_200;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn key(alg: TsigAlgorithm) -> TsigKey {
    TsigKey::from_secret_str(
        n("Key.Example."),
        alg,
        "c2VjcmV0LWtleS1mb3ItdGVzdHMtMTIzNDU2Nzg5MA==",
    )
}

fn keys(alg: TsigAlgorithm) -> TsigKeys {
    [key(alg)].into_iter().collect()
}

fn request() -> Message {
    let mut m = Message::query(0x1234, Question::new(n("example."), Rtype::SOA));
    m.header.rd = false;
    m
}

fn response_wire(req: &Message) -> Vec<u8> {
    let mut r = Message::response_to(req);
    r.header.aa = true;
    r.answers.push(
        ResourceRecord::parse(
            "example. 300 IN SOA ns.example. h.example. 1 2 3 4 5",
            &Name::root(),
            0,
        )
        .unwrap(),
    );
    r.to_wire().unwrap()
}

fn verify(
    raw: &[u8],
    keys: &TsigKeys,
    now: u64,
) -> Result<VerifiedRequest, (RequestFailure, Vec<u8>)> {
    let signed = SignedMessage::parse(raw).unwrap().expect("signed");
    verify_request(raw, &signed, keys, now)
}

#[test]
fn algorithm_names() {
    assert_eq!(
        TsigAlgorithm::from_name("HMAC-SHA256."),
        Some(TsigAlgorithm::HmacSha256)
    );
    assert_eq!(
        TsigAlgorithm::from_name("hmac-md5"),
        Some(TsigAlgorithm::HmacMd5)
    );
    assert_eq!(
        TsigAlgorithm::from_name("hmac-md5.sig-alg.reg.int"),
        Some(TsigAlgorithm::HmacMd5)
    );
    assert_eq!(TsigAlgorithm::from_name("gss-tsig"), None);
    for a in TsigAlgorithm::ALL {
        assert_eq!(TsigAlgorithm::from_name(a.name()), Some(a));
        assert_eq!(a.mac(b"k", &[b"data"]).len(), a.mac_size());
    }
}

#[test]
fn known_hmac_values() {
    // RFC 4231 test case 2 (key "Jefe").
    let data: &[&[u8]] = &[b"what do ya want ", b"for nothing?"];
    let hex = |v: Vec<u8>| v.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(
        hex(TsigAlgorithm::HmacSha256.mac(b"Jefe", data)),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
    assert_eq!(
        hex(TsigAlgorithm::HmacSha256_128.mac(b"Jefe", data)),
        "5bdcc146bf60754e6a042426089575c7"
    );
    // RFC 2202 test case 2.
    assert_eq!(
        hex(TsigAlgorithm::HmacMd5.mac(b"Jefe", data)),
        "750c783e6ab0b503eaa86e310a5db738"
    );
    assert_eq!(
        hex(TsigAlgorithm::HmacSha1.mac(b"Jefe", data)),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
}

#[test]
fn secret_parsing() {
    let k = TsigKey::from_secret_str(n("k."), TsigAlgorithm::HmacSha256, "c2VjcmV0");
    assert_eq!(k.secret(), b"secret");
    let k = TsigKey::from_secret_str(n("k."), TsigAlgorithm::HmacSha256, "not base64!");
    assert_eq!(
        k.secret(),
        b"not base64!",
        "falls back to UTF-8 as upstream"
    );
    assert!(
        !format!("{k:?}").contains("base64"),
        "secret is not printed"
    );
}

#[test]
fn request_response_round_trip_all_algorithms() {
    for alg in TsigAlgorithm::ALL {
        let k = key(alg);
        let req = request();
        let (signed_req, req_mac) =
            sign_request(&req.to_wire().unwrap(), &k, DEFAULT_FUDGE, NOW).unwrap();
        assert_eq!(
            signed_req.len(),
            req.to_wire().unwrap().len() + record_len(&k, 0),
            "{alg}"
        );
        let verified = verify(&signed_req, &keys(alg), NOW + 10).unwrap();
        assert_eq!(verified.request_mac, req_mac);
        assert_eq!(verified.key.name, n("key.example."));

        let resp = verified
            .sign_response(&response_wire(&req), NOW + 11)
            .unwrap();
        let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
        let m = v.verify(&resp, NOW + 12).unwrap().unwrap();
        assert_eq!(m.answers.len(), 1);
        assert!(m.tsig().is_none());
        v.finish().unwrap();
    }
}

#[test]
fn original_id_is_used_for_the_digest() {
    let k = key(TsigAlgorithm::HmacSha256);
    let req = request();
    let (mut signed, _) = sign_request(&req.to_wire().unwrap(), &k, DEFAULT_FUDGE, NOW).unwrap();
    // A forwarder may change the ID; the MAC still verifies and the response keeps the new ID.
    signed[..2].copy_from_slice(&0x9999u16.to_be_bytes());
    let parsed = SignedMessage::parse(&signed).unwrap().unwrap();
    assert_eq!(parsed.message.header.id, 0x1234);
    let verified = verify(&signed, &keys(TsigAlgorithm::HmacSha256), NOW).unwrap();
    let resp = verified.sign_response(&response_wire(&req), NOW).unwrap();
    assert_eq!(&resp[..2], &0x9999u16.to_be_bytes());
}

#[test]
fn request_failures() {
    let alg = TsigAlgorithm::HmacSha256;
    let k = key(alg);
    let req = request();
    let wire = req.to_wire().unwrap();
    let (signed, req_mac) = sign_request(&wire, &k, DEFAULT_FUDGE, NOW).unwrap();

    // Unknown key: unsigned NOTAUTH with BADKEY; the client sees a rejection.
    let other = [TsigKey::from_secret_str(n("other."), alg, "c2VjcmV0")]
        .into_iter()
        .collect();
    let (f, resp) = verify(&signed, &other, NOW).unwrap_err();
    assert_eq!(f, RequestFailure::BadKey);
    let m = Message::from_wire(&resp).unwrap();
    assert_eq!(m.rcode, Rcode::NOTAUTH);
    let Rdata::Tsig(t) = &m.tsig().unwrap().rdata else {
        panic!()
    };
    assert_eq!((t.error, t.mac.len()), (Rcode::BADKEY, 0));
    let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
    assert_eq!(
        v.verify(&resp, NOW),
        Err(ResponseError::Rejected {
            rcode: Rcode::NOTAUTH,
            error: Rcode::BADKEY
        })
    );

    // Same name, other algorithm: BADKEY too.
    assert_eq!(
        verify(&signed, &keys(TsigAlgorithm::HmacSha512), NOW)
            .unwrap_err()
            .0,
        RequestFailure::BadKey
    );

    // Tampered message: BADSIG.
    let mut tampered = signed.clone();
    tampered[3] ^= 0x01;
    let (f, resp) = verify(&tampered, &keys(alg), NOW).unwrap_err();
    assert_eq!(f, RequestFailure::BadSig);
    let m = Message::from_wire(&resp).unwrap();
    let Rdata::Tsig(t) = &m.tsig().unwrap().rdata else {
        panic!()
    };
    assert_eq!(t.error, Rcode::BADSIG);

    // Wrong secret: BADSIG.
    let wrong = [TsigKey::from_secret_str(n("key.example."), alg, "d3Jvbmc=")]
        .into_iter()
        .collect();
    assert_eq!(
        verify(&signed, &wrong, NOW).unwrap_err().0,
        RequestFailure::BadSig
    );

    // Too late: signed NOTAUTH with BADTIME, request time and server time in other data.
    let (f, resp) = verify(&signed, &keys(alg), NOW + 301).unwrap_err();
    assert_eq!(f, RequestFailure::BadTime);
    let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
    assert_eq!(
        v.verify(&resp, NOW),
        Err(ResponseError::Rejected {
            rcode: Rcode::NOTAUTH,
            error: Rcode::BADTIME
        })
    );
    let m = Message::from_wire(&resp).unwrap();
    let Rdata::Tsig(t) = &m.tsig().unwrap().rdata else {
        panic!()
    };
    assert_eq!(
        (t.time_signed, t.other.clone()),
        (NOW, vec![0, 0, 0x6b, 0x2b, 0xb8, 0xed])
    );
    assert_eq!(t.mac.len(), 32);
    assert!(
        verify(&signed, &keys(alg), NOW - 300).is_ok(),
        "edge of the window"
    );
}

/// Re-signs `wire` with a MAC truncated to `len` octets.
fn signed_with_mac_len(wire: &[u8], k: &TsigKey, len: usize) -> Vec<u8> {
    let vars = variables(
        &k.name,
        k.algorithm,
        NOW,
        DEFAULT_FUDGE,
        Rcode::NOERROR,
        &[],
    );
    let mut mac = k.algorithm.hmac(k.secret(), &[wire, &vars]);
    mac.truncate(len);
    let tsig = Tsig {
        algorithm: k.algorithm.domain_name(),
        time_signed: NOW,
        fudge: DEFAULT_FUDGE,
        mac,
        original_id: 0x1234,
        error: Rcode::NOERROR,
        other: Vec::new(),
    };
    append(wire, &tsig_record(k, tsig)).unwrap()
}

#[test]
fn mac_length_rules() {
    let alg = TsigAlgorithm::HmacSha256;
    let k = key(alg);
    let wire = request().to_wire().unwrap();
    // Shorter than max(10, half): FORMERR without TSIG.
    let (f, resp) = verify(&signed_with_mac_len(&wire, &k, 15), &keys(alg), NOW).unwrap_err();
    assert_eq!(f, RequestFailure::BadMacSize);
    let m = Message::from_wire(&resp).unwrap();
    assert_eq!(m.rcode, Rcode::FORMERR);
    assert!(m.tsig().is_none());
    // Valid but truncated: BADTRUNC.
    assert_eq!(
        verify(&signed_with_mac_len(&wire, &k, 16), &keys(alg), NOW)
            .unwrap_err()
            .0,
        RequestFailure::BadTrunc
    );
    // hmac-sha256-128 uses 16 octets by definition.
    let k128 = key(TsigAlgorithm::HmacSha256_128);
    assert!(
        verify(
            &signed_with_mac_len(&wire, &k128, 16),
            &keys(TsigAlgorithm::HmacSha256_128),
            NOW
        )
        .is_ok()
    );
}

#[test]
fn multi_message_stream() {
    let k = key(TsigAlgorithm::HmacSha256);
    let mut req = request();
    req.questions[0].qtype = Rtype::AXFR;
    let (signed_req, req_mac) =
        sign_request(&req.to_wire().unwrap(), &k, DEFAULT_FUDGE, NOW).unwrap();
    let verified = verify(&signed_req, &keys(TsigAlgorithm::HmacSha256), NOW).unwrap();
    let mut signer = verified.stream_signer();
    let msgs: Vec<Vec<u8>> = (0..4).map(|_| response_wire(&req)).collect();

    // Every message signed.
    let signed: Vec<Vec<u8>> = msgs
        .iter()
        .enumerate()
        .map(|(i, m)| signer.sign(m, NOW + i as u64).unwrap())
        .collect();
    let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
    for s in &signed {
        assert!(v.verify(s, NOW + 5).unwrap().is_some());
    }
    v.finish().unwrap();

    // Messages out of order fail.
    let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
    v.verify(&signed[0], NOW).unwrap();
    assert_eq!(v.verify(&signed[2], NOW), Err(ResponseError::BadSig));

    // Unsigned intermediate messages are covered by the next MAC (RFC 8945 section 5.3.1).
    let mut v = ResponseVerifier::new(k.clone(), req_mac.clone());
    let first = verified.sign_response(&msgs[0], NOW).unwrap();
    let first_mac = SignedMessage::parse(&first).unwrap().unwrap().tsig.mac;
    let vars = timers(NOW, DEFAULT_FUDGE);
    let mac = k.algorithm.mac(
        k.secret(),
        &[&length_prefixed(&first_mac), &msgs[1], &msgs[2], &vars],
    );
    let tsig = Tsig {
        algorithm: k.algorithm.domain_name(),
        time_signed: NOW,
        fudge: DEFAULT_FUDGE,
        mac,
        original_id: 0x1234,
        error: Rcode::NOERROR,
        other: Vec::new(),
    };
    let third = append(&msgs[2], &tsig_record(&k, tsig)).unwrap();
    assert!(v.verify(&first, NOW).unwrap().is_some());
    assert_eq!(v.verify(&msgs[1], NOW).unwrap(), None);
    assert!(v.finish().is_err(), "stream cannot end unsigned");
    assert!(v.verify(&third, NOW).unwrap().is_some());
    v.finish().unwrap();

    // The first message must be signed.
    let mut v = ResponseVerifier::new(k, req_mac);
    assert_eq!(v.verify(&msgs[0], NOW), Err(ResponseError::Unsigned));
}

#[test]
fn unsigned_request_is_not_signed_message() {
    assert!(
        SignedMessage::parse(&request().to_wire().unwrap())
            .unwrap()
            .is_none()
    );
    let mut notify = request();
    notify.header.opcode = Opcode::NOTIFY;
    assert!(
        SignedMessage::parse(&notify.to_wire().unwrap())
            .unwrap()
            .is_none()
    );
}

/// Cross-check against hickory-proto's independent TSIG implementation (SHA-2 algorithms).
#[test]
fn interoperates_with_hickory() {
    use hickory_proto::op::{Message as HMessage, MessageType, OpCode, Query};
    use hickory_proto::rr::rdata::tsig::TsigAlgorithm as HAlg;
    use hickory_proto::rr::{Name as HName, RecordType, TSigner};
    use std::str::FromStr;

    for (alg, halg) in [
        (TsigAlgorithm::HmacSha256, HAlg::HmacSha256),
        (TsigAlgorithm::HmacSha384, HAlg::HmacSha384),
        (TsigAlgorithm::HmacSha512, HAlg::HmacSha512),
    ] {
        let k = key(alg);
        let signer = TSigner::new(
            k.secret().to_vec(),
            halg,
            HName::from_str("key.example.").unwrap(),
            300,
        )
        .unwrap();
        // hickory signs, Netronym verifies.
        let mut hm = HMessage::new(0x4321, MessageType::Query, OpCode::Query);
        hm.add_query(Query::query(
            HName::from_str("example.").unwrap(),
            RecordType::SOA,
        ));
        hm.finalize(&signer, NOW).unwrap();
        let wire = hm.to_vec().unwrap();
        let verified = verify(&wire, &keys(alg), NOW).unwrap();

        // Netronym signs the response, hickory verifies it with the request MAC.
        let req = SignedMessage::parse(&wire).unwrap().unwrap().message;
        let resp = verified.sign_response(&response_wire(&req), NOW).unwrap();
        signer
            .verify_message_byte(&resp, Some(&verified.request_mac), true)
            .unwrap_or_else(|e| panic!("{alg}: {e}"));

        // Netronym signs a request, hickory's verifier accepts the MAC computation.
        let (signed, _) = sign_request(&request().to_wire().unwrap(), &k, 300, NOW).unwrap();
        signer.verify_message_byte(&signed, None, true).unwrap();
    }
}

#[test]
fn malformed_tsig_records() {
    // An empty-RDATA TSIG record is malformed, not unsigned.
    let data = [
        0xff, 0xff, 0xff, 0xd9, 0, 0, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0, 3, 0, 0, 1, 0, 0, 0, 0,
        0xfa, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0,
    ];
    assert!(SignedMessage::parse(&data).is_err());
    let k = key(TsigAlgorithm::HmacSha256);
    assert!(
        sign_request(&data, &k, 300, NOW).is_err(),
        "already carries a TSIG record"
    );
    let mut trailing = request().to_wire().unwrap();
    trailing.push(0);
    assert!(sign_request(&trailing, &k, 300, NOW).is_err());
}
