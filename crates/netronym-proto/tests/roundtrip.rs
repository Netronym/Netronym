//! Presentation <-> wire round trips for every structured RDATA type, cross-checked against
//! hickory-proto where it supports the type.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use netronym_proto::{Message, Name, Question, ResourceRecord, Rtype};

const ORIGIN: &str = "example.com.";

/// (record text, hickory understands it)
const RECORDS: &[(&str, bool)] = &[
    ("@ 300 IN A 192.0.2.1", true),
    ("www 300 IN AAAA 2001:db8::1", true),
    ("@ 300 IN NS ns1", true),
    ("alias 300 IN CNAME www", true),
    ("old 300 IN DNAME new.example.net.", false),
    ("1.2.0.192.in-addr.arpa. 300 IN PTR host.example.com.", true),
    (
        "@ 3600 IN SOA ns1 hostmaster 2024010101 1h 15m 1w 300",
        true,
    ),
    ("@ 300 IN MX 10 mail", true),
    (
        r#"@ 300 IN TXT "v=spf1 -all" "second \"quoted\" \\ \001""#,
        true,
    ),
    (r#"@ 300 IN SPF "v=spf1 -all""#, false),
    (r#"@ 300 IN HINFO "x86_64" "Linux""#, true),
    ("@ 300 IN RP admin.example.com. txt.example.com.", false),
    ("@ 300 IN AFSDB 1 afsdb.example.com.", false),
    ("_sip._tcp 300 IN SRV 10 60 5060 sip.example.com.", true),
    (
        r#"@ 300 IN NAPTR 100 10 "u" "E2U+sip" "!^.*$!sip:info@example.com!" ."#,
        true,
    ),
    (r#"@ 300 IN CAA 0 issue "letsencrypt.org""#, true),
    (
        r#"@ 300 IN URI 10 1 "ftp://ftp1.example.com/public""#,
        false,
    ),
    (
        "@ 300 IN SSHFP 4 2 123456789ABCDEF67890123456789ABCDEF67890123456789ABCDEF123456789",
        true,
    ),
    (
        "_443._tcp 300 IN TLSA 3 1 1 0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
        true,
    ),
    ("@ 300 IN SMIMEA 3 0 1 0102030405", false),
    (
        "@ 300 IN APL 1:192.168.32.0/21 !1:192.168.38.0/28 2:2001:db8::/32",
        false,
    ),
    (
        "@ 300 IN DS 60485 5 1 2BB183AF5F22588179A53B0A98631FAD1A292118",
        true,
    ),
    (
        "@ 300 IN CDS 60485 5 2 2BB183AF5F22588179A53B0A98631FAD1A2921182BB183AF5F22588179A53B0A",
        false,
    ),
    (
        "@ 300 IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==",
        true,
    ),
    ("@ 300 IN CDNSKEY 0 3 0 AA==", false),
    (
        "@ 300 IN RRSIG A 13 2 300 20240301000000 20240201000000 12345 example.com. dGVzdHNpZ25hdHVyZQ==",
        true,
    ),
    (
        "@ 300 IN NSEC host.example.com. A NS SOA MX RRSIG NSEC DNSKEY TYPE1234",
        true,
    ),
    (
        "@ 300 IN NSEC3 1 1 0 - 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR A RRSIG",
        true,
    ),
    (
        "@ 300 IN NSEC3 1 0 10 AABBCCDD 2T7B4G4VSA5SMI47K61MV5BV1A22BOJR",
        true,
    ),
    ("@ 300 IN NSEC3PARAM 1 0 0 -", true),
    (
        "@ 300 IN ZONEMD 2018031900 1 1 C68090D90A7AED716BC459F9340E3D7C1370D4D24B7E2FC3A1DDC0B9A87153B9A9713B3C9AE5CC27777F98B8E730044C",
        false,
    ),
    (
        r#"@ 300 IN SVCB 1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.1,192.0.2.2 ech=AEX+DQBB ipv6hint=2001:db8::1"#,
        true,
    ),
    ("@ 300 IN HTTPS 0 svc.example.net.", true),
    (
        r#"@ 300 IN HTTPS 1 . alpn="h2" no-default-alpn mandatory=alpn key65000="x""#,
        false,
    ),
    ("@ 300 IN ANAME www.example.net.", false),
    (
        r#"@ 300 IN FWD Https "https://cloudflare-dns.com/dns-query" True None 0"#,
        false,
    ),
    (
        r#"@ 300 IN FWD Udp "8.8.8.8" False Socks5 "127.0.0.1" 1080 - "secret" 5"#,
        false,
    ),
    (
        r#"@ 300 IN APP "Split Horizon" "SplitHorizon.SimpleAddress" eyJwdWJsaWMiOlsiMS4yLjMuNCJdfQ=="#,
        false,
    ),
    (r#"@ 300 IN APP "NX Domain" "NxDomain.App" -"#, false),
    ("@ 300 IN ALIAS 1 target.example.net.", false),
    (
        "@ 0 ANY TSIG hmac-sha256. 1700000000 300 dGVzdG1hYw== 42 NOERROR",
        false,
    ),
    (r"@ 300 IN TYPE65000 \# 4 DEADBEEF", true),
    (r"@ 300 IN A \# 4 C0000201", true),
];

fn origin() -> Name {
    Name::parse(ORIGIN).unwrap()
}

#[test]
fn presentation_and_wire_round_trip() {
    let origin = origin();
    for (text, _) in RECORDS {
        let rr = ResourceRecord::parse(text, &origin, 3600)
            .unwrap_or_else(|e| panic!("parse {text}: {e}"));
        // presentation -> record -> presentation -> record
        let shown = rr.to_string();
        let again = ResourceRecord::parse(&shown, &Name::root(), 0)
            .unwrap_or_else(|e| panic!("reparse {shown}: {e}"));
        assert_eq!(again, rr, "{text} -> {shown}");
        // wire round trip inside a message
        let mut m = Message::query(1, Question::new(rr.name.clone(), rr.rtype));
        if rr.rtype == Rtype::TSIG {
            m.additional.push(rr.clone());
            let wire = m.to_wire().unwrap();
            let back = Message::from_wire(&wire).unwrap_or_else(|e| panic!("wire {text}: {e}"));
            assert_eq!(back.additional, vec![rr.clone()], "{text}");
        } else {
            m.answers.push(rr.clone());
            let wire = m.to_wire().unwrap();
            let back = Message::from_wire(&wire).unwrap_or_else(|e| panic!("wire {text}: {e}"));
            assert_eq!(back.answers, vec![rr.clone()], "{text}");
        }
        // JSON round trip and API JSON shapes
        let json_str = serde_json::to_string(&rr).unwrap();
        let from_json: ResourceRecord = serde_json::from_str(&json_str).unwrap();
        assert_eq!(from_json, rr, "serde {text}");
        let zj = rr.to_zone_json(netronym_proto::ZoneRecordOptions::authoritative());
        assert!(zj["rData"].is_object(), "zone json {text}");
        let cj = rr.to_client_json(netronym_proto::DnssecStatus::Unknown);
        assert!(cj["RDATA"].is_object(), "client json {text}");
    }
}

#[test]
fn hickory_cross_check() {
    use hickory_proto::op::Message as HMessage;
    use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};

    let origin = origin();
    for (text, supported) in RECORDS {
        if !supported {
            continue;
        }
        let rr = ResourceRecord::parse(text, &origin, 3600).unwrap();
        let mut m = Message::query(0xBEEF, Question::new(rr.name.clone(), rr.rtype));
        m.answers.push(rr.clone());
        let ours = m.to_wire().unwrap();

        let h = HMessage::from_bytes(&ours).unwrap_or_else(|e| panic!("hickory parse {text}: {e}"));
        assert_eq!(h.answers.len(), 1, "{text}");
        assert_eq!(u16::from(h.answers[0].record_type()), rr.rtype.0, "{text}");

        // hickory's encoding must decode to the same record on our side.
        let theirs = h.to_bytes().unwrap();
        let back = Message::from_wire(&theirs)
            .unwrap_or_else(|e| panic!("our parse of hickory {text}: {e}"));
        assert_eq!(back.answers, vec![rr], "{text}");
    }
}

#[test]
fn hickory_encoded_queries_parse() {
    use hickory_proto::op::{Edns, Message as HMessage, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name as HName, RecordType};
    use hickory_proto::serialize::binary::BinEncodable;

    let mut h = HMessage::new(42, MessageType::Query, OpCode::Query);
    h.metadata.recursion_desired = true;
    h.add_query(Query::query(
        HName::from_ascii("www.Example.com.").unwrap(),
        RecordType::HTTPS,
    ));
    let mut e = Edns::new();
    e.set_max_payload(1232);
    e.set_dnssec_ok(true);
    h.set_edns(e);
    let m = Message::from_wire(&h.to_bytes().unwrap()).unwrap();
    assert_eq!(m.id(), 42);
    assert_eq!(m.question().unwrap().qtype, Rtype::HTTPS);
    assert_eq!(
        m.question().unwrap().name,
        Name::parse("www.example.com").unwrap()
    );
    assert!(m.dnssec_ok());
    assert_eq!(m.edns.unwrap().udp_payload_size, 1232);
}
