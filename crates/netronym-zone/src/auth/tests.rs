use super::*;
use crate::zone_file::{ParseOptions, parse_str};
use netronym_proto::Question;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn zones(defs: &[(&str, &str)]) -> AuthZones {
    let mut z = AuthZones::new();
    for (origin, text) in defs {
        let opts = ParseOptions {
            origin: Some(n(origin)),
            default_ttl: 3600,
        };
        z.load_primary(&n(origin), parse_str(text, &opts).unwrap())
            .unwrap();
    }
    z
}

fn ask(z: &AuthZones, name: &str, qtype: Rtype) -> Option<Message> {
    z.query(&Message::query(7, Question::new(n(name), qtype)), false)
}

fn ask_ok(z: &AuthZones, name: &str, qtype: Rtype) -> Message {
    ask(z, name, qtype).unwrap_or_else(|| panic!("no authority for {name}"))
}

/// Sections as sorted presentation lines, for order-independent comparison.
fn lines(rrs: &[ResourceRecord]) -> Vec<String> {
    let mut v: Vec<String> = rrs.iter().map(ToString::to_string).collect();
    v.sort();
    v
}

const SOA: &str = "@ SOA ns1 hostmaster 1 7200 3600 1209600 300\n";

/// RFC 4592 section 2.2.1 example zone.
fn rfc4592() -> AuthZones {
    zones(&[(
        "example.",
        &format!(
            "{SOA}\
             @ NS ns.example.com.\n\
             @ NS ns.example.net.\n\
             *.example. TXT \"this is a wildcard\"\n\
             *.example. MX 10 host1.example.\n\
             sub.*.example. TXT \"this is not a wildcard\"\n\
             host1.example. A 192.0.2.1\n\
             _ssh._tcp.host1.example. SRV 0 0 22 host1.example.\n\
             _ssh._tcp.host2.example. SRV 0 0 22 host2.example.\n\
             subdel.example. NS ns.example.com.\n\
             subdel.example. NS ns.example.net.\n"
        ),
    )])
}

#[test]
fn rfc4592_wildcard_examples() {
    let z = rfc4592();

    let r = ask_ok(&z, "host3.example.", Rtype::MX);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(
        lines(&r.answers),
        ["host3.example. 3600 IN MX 10 host1.example."]
    );
    assert_eq!(lines(&r.additional), ["host1.example. 3600 IN A 192.0.2.1"]);

    let r = ask_ok(&z, "host3.example.", Rtype::A);
    assert_eq!(
        (r.rcode, r.answers.len()),
        (Rcode::NOERROR, 0),
        "wildcard NODATA"
    );
    assert_eq!(r.authority[0].rtype, Rtype::SOA);

    let r = ask_ok(&z, "foo.bar.example.", Rtype::TXT);
    assert_eq!(
        lines(&r.answers),
        ["foo.bar.example. 3600 IN TXT \"this is a wildcard\""]
    );

    let r = ask_ok(&z, "host1.example.", Rtype::MX);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));

    let r = ask_ok(&z, "sub.*.example.", Rtype::MX);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));

    let r = ask_ok(&z, "_telnet._tcp.host1.example.", Rtype::SRV);
    assert_eq!(
        r.rcode,
        Rcode::NXDOMAIN,
        "closest encloser _tcp.host1 has no wildcard"
    );

    let r = ask_ok(&z, "ghost.*.example.", Rtype::MX);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);

    let r = ask_ok(&z, "host.subdel.example.", Rtype::A);
    assert!(!r.header.aa && r.answers.is_empty());
    assert_eq!(
        lines(&r.authority),
        [
            "subdel.example. 3600 IN NS ns.example.com.",
            "subdel.example. 3600 IN NS ns.example.net."
        ]
    );

    // The literal wildcard owner answers for itself (RFC 4592 section 2.3).
    let r = ask_ok(&z, "*.example.", Rtype::TXT);
    assert_eq!(
        lines(&r.answers),
        ["*.example. 3600 IN TXT \"this is a wildcard\""]
    );
}

#[test]
fn empty_non_terminal_is_nodata() {
    let z = rfc4592();
    let r = ask_ok(&z, "_tcp.host2.example.", Rtype::A);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));
    let r = ask_ok(&z, "host2.example.", Rtype::A);
    assert_eq!(
        r.rcode,
        Rcode::NOERROR,
        "host2 is an ENT above _ssh._tcp.host2"
    );
}

fn basic() -> AuthZones {
    zones(&[(
        "example.com.",
        &format!(
            "{SOA}\
             @ NS ns1\n\
             @ NS ns2.example.net.\n\
             @ MX 10 mail\n\
             ns1 A 192.0.2.53\n\
             ns1 AAAA 2001:db8::53\n\
             mail A 192.0.2.25\n\
             www CNAME web\n\
             web CNAME host\n\
             host A 192.0.2.80\n\
             ext CNAME www.example.org.\n\
             loop1 CNAME loop2\n\
             loop2 CNAME loop1\n\
             old DNAME example.net.\n\
             child NS ns.child\n\
             ns.child A 192.0.2.99\n\
             _sip._udp SRV 0 5 5060 host\n\
             svc HTTPS 1 . alpn=h2\n\
             svc A 192.0.2.44\n"
        ),
    )])
}

#[test]
fn exact_match_and_ns_additional() {
    let z = basic();
    let r = ask_ok(&z, "example.com.", Rtype::NS);
    assert!(r.header.aa && r.header.qr);
    assert_eq!(r.header.id, 7);
    assert_eq!(r.answers.len(), 2);
    assert_eq!(
        lines(&r.additional),
        [
            "ns1.example.com. 3600 IN A 192.0.2.53",
            "ns1.example.com. 3600 IN AAAA 2001:db8::53"
        ]
    );
    assert!(
        r.edns.is_some(),
        "found-zone answers carry EDNS like upstream"
    );
}

#[test]
fn nxdomain_and_nodata_carry_soa() {
    let z = basic();
    let r = ask_ok(&z, "nope.example.com.", Rtype::A);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert_eq!(r.authority.len(), 1);
    assert_eq!(r.authority[0].rtype, Rtype::SOA);
    assert!(r.edns.is_none());

    let r = ask_ok(&z, "mail.example.com.", Rtype::AAAA);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));
    assert_eq!(r.authority[0].rtype, Rtype::SOA);
}

#[test]
fn cname_chain_in_zone() {
    let z = basic();
    let r = ask_ok(&z, "www.example.com.", Rtype::A);
    assert_eq!(
        r.answers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "www.example.com. 3600 IN CNAME web.example.com.",
            "web.example.com. 3600 IN CNAME host.example.com.",
            "host.example.com. 3600 IN A 192.0.2.80",
        ]
    );
    // Out-of-zone targets are left for the server to chase.
    let r = ask_ok(&z, "ext.example.com.", Rtype::A);
    assert_eq!(r.answers.len(), 1);
    // Loops stop.
    let r = ask_ok(&z, "loop1.example.com.", Rtype::A);
    assert_eq!(r.answers.len(), 2);
    // Asking for the CNAME itself does not chase.
    let r = ask_ok(&z, "www.example.com.", Rtype::CNAME);
    assert_eq!(r.answers.len(), 1);
}

#[test]
fn dname_substitution() {
    let z = basic();
    let r = ask_ok(&z, "a.b.old.example.com.", Rtype::A);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert_eq!(
        r.answers
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        [
            "old.example.com. 3600 IN DNAME example.net.",
            "a.b.old.example.com. 3600 IN CNAME a.b.example.net.",
        ]
    );
    // The DNAME owner itself is not substituted.
    let r = ask_ok(&z, "old.example.com.", Rtype::A);
    assert_eq!(r.answers.len(), 0);

    let long = zones(&[(
        "example.com.",
        &format!(
            "{SOA}x DNAME {}.{}.{}.{}.\n",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(55)
        ),
    )]);
    let r = ask_ok(
        &long,
        &format!("{}.x.example.com.", "e".repeat(20)),
        Rtype::A,
    );
    assert_eq!(r.rcode, Rcode::YXDOMAIN);
}

#[test]
fn referral_with_glue_and_ds_at_delegation() {
    let z = basic();
    for q in [
        "child.example.com.",
        "deep.child.example.com.",
        "ns.child.example.com.",
    ] {
        let r = ask_ok(&z, q, Rtype::A);
        assert!(!r.header.aa && !r.header.ra, "{q}");
        assert_eq!(
            lines(&r.authority),
            ["child.example.com. 3600 IN NS ns.child.example.com."]
        );
        assert_eq!(
            lines(&r.additional),
            ["ns.child.example.com. 3600 IN A 192.0.2.99"]
        );
    }
    // DS is answered by the parent (NODATA here), not referred.
    let r = ask_ok(&z, "child.example.com.", Rtype::DS);
    assert!(r.header.aa);
    assert_eq!(r.authority[0].rtype, Rtype::SOA);
}

#[test]
fn srv_and_https_additional() {
    let z = basic();
    let r = ask_ok(&z, "_sip._udp.example.com.", Rtype::SRV);
    assert_eq!(
        lines(&r.additional),
        ["host.example.com. 3600 IN A 192.0.2.80"]
    );
    let r = ask_ok(&z, "svc.example.com.", Rtype::HTTPS);
    assert_eq!(
        lines(&r.additional),
        ["svc.example.com. 3600 IN A 192.0.2.44"]
    );
}

#[test]
fn any_returns_all_rrsets() {
    let z = basic();
    let r = ask_ok(&z, "ns1.example.com.", Rtype::ANY);
    assert_eq!(r.answers.len(), 2);
    let r = ask_ok(&z, "www.example.com.", Rtype::ANY);
    assert_eq!(r.answers.len(), 1, "no CNAME chasing for ANY");
}

#[test]
fn soa_expire_option() {
    let z = basic();
    let mut q = Message::query(1, Question::new(n("example.com."), Rtype::SOA));
    q.edns = Some(Edns {
        options: vec![EdnsOption::Expire(None)],
        ..Edns::default()
    });
    let r = z.query(&q, false).unwrap();
    assert_eq!(
        r.edns.unwrap().options,
        vec![EdnsOption::Expire(Some(1_209_600))]
    );
}

#[test]
fn not_authoritative_and_nested_zones() {
    let z = zones(&[
        (
            "example.com.",
            &format!("{SOA}sub NS ns.sub\nns.sub A 192.0.2.1\n"),
        ),
        ("sub.example.com.", &format!("{SOA}www A 192.0.2.2\n")),
    ]);
    assert!(ask(&z, "example.org.", Rtype::A).is_none());
    assert!(ask(&z, "com.", Rtype::A).is_none());
    // The hosted child zone answers instead of the parent's referral.
    let r = ask_ok(&z, "www.sub.example.com.", Rtype::A);
    assert!(r.header.aa);
    assert_eq!(
        lines(&r.answers),
        ["www.sub.example.com. 3600 IN A 192.0.2.2"]
    );
    let r = ask_ok(&z, "sub.example.com.", Rtype::SOA);
    assert_eq!(r.answers[0].name, n("sub.example.com."));
    // DS for the child apex comes from the parent side.
    let r = ask_ok(&z, "sub.example.com.", Rtype::DS);
    assert_eq!(r.authority[0].name, n("example.com."));

    let mut z = z;
    assert!(z.remove_zone(&n("sub.example.com.")));
    let r = ask_ok(&z, "www.sub.example.com.", Rtype::A);
    assert!(!r.header.aa, "back to the parent's referral");
    // The parent's glue, kept on its delegation while the child was hosted.
    assert_eq!(
        lines(&r.additional),
        ["ns.sub.example.com. 3600 IN A 192.0.2.1"]
    );
    assert!(z.remove_zone(&n("example.com.")));
    assert!(z.tree().is_empty());
}

#[test]
fn load_validation() {
    let opts = ParseOptions {
        origin: Some(n("example.com.")),
        default_ttl: 60,
    };
    let load = |text: &str| {
        AuthZones::new().load_primary(&n("example.com."), parse_str(text, &opts).unwrap())
    };
    assert_eq!(
        load("a A 192.0.2.1\n"),
        Err(ZoneError::Soa(n("example.com.")))
    );
    assert!(matches!(
        load(&format!("{SOA}x.example.org. A 192.0.2.1\n")),
        Err(ZoneError::OutOfZone(..))
    ));
    assert!(matches!(
        load(&format!("{SOA}a CNAME b\na A 192.0.2.1\n")),
        Err(ZoneError::CnameConflict(_))
    ));
    assert!(matches!(
        load(&format!("{SOA}a SOA ns1 h 1 2 3 4 5\n")),
        Err(ZoneError::MisplacedSoa(_))
    ));
    // Duplicates collapse and the RRset takes the latest TTL.
    let mut z = AuthZones::new();
    z.load_primary(
        &n("example.com."),
        parse_str(
            &format!("{SOA}a 10 A 192.0.2.1\na 20 A 192.0.2.1\na 30 A 192.0.2.2\n"),
            &opts,
        )
        .unwrap(),
    )
    .unwrap();
    let node = z.tree().get(&n("a.example.com.")).unwrap();
    let set = node
        .parent_side
        .as_ref()
        .unwrap()
        .data
        .get_records(Rtype::A);
    assert_eq!(set.len(), 2);
    assert!(set.iter().all(|r| r.ttl == 30));
    assert!(z.load_primary(&n("example.com."), Vec::new()).is_err());
}

/// RFC 4592 wildcard cases.
#[test]
fn wildcard_below_empty_non_terminals() {
    let z = zones(&[(
        "example.",
        &format!("{SOA}*.w TXT \"wild\"\nsub.*.w TXT \"not wild\"\nq.ent.w A 192.0.2.1\n"),
    )]);
    let r = ask_ok(&z, "foo.w.example.", Rtype::TXT);
    assert_eq!(lines(&r.answers), ["foo.w.example. 3600 IN TXT \"wild\""]);
    let r = ask_ok(&z, "x.ent.w.example.", Rtype::TXT);
    assert_eq!(
        r.rcode,
        Rcode::NXDOMAIN,
        "closest encloser ent.w has no wildcard"
    );
    let r = ask_ok(&z, "ent.w.example.", Rtype::TXT);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));
}

#[test]
fn closest_delegation() {
    let z = basic();
    let q = |n: &str| Message::query(1, Question::new(Name::parse(n).unwrap(), Rtype::A));
    let r = z
        .query_closest_delegation(&q("a.b.child.example.com."))
        .unwrap();
    assert_eq!(
        lines(&r.authority),
        ["child.example.com. 3600 IN NS ns.child.example.com."]
    );
    assert_eq!(r.additional.len(), 1);
    assert!(z.query_closest_delegation(&q("www.example.com.")).is_none());
    assert!(z.query_closest_delegation(&q("example.org.")).is_none());
}

#[test]
fn parent_and_child_hosted_together() {
    let parent = "@ 3600 SOA ns.p. h.p. 1 3600 600 86400 60
@ 3600 NS ns.p.
ns.p. 3600 A 192.0.2.1
child.p. 3600 NS ns1.child.p.
ns1.child.p. 3600 A 192.0.2.2
child.p. 3600 DS 1 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF
";
    let child = "@ 3600 SOA ns1 h 1 3600 600 86400 60
@ 3600 NS ns1
ns1 3600 A 192.0.2.2
www 3600 A 192.0.2.80
";
    for order in [
        [("p.", parent), ("child.p.", child)],
        [("child.p.", child), ("p.", parent)],
    ] {
        let z = zones(&order);
        let m = ask_ok(&z, "www.child.p.", Rtype::A);
        assert!(m.header.aa, "{order:?}: answered by the child: {m:?}");
        assert_eq!(m.answers.len(), 1, "{m:?}");
        let m = ask_ok(&z, "ns1.child.p.", Rtype::A);
        assert!(m.header.aa, "{m:?}");
        let m = ask_ok(&z, "child.p.", Rtype::DS);
        assert!(m.header.aa, "DS from the parent: {m:?}");
        assert_eq!(m.answers.len(), 1, "{m:?}");
        let m = ask_ok(&z, "child.p.", Rtype::SOA);
        assert_eq!(m.answers.len(), 1, "{m:?}");
        // The parent keeps its glue (as glue of the delegation), so its AXFR is unchanged.
        let axfr = lines(&z.zone_transfer_records(&n("p.")).unwrap());
        assert!(
            axfr.iter()
                .any(|l| l.starts_with("ns1.child.p. 3600 IN A 192.0.2.2")),
            "{axfr:?}"
        );
        assert!(
            !axfr.iter().any(|l| l.starts_with("www.child.p.")),
            "{axfr:?}"
        );
        // Stored and loaded again, in either order.
        let doc = |name: &str| crate::store::ZoneDocument::from_zone(&z, &n(name)).unwrap();
        for docs in [[doc("p."), doc("child.p.")], [doc("child.p."), doc("p.")]] {
            let mut again = AuthZones::new();
            for d in docs {
                d.load_into(&mut again).unwrap();
            }
            assert!(ask_ok(&again, "www.child.p.", Rtype::A).header.aa);
            assert_eq!(lines(&again.zone_transfer_records(&n("p.")).unwrap()), axfr);
        }
    }
    // A parent with other data inside the child refuses the child (nothing is lost silently).
    let mut z = zones(&[("p.", &format!("{parent}txt.ns1.child.p. 3600 TXT x\n"))]);
    let opts = ParseOptions {
        origin: Some(n("child.p.")),
        default_ttl: 3600,
    };
    let err = z
        .load_primary(&n("child.p."), parse_str(child, &opts).unwrap())
        .unwrap_err();
    assert!(
        err.to_string().contains("TXT records at txt.ns1.child.p."),
        "{err}"
    );
    assert!(z.apex(&n("child.p.")).is_none());
}

#[test]
fn rrsig_ttls_follow_their_covered_rrsets() {
    // Each RRSIG keeps the TTL of the RRset it covers (RFC 4034 section 3); TTLs are only made
    // uniform among RRSIGs covering the same type.
    let z = zones(&[(
        "example.",
        &format!(
            "{SOA}@ 3600 NS ns1
ns1 3600 A 192.0.2.1
@ 3600 RRSIG NS 13 1 3600 20300101000000 20200101000000 1 example. AAAA
@ 300 RRSIG SOA 13 1 300 20300101000000 20200101000000 1 example. AAAA
@ 86400 RRSIG DNSKEY 13 1 86400 20300101000000 20200101000000 1 example. AAAA
@ 7200 RRSIG DNSKEY 13 1 86400 20300101000000 20200101000000 2 example. AAAA
"
        ),
    )]);
    let ttls: Vec<(String, u32)> = z
        .get_rrset(&n("example."), &n("example."), Rtype::RRSIG)
        .unwrap()
        .records()
        .iter()
        .map(|r| match &r.rdata {
            Rdata::Rrsig(s) => (s.type_covered.to_string(), r.ttl),
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(
        ttls,
        [
            ("NS".to_string(), 3600),
            ("SOA".to_string(), 300),
            ("DNSKEY".to_string(), 7200),
            ("DNSKEY".to_string(), 7200)
        ]
    );
}
