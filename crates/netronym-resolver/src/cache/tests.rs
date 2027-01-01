use super::*;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

fn rr(s: &str) -> ResourceRecord {
    ResourceRecord::parse(s, &Name::root(), 0).unwrap()
}

fn response(
    q: &str,
    qtype: Rtype,
    rcode: Rcode,
    answers: &[&str],
    authority: &[&str],
    additional: &[&str],
) -> Message {
    Message {
        header: Header {
            qr: true,
            rd: true,
            ra: true,
            ..Header::default()
        },
        rcode,
        questions: vec![Question::new(n(q), qtype)],
        answers: answers.iter().map(|s| rr(s)).collect(),
        authority: authority.iter().map(|s| rr(s)).collect(),
        additional: additional.iter().map(|s| rr(s)).collect(),
        edns: None,
    }
}

fn ask(c: &DnsCache, q: &str, qtype: Rtype) -> Option<Message> {
    c.query(
        &Message::query(9, Question::new(n(q), qtype)),
        None,
        QueryOptions::default(),
    )
}

fn cache() -> DnsCache {
    DnsCache::new(CacheSettings::default(), 1232)
}

fn shown(rrs: &[ResourceRecord]) -> Vec<String> {
    let mut v: Vec<String> = rrs
        .iter()
        .map(|r| format!("{} {} {}", r.name, r.rtype, r.rdata))
        .collect();
    v.sort();
    v
}

const SOA: &str = "example. 3600 IN SOA ns.example. h.example. 1 2 3 4 60";

#[test]
fn positive_answer_with_ttl_clamping() {
    let c = cache();
    c.cache_response(
        &response(
            "www.example.",
            Rtype::A,
            Rcode::NOERROR,
            &[
                "www.example. 2 IN A 192.0.2.1",
                "www.example. 2 IN A 192.0.2.2",
            ],
            &[],
            &[],
        ),
        Some(&n("example.")),
        None,
        &[],
    );
    let r = ask(&c, "WWW.Example.", Rtype::A).unwrap();
    assert_eq!(
        (r.rcode, r.header.id, r.header.ra, r.header.aa),
        (Rcode::NOERROR, 9, true, false)
    );
    assert_eq!(r.answers.len(), 2);
    assert!(
        r.answers.iter().all(|a| a.ttl == 10),
        "raised to the 10 s minimum"
    );
    assert!(ask(&c, "www.example.", Rtype::AAAA).is_none());
    assert_eq!(c.total_entries(), 1);
}

#[test]
fn negative_and_failure_entries() {
    let c = cache();
    c.cache_response(
        &response("nope.example.", Rtype::A, Rcode::NXDOMAIN, &[], &[SOA], &[]),
        Some(&n("example.")),
        None,
        &[],
    );
    let r = ask(&c, "nope.example.", Rtype::A).unwrap();
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    assert!(r.answers.is_empty());
    assert_eq!(r.authority[0].rtype, Rtype::SOA);
    assert!(r.authority[0].ttl <= 3600);

    c.cache_response(
        &response(
            "mail.example.",
            Rtype::AAAA,
            Rcode::NOERROR,
            &[],
            &[SOA],
            &[],
        ),
        Some(&n("example.")),
        None,
        &[],
    );
    let r = ask(&c, "mail.example.", Rtype::AAAA).unwrap();
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 0));

    // A failure never replaces a useful entry.
    c.cache_response(
        &response(
            "www.example.",
            Rtype::A,
            Rcode::NOERROR,
            &["www.example. 300 IN A 192.0.2.1"],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    c.cache_failure(&Question::new(n("www.example."), Rtype::A), None, &[]);
    assert_eq!(
        ask(&c, "www.example.", Rtype::A).unwrap().rcode,
        Rcode::NOERROR
    );

    c.cache_failure(
        &Question::new(n("broken.example."), Rtype::A),
        None,
        &[ExtendedError::new(EDE_NO_REACHABLE_AUTHORITY, "x")],
    );
    let mut q = Message::query(1, Question::new(n("broken.example."), Rtype::A));
    q.edns = Some(Edns::default());
    let r = c.query(&q, None, QueryOptions::default()).unwrap();
    assert_eq!(r.rcode, Rcode::SERVFAIL);
    let codes: Vec<u16> = r
        .edns
        .unwrap()
        .options
        .iter()
        .filter_map(|o| match o {
            EdnsOption::ExtendedError { info_code, .. } => Some(*info_code),
            _ => None,
        })
        .collect();
    assert_eq!(codes, [EDE_NO_REACHABLE_AUTHORITY, EDE_CACHED_ERROR]);
}

#[test]
fn cname_chain_and_dname() {
    let c = cache();
    c.cache_response(
        &response(
            "www.example.",
            Rtype::A,
            Rcode::NOERROR,
            &[
                "www.example. 300 IN CNAME cdn.example.",
                "cdn.example. 300 IN CNAME edge.example.",
                "edge.example. 300 IN A 192.0.2.7",
            ],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    let r = ask(&c, "www.example.", Rtype::A).unwrap();
    assert_eq!(r.answers.len(), 3);
    assert_eq!(r.answers[2].rdata, Rdata::A("192.0.2.7".parse().unwrap()));
    // The intermediate names are cached on their own too.
    assert_eq!(ask(&c, "cdn.example.", Rtype::A).unwrap().answers.len(), 2);

    c.cache_response(
        &response(
            "a.old.example.",
            Rtype::A,
            Rcode::NOERROR,
            &[
                "old.example. 300 IN DNAME new.example.",
                "a.old.example. 300 IN CNAME a.new.example.",
                "a.new.example. 300 IN A 192.0.2.8",
            ],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    assert!(
        c.list_records(&n("a.old.example.")).is_empty(),
        "synthesized CNAMEs are not cached"
    );
    let r = ask(&c, "b.old.example.", Rtype::A).unwrap();
    assert_eq!(
        shown(&r.answers),
        [
            "b.old.example. CNAME b.new.example.",
            "old.example. DNAME new.example."
        ]
    );
}

#[test]
fn referrals_and_closest_delegation() {
    let c = cache();
    let referral = response(
        "www.example.com.",
        Rtype::A,
        Rcode::NOERROR,
        &[],
        &[
            "example.com. 3600 IN NS ns1.example.com.",
            "example.com. 3600 IN NS ns.other.net.",
        ],
        &[
            "ns1.example.com. 3600 IN A 192.0.2.53",
            "ns1.example.com. 3600 IN A 127.0.0.1",
        ],
    );
    c.cache_response(&referral, Some(&n("com.")), None, &[]);
    assert!(
        ask(&c, "example.com.", Rtype::NS).is_none(),
        "referral NS is not an NS answer"
    );
    let req = Message::query(1, Question::new(n("deep.www.example.com."), Rtype::A));
    let closest = c
        .query(
            &req,
            None,
            QueryOptions {
                find_closest_name_servers: true,
                ..QueryOptions::default()
            },
        )
        .unwrap();
    assert_eq!(closest.authority.len(), 2);
    assert_eq!(
        shown(&closest.additional),
        ["ns1.example.com. A 192.0.2.53"],
        "loopback glue dropped"
    );
    assert!(c.query_closest_delegation(&req, None).is_some());

    // Out of bailiwick referrals are ignored.
    let c2 = cache();
    let bad = response(
        "www.example.com.",
        Rtype::A,
        Rcode::NOERROR,
        &[],
        &["example.net. 3600 IN NS ns.example.net."],
        &[],
    );
    c2.cache_response(&bad, Some(&n("com.")), None, &[]);
    assert!(c2.query_closest_delegation(&req, None).is_none());

    // A referral to the zone that was asked is a negative answer.
    let same = response(
        "x.example.com.",
        Rtype::A,
        Rcode::NOERROR,
        &[],
        &["example.com. 3600 IN NS ns1.example.com."],
        &[],
    );
    c2.cache_response(&same, Some(&n("example.com.")), None, &[]);
    let r = ask(&c2, "x.example.com.", Rtype::A).unwrap();
    assert_eq!(
        (r.rcode, r.answers.len(), r.authority.len()),
        (Rcode::NOERROR, 0, 0)
    );

    // Root NS answer (priming) is found as the delegation of last resort.
    let c3 = cache();
    let priming = response(
        ".",
        Rtype::NS,
        Rcode::NOERROR,
        &[". 518400 IN NS a.root-servers.net."],
        &[],
        &["a.root-servers.net. 518400 IN A 198.41.0.4"],
    );
    c3.cache_response(&priming, None, None, &[]);
    let r = c3.query_closest_delegation(&req, None).unwrap();
    assert_eq!(r.authority[0].name, Name::root());
    assert_eq!(r.additional.len(), 1);
    assert_eq!(
        ask(&c3, ".", Rtype::NS).unwrap().additional.len(),
        1,
        "answer NS carries glue"
    );
}

#[test]
fn serve_stale_and_reset() {
    let s = CacheSettings {
        minimum_ttl: 0,
        ..CacheSettings::default()
    };
    let c = DnsCache::new(s, 1232);
    c.cache_response(
        &response(
            "old.example.",
            Rtype::A,
            Rcode::NOERROR,
            &["old.example. 0 IN A 192.0.2.9"],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        ask(&c, "old.example.", Rtype::A).is_none(),
        "expired without serve-stale"
    );
    let mut q = Message::query(1, Question::new(n("old.example."), Rtype::A));
    q.edns = Some(Edns::default());
    let stale = c
        .query(
            &q,
            None,
            QueryOptions {
                serve_stale: true,
                ..QueryOptions::default()
            },
        )
        .unwrap();
    assert_eq!(stale.answers[0].ttl, 30, "stale answer TTL (RFC 8767)");
    assert!(matches!(
        stale.edns.unwrap().options.as_slice(),
        [EdnsOption::ExtendedError {
            info_code: EDE_STALE_ANSWER,
            ..
        }]
    ));

    // Resetting the expiry makes it answerable for serve_stale_reset_ttl, still flagged stale.
    c.query(
        &q,
        None,
        QueryOptions {
            serve_stale: true,
            reset_expiry: true,
            ..QueryOptions::default()
        },
    );
    let r = c.query(&q, None, QueryOptions::default()).unwrap();
    assert!(r.answers[0].ttl <= 30 && r.answers[0].ttl > 0);
    assert!(matches!(
        r.edns.unwrap().options.as_slice(),
        [EdnsOption::ExtendedError {
            info_code: EDE_STALE_ANSWER,
            ..
        }]
    ));

    // Without serve-stale the maintenance pass removes it.
    c.set_settings(CacheSettings {
        serve_stale: false,
        minimum_ttl: 0,
        ..CacheSettings::default()
    });
    c.cache_response(
        &response(
            "gone.example.",
            Rtype::A,
            Rcode::NOERROR,
            &["gone.example. 0 IN A 192.0.2.9"],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    std::thread::sleep(Duration::from_millis(20));
    assert!(c.remove_expired() >= 1);
    assert!(c.list_records(&n("gone.example.")).is_empty());
}

#[test]
fn eviction_keeps_recently_used() {
    let c = DnsCache::new(
        CacheSettings {
            maximum_entries: 3,
            ..CacheSettings::default()
        },
        1232,
    );
    for i in 0..6 {
        let name = format!("h{i}.example.");
        c.cache_response(
            &response(
                &name,
                Rtype::A,
                Rcode::NOERROR,
                &[&format!("{name} 300 IN A 192.0.2.{i}")],
                &[],
                &[],
            ),
            None,
            None,
            &[],
        );
        std::thread::sleep(Duration::from_millis(2));
    }
    assert_eq!(c.total_entries(), 6);
    ask(&c, "h0.example.", Rtype::A);
    c.remove_expired();
    assert_eq!(c.total_entries(), 3);
    assert!(
        ask(&c, "h0.example.", Rtype::A).is_some(),
        "recently used survives"
    );
    assert!(ask(&c, "h5.example.", Rtype::A).is_some());
    assert!(ask(&c, "h1.example.", Rtype::A).is_none());
}

#[test]
fn ecs_scoped_entries() {
    let c = cache();
    let req_ecs = ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0);
    let mut resp = response(
        "geo.example.",
        Rtype::A,
        Rcode::NOERROR,
        &["geo.example. 300 IN A 192.0.2.24"],
        &[],
        &[],
    );
    resp.edns = Some(Edns {
        options: vec![EdnsOption::ClientSubnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            16,
        ))],
        ..Edns::default()
    });
    let scope = response_scope(Some(&req_ecs), &resp);
    assert_eq!(scope.unwrap().to_string(), "198.51.0.0/16");
    c.cache_response(&resp, None, scope, &[]);

    let mut q = Message::query(1, Question::new(n("geo.example."), Rtype::A));
    q.edns = Some(Edns::default());
    let near = ClientSubnet::new("198.51.7.0".parse().unwrap(), 24, 0);
    let r = c.query(&q, Some(&near), QueryOptions::default()).unwrap();
    assert!(
        matches!(r.edns.unwrap().options.as_slice(), [EdnsOption::ClientSubnet(o)] if o.source_prefix == 24 && o.scope_prefix == 16)
    );
    let far = ClientSubnet::new("203.0.113.0".parse().unwrap(), 24, 0);
    assert!(c.query(&q, Some(&far), QueryOptions::default()).is_none());
    assert!(
        c.query(&q, None, QueryOptions::default()).is_none(),
        "ECS entries are separate"
    );

    // No ECS in the response: scope 0, valid for every client network.
    assert_eq!(
        response_scope(
            Some(&req_ecs),
            &response("x.", Rtype::A, Rcode::NOERROR, &[], &[], &[])
        )
        .unwrap()
        .prefix(),
        0
    );
}

#[test]
fn blocked_and_forwarder_negative_cname() {
    let c = cache();
    let mut blocked = response(
        "ads.example.",
        Rtype::A,
        Rcode::NOERROR,
        &["ads.example. 60 IN A 0.0.0.0"],
        &[],
        &[],
    );
    blocked.edns = Some(Edns {
        options: vec![EdnsOption::ExtendedError {
            info_code: EDE_BLOCKED,
            extra_text: String::new(),
        }],
        ..Edns::default()
    });
    c.cache_response(&blocked, None, None, &[]);
    let mut q = Message::query(1, Question::new(n("ads.example."), Rtype::A));
    q.edns = Some(Edns::default());
    let r = c.query(&q, None, QueryOptions::default()).unwrap();
    assert_eq!(r.answers.len(), 1, "blocked answers are replayed");
    assert!(r.edns.unwrap().options.iter().any(|o| matches!(
        o,
        EdnsOption::ExtendedError {
            info_code: EDE_BLOCKED_BY_UPSTREAM,
            ..
        }
    )));

    // From a forwarder: CNAME plus the target's negative SOA.
    let fwd = response(
        "alias.example.",
        Rtype::A,
        Rcode::NXDOMAIN,
        &["alias.example. 300 IN CNAME missing.other."],
        &["other. 300 IN SOA ns.other. h.other. 1 2 3 4 60"],
        &[],
    );
    c.cache_response(&fwd, None, None, &[]);
    assert_eq!(
        ask(&c, "missing.other.", Rtype::A).unwrap().rcode,
        Rcode::NXDOMAIN
    );
    assert_eq!(
        ask(&c, "alias.example.", Rtype::A).unwrap().answers.len(),
        1
    );
}

#[test]
fn ns_answers_and_failure_shadowing() {
    let c = cache();
    c.cache_response(
        &response(
            "example.",
            Rtype::NS,
            Rcode::NOERROR,
            &["example. 300 IN NS ns.example."],
            &[],
            &["ns.example. 300 IN A 192.0.2.53"],
        ),
        None,
        None,
        &[],
    );
    let r = ask(&c, "example.", Rtype::NS).unwrap();
    assert_eq!(r.answers[0].rtype, Rtype::NS);
    assert_eq!(r.additional.len(), 1);
    // CNAME is preferred over a failure entry for the asked type.
    c.cache_response(
        &response(
            "c.example.",
            Rtype::CNAME,
            Rcode::NOERROR,
            &["c.example. 300 IN CNAME www.example."],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    c.cache_failure(&Question::new(n("c.example."), Rtype::A), None, &[]);
    assert_eq!(
        ask(&c, "c.example.", Rtype::A).unwrap().rcode,
        Rcode::NOERROR
    );
    assert!(c.delete_zone(&n("example.")));
    assert_eq!(c.total_entries(), 0);
}

/// A validated negative answer (every record marked secure, as the validator leaves them).
fn secure_negative(q: &str, rcode: Rcode, authority: &[&str]) -> Message {
    let mut m = response(q, Rtype::A, rcode, &[], authority, &[]);
    for r in &mut m.authority {
        r.dnssec = DnssecStatus::Secure;
    }
    m
}

fn sig(owner: &str, covered: &str) -> String {
    format!(
        "{owner} 3600 IN RRSIG {covered} 13 1 3600 20300101000000 20200101000000 1 example. AAAA"
    )
}

fn validating_cache() -> DnsCache {
    DnsCache::new(
        CacheSettings {
            dnssec_validation: true,
            ..CacheSettings::default()
        },
        1232,
    )
}

fn ask_do(c: &DnsCache, q: &str, qtype: Rtype) -> Option<Message> {
    let mut m = Message::query(9, Question::new(n(q), qtype));
    m.edns = Some(Edns {
        dnssec_ok: true,
        ..Edns::default()
    });
    c.query(&m, None, QueryOptions::default())
}

#[test]
fn aggressive_nsec_synthesis() {
    // Chain: example. -> a.example. (a delegation) -> c.example. -> example.
    let nx = secure_negative(
        "b.example.",
        Rcode::NXDOMAIN,
        &[
            SOA,
            &sig("example.", "SOA"),
            "example. 60 IN NSEC a.example. NS SOA RRSIG NSEC DNSKEY",
            &sig("example.", "NSEC"),
            "a.example. 60 IN NSEC c.example. NS RRSIG NSEC",
            &sig("a.example.", "NSEC"),
        ],
    );
    let c = validating_cache();
    c.cache_response(&nx, None, None, &[]);
    // Another name between a. and c.: NXDOMAIN without asking anyone.
    let m = ask(&c, "bb.example.", Rtype::A).expect("synthesized");
    assert_eq!(m.rcode, Rcode::NXDOMAIN);
    assert_eq!(
        shown(&m.authority),
        [format!("example. SOA {}", rr(SOA).rdata)]
    );
    let m = ask_do(&c, "bb.example.", Rtype::TXT).expect("synthesized");
    assert!(m.header.ad);
    assert!(m.authority.iter().any(|r| r.rtype == Rtype::NSEC));
    assert!(m.authority.iter().any(|r| r.rtype == Rtype::RRSIG));
    // The apex has no MX: NODATA.
    let m = ask(&c, "example.", Rtype::MX).expect("synthesized");
    assert_eq!((m.rcode, m.answers.len()), (Rcode::NOERROR, 0));
    // The delegation has no DS (NODATA for DS), but nothing is said about other types there
    // or about names below it.
    let m = ask(&c, "a.example.", Rtype::DS).expect("synthesized");
    assert_eq!(m.rcode, Rcode::NOERROR);
    assert!(ask(&c, "a.example.", Rtype::A).is_none());
    assert!(ask(&c, "www.a.example.", Rtype::A).is_none());
    // Beyond what the cached chain covers.
    assert!(ask(&c, "d.example.", Rtype::A).is_none());
    // Not with RFC 8198 turned off, nor without validation.
    let mut s = c.settings();
    s.aggressive_nsec = false;
    c.set_settings(s);
    assert!(ask(&c, "bb.example.", Rtype::A).is_none());
    let plain = cache();
    plain.cache_response(&nx, None, None, &[]);
    assert!(ask(&plain, "bb.example.", Rtype::A).is_none());
    // Flushing forgets the index.
    let c = validating_cache();
    c.cache_response(&nx, None, None, &[]);
    c.delete_zone(&n("example."));
    assert!(ask(&c, "bb.example.", Rtype::A).is_none());
}

#[test]
fn aggressive_nsec_needs_a_secure_proof() {
    // An insecure negative answer is not indexed.
    let mut nx = secure_negative(
        "b.example.",
        Rcode::NXDOMAIN,
        &[
            SOA,
            &sig("example.", "SOA"),
            "a.example. 60 IN NSEC c.example. A RRSIG NSEC",
            &sig("a.example.", "NSEC"),
            "example. 60 IN NSEC a.example. NS SOA RRSIG NSEC DNSKEY",
            &sig("example.", "NSEC"),
        ],
    );
    nx.authority[2].dnssec = DnssecStatus::Insecure;
    let c = validating_cache();
    c.cache_response(&nx, None, None, &[]);
    assert!(ask(&c, "bb.example.", Rtype::A).is_none());
    // A wildcard that exists blocks the NXDOMAIN (it would expand instead).
    let nx = secure_negative(
        "b.example.",
        Rcode::NXDOMAIN,
        &[
            SOA,
            &sig("example.", "SOA"),
            "a.example. 60 IN NSEC c.example. A RRSIG NSEC",
            &sig("a.example.", "NSEC"),
            "*.example. 60 IN NSEC a.example. TXT RRSIG NSEC",
            &sig("*.example.", "NSEC"),
        ],
    );
    let c = validating_cache();
    c.cache_response(&nx, None, None, &[]);
    let m = ask(&c, "bb.example.", Rtype::TXT);
    assert!(m.is_none(), "the wildcard owns TXT: {m:?}");
    let m = ask(&c, "bb.example.", Rtype::MX).expect("the wildcard has no MX");
    assert_eq!(m.rcode, Rcode::NOERROR);
}

#[test]
fn saved_and_loaded() {
    let dir = std::env::temp_dir().join(format!("netronym-cache-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.bin");
    let c = validating_cache();
    // Positive with RRSIG and secure status, negative with SOA, failure, ECS-scoped, short-lived.
    let mut secure = response(
        "www.example.",
        Rtype::A,
        Rcode::NOERROR,
        &["www.example. 300 IN A 192.0.2.1", &sig("www.example.", "A")],
        &[],
        &[],
    );
    for r in &mut secure.answers {
        r.dnssec = DnssecStatus::Secure;
    }
    c.cache_response(&secure, Some(&n("example.")), None, &[]);
    c.cache_response(
        &response("gone.example.", Rtype::A, Rcode::NXDOMAIN, &[], &[SOA], &[]),
        Some(&n("example.")),
        None,
        &[],
    );
    c.cache_failure(&Question::new(n("broken.example."), Rtype::A), None, &[]);
    let mut geo = response(
        "geo.example.",
        Rtype::A,
        Rcode::NOERROR,
        &["geo.example. 300 IN A 192.0.2.24"],
        &[],
        &[],
    );
    geo.edns = Some(Edns {
        options: vec![EdnsOption::ClientSubnet(ClientSubnet::new(
            "198.51.100.0".parse().unwrap(),
            24,
            16,
        ))],
        ..Edns::default()
    });
    let scope = response_scope(
        Some(&ClientSubnet::new("198.51.100.0".parse().unwrap(), 24, 0)),
        &geo,
    );
    c.cache_response(&geo, None, scope, &[]);
    let saved = c.save_to(&path).unwrap();
    assert_eq!(saved as u64, c.total_entries());

    let fresh = validating_cache();
    assert_eq!(fresh.load_from(&path).unwrap(), saved);
    assert_eq!(fresh.total_entries(), c.total_entries());
    let r = ask_do(&fresh, "www.example.", Rtype::A).unwrap();
    assert!(r.header.ad, "secure status kept");
    assert_eq!(r.answers.len(), 2, "with its RRSIG");
    assert!(r.answers[0].ttl <= 300 && r.answers[0].ttl >= 298);
    let r = ask(&fresh, "gone.example.", Rtype::A).unwrap();
    assert_eq!(
        (r.rcode, r.authority[0].rtype),
        (Rcode::NXDOMAIN, Rtype::SOA)
    );
    assert_eq!(
        ask(&fresh, "broken.example.", Rtype::A).unwrap().rcode,
        Rcode::SERVFAIL
    );
    let mut q = Message::query(1, Question::new(n("geo.example."), Rtype::A));
    q.edns = Some(Edns::default());
    let near = ClientSubnet::new("198.51.7.0".parse().unwrap(), 24, 0);
    assert!(
        fresh
            .query(&q, Some(&near), QueryOptions::default())
            .is_some(),
        "ECS entry kept"
    );
    assert!(fresh.query(&q, None, QueryOptions::default()).is_none());

    // Loading again adds nothing; a damaged file is refused.
    assert_eq!(fresh.load_from(&path).unwrap(), 0);
    let mut data = std::fs::read(&path).unwrap();
    data.truncate(data.len() / 2);
    std::fs::write(&path, &data).unwrap();
    assert!(validating_cache().load_from(&path).is_err());
    std::fs::write(&path, b"CZ\x01").unwrap();
    assert!(validating_cache().load_from(&path).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn time_stopped_counts() {
    let dir = std::env::temp_dir().join(format!("netronym-cache-age-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("cache.bin");
    let c = DnsCache::new(
        CacheSettings {
            serve_stale: false,
            minimum_ttl: 0,
            ..CacheSettings::default()
        },
        1232,
    );
    c.cache_response(
        &response(
            "short.example.",
            Rtype::A,
            Rcode::NOERROR,
            &["short.example. 100 IN A 192.0.2.1"],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    c.cache_response(
        &response(
            "long.example.",
            Rtype::A,
            Rcode::NOERROR,
            &["long.example. 1000 IN A 192.0.2.2"],
            &[],
            &[],
        ),
        None,
        None,
        &[],
    );
    c.save_to(&path).unwrap();
    // Pretend the server was stopped for 500 seconds: rewrite the save time.
    let mut data = std::fs::read(&path).unwrap();
    let saved = i64::from_be_bytes(data[4..12].try_into().unwrap());
    data[4..12].copy_from_slice(&(saved - 500).to_be_bytes());
    std::fs::write(&path, &data).unwrap();
    let fresh = DnsCache::new(
        CacheSettings {
            serve_stale: false,
            ..CacheSettings::default()
        },
        1232,
    );
    assert_eq!(fresh.load_from(&path).unwrap(), 1);
    assert!(ask(&fresh, "short.example.", Rtype::A).is_none());
    let ttl = ask(&fresh, "long.example.", Rtype::A).unwrap().answers[0].ttl;
    assert!((498..=500).contains(&ttl), "{ttl}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn browsing_children() {
    let c = cache();
    for (q, a) in [
        ("www.example.", "www.example. 300 IN A 192.0.2.1"),
        ("a.b.example.", "a.b.example. 300 IN A 192.0.2.2"),
        ("mail.other.", "mail.other. 300 IN A 192.0.2.3"),
    ] {
        c.cache_response(
            &response(q, Rtype::A, Rcode::NOERROR, &[a], &[], &[]),
            None,
            None,
            &[],
        );
    }
    let names = |name: &str, max| {
        let (v, more) = c.children(&n(name), max);
        (v.iter().map(Name::to_string).collect::<Vec<_>>(), more)
    };
    assert_eq!(
        names(".", 10),
        (vec!["example.".to_string(), "other.".into()], false)
    );
    assert_eq!(
        names("EXAMPLE.", 10),
        (vec!["b.example.".to_string(), "www.example.".into()], false)
    );
    assert_eq!(names("example.", 1), (vec!["b.example.".to_string()], true));
    assert_eq!(names("www.example.", 10), (Vec::new(), false));
    assert!(c.delete_zone(&n("example.")));
    assert_eq!(names(".", 10).0, ["other."]);
    assert!(!c.delete_zone(&n("example.")));
}

// ---- cache size advice ----

/// Looks up `n{i}.example.` the way the client path does, caching an answer on a miss, and
/// runs maintenance after every 50 inserts.
fn workload(c: &DnsCache, names: usize, rounds: usize) {
    let mut inserts = 0;
    for _ in 0..rounds {
        for i in 0..names {
            let name = format!("n{i}.example.");
            let hit = ask(c, &name, Rtype::A).is_some();
            c.note_lookup(&Question::new(n(&name), Rtype::A), false, hit);
            if !hit {
                c.cache_response(
                    &response(
                        &name,
                        Rtype::A,
                        Rcode::NOERROR,
                        &[&format!("{name} 3600 IN A 192.0.2.1")],
                        &[],
                        &[],
                    ),
                    Some(&n("example.")),
                    None,
                    &[],
                );
                inserts += 1;
                if inserts % 50 == 0 {
                    c.remove_expired();
                }
            }
        }
    }
}

fn sized(max: u64, advice: bool) -> DnsCache {
    DnsCache::new(
        CacheSettings {
            maximum_entries: max,
            sizing_advice: advice,
            ..CacheSettings::default()
        },
        1232,
    )
}

#[test]
fn sizing_sees_what_a_bigger_cache_would_have_hit() {
    let c = sized(700, true);
    workload(&c, 1000, 20);
    let s = c.sizing().unwrap();
    assert!(s.extra_hits[2] > 0, "{s:?}");
    assert!(s.evictions > 0 && s.peak_entries >= 700, "{s:?}");
    assert!(s.extra_hits[0] <= s.extra_hits[1] && s.extra_hits[1] <= s.extra_hits[2]);
    assert_eq!(s.hits + s.misses, 20_000);
}

#[test]
fn sizing_sees_nothing_when_everything_fits() {
    let c = sized(700, true);
    workload(&c, 500, 5);
    let s = c.sizing().unwrap();
    assert_eq!((s.evictions, s.extra_hits), (0, [0; 3]), "{s:?}");
    assert_eq!((s.hits, s.misses), (2000, 500));
    assert_eq!(s.peak_entries, 500);
}

#[test]
fn sizing_off_keeps_nothing() {
    let c = sized(700, false);
    workload(&c, 1000, 3);
    assert!(c.sizing().is_none());
}

#[test]
fn flush_keeps_the_counters_but_forgets_the_ghosts() {
    let c = sized(700, true);
    workload(&c, 1000, 10);
    let before = c.sizing().unwrap();
    assert!(before.extra_hits[2] > 0 && before.evictions > 0);
    c.flush();
    for i in 0..1000 {
        c.note_lookup(
            &Question::new(n(&format!("n{i}.example.")), Rtype::A),
            false,
            false,
        );
    }
    let after = c.sizing().unwrap();
    assert_eq!(after.extra_hits, before.extra_hits);
    assert_eq!(after.evictions, before.evictions);
    assert_eq!(after.peak_entries, before.peak_entries);
    assert_eq!(after.misses, before.misses + 1000);
}

#[test]
fn ecs_lookups_do_not_consult_the_ghosts() {
    let c = sized(700, true);
    workload(&c, 1000, 10);
    let before = c.sizing().unwrap();
    for i in 0..1000 {
        c.note_lookup(
            &Question::new(n(&format!("n{i}.example.")), Rtype::A),
            true,
            false,
        );
    }
    assert_eq!(c.sizing().unwrap().extra_hits, before.extra_hits);
}

#[test]
fn sizing_counts_an_evicted_entry_only_while_it_is_fresh() {
    let c = DnsCache::new(
        CacheSettings {
            maximum_entries: 100,
            sizing_advice: true,
            minimum_ttl: 0,
            serve_stale: true,
            ..CacheSettings::default()
        },
        1232,
    );
    let sz = c.sizing.as_ref().unwrap();
    let sampled_names: Vec<String> = (0..)
        .map(|i| format!("s{i}.example."))
        .filter(|name| sizing::sampled(sz.fp(&n(name), Rtype::A)))
        .take(120)
        .collect();
    let (short, long): (Vec<_>, Vec<_>) = sampled_names
        .iter()
        .enumerate()
        .partition(|(i, _)| i % 2 == 0);
    let short: Vec<String> = short.into_iter().map(|(_, n)| n.clone()).collect();
    let long: Vec<String> = long.into_iter().map(|(_, n)| n.clone()).collect();
    let put = |name: &str, ttl: u32| {
        c.cache_response(
            &response(
                name,
                Rtype::A,
                Rcode::NOERROR,
                &[&format!("{name} {ttl} IN A 192.0.2.1")],
                &[],
                &[],
            ),
            Some(&n("example.")),
            None,
            &[],
        );
    };
    // Alternating, so the oldest used, which go first, are some of each.
    for (i, name) in sampled_names.iter().enumerate() {
        put(name, if i % 2 == 0 { 1 } else { 3600 });
    }
    c.remove_expired();
    let evicted = |names: &[String]| -> Vec<String> {
        names
            .iter()
            .filter(|name| ask(&c, name, Rtype::A).is_none())
            .cloned()
            .collect()
    };
    let (short, long) = (evicted(&short), evicted(&long));
    assert!(!short.is_empty() && !long.is_empty());
    std::thread::sleep(Duration::from_millis(2200));
    let miss = |name: &str| c.note_lookup(&Question::new(n(name), Rtype::A), false, false);
    for name in &short {
        miss(name);
    }
    assert_eq!(
        c.sizing().unwrap().extra_hits,
        [0; 3],
        "a client could not have been answered from an expired entry, stale or not"
    );
    for name in &long {
        miss(name);
    }
    assert!(c.sizing().unwrap().extra_hits[0] > 0);
}
