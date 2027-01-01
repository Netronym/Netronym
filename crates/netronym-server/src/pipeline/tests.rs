use super::*;
use netronym_zone::zone_file::{ParseOptions, parse_str};

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

const SOA: &str = "@ 300 SOA ns1 hostmaster 1 7200 3600 1209600 300\n";

fn pipeline() -> Pipeline {
    pipeline_with(PipelineSettings::default())
}

fn pipeline_with(settings: PipelineSettings) -> Pipeline {
    let mut zones = AuthZones::new();
    for (origin, text) in [
        (
            "a.test.",
            format!(
                "{SOA}www 60 CNAME x.b.test.\nout 60 CNAME www.example.org.\ngone 60 CNAME nope.b.test.\n\
                 l1 60 CNAME l2.b.test.\nbig 60 TXT {}\nbig 60 TXT {}\nhost 60 A 192.0.2.1\nhost 60 AAAA 2001:db8::1\n",
                format!("\"{}\"", "x".repeat(250)).repeat(2),
                format!("\"{}\"", "y".repeat(250)).repeat(2)
            ),
        ),
        (
            "b.test.",
            format!("{SOA}x 60 A 192.0.2.7\nl2 60 CNAME l1.a.test.\n"),
        ),
    ] {
        let opts = ParseOptions {
            origin: Some(n(origin)),
            default_ttl: 60,
        };
        zones
            .load_primary(&n(origin), parse_str(&text, &opts).unwrap())
            .unwrap();
    }
    Pipeline::new(zones, settings)
}

fn ctx(protocol: Protocol) -> RequestContext {
    RequestContext {
        remote: "192.0.2.100:5353".parse().unwrap(),
        local: "127.0.0.1:53".parse().unwrap(),
        protocol,
        client_id: None,
    }
}

fn query(name: &str, qtype: Rtype) -> Message {
    let mut q = Message::query(0x1234, Question::new(n(name), qtype));
    q.header.rd = false;
    q
}

fn block<T>(f: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn run(p: &Pipeline, req: &Message, proto: Protocol) -> Message {
    let raw = req.to_wire().unwrap();
    let out = block(p.handle(&ctx(proto), &raw));
    Message::from_wire(&out.expect("response")).unwrap()
}

fn with_edns(mut m: Message) -> Message {
    m.edns = Some(Edns::default());
    m
}

#[test]
fn malformed_requests() {
    let p = pipeline();
    assert!(
        block(p.handle(&ctx(Protocol::Udp), &[0u8; 5])).is_none(),
        "short datagrams are dropped"
    );
    let mut raw = query("host.a.test.", Rtype::A).to_wire().unwrap();
    raw.truncate(raw.len() - 3);
    let r = Message::from_wire(&block(p.handle(&ctx(Protocol::Udp), &raw)).unwrap()).unwrap();
    assert_eq!(
        (r.header.id, r.rcode, r.header.qr),
        (0x1234, Rcode::FORMERR, true)
    );

    let r = run(&p, &query("bad\\032name.a.test.", Rtype::A), Protocol::Udp);
    assert_eq!(r.rcode, Rcode::FORMERR);

    let mut two = query("host.a.test.", Rtype::A);
    two.questions.push(Question::new(n("x.b.test."), Rtype::A));
    assert_eq!(run(&p, &two, Protocol::Udp).rcode, Rcode::FORMERR);

    let mut resp = query("host.a.test.", Rtype::A);
    resp.header.qr = true;
    assert!(block(p.handle(&ctx(Protocol::Udp), &resp.to_wire().unwrap())).is_none());
}

#[test]
fn refusals_and_unsupported() {
    let p = pipeline();
    let r = run(&p, &query("example.org.", Rtype::A), Protocol::Udp);
    assert_eq!(
        (r.rcode, r.header.aa, r.header.ra),
        (Rcode::REFUSED, false, false)
    );

    let mut ch = query("host.a.test.", Rtype::A);
    ch.questions[0].qclass = Rclass::CH;
    assert_eq!(run(&p, &ch, Protocol::Udp).rcode, Rcode::REFUSED);

    let r = run(
        &p,
        &with_edns(query("host.a.test.", Rtype::RRSIG)),
        Protocol::Udp,
    );
    assert_eq!(r.rcode, Rcode::REFUSED);
    assert!(matches!(
        r.edns.unwrap().options.as_slice(),
        [EdnsOption::ExtendedError { info_code: 21, .. }]
    ));
    let r = run(&p, &query("host.a.test.", Rtype::OPT), Protocol::Udp);
    assert_eq!(r.rcode, Rcode::FORMERR);
    assert!(r.edns.is_none(), "no EDNS without EDNS in the request");

    assert_eq!(
        run(&p, &query("a.test.", Rtype::AXFR), Protocol::Udp).rcode,
        Rcode::FORMERR
    );
    assert_eq!(
        run(&p, &query("a.test.", Rtype::AXFR), Protocol::Tcp).rcode,
        Rcode::REFUSED
    );

    let mut notify = query("a.test.", Rtype::SOA);
    notify.header.opcode = Opcode::NOTIFY;
    let r = run(&p, &notify, Protocol::Udp);
    assert_eq!((r.header.opcode, r.rcode), (Opcode::NOTIFY, Rcode::REFUSED));

    let mut status = query("a.test.", Rtype::SOA);
    status.header.opcode = Opcode::from(2);
    assert_eq!(run(&p, &status, Protocol::Udp).rcode, Rcode::NOTIMP);
}

#[test]
fn edns_version_and_echo() {
    let p = pipeline();
    let mut q = with_edns(query("host.a.test.", Rtype::A));
    if let Some(e) = q.edns.as_mut() {
        e.version = 1;
    }
    let r = run(&p, &q, Protocol::Udp);
    assert_eq!(r.rcode, Rcode::BADVERS);
    assert!(r.edns.is_some());

    let mut q = with_edns(query("host.a.test.", Rtype::A));
    if let Some(e) = q.edns.as_mut() {
        e.dnssec_ok = true;
    }
    let r = run(&p, &q, Protocol::Udp);
    let edns = r.edns.unwrap();
    assert_eq!(edns.udp_payload_size, 1232);
    assert!(
        !edns.dnssec_ok,
        "unsigned zone answers clear DO, as upstream"
    );
    assert!(
        run(&p, &query("host.a.test.", Rtype::A), Protocol::Udp)
            .edns
            .is_none()
    );

    // NXDOMAIN goes through post-processing: DO echoed and ECS returned with scope 0.
    let mut q = with_edns(query("missing.a.test.", Rtype::A));
    if let Some(e) = q.edns.as_mut() {
        e.dnssec_ok = true;
        e.options
            .push(EdnsOption::ClientSubnet(netronym_proto::ClientSubnet::new(
                "198.51.100.0".parse().unwrap(),
                24,
                0,
            )));
    }
    let r = run(&p, &q, Protocol::Udp);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    let edns = r.edns.unwrap();
    assert!(edns.dnssec_ok);
    assert!(matches!(
        edns.options.as_slice(),
        [EdnsOption::ClientSubnet(c)] if c.source_prefix == 24 && c.scope_prefix == 0
    ));
}

#[test]
fn any_over_udp_forces_tcp() {
    let p = pipeline();
    let r = run(&p, &query("host.a.test.", Rtype::ANY), Protocol::Udp);
    assert!(r.header.tc && r.header.aa);
    assert!(r.answers.is_empty());
    let r = run(&p, &query("host.a.test.", Rtype::ANY), Protocol::Tcp);
    assert_eq!(r.answers.len(), 2);
}

#[test]
fn udp_truncation() {
    let p = pipeline();
    let r = run(&p, &query("big.a.test.", Rtype::TXT), Protocol::Udp);
    assert!(r.header.tc && r.answers.is_empty());
    let r = run(
        &p,
        &with_edns(query("big.a.test.", Rtype::TXT)),
        Protocol::Udp,
    );
    assert!(!r.header.tc);
    assert_eq!(r.answers.len(), 2);
}

#[test]
fn cname_across_hosted_zones() {
    let p = pipeline();
    let r = run(&p, &query("www.a.test.", Rtype::A), Protocol::Udp);
    assert_eq!(r.rcode, Rcode::NOERROR);
    assert!(r.header.aa);
    let shown: Vec<String> = r.answers.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            "www.a.test. 60 IN CNAME x.b.test.",
            "x.b.test. 60 IN A 192.0.2.7"
        ]
    );

    // Target not hosted and no recursion: the CNAME alone.
    let r = run(&p, &query("out.a.test.", Rtype::A), Protocol::Udp);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NOERROR, 1));

    // Target missing in a hosted zone: its NXDOMAIN and SOA.
    let r = run(&p, &query("gone.a.test.", Rtype::A), Protocol::Udp);
    assert_eq!((r.rcode, r.answers.len()), (Rcode::NXDOMAIN, 1));
    assert_eq!(r.authority[0].name, n("b.test."));

    // Loop across zones.
    let r = run(&p, &with_edns(query("l1.a.test.", Rtype::A)), Protocol::Udp);
    assert_eq!(r.rcode, Rcode::SERVFAIL);
    assert!(matches!(
        r.edns.unwrap().options.first(),
        Some(EdnsOption::ExtendedError { info_code: 0, extra_text }) if extra_text.contains("CNAME loop")
    ));
}

mod tsig {
    use super::*;
    use netronym_proto::tsig::{
        DEFAULT_FUDGE, ResponseError, ResponseVerifier, TsigAlgorithm, TsigKey, TsigKeys,
        sign_request,
    };

    fn key() -> TsigKey {
        TsigKey::from_secret_str(
            n("xfr.test."),
            TsigAlgorithm::HmacSha256,
            "c2VjcmV0LWtleQ==",
        )
    }

    fn signed_pipeline() -> Pipeline {
        let keys: TsigKeys = [key()].into_iter().collect();
        pipeline_with(PipelineSettings {
            tsig_keys: Arc::new(keys),
            ..PipelineSettings::default()
        })
    }

    fn now() -> u64 {
        netronym_zone::record::now_secs()
    }

    fn exchange(p: &Pipeline, req: &Message, key: &TsigKey, proto: Protocol) -> (Vec<u8>, Vec<u8>) {
        let (raw, mac) = sign_request(&req.to_wire().unwrap(), key, DEFAULT_FUDGE, now()).unwrap();
        (block(p.handle(&ctx(proto), &raw)).expect("response"), mac)
    }

    #[test]
    fn signed_query_gets_signed_answer() {
        let p = signed_pipeline();
        let req = with_edns(query("host.a.test.", Rtype::A));
        let (resp, mac) = exchange(&p, &req, &key(), Protocol::Udp);
        let mut v = ResponseVerifier::new(key(), mac);
        let m = v.verify(&resp, now()).unwrap().unwrap();
        assert_eq!(
            (m.header.id, m.rcode, m.header.aa),
            (0x1234, Rcode::NOERROR, true)
        );
        assert_eq!(m.answers.len(), 1);
        assert!(m.edns.is_some(), "OPT kept before the TSIG record");
    }

    #[test]
    fn unknown_key_and_bad_signature() {
        let p = signed_pipeline();
        let req = query("host.a.test.", Rtype::A);
        let stranger =
            TsigKey::from_secret_str(n("other.test."), TsigAlgorithm::HmacSha256, "eA==");
        let (resp, mac) = exchange(&p, &req, &stranger, Protocol::Udp);
        let mut v = ResponseVerifier::new(stranger, mac);
        assert_eq!(
            v.verify(&resp, now()),
            Err(ResponseError::Rejected {
                rcode: Rcode::NOTAUTH,
                error: Rcode::BADKEY
            })
        );
        // Keys are unknown to a server without any configured.
        let (resp, mac) = exchange(&pipeline(), &req, &key(), Protocol::Udp);
        assert!(matches!(
            ResponseVerifier::new(key(), mac).verify(&resp, now()),
            Err(ResponseError::Rejected {
                error: Rcode::BADKEY,
                ..
            })
        ));

        let wrong_secret =
            TsigKey::from_secret_str(n("xfr.test."), TsigAlgorithm::HmacSha256, "d3Jvbmc=");
        let (resp, mac) = exchange(&p, &req, &wrong_secret, Protocol::Udp);
        assert!(matches!(
            ResponseVerifier::new(wrong_secret, mac).verify(&resp, now()),
            Err(ResponseError::Rejected {
                error: Rcode::BADSIG,
                ..
            })
        ));
    }

    #[test]
    fn signed_truncated_udp_response_fits_and_verifies() {
        let p = signed_pipeline();
        // Two 500-octet TXT records do not fit in 512 octets.
        let req = query("big.a.test.", Rtype::TXT);
        let (resp, mac) = exchange(&p, &req, &key(), Protocol::Udp);
        assert!(resp.len() <= 512, "{}", resp.len());
        let m = ResponseVerifier::new(key(), mac)
            .verify(&resp, now())
            .unwrap()
            .unwrap();
        assert!(m.header.tc);
        let (resp, mac) = exchange(&p, &req, &key(), Protocol::Tcp);
        let m = ResponseVerifier::new(key(), mac)
            .verify(&resp, now())
            .unwrap()
            .unwrap();
        assert_eq!(m.answers.len(), 2);
    }

    #[test]
    fn malformed_tsig_record_gets_formerr() {
        let p = signed_pipeline();
        let mut raw = query("host.a.test.", Rtype::A).to_wire().unwrap();
        raw[11] = 1;
        // Root owner, type TSIG, class ANY, TTL 0, empty RDATA.
        raw.extend_from_slice(&[0, 0, 250, 0, 255, 0, 0, 0, 0, 0, 0]);
        let m = Message::from_wire(&block(p.handle(&ctx(Protocol::Udp), &raw)).unwrap()).unwrap();
        assert_eq!((m.header.id, m.rcode), (0x1234, Rcode::FORMERR));
    }

    #[test]
    fn signed_request_with_invalid_name_gets_unsigned_formerr() {
        let p = signed_pipeline();
        let (resp, _) = exchange(
            &p,
            &query("bad\\032name.a.test.", Rtype::A),
            &key(),
            Protocol::Udp,
        );
        let m = Message::from_wire(&resp).unwrap();
        assert_eq!(m.rcode, Rcode::FORMERR);
        assert!(m.tsig().is_none());
    }
}

/// The counters of the metrics text (the rest changes with time).
fn counters(p: &Pipeline) -> String {
    p.metrics()
        .render(&crate::metrics::Gauges::default())
        .lines()
        .filter(|l| l.starts_with("netronym_queries") || l.starts_with("netronym_responses"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn the_probe_name_is_answered_and_leaves_no_trace() {
    let p = pipeline_with(PipelineSettings {
        locally_served_zones: true,
        recursion: crate::recursion::RecursionSettings {
            mode: crate::recursion::RecursionMode::Allow,
            ..Default::default()
        },
        ..PipelineSettings::default()
    });
    let dir = tempfile::tempdir().unwrap();
    let stats =
        netronym_stats::Stats::open(dir.path(), netronym_stats::Settings::default()).unwrap();
    p.set_stats(stats.clone());
    let before = counters(&p);
    assert!(before.contains("netronym_queries"), "{before}");

    let probe = format!("{}.probe.netronym.invalid.", crate::probes::token());
    let mut req = query(&probe, Rtype::A);
    req.header.rd = true;
    for proto in [Protocol::Udp, Protocol::Tcp, Protocol::Https] {
        let r = run(&p, &req, proto);
        assert_eq!(r.rcode, Rcode::NXDOMAIN);
        assert!(r.header.qr && !r.header.ra && r.header.id == 0x1234);
    }
    stats.flush();
    assert_eq!(counters(&p), before, "not counted");
    assert!(p.clients().list(None).is_empty(), "not a client");
    assert!(
        stats
            .search(&netronym_stats::Search::default())
            .unwrap()
            .entries
            .is_empty()
    );

    // Any other name under the special-use domain is an ordinary query: answered, counted, logged.
    let mut other = query("x.probe.netronym.invalid.", Rtype::A);
    other.header.rd = true;
    let r = run(&p, &other, Protocol::Udp);
    assert_eq!(r.rcode, Rcode::NXDOMAIN);
    stats.flush();
    assert_ne!(counters(&p), before, "counted");
    let page = stats.search(&netronym_stats::Search::default()).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert!(
        page.entries[0]
            .qname
            .starts_with("x.probe.netronym.invalid")
    );
}

#[test]
fn dnstap_sees_the_wire_messages() {
    use crate::dnstap::DnstapConfig;
    use crate::dnstap::testing::{Frame, accept_handshake, message, read_frame};
    use crate::protobuf::first;
    let _turn = crate::dnstap::TEST_TURN
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dnstap.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let reader = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        accept_handshake(&mut s);
        // CLIENT_QUERY and CLIENT_RESPONSE of the one real query; a later frame would be the
        // probe's, which must not come.
        let mut frames = Vec::new();
        for _ in 0..2 {
            let Frame::Data(f) = read_frame(&mut s) else {
                panic!("expected a data frame")
            };
            frames.push(f);
        }
        s.set_read_timeout(Some(std::time::Duration::from_millis(700)))
            .unwrap();
        let extra = std::io::Read::read(&mut s, &mut [0u8; 16]);
        (frames, extra.is_err())
    });
    let p = pipeline();
    let config = DnstapConfig {
        socket: Some(path),
        ..DnstapConfig::default()
    };
    assert!(p.set_dnstap(&config, "node.test"));
    assert!(!p.set_dnstap(&config, "node.test"), "the same settings");

    let probe = format!("{}.probe.netronym.invalid.", crate::probes::token());
    let probe_raw = query(&probe, Rtype::A).to_wire().unwrap();
    assert!(block(p.handle(&ctx(Protocol::Udp), &probe_raw)).is_some());

    let raw = query("host.a.test.", Rtype::A).to_wire().unwrap();
    let sent = block(p.handle(&ctx(Protocol::Tcp), &raw)).unwrap();
    let (frames, quiet) = reader.join().unwrap();
    assert!(quiet, "no frame for the probe");
    let (_, q) = message(&frames[0]);
    assert_eq!(first(&q, 1).unwrap().varint(), 5, "CLIENT_QUERY");
    assert_eq!(first(&q, 10).unwrap().bytes(), raw);
    assert_eq!(first(&q, 3).unwrap().varint(), 2, "TCP");
    assert_eq!(first(&q, 4).unwrap().bytes(), [192, 0, 2, 100]);
    let (_, r) = message(&frames[1]);
    assert_eq!(first(&r, 1).unwrap().varint(), 6, "CLIENT_RESPONSE");
    assert_eq!(first(&r, 14).unwrap().bytes(), sent);

    let other = DnstapConfig {
        sample_every: 2,
        ..config.clone()
    };
    assert!(p.set_dnstap(&other, "node.test"), "new settings");
    assert!(p.set_dnstap(&DnstapConfig::default(), "node.test"), "off");
    assert!(!p.set_dnstap(&DnstapConfig::default(), "node.test"));
}
