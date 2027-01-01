use super::*;

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

#[test]
fn qname_minimisation_steps() {
    let mut q = Q::new(&Question::new(n("a.b.example.com."), Rtype::MX), true);
    assert_eq!(q.wire().name, n("com."));
    assert_eq!(q.wire().qtype, Rtype::A);
    q.set_zone_cut(Some(n("com.")));
    assert_eq!(q.wire().name, n("example.com."));
    assert!(
        q.advance(),
        "NODATA for an intermediate name moves one label down"
    );
    assert_eq!(q.wire().name, n("b.example.com."));
    q.advance();
    assert_eq!(q.wire().name, n("a.b.example.com."));
    assert_eq!(q.wire().qtype, Rtype::A);
    assert!(
        q.advance(),
        "full name reached with the wrong type: ask the real question"
    );
    assert_eq!(q.wire().qtype, Rtype::MX);
    assert!(!q.active());
    assert!(!q.advance());

    let q = Q::new(
        &Question::new(n("_sip._tcp.example.com."), Rtype::SRV),
        true,
    );
    let mut q2 = q.clone();
    q2.set_zone_cut(Some(n("example.com.")));
    assert!(!q2.active(), "underscore labels disable minimisation");
    let deep = format!("{}example.", "a.".repeat(12));
    let mut q3 = Q::new(&Question::new(n(&deep), Rtype::A), true);
    q3.set_zone_cut(Some(n("a.a.a.a.a.a.a.a.a.a.example.")));
    assert!(!q3.active(), "more than 10 labels");
    let aaaa = Q::new(&Question::new(n("x.example."), Rtype::AAAA), true);
    assert_eq!(aaaa.wire().qtype, Rtype::AAAA);
}

#[test]
fn zone_cut_sanitizers() {
    let rr = |s: &str| ResourceRecord::parse(s, &Name::root(), 60).unwrap();
    let m = Message {
        rcode: Rcode::NXDOMAIN,
        answers: vec![
            rr("www.example.com. 60 IN A 192.0.2.1"),
            rr("www.evil.net. 60 IN A 6.6.6.6"),
        ],
        authority: vec![rr("evil.net. 60 IN SOA ns.evil.net. h.evil.net. 1 2 3 4 5")],
        additional: vec![
            rr("ns.evil.net. 60 IN A 6.6.6.6"),
            rr("ns.example.com. 60 IN A 192.0.2.53"),
        ],
        ..Message::default()
    };
    let cut = n("example.com.");
    let a = sanitize_answer_for_zone_cut(m.clone(), &cut);
    assert_eq!(a.answers.len(), 1);
    let b = sanitize_authority_for_zone_cut(m.clone(), &cut);
    assert!(b.authority.is_empty());
    assert_eq!(
        b.rcode,
        Rcode::NOERROR,
        "NXDOMAIN from an out-of-zone SOA is not trusted"
    );
    assert_eq!(
        sanitize_additional_for_zone_cut(m.clone(), &cut)
            .additional
            .len(),
        1
    );
    assert_eq!(
        sanitize_answer_for_zone_cut(m, &Name::root()).answers.len(),
        2
    );

    let referral = Message {
        authority: vec![
            rr("example.com. 60 IN NS ns.example.com."),
            rr("example.com. 60 IN DS 1 8 2 00"),
        ],
        additional: vec![rr("ns.example.com. 60 IN A 192.0.2.53")],
        ..Message::default()
    };
    let min = minimal_response(referral);
    assert!(min.authority.is_empty() && min.additional.is_empty());
}

#[test]
fn ipv6_preference_keeps_some_ipv4() {
    let mut list: Vec<NameServerAddress> = (1..=6)
        .map(|i| NameServerAddress::parse(&format!("192.0.2.{i}")).unwrap())
        .chain((1..=6).map(|i| NameServerAddress::parse(&format!("[2001:db8::{i}]")).unwrap()))
        .collect();
    sort_prefer_ipv6(&mut list);
    let fam: Vec<bool> = list
        .iter()
        .map(|n| n.ip_endpoint().unwrap().is_ipv6())
        .collect();
    assert_eq!(&fam[..4], &[true; 4]);
    assert_eq!(
        &fam[4..8],
        &[false; 4],
        "second half of the first 8 is IPv4"
    );
}

fn hop(records: &[&str], server: Option<&str>, one_server: bool) -> Resolution {
    let answers: Vec<ResourceRecord> = records
        .iter()
        .map(|r| ResourceRecord::parse(r, &Name::root(), 60).unwrap())
        .collect();
    Resolution {
        message: Message {
            questions: vec![Question::new(answers[0].name.clone(), Rtype::A)],
            answers,
            ..Message::default()
        },
        extended_errors: Vec::new(),
        server: server.map(|s| NameServerAddress::parse(s).unwrap()),
        upstream: None,
        one_server,
    }
}

/// Follows `a.example.` A through `targets` (a hop that is `None` did not resolve) and reports
/// whether the whole answer is still one server's.
async fn one_server_after(targets: Vec<Option<Resolution>>) -> bool {
    let first = hop(
        &["a.example. 60 IN CNAME b.a.example."],
        Some("192.0.2.1"),
        true,
    );
    let mut targets = targets.into_iter();
    let done = follow_cnames(&Question::new(n("a.example."), Rtype::A), first, |_| {
        std::future::ready(targets.next().flatten())
    })
    .await
    .unwrap();
    done.one_server
}

#[tokio::test]
async fn a_cname_chain_is_one_servers_only_when_every_hop_is() {
    let last = |server, one_server| hop(&["b.a.example. 60 IN A 192.0.2.9"], server, one_server);
    assert!(one_server_after(vec![Some(last(Some("192.0.2.1"), true))]).await);
    assert!(
        !one_server_after(vec![Some(last(Some("192.0.2.2"), true))]).await,
        "another forwarder answered the target"
    );
    assert!(
        !one_server_after(vec![Some(last(None, false))]).await,
        "the target came from the cache"
    );
    assert!(
        !one_server_after(vec![None]).await,
        "the target did not resolve (timeout, or outside the zone cut)"
    );
    let middle = hop(
        &["b.a.example. 60 IN CNAME c.a.example."],
        Some("192.0.2.1"),
        true,
    );
    let end = hop(&["c.a.example. 60 IN A 192.0.2.9"], Some("192.0.2.3"), true);
    assert!(!one_server_after(vec![Some(middle), Some(end)]).await);
}
