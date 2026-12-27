use super::*;
use crate::config::tests::lan;
use crate::options::Options;

const SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
const NOW: u64 = 1_000_000;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn scope() -> Scope {
    Scope::new(ScopeSettings::new(&lan()).unwrap())
}

fn mac(n: u8) -> Vec<u8> {
    vec![0x00, 0x0c, 0x29, 0x00, 0x00, n]
}

fn msg(kind: MessageType, chaddr: Vec<u8>) -> Message {
    let mut options = Options::new();
    options.set(DhcpOption::MessageType(kind)).unwrap();
    Message {
        xid: 7,
        chaddr,
        options,
        ..Message::default()
    }
}

fn with(mut m: Message, o: DhcpOption) -> Message {
    m.options.set(o).unwrap();
    m
}

fn kind(p: &Processed) -> Option<MessageType> {
    p.reply.as_ref().and_then(Message::message_type)
}

/// DISCOVER then REQUEST in SELECTING state; returns the ACK.
fn lease(s: &mut Scope, chaddr: Vec<u8>, extra: &[DhcpOption], now: u64) -> Processed {
    let mut d = msg(MessageType::Discover, chaddr.clone());
    for o in extra {
        d = with(d, o.clone());
    }
    let offer = s.process(&d, SERVER, now);
    let yiaddr = offer.reply.expect("an offer").yiaddr;
    let mut r = with(
        with(
            msg(MessageType::Request, chaddr),
            DhcpOption::ServerId(SERVER),
        ),
        DhcpOption::RequestedIp(yiaddr),
    );
    for o in extra {
        r = with(r, o.clone());
    }
    s.process(&r, SERVER, now)
}

#[test]
fn discover_offer_request_ack() {
    let mut s = scope();
    let d = with(
        msg(MessageType::Discover, mac(1)),
        DhcpOption::HostName("My Laptop!".into()),
    );
    let p = s.process(&d, SERVER, NOW);
    assert_eq!(kind(&p), Some(MessageType::Offer));
    let offer = p.reply.unwrap();
    assert_eq!(offer.yiaddr, ip("192.168.1.100"));
    assert_eq!(p.new_offer, Some(ip("192.168.1.100")));
    assert_eq!(offer.siaddr, SERVER);
    assert_eq!(
        offer.options.get(code::SERVER_ID),
        Some(DhcpOption::ServerId(SERVER))
    );
    assert_eq!(
        offer.options.get(code::LEASE_TIME),
        Some(DhcpOption::LeaseTime(86400))
    );
    assert_eq!(
        offer.options.get(code::RENEWAL_TIME),
        Some(DhcpOption::RenewalTime(43200))
    );
    assert_eq!(
        offer.options.get(code::REBINDING_TIME),
        Some(DhcpOption::RebindingTime(75600))
    );
    // No parameter request list: the default set.
    assert_eq!(
        offer.options.get(code::ROUTER),
        Some(DhcpOption::Router(vec![SERVER]))
    );
    assert_eq!(
        offer.options.get(code::DNS_SERVERS),
        Some(DhcpOption::DnsServers(vec![SERVER]))
    );
    assert!(offer.options.get(code::CLASSLESS_STATIC_ROUTE).is_some());
    // Asked again before requesting: the same offer, not a new one.
    let again = s.process(&d, SERVER, NOW + 5);
    assert_eq!(
        (again.reply.unwrap().yiaddr, again.new_offer),
        (offer.yiaddr, None)
    );

    let r = with(
        with(
            with(
                msg(MessageType::Request, mac(1)),
                DhcpOption::ServerId(SERVER),
            ),
            DhcpOption::RequestedIp(offer.yiaddr),
        ),
        DhcpOption::HostName("My Laptop!".into()),
    );
    let p = s.process(&r, SERVER, NOW + 6);
    assert_eq!(kind(&p), Some(MessageType::Ack));
    assert_eq!(p.reply.as_ref().unwrap().yiaddr, offer.yiaddr);
    let leased = match &p.events[..] {
        [Event::Leased(l)] => l.clone(),
        e => panic!("{e:?}"),
    };
    assert_eq!(leased.host_name.as_deref(), Some("my-laptop.home.arpa"));
    assert_eq!(
        (leased.obtained, leased.expires),
        (NOW + 6, NOW + 6 + 86400)
    );
    assert_eq!(s.leases(), std::slice::from_ref(&leased));

    // RENEWING: ciaddr set, no server id or requested address. Without the host name option
    // this time, the name goes (the old one is released).
    let mut renew = msg(MessageType::Request, mac(1));
    renew.ciaddr = offer.yiaddr;
    let p = s.process(&renew, SERVER, NOW + 40000);
    assert_eq!(kind(&p), Some(MessageType::Ack));
    assert!(
        matches!(&p.events[..], [Event::Released(_), Event::Leased(l)] if l.expires == NOW + 40000 + 86400)
    );

    // RELEASE.
    let mut rel = with(
        msg(MessageType::Release, mac(1)),
        DhcpOption::ServerId(SERVER),
    );
    rel.ciaddr = offer.yiaddr;
    let p = s.process(&rel, SERVER, NOW + 40001);
    assert!(p.reply.is_none() && matches!(&p.events[..], [Event::Released(_)]));
    assert!(s.leases().is_empty());
}

#[test]
fn allocation_skips_exclusions_infrastructure_and_others() {
    let mut s = scope();
    let got: Vec<Ipv4Addr> = (1..=6)
        .map(|n| lease(&mut s, mac(n), &[], NOW).reply.unwrap().yiaddr)
        .collect();
    assert_eq!(
        got,
        [
            "192.168.1.100",
            "192.168.1.101",
            "192.168.1.102",
            "192.168.1.105",
            "192.168.1.106",
            "192.168.1.107"
        ]
        .map(ip)
    );
    // A requested free address is honoured; a taken one is not.
    let d = with(
        msg(MessageType::Discover, mac(20)),
        DhcpOption::RequestedIp(ip("192.168.1.110")),
    );
    assert_eq!(
        s.process(&d, SERVER, NOW).reply.unwrap().yiaddr,
        ip("192.168.1.110")
    );
    let d = with(
        msg(MessageType::Discover, mac(21)),
        DhcpOption::RequestedIp(ip("192.168.1.100")),
    );
    assert_eq!(
        s.process(&d, SERVER, NOW).reply.unwrap().yiaddr,
        ip("192.168.1.108")
    );
    // 192.168.1.109 left, then the pool is exhausted (110 is offered to mac 20).
    assert_eq!(
        lease(&mut s, mac(22), &[], NOW).reply.unwrap().yiaddr,
        ip("192.168.1.109")
    );
    assert!(
        s.process(&msg(MessageType::Discover, mac(23)), SERVER, NOW)
            .reply
            .is_none()
    );
    // Offers expire and free their address.
    s.expire(NOW + OFFER_SECS + 1);
    assert!(
        s.process(
            &msg(MessageType::Discover, mac(23)),
            SERVER,
            NOW + OFFER_SECS + 2
        )
        .reply
        .is_some()
    );
}

#[test]
fn reservations() {
    let mut s = scope();
    let nas = vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let p = lease(
        &mut s,
        nas.clone(),
        &[
            DhcpOption::HostName("whatever".into()),
            DhcpOption::ParameterRequestList(vec![1, 12, 15]),
        ],
        NOW,
    );
    let ack = p.reply.unwrap();
    assert_eq!(ack.yiaddr, ip("192.168.1.50"));
    assert_eq!(
        ack.options.get(code::HOST_NAME),
        Some(DhcpOption::HostName("nas".into()))
    );
    assert_eq!(
        ack.options.get(code::DOMAIN_NAME),
        Some(DhcpOption::DomainName("home.arpa".into()))
    );
    assert!(ack.options.get(code::ROUTER).is_none(), "not asked for");
    assert!(
        matches!(&p.events[..], [Event::Leased(l)] if l.reserved && l.host_name.as_deref() == Some("nas.home.arpa"))
    );
    // Reserved addresses are never handed to others.
    let d = with(
        msg(MessageType::Discover, mac(9)),
        DhcpOption::RequestedIp(ip("192.168.1.50")),
    );
    assert_ne!(
        s.process(&d, SERVER, NOW).reply.unwrap().yiaddr,
        ip("192.168.1.50")
    );

    // Reserved only: unknown clients get nothing.
    let mut c = lan();
    c.allow_only_reserved = true;
    let mut only = Scope::new(ScopeSettings::new(&c).unwrap());
    assert!(
        only.process(&msg(MessageType::Discover, mac(1)), SERVER, NOW)
            .reply
            .is_none()
    );
    assert!(
        only.process(&msg(MessageType::Discover, nas), SERVER, NOW)
            .reply
            .is_some()
    );
}

#[test]
fn naks_and_silence() {
    let mut s = scope();
    let ack = lease(&mut s, mac(1), &[], NOW).reply.unwrap();
    // INIT-REBOOT with the right address: ACK; a wrong one: NAK.
    let reboot = |a: &str, m| with(msg(MessageType::Request, m), DhcpOption::RequestedIp(ip(a)));
    assert_eq!(
        kind(&s.process(&reboot("192.168.1.100", mac(1)), SERVER, NOW)),
        Some(MessageType::Ack)
    );
    assert_eq!(
        kind(&s.process(&reboot("192.168.1.105", mac(1)), SERVER, NOW)),
        Some(MessageType::Nak)
    );
    // An unknown client: silent for an address in this network, NAK for another network.
    assert!(
        s.process(&reboot("192.168.1.120", mac(2)), SERVER, NOW)
            .reply
            .is_none()
    );
    let nak = s
        .process(&reboot("10.9.9.9", mac(2)), SERVER, NOW)
        .reply
        .unwrap();
    assert_eq!(nak.message_type(), Some(MessageType::Nak));
    assert_eq!(
        (nak.yiaddr, nak.ciaddr),
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)
    );
    // Renewing a different address: NAK. No ciaddr: silent.
    let mut renew = msg(MessageType::Request, mac(1));
    renew.ciaddr = ip("192.168.1.101");
    assert_eq!(
        kind(&s.process(&renew, SERVER, NOW)),
        Some(MessageType::Nak)
    );
    assert!(
        s.process(&msg(MessageType::Request, mac(1)), SERVER, NOW)
            .reply
            .is_none()
    );
    // Selecting another server's offer drops ours.
    let d = s
        .process(&msg(MessageType::Discover, mac(3)), SERVER, NOW)
        .reply
        .unwrap();
    let other = with(
        with(
            msg(MessageType::Request, mac(3)),
            DhcpOption::ServerId(ip("192.168.1.2")),
        ),
        DhcpOption::RequestedIp(d.yiaddr),
    );
    assert!(s.process(&other, SERVER, NOW).reply.is_none());
    let ask = with(
        msg(MessageType::Discover, mac(4)),
        DhcpOption::RequestedIp(d.yiaddr),
    );
    let again = s.process(&ask, SERVER, NOW).reply.unwrap();
    assert_eq!(
        again.yiaddr, d.yiaddr,
        "the freed address can be offered again"
    );
    // RELEASE naming another server: ignored.
    let mut rel = with(
        msg(MessageType::Release, mac(1)),
        DhcpOption::ServerId(ip("192.168.1.2")),
    );
    rel.ciaddr = ack.yiaddr;
    assert!(s.process(&rel, SERVER, NOW).events.is_empty());
}

#[test]
fn decline_and_conflicts() {
    let mut s = scope();
    let ack = lease(&mut s, mac(1), &[], NOW).reply.unwrap();
    let dec = with(
        with(
            msg(MessageType::Decline, mac(1)),
            DhcpOption::ServerId(SERVER),
        ),
        DhcpOption::RequestedIp(ack.yiaddr),
    );
    let p = s.process(&dec, SERVER, NOW);
    assert!(matches!(&p.events[..], [Event::Released(_)]));
    let next = s
        .process(&msg(MessageType::Discover, mac(1)), SERVER, NOW)
        .reply
        .unwrap();
    assert_ne!(
        next.yiaddr, ack.yiaddr,
        "a declined address is not offered again"
    );
    // A ping conflict: the caller marks it and asks again.
    s.conflict(next.yiaddr, NOW);
    let third = s
        .process(&msg(MessageType::Discover, mac(1)), SERVER, NOW)
        .reply
        .unwrap();
    assert!(third.yiaddr != next.yiaddr && third.yiaddr != ack.yiaddr);
    // Conflicts end after a lease time.
    s.expire(NOW + 86401);
    let d = with(
        msg(MessageType::Discover, mac(9)),
        DhcpOption::RequestedIp(ack.yiaddr),
    );
    assert_eq!(
        s.process(&d, SERVER, NOW + 86401).reply.unwrap().yiaddr,
        ack.yiaddr
    );
}

#[test]
fn client_fqdn_and_names() {
    let mut s = scope();
    let f = |flags, name: &str| {
        DhcpOption::ClientFqdn(ClientFqdn {
            flags,
            name: Some(name.into()),
            complete: false,
        })
    };
    let p = lease(
        &mut s,
        mac(1),
        &[f(fqdn_flags::S, "box.other.example")],
        NOW,
    );
    let ack = p.reply.unwrap();
    let Some(DhcpOption::ClientFqdn(r)) = ack.options.get(code::CLIENT_FQDN) else {
        panic!("no FQDN")
    };
    assert_eq!(r.name.as_deref(), Some("box.home.arpa"));
    assert_eq!(r.flags, fqdn_flags::S);
    assert!(
        matches!(&p.events[..], [Event::Leased(l)] if l.host_name.as_deref() == Some("box.home.arpa"))
    );
    // N set: the server updates anyway and says so (S and O).
    let p = lease(
        &mut s,
        mac(2),
        &[f(fqdn_flags::N | fqdn_flags::E, "pc")],
        NOW,
    );
    let Some(DhcpOption::ClientFqdn(r)) = p.reply.unwrap().options.get(code::CLIENT_FQDN) else {
        panic!()
    };
    assert_eq!(
        (r.flags, r.name.as_deref()),
        (
            fqdn_flags::S | fqdn_flags::O | fqdn_flags::E,
            Some("pc.home.arpa")
        )
    );
    // No domain: the lease keeps the plain host name, no FQDN option.
    let mut c = lan();
    c.domain_name = None;
    let mut plain = Scope::new(ScopeSettings::new(&c).unwrap());
    let p = lease(
        &mut plain,
        mac(3),
        &[DhcpOption::HostName("Printer".into()), f(0, "printer")],
        NOW,
    );
    assert!(p.reply.unwrap().options.get(code::CLIENT_FQDN).is_none());
    assert!(
        matches!(&p.events[..], [Event::Leased(l)] if l.host_name.as_deref() == Some("Printer"))
    );
    assert_eq!(
        sanitize_host_name("  ..a b_c-1*?..").as_deref(),
        Some("a-b_c-1")
    );
    assert_eq!(sanitize_host_name("***"), None);
}

#[test]
fn options_on_request_and_vendor_info() {
    let mut s = scope();
    let d = with(
        with(
            msg(MessageType::Discover, mac(1)),
            DhcpOption::ParameterRequestList(vec![252, 121, 6]),
        ),
        DhcpOption::VendorClass(b"PXEClient".to_vec()),
    );
    let o = s.process(&d, SERVER, NOW).reply.unwrap();
    assert_eq!(o.options.raw(252), Some(&b"http"[..]));
    assert!(o.options.raw(code::SUBNET_MASK).is_none());
    assert_eq!(o.options.raw(code::VENDOR_SPECIFIC), Some(&[1u8, 2][..]));
    assert_eq!(o.options.raw(code::VENDOR_CLASS), Some(&b"PXEClient"[..]));
    // INFORM: options, no lease time, no address.
    let mut inf = with(
        msg(MessageType::Inform, mac(5)),
        DhcpOption::ParameterRequestList(vec![1, 3, 6]),
    );
    inf.ciaddr = ip("192.168.1.77");
    let a = s.process(&inf, SERVER, NOW).reply.unwrap();
    assert_eq!(a.message_type(), Some(MessageType::Ack));
    assert_eq!((a.yiaddr, a.ciaddr), (Ipv4Addr::UNSPECIFIED, inf.ciaddr));
    assert!(a.options.get(code::LEASE_TIME).is_none());
    assert!(s.leases().is_empty());
}

#[test]
fn blocked_macs_expiry_restore_reconfigure() {
    let mut c = lan();
    c.block_locally_administered = true;
    let mut s = Scope::new(ScopeSettings::new(&c).unwrap());
    assert!(
        s.process(
            &msg(MessageType::Discover, vec![0x02, 0, 0, 0, 0, 1]),
            SERVER,
            NOW
        )
        .reply
        .is_none()
    );
    let l = match &lease(&mut s, mac(1), &[], NOW).events[..] {
        [Event::Leased(l)] => l.clone(),
        e => panic!("{e:?}"),
    };
    // Saved and restored leases come back; expired ones do not.
    let file: crate::store::LeaseFile = [("lan".to_string(), s.leases())].into();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dhcp/leases.json");
    crate::store::save(&path, &file).unwrap();
    let back = crate::store::load(&path).unwrap();
    let mut s2 = scope();
    s2.restore(back["lan"].clone(), NOW + 10);
    assert_eq!(s2.leases(), std::slice::from_ref(&l));
    let mut s3 = scope();
    s3.restore(back["lan"].clone(), NOW + 86401);
    assert!(s3.leases().is_empty());
    assert!(
        crate::store::load(&dir.path().join("missing.json"))
            .unwrap()
            .is_empty()
    );
    // Expiry.
    assert!(matches!(&s2.expire(NOW + 86400)[..], [Event::Released(_)]));
    // Excluding a leased address ends the lease.
    s2.restore(vec![l.clone()], NOW);
    let mut c = lan();
    c.exclusions.push([l.address, l.address]);
    let ended = s2.reconfigure(ScopeSettings::new(&c).unwrap());
    assert!(matches!(&ended[..], [Event::Released(x)] if x.address == l.address));
    // Disabled scopes answer nothing.
    c.enabled = false;
    let mut off = Scope::new(ScopeSettings::new(&c).unwrap());
    assert!(
        off.process(&msg(MessageType::Discover, mac(1)), SERVER, NOW)
            .reply
            .is_none()
    );
}

#[test]
fn reserving_and_unreserving_a_lease() {
    let mut s = scope();
    let l = match &lease(&mut s, mac(1), &[], NOW).events[..] {
        [Event::Leased(l)] => l.clone(),
        e => panic!("{e:?}"),
    };
    let mut c = lan();
    c.reservations.push(crate::config::Reservation {
        mac: "00:0c:29:00:00:01".into(),
        address: l.address,
        host_name: None,
        comments: None,
        lease_hours: None,
    });
    assert!(s.reconfigure(ScopeSettings::new(&c).unwrap()).is_empty());
    assert!(s.leases()[0].reserved);
    c.reservations.pop();
    assert!(s.reconfigure(ScopeSettings::new(&c).unwrap()).is_empty());
    assert!(!s.leases()[0].reserved);
}

#[test]
fn rapid_commit_and_per_host_lease_time() {
    let mut c = lan();
    c.rapid_commit = true;
    c.reservations.push(crate::config::Reservation {
        mac: "00:0c:29:00:00:09".into(),
        address: ip("192.168.1.60"),
        host_name: None,
        comments: None,
        lease_hours: Some(72),
    });
    let mut s = Scope::new(ScopeSettings::new(&c).unwrap());
    // A DISCOVER with Rapid Commit gets an ACK at once, and the lease is made.
    let mut d = msg(MessageType::Discover, mac(1));
    d.options.set_raw(code::RAPID_COMMIT, Vec::new());
    let p = s.process(&d, SERVER, NOW);
    assert_eq!(kind(&p), Some(MessageType::Ack));
    let ack = p.reply.unwrap();
    assert!(ack.options.raw(code::RAPID_COMMIT).is_some());
    assert!(matches!(
        ack.options.get(code::LEASE_TIME),
        Some(DhcpOption::LeaseTime(_))
    ));
    assert_eq!(p.new_offer, None, "no ping check before a rapid commit");
    assert!(matches!(p.events.as_slice(), [Event::Leased(l)] if l.address == ack.yiaddr));
    assert_eq!(s.leases().len(), 1);
    // Without the option: the usual OFFER.
    let p = s.process(&msg(MessageType::Discover, mac(2)), SERVER, NOW);
    assert_eq!(kind(&p), Some(MessageType::Offer));
    // A reservation's own lease time.
    let p = lease(&mut s, mac(9), &[], NOW);
    let ack = p.reply.unwrap();
    assert_eq!(
        ack.options.get(code::LEASE_TIME),
        Some(DhcpOption::LeaseTime(72 * 3600))
    );
    let l = s
        .leases()
        .into_iter()
        .find(|l| l.address == ip("192.168.1.60"))
        .unwrap();
    assert_eq!(l.expires, NOW + 72 * 3600);
    // The scope's lease time for others.
    let mut plain = scope();
    let mut d = msg(MessageType::Discover, mac(3));
    d.options.set_raw(code::RAPID_COMMIT, Vec::new());
    assert_eq!(
        kind(&plain.process(&d, SERVER, NOW)),
        Some(MessageType::Offer),
        "off by default"
    );
}
