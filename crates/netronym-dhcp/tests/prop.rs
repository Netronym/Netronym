//! Property tests: arbitrary bytes never panic the parser; built messages round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;

use netronym_dhcp::{DhcpOption, Message, MessageType};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parse_never_panics(data in proptest::collection::vec(any::<u8>(), 0..800)) {
        netronym_dhcp::fuzz::message_roundtrip(&data);
    }

    #[test]
    fn built_messages_round_trip(
        xid in any::<u32>(),
        chaddr in proptest::collection::vec(any::<u8>(), 0..=16),
        yiaddr in any::<[u8; 4]>(),
        lease in any::<u32>(),
        host in "[a-z][a-z0-9-]{0,30}",
        extra in proptest::collection::vec((224u8..254, proptest::collection::vec(any::<u8>(), 0..300)), 0..4),
        max in 548usize..1500,
    ) {
        let mut m = Message { xid, chaddr, yiaddr: Ipv4Addr::from(yiaddr), ..Message::default() };
        m.options.set(DhcpOption::MessageType(MessageType::Ack)).unwrap();
        m.options.set(DhcpOption::LeaseTime(lease)).unwrap();
        m.options.set(DhcpOption::HostName(host)).unwrap();
        for (c, v) in extra {
            m.options.set_raw(c, v);
        }
        if let Ok(wire) = m.encode(max) {
            prop_assert!(wire.len() <= max.max(548));
            prop_assert_eq!(Message::parse(&wire).unwrap(), m);
        }
    }
}

#[test]
fn fuzz_regression_1() {
    netronym_dhcp::fuzz::message_roundtrip(include_bytes!("crash1.bin"));
}

fn scope_config(excl: (u8, u8)) -> netronym_dhcp::ScopeConfig {
    let (a, b) = (excl.0.min(excl.1), excl.0.max(excl.1));
    toml::from_str(&format!(
        r#"name = "p"
           range = ["10.0.0.10", "10.0.0.40"]
           subnet_mask = "255.255.255.0"
           router = "10.0.0.20"
           exclusions = [["10.0.0.{a}", "10.0.0.{b}"]]
           reservations = [{{ mac = "aa:00:00:00:00:01", address = "10.0.0.30" }}]"#
    ))
    .unwrap()
}

proptest! {
    /// Whatever clients do, no address goes to two clients, and only usable addresses are
    /// handed out.
    #[test]
    fn leases_never_collide(
        excl in (5u8..45, 5u8..45),
        steps in proptest::collection::vec((0u8..40, 0u8..5, any::<bool>(), 0u64..200), 1..200),
    ) {
        use netronym_dhcp::{Scope, ScopeSettings};
        let config = scope_config(excl);
        let settings = ScopeSettings::new(&config).unwrap();
        let mut scope = Scope::new(settings.clone());
        let server = Ipv4Addr::new(10, 0, 0, 1);
        let mut now = 1_000u64;
        for (client, action, ask_taken, dt) in steps {
            now += dt;
            let chaddr = if client == 0 { vec![0xaa, 0, 0, 0, 0, 1] } else { vec![0, 1, 2, 3, 4, client] };
            let mut m = Message { chaddr: chaddr.clone(), ..Message::default() };
            let kind = match action {
                0 | 1 => MessageType::Discover,
                2 => MessageType::Request,
                3 => MessageType::Release,
                _ => MessageType::Decline,
            };
            m.options.set(DhcpOption::MessageType(kind)).unwrap();
            if ask_taken {
                m.options.set(DhcpOption::RequestedIp(Ipv4Addr::new(10, 0, 0, 10 + client % 31))).unwrap();
            }
            if kind == MessageType::Request || kind == MessageType::Decline || kind == MessageType::Release {
                m.options.set(DhcpOption::ServerId(server)).unwrap();
                if let Some(l) = scope.leases().into_iter().find(|l| l.mac == chaddr) {
                    m.ciaddr = l.address;
                }
            }
            if kind == MessageType::Discover {
                let p = scope.process(&m, server, now);
                if let Some(o) = p.reply {
                    let mut r = Message { chaddr: chaddr.clone(), ..Message::default() };
                    r.options.set(DhcpOption::MessageType(MessageType::Request)).unwrap();
                    r.options.set(DhcpOption::ServerId(server)).unwrap();
                    r.options.set(DhcpOption::RequestedIp(o.yiaddr)).unwrap();
                    scope.process(&r, server, now);
                }
            } else {
                scope.process(&m, server, now);
            }
            scope.expire(now);
            let leases = scope.leases();
            let mut seen = std::collections::HashSet::new();
            for l in &leases {
                prop_assert!(seen.insert(l.address), "{} leased twice", l.address);
                if l.reserved {
                    prop_assert_eq!(l.address, Ipv4Addr::new(10, 0, 0, 30));
                } else {
                    prop_assert!(settings.in_range(l.address));
                    prop_assert!(!settings.excluded(l.address), "{} is excluded", l.address);
                    prop_assert!(l.address != Ipv4Addr::new(10, 0, 0, 20), "router leased");
                    prop_assert!(l.address != Ipv4Addr::new(10, 0, 0, 30), "reserved address leased");
                }
            }
        }
    }
}
