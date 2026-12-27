//! The DHCP server over real UDP sockets on loopback, as a relay agent would talk to it, with
//! leases registered in hosted zones.
#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use netronym_dhcp::{DhcpOption, Message, MessageType};
use netronym_proto::{Name, Rtype};
use netronym_server::dhcp::{DhcpSection, DhcpService, Ports};
use netronym_server::zones::ZoneManager;
use netronym_zone::auth::{AuthZones, PrimaryZoneDefaults};
use tokio::net::UdpSocket;

const SECTION: &str = r#"enabled = true
[[scope]]
name = "loop"
range = ["127.0.0.100", "127.0.0.110"]
subnet_mask = "255.255.255.0"
router = "127.0.0.1"
domain_name = "lab.test"
reservations = [{ mac = "aa:bb:cc:00:00:01", address = "127.0.0.50", host_name = "printer" }]
"#;

struct Relay {
    sock: UdpSocket,
    server: SocketAddrV4,
}

impl Relay {
    async fn ask(&self, m: &Message) -> Option<Message> {
        self.sock
            .send_to(&m.encode(1500).unwrap(), self.server)
            .await
            .unwrap();
        let mut buf = [0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(2), self.sock.recv(&mut buf))
            .await
            .ok()?
            .unwrap();
        Some(Message::parse(&buf[..n]).unwrap())
    }

    async fn send(&self, m: &Message) {
        self.sock
            .send_to(&m.encode(1500).unwrap(), self.server)
            .await
            .unwrap();
    }
}

fn msg(kind: MessageType, mac: [u8; 6]) -> Message {
    let mut m = Message {
        xid: u32::from(mac[5]) + 1000,
        chaddr: mac.to_vec(),
        giaddr: Ipv4Addr::LOCALHOST,
        hops: 1,
        ..Message::default()
    };
    m.options.set(DhcpOption::MessageType(kind)).unwrap();
    m
}

fn records(zones: &ZoneManager, zone: &str, owner: &str, rtype: Rtype) -> Vec<String> {
    let z = zones.zones().read().unwrap();
    z.get_rrset(
        &Name::parse(zone).unwrap(),
        &Name::parse(owner).unwrap(),
        rtype,
    )
    .map(|s| s.records().iter().map(|r| r.rdata.to_string()).collect())
    .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_conversation_and_dns_registration() {
    let dir = tempfile::tempdir().unwrap();
    let zones = Arc::new(ZoneManager::new(
        Arc::new(RwLock::new(AuthZones::new())),
        None,
        BTreeSet::new(),
    ));
    let section: DhcpSection = toml::from_str(SECTION).unwrap();
    let service = DhcpService::new(
        &section,
        dir.path(),
        zones.clone(),
        PrimaryZoneDefaults::default(),
    )
    .unwrap();
    let relay_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay_sock.local_addr().unwrap().port();
    let running = service
        .start(Ports {
            bind: Ipv4Addr::LOCALHOST,
            server: 0,
            client: 0,
            relay: relay_port,
        })
        .await
        .unwrap();
    let relay = Relay {
        sock: relay_sock,
        server: running.addr,
    };
    let mac = [0x00, 0x0c, 0x29, 0, 0, 1];

    // DISCOVER → OFFER.
    let d = {
        let mut m = msg(MessageType::Discover, mac);
        m.options
            .set(DhcpOption::HostName("Lab PC".into()))
            .unwrap();
        m
    };
    let offer = relay.ask(&d).await.expect("an offer");
    assert_eq!(offer.message_type(), Some(MessageType::Offer));
    assert_eq!(offer.xid, d.xid);
    assert_eq!(offer.giaddr, Ipv4Addr::LOCALHOST);
    assert_eq!(offer.yiaddr, Ipv4Addr::new(127, 0, 0, 100));
    assert_eq!(offer.server_id(), Some(Ipv4Addr::LOCALHOST));

    // REQUEST → ACK, and DNS records appear (zones created).
    let mut r = msg(MessageType::Request, mac);
    r.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    r.options
        .set(DhcpOption::RequestedIp(offer.yiaddr))
        .unwrap();
    r.options
        .set(DhcpOption::HostName("Lab PC".into()))
        .unwrap();
    let ack = relay.ask(&r).await.expect("an ack");
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    assert_eq!(ack.yiaddr, offer.yiaddr);
    assert_eq!(
        records(&zones, "lab.test.", "lab-pc.lab.test.", Rtype::A),
        ["127.0.0.100"]
    );
    assert_eq!(
        records(
            &zones,
            "0.0.127.in-addr.arpa.",
            "100.0.0.127.in-addr.arpa.",
            Rtype::PTR
        ),
        ["lab-pc.lab.test."]
    );
    let saved = std::fs::read_to_string(dir.path().join("dhcp/leases.json")).unwrap();
    assert!(
        saved.contains("127.0.0.100") && saved.contains("lab-pc.lab.test"),
        "{saved}"
    );
    assert_eq!(service.leases().len(), 1);

    // A reservation with a host name.
    let pmac = [0xaa, 0xbb, 0xcc, 0, 0, 1];
    let po = relay.ask(&msg(MessageType::Discover, pmac)).await.unwrap();
    assert_eq!(po.yiaddr, Ipv4Addr::new(127, 0, 0, 50));
    let mut pr = msg(MessageType::Request, pmac);
    pr.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    pr.options.set(DhcpOption::RequestedIp(po.yiaddr)).unwrap();
    relay.ask(&pr).await.unwrap();
    assert_eq!(
        records(&zones, "lab.test.", "printer.lab.test.", Rtype::A),
        ["127.0.0.50"]
    );

    // The lease file brings both back in a new service.
    let reread = DhcpService::new(
        &section,
        dir.path(),
        zones.clone(),
        PrimaryZoneDefaults::default(),
    )
    .unwrap();
    assert_eq!(reread.leases().len(), 2);

    // RELEASE removes the dynamic lease's records; the reservation's stay.
    let mut rel = msg(MessageType::Release, mac);
    rel.ciaddr = offer.yiaddr;
    rel.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    relay.send(&rel).await;
    let mut rel2 = msg(MessageType::Release, pmac);
    rel2.ciaddr = po.yiaddr;
    rel2.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    relay.send(&rel2).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while !records(&zones, "lab.test.", "lab-pc.lab.test.", Rtype::A).is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("records removed");
    assert!(
        records(
            &zones,
            "0.0.127.in-addr.arpa.",
            "100.0.0.127.in-addr.arpa.",
            Rtype::PTR
        )
        .is_empty()
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        records(&zones, "lab.test.", "printer.lab.test.", Rtype::A),
        ["127.0.0.50"]
    );

    // A relay agent from an unknown network gets nothing.
    let mut stranger = msg(MessageType::Discover, [0, 0, 0, 0, 0, 9]);
    stranger.giaddr = Ipv4Addr::new(10, 9, 9, 1);
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&stranger.encode(1500).unwrap(), running.addr)
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(service.leases().is_empty());
    running.shutdown();

    // Reconfiguring away a scope ends its leases (and their records).
    let lease_again = DhcpService::new(
        &section,
        dir.path(),
        zones.clone(),
        PrimaryZoneDefaults::default(),
    )
    .unwrap();
    let running = lease_again
        .start(Ports {
            bind: Ipv4Addr::LOCALHOST,
            server: 0,
            client: 0,
            relay: relay_port,
        })
        .await
        .unwrap();
    let relay = Relay {
        sock: relay.sock,
        server: running.addr,
    };
    let o = relay.ask(&d).await.unwrap();
    let mut r = msg(MessageType::Request, mac);
    r.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    r.options.set(DhcpOption::RequestedIp(o.yiaddr)).unwrap();
    r.options
        .set(DhcpOption::HostName("Lab PC".into()))
        .unwrap();
    relay.ask(&r).await.unwrap();
    assert_eq!(lease_again.leases().len(), 1);
    let empty = DhcpSection {
        enabled: true,
        scopes: Vec::new(),
    };
    assert!(lease_again.reconfigure(&empty).unwrap());
    assert!(lease_again.leases().is_empty());
    assert!(records(&zones, "lab.test.", "lab-pc.lab.test.", Rtype::A).is_empty());
    running.shutdown();
}
