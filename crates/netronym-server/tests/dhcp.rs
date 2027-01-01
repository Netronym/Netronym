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

/// Notification webhook requests, by their JSON body.
async fn webhook() -> (
    String,
    tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
) {
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (sock, _) = listener.accept().await.unwrap();
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(sock);
                let mut len = 0usize;
                loop {
                    let mut h = String::new();
                    r.read_line(&mut h).await.unwrap();
                    if h.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0u8; len];
                r.read_exact(&mut body).await.unwrap();
                r.get_mut()
                    .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tx.send(serde_json::from_slice(&body).unwrap());
            });
        }
    });
    (format!("http://{addr}/hook"), rx)
}

fn notifier(url: &str) -> Arc<netronym_server::notifications::Notifier> {
    let mut ch = netronym_server::notifications::ChannelConfig::new(
        "Hook",
        netronym_server::notifications::ChannelType::Webhook,
    );
    ch.url = Some(url.into());
    let config = netronym_server::notifications::NotificationsConfig {
        channels: vec![ch],
        ..Default::default()
    };
    let http = netronym_client::http::HttpSettings {
        tls: netronym_client::TlsSettings::system(),
        resolver: Arc::new(netronym_client::SystemResolver),
        ipv6_mode: netronym_client::Ipv6Mode::Disabled,
        proxy: None,
        timeout: Duration::from_secs(5),
        max_size: 1 << 16,
        user_agent: "test".into(),
    };
    netronym_server::notifications::Notifier::new(config, "ns1.test", http)
}

struct NotifyLab {
    dir: tempfile::TempDir,
    zones: Arc<ZoneManager>,
    relay_port: u16,
}

impl NotifyLab {
    async fn start(
        &self,
        mode: &str,
        url: &str,
    ) -> (netronym_server::dhcp::Running, Relay, Arc<DhcpService>) {
        let section: DhcpSection = toml::from_str(&format!(
            "{SECTION}notify = \"{mode}\"\nnotify_channels = [\"Hook\"]\n"
        ))
        .unwrap();
        let service = DhcpService::new(
            &section,
            self.dir.path(),
            self.zones.clone(),
            PrimaryZoneDefaults::default(),
        )
        .unwrap();
        service.set_notifier(notifier(url));
        let sock = UdpSocket::bind(("127.0.0.1", self.relay_port))
            .await
            .unwrap();
        let running = service
            .start(Ports {
                bind: Ipv4Addr::LOCALHOST,
                server: 0,
                client: 0,
                relay: self.relay_port,
            })
            .await
            .unwrap();
        let relay = Relay {
            sock,
            server: running.addr,
        };
        (running, relay, service)
    }
}

async fn take_lease(relay: &Relay, mac: [u8; 6]) -> Ipv4Addr {
    let offer = relay.ask(&msg(MessageType::Discover, mac)).await.unwrap();
    let mut r = msg(MessageType::Request, mac);
    r.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    r.options
        .set(DhcpOption::RequestedIp(offer.yiaddr))
        .unwrap();
    let ack = relay.ask(&r).await.unwrap();
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
    ack.yiaddr
}

async fn renew(relay: &Relay, mac: [u8; 6], addr: Ipv4Addr) {
    let mut r = msg(MessageType::Request, mac);
    r.ciaddr = addr;
    let ack = relay.ask(&r).await.unwrap();
    assert_eq!(ack.message_type(), Some(MessageType::Ack));
}

async fn release(relay: &Relay, mac: [u8; 6], addr: Ipv4Addr, service: &DhcpService) {
    let mut rel = msg(MessageType::Release, mac);
    rel.ciaddr = addr;
    rel.options
        .set(DhcpOption::ServerId(Ipv4Addr::LOCALHOST))
        .unwrap();
    let before = service.leases().len();
    relay.send(&rel).await;
    tokio::time::timeout(Duration::from_secs(3), async {
        while service.leases().len() == before {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("released");
}

/// Waits a moment and returns everything received so far.
async fn received(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
) -> Vec<serde_json::Value> {
    tokio::time::sleep(Duration::from_millis(400)).await;
    let mut out = Vec::new();
    while let Ok(v) = rx.try_recv() {
        out.push(v);
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn lease_notifications() {
    let relay_port = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let lab = NotifyLab {
        dir: tempfile::tempdir().unwrap(),
        zones: Arc::new(ZoneManager::new(
            Arc::new(RwLock::new(AuthZones::new())),
            None,
            BTreeSet::new(),
        )),
        relay_port,
    };
    let (url, mut rx) = webhook().await;
    let (a, b, c) = (
        [0x02, 0, 0, 0, 0, 1],
        [0x02, 0, 0, 0, 0, 2],
        [0x02, 0, 0, 0, 0, 3],
    );

    // new_lease: a new dynamic lease sends one; its renewal none; the reservation none.
    let (running, relay, service) = lab.start("new_lease", &url).await;
    let addr = take_lease(&relay, a).await;
    let got = received(&mut rx).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["event"], "dhcp_lease");
    assert_eq!(got[0]["title"], "New device in DHCP scope loop");
    assert_eq!(got[0]["fields"]["IP address"], addr.to_string());
    assert_eq!(got[0]["fields"]["MAC address"], "02-00-00-00-00-01");
    renew(&relay, a, addr).await;
    take_lease(&relay, [0xaa, 0xbb, 0xcc, 0, 0, 1]).await;
    assert!(received(&mut rx).await.is_empty());
    // After a release, the same device's next lease is new again.
    release(&relay, a, addr, &service).await;
    take_lease(&relay, a).await;
    let got = received(&mut rx).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["title"], "New DHCP lease in DHCP scope loop");
    running.shutdown();
    drop(relay);

    // new_device: only MAC addresses the scope never leased to.
    let (running, relay, service) = lab.start("new_device", &url).await;
    let addr = service
        .leases()
        .into_iter()
        .find(|l| l.hardware_address == "02-00-00-00-00-01")
        .unwrap()
        .address
        .parse()
        .unwrap();
    release(&relay, a, addr, &service).await;
    take_lease(&relay, a).await;
    assert!(
        received(&mut rx).await.is_empty(),
        "a was seen before the restart"
    );
    let addr_b = take_lease(&relay, b).await;
    let got = received(&mut rx).await;
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0]["fields"]["MAC address"], "02-00-00-00-00-02");
    running.shutdown();
    drop(relay);

    // Without the seen list, it is seeded from the leases: b (leased) is not new, c is.
    std::fs::remove_file(lab.dir.path().join("dhcp/seen-macs.json")).unwrap();
    let (running, relay, service) = lab.start("new_device", &url).await;
    release(&relay, b, addr_b, &service).await;
    take_lease(&relay, b).await;
    assert!(received(&mut rx).await.is_empty());
    take_lease(&relay, c).await;
    assert_eq!(received(&mut rx).await.len(), 1);
    let seen = std::fs::read_to_string(lab.dir.path().join("dhcp/seen-macs.json")).unwrap();
    assert!(
        seen.contains("02-00-00-00-00-03") && seen.contains("AA-BB-CC-00-00-01"),
        "{seen}"
    );
    running.shutdown();
}

#[tokio::test(flavor = "multi_thread")]
async fn lease_events() {
    use netronym_server::events::{EventHub, EventKind, LeaseAction};
    let relay_port = UdpSocket::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let lab = NotifyLab {
        dir: tempfile::tempdir().unwrap(),
        zones: Arc::new(ZoneManager::new(
            Arc::new(RwLock::new(AuthZones::new())),
            None,
            BTreeSet::new(),
        )),
        relay_port,
    };
    let hub = Arc::new(EventHub::new());
    let (mut rx, _) = hub.subscribe_events(None);
    let (running, relay, service) = lab.start("off", "http://127.0.0.1:9/hook").await;
    service.set_events(hub.clone());
    let mac = [0x02, 0, 0, 0, 0, 9];

    let addr = take_lease(&relay, mac).await;
    let ev = rx.try_recv().expect("a lease event");
    let EventKind::DhcpLease(l) = &ev.kind else {
        panic!("{ev:?}")
    };
    assert_eq!(l.action, LeaseAction::Leased);
    assert_eq!(l.address, addr.to_string());
    assert_eq!(l.hardware_address, "02-00-00-00-00-09");
    assert_eq!(l.scope, "loop");
    assert!(l.new_device && !l.reserved);

    renew(&relay, mac, addr).await;
    assert!(rx.try_recv().is_err(), "a renewal is not announced");

    release(&relay, mac, addr, &service).await;
    let ev = rx.try_recv().expect("a release event");
    let EventKind::DhcpLease(l) = &ev.kind else {
        panic!("{ev:?}")
    };
    assert_eq!((l.action, l.new_device), (LeaseAction::Released, false));

    take_lease(&relay, mac).await;
    let ev = rx.try_recv().expect("the next lease is announced");
    let EventKind::DhcpLease(l) = &ev.kind else {
        panic!("{ev:?}")
    };
    assert!(
        l.action == LeaseAction::Leased && !l.new_device,
        "seen before"
    );

    let empty = DhcpSection {
        enabled: true,
        scopes: Vec::new(),
    };
    assert!(service.reconfigure(&empty).unwrap());
    let ev = rx.try_recv().expect("removing the scope ends its leases");
    assert!(matches!(&ev.kind, EventKind::DhcpLease(l) if l.action == LeaseAction::Released));
    running.shutdown();
}
