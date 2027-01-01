//! Names devices announce over mDNS (`Kitchen-HomePod.local`, `brw123.local`): passive
//! listening only. The listener joins the mDNS groups (224.0.0.251 and ff02::fb, port 5353,
//! sharing the port with avahi or systemd-resolved) and reads the A and AAAA answers for
//! `<name>.local` in the responses others send; it never sends anything. Queries, and packets
//! not sent from port 5353, are ignored, and so are address records for any address other than
//! the one the packet came from (any device could otherwise name any other's address). A name
//! not heard again within [`MAX_AGE`] is forgotten.
//!
//! On Linux the IPv4 socket is bound to the group address and each IPv6 socket to ff02::fb on
//! one interface, so they receive only multicast: unicast answers meant for the host's own
//! responder are never taken from it. At most [`MAX_NAMES`] addresses are remembered, the
//! oldest dropped first.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/mdns.rs` (Apache-2.0 OR MIT; used here under the MIT license, see NOTICE).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netronym_proto::{Message, Name, Rdata};
use tokio::net::UdpSocket;

use super::ClientDirectory;

pub const PORT: u16 = 5353;
pub(crate) const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
/// The most addresses remembered.
pub const MAX_NAMES: usize = 4096;
/// How often what was heard is published to the directory.
const PUBLISH: Duration = Duration::from_secs(5);
/// How long a name is kept without being heard again (devices announce again within minutes
/// to an hour; a goodbye withdraws a name at once).
pub const MAX_AGE: Duration = Duration::from_secs(24 * 3600);

/// What an mDNS response says: names for addresses, and addresses whose name is withdrawn
/// (TTL 0, a goodbye).
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Announced {
    pub(super) names: Vec<(IpAddr, String)>,
    pub(super) goodbyes: Vec<IpAddr>,
}

/// The `<name>.local` address records of an mDNS response (Answer and Additional sections)
/// that `from`, the packet's source address, says about itself: others are dropped.
pub(super) fn announced(msg: &[u8], from: IpAddr) -> Announced {
    let from = netronym_proto::net::canonical_ip(from);
    let mut out = Announced::default();
    let Ok(m) = Message::from_wire(msg) else {
        return out;
    };
    if !m.header.qr || m.header.opcode.0 != 0 || m.rcode.0 != 0 {
        return out;
    }
    let Ok(local) = "local.".parse::<Name>() else {
        return out;
    };
    for r in m.answers.iter().chain(&m.additional) {
        let ip = match &r.rdata {
            Rdata::A(a) => IpAddr::V4(*a),
            Rdata::Aaaa(a) => IpAddr::V6(*a),
            _ => continue,
        };
        let ip = netronym_proto::net::canonical_ip(ip);
        if ip != from || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            continue;
        }
        // `<one label>.local` only: service instance names have more labels.
        if r.name.label_count() != 2 || !r.name.is_subdomain_of(&local) {
            continue;
        }
        let Some(label) = r.name.first_label() else {
            continue;
        };
        let name: String = String::from_utf8_lossy(label)
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(63)
            .collect();
        if name.is_empty() {
            continue;
        }
        // Our own advertisement (heard through multicast loop) is not a device's name.
        if crate::mdnsadvertise::own_host_label().is_some_and(|l| l.eq_ignore_ascii_case(&name)) {
            continue;
        }
        if r.ttl == 0 {
            out.goodbyes.push(ip);
        } else {
            out.names.push((ip, format!("{name}.local")));
        }
    }
    out
}

/// The names heard, by address.
#[derive(Default)]
pub(super) struct Heard {
    names: HashMap<IpAddr, (String, Instant)>,
}

impl Heard {
    /// Takes what the packet `msg` from `from` announces; returns whether the names changed.
    pub(super) fn hear(&mut self, msg: &[u8], from: IpAddr, now: Instant) -> bool {
        let a = announced(msg, from);
        let mut changed = false;
        for ip in a.goodbyes {
            changed |= self.names.remove(&ip).is_some();
        }
        for (ip, name) in a.names {
            changed |= self.names.get(&ip).is_none_or(|(old, _)| *old != name);
            self.names.insert(ip, (name, now));
        }
        if self.names.len() > MAX_NAMES {
            let mut by_age: Vec<(IpAddr, Instant)> =
                self.names.iter().map(|(ip, (_, t))| (*ip, *t)).collect();
            by_age.sort_by_key(|(_, t)| *t);
            for (ip, _) in by_age.into_iter().take(self.names.len() - MAX_NAMES) {
                self.names.remove(&ip);
            }
        }
        changed
    }

    /// Forgets the names not heard within `max_age`; returns whether any went.
    pub(super) fn expire(&mut self, now: Instant, max_age: Duration) -> bool {
        let before = self.names.len();
        self.names
            .retain(|_, (_, t)| now.saturating_duration_since(*t) < max_age);
        self.names.len() != before
    }

    fn snapshot(&self) -> HashMap<IpAddr, String> {
        self.names
            .iter()
            .map(|(ip, (n, _))| (*ip, n.clone()))
            .collect()
    }
}

/// A socket that is only ever read from.
struct Listener(UdpSocket);

impl Listener {
    async fn next(&self, buf: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.0.recv_from(buf).await
    }
}

fn reuse(s: &socket2::Socket) -> std::io::Result<()> {
    s.set_reuse_address(true)?;
    // Without SO_REUSEPORT, BSD and macOS don't share a multicast port.
    #[cfg(all(unix, not(target_os = "linux")))]
    s.set_reuse_port(true)?;
    s.set_nonblocking(true)
}

fn bind_v4() -> std::io::Result<UdpSocket> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    reuse(&s)?;
    let addr = if cfg!(target_os = "linux") {
        GROUP_V4
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    s.bind(&SocketAddr::new(IpAddr::V4(addr), PORT).into())?;
    let joined = interfaces_v4()
        .into_iter()
        .filter(|a| s.join_multicast_v4(&GROUP_V4, a).is_ok())
        .count();
    if joined == 0 {
        s.join_multicast_v4(&GROUP_V4, &Ipv4Addr::UNSPECIFIED)?;
    }
    UdpSocket::from_std(s.into())
}

/// The IPv4 addresses of the interfaces with multicast.
#[cfg(target_os = "linux")]
fn interfaces_v4() -> Vec<Ipv4Addr> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    addrs
        .filter(|a| {
            a.flags
                .contains(nix::net::if_::InterfaceFlags::IFF_MULTICAST)
                && !a
                    .flags
                    .contains(nix::net::if_::InterfaceFlags::IFF_LOOPBACK)
        })
        .filter_map(|a| Some(a.address?.as_sockaddr_in()?.ip()))
        .collect()
}

#[cfg(not(target_os = "linux"))]
fn interfaces_v4() -> Vec<Ipv4Addr> {
    Vec::new()
}

/// One socket for each interface with IPv6 multicast, bound to ff02::fb on it.
#[cfg(target_os = "linux")]
fn bind_v6() -> Vec<UdpSocket> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut done = std::collections::HashSet::new();
    let mut out = Vec::new();
    for a in addrs {
        let ok = a
            .flags
            .contains(nix::net::if_::InterfaceFlags::IFF_MULTICAST)
            && !a
                .flags
                .contains(nix::net::if_::InterfaceFlags::IFF_LOOPBACK)
            && a.address
                .as_ref()
                .and_then(|x| x.as_sockaddr_in6())
                .is_some();
        if !ok || !done.insert(a.interface_name.clone()) {
            continue;
        }
        let Ok(index) = nix::net::if_::if_nametoindex(a.interface_name.as_str()) else {
            continue;
        };
        let bound = (|| {
            let s = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)?;
            s.set_only_v6(true)?;
            reuse(&s)?;
            let addr = std::net::SocketAddrV6::new(GROUP_V6, PORT, 0, index);
            s.bind(&SocketAddr::V6(addr).into())?;
            s.join_multicast_v6(&GROUP_V6, index)?;
            UdpSocket::from_std(s.into())
        })();
        match bound {
            Ok(s) => out.push(s),
            Err(e) => {
                tracing::debug!(interface = %a.interface_name, error = %e, "mDNS: not listening on IPv6 there")
            }
        }
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn bind_v6() -> Vec<UdpSocket> {
    Vec::new()
}

/// The first wait before trying to join the groups again, and the longest.
const RETRY_FIRST: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_secs(600);

/// What to open: both families, or only IPv4 (to retry it while IPv6 already listens).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Want {
    All,
    V4,
}

/// The sockets opened, and why IPv4 is missing when it is but IPv6 is there.
pub(super) struct Bound {
    pub(super) sockets: Vec<UdpSocket>,
    pub(super) v4_error: Option<String>,
}

/// Opens the sockets for the groups (IPv4, and IPv6 on each interface that has it).
fn bind_some(want: Want) -> Result<Bound, String> {
    let mut sockets = Vec::new();
    let mut v4_error = None;
    match bind_v4() {
        Ok(s) => sockets.push(s),
        Err(e) => v4_error = Some(format!("IPv4: {e}")),
    }
    if want == Want::All {
        sockets.extend(bind_v6());
    }
    if sockets.is_empty() {
        return Err(v4_error.unwrap_or_else(|| "no interface to listen on".into()));
    }
    Ok(Bound { sockets, v4_error })
}

/// Joins the mDNS groups and listens until the task is aborted; when joining fails (no
/// interface up yet, the port busy) it tries again, waiting twice as long each time.
pub(super) async fn run(dir: Arc<ClientDirectory>) {
    run_with(dir, bind_some, RETRY_FIRST, RETRY_MAX).await;
}

async fn run_with(
    dir: Arc<ClientDirectory>,
    mut bind: impl FnMut(Want) -> Result<Bound, String>,
    first: Duration,
    max: Duration,
) {
    let mut wait = first;
    loop {
        match bind(Want::All) {
            Ok(Bound { sockets, v4_error }) => {
                tracing::info!(
                    sockets = sockets.len(),
                    "mDNS names: listening for device announcements"
                );
                dir.set_mdns_status(true, v4_error.clone());
                wait = first;
                let publish = dir.clone();
                let (late_tx, late_rx) = tokio::sync::mpsc::channel(1);
                // IPv4 failed but IPv6 listens: keep trying IPv4 with the same backoff.
                let retry_v4 = async {
                    if v4_error.is_none() {
                        return std::future::pending::<()>().await;
                    }
                    let mut wait = first;
                    loop {
                        tokio::time::sleep(wait).await;
                        wait = (wait * 2).min(max);
                        match bind(Want::V4) {
                            Ok(b) => {
                                for s in b.sockets {
                                    if late_tx.send(s).await.is_err() {
                                        break;
                                    }
                                }
                                dir.set_mdns_status(true, None);
                                return std::future::pending::<()>().await;
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, retry_in = ?wait, "mDNS names: IPv4 not listening");
                                dir.set_mdns_status(true, Some(e));
                            }
                        }
                    }
                };
                tokio::select! {
                    _ = listen(sockets, PUBLISH, late_rx, move |names| publish.set_mdns(names)) => {}
                    _ = retry_v4 => {}
                }
                dir.set_mdns(HashMap::new());
                dir.set_mdns_status(false, Some("the listener stopped".into()));
            }
            Err(e) => {
                tracing::warn!(error = %e, retry_in = ?wait, "mDNS names: not listening");
                dir.set_mdns_status(false, Some(e));
            }
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(max);
    }
}

/// Reads from `sockets` (and from any sent later through `late`) forever, publishing the
/// names heard (at most every `every`).
pub(super) async fn listen(
    sockets: Vec<UdpSocket>,
    every: Duration,
    mut late: tokio::sync::mpsc::Receiver<UdpSocket>,
    publish: impl Fn(HashMap<IpAddr, String>) + Send + Sync + 'static,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(Vec<u8>, IpAddr)>(256);
    let mut readers = tokio::task::JoinSet::new();
    let mut add_reader = |s: UdpSocket| {
        let (s, tx) = (Listener(s), tx.clone());
        readers.spawn(async move {
            let mut buf = vec![0u8; 9000];
            loop {
                match s.next(&mut buf).await {
                    Ok((n, from)) if from.port() == PORT => {
                        if tx.send((buf[..n].to_vec(), from.ip())).await.is_err() {
                            return;
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!(error = %e, "mDNS read failed");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        });
    };
    for s in sockets {
        add_reader(s);
    }
    let mut heard = Heard::default();
    let mut changed = false;
    let mut tick = tokio::time::interval(every);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                changed |= heard.expire(Instant::now(), MAX_AGE);
                if changed {
                    publish(heard.snapshot());
                    changed = false;
                }
            }
            Some(s) = late.recv() => add_reader(s),
            msg = rx.recv() => {
                let Some((msg, from)) = msg else { return };
                changed |= heard.hear(&msg, from, Instant::now());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A captured response of an Apple device: `Kitchen-HomePod.local A` and `AAAA` (class
    /// IN with the cache-flush bit), with PTR, SRV and TXT records for its AirPlay service.
    fn response() -> Vec<u8> {
        let name = |n: &str| n.parse::<Name>().unwrap().as_wire().to_vec();
        let mut m = vec![0, 0, 0x84, 0, 0, 0, 0, 2, 0, 0, 0, 3];
        // _airplay._tcp.local PTR Kitchen-HomePod._airplay._tcp.local
        m.extend(name("_airplay._tcp.local."));
        m.extend([0, 12, 0, 1, 0, 0, 0x11, 0x94]);
        let target = name("Kitchen-HomePod._airplay._tcp.local.");
        m.extend(u16::try_from(target.len()).unwrap().to_be_bytes());
        m.extend(&target);
        // Kitchen-HomePod._airplay._tcp.local SRV 0 0 7000 Kitchen-HomePod.local
        m.extend(&target);
        m.extend([0, 33, 0x80, 1, 0, 0, 0, 120]);
        let host = name("Kitchen-HomePod.local.");
        m.extend(u16::try_from(6 + host.len()).unwrap().to_be_bytes());
        m.extend([0, 0, 0, 0, 0x1b, 0x58]);
        m.extend(&host);
        // Kitchen-HomePod.local A 192.168.1.44, AAAA fd00::44
        m.extend(&host);
        m.extend([0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 44]);
        m.extend(&host);
        m.extend([0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16]);
        m.extend("fd00::44".parse::<Ipv6Addr>().unwrap().octets());
        // A service instance's address record is not a device name.
        m.extend(&target);
        m.extend([0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 45]);
        m
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn names_from_responses_only() {
        let r = response();
        // Each address is taken from its own packets only.
        assert_eq!(
            announced(&r, ip("192.168.1.44")),
            Announced {
                names: vec![(ip("192.168.1.44"), "Kitchen-HomePod.local".into())],
                goodbyes: vec![],
            }
        );
        assert_eq!(
            announced(&r, ip("fd00::44")).names,
            [(ip("fd00::44"), "Kitchen-HomePod.local".to_string())]
        );
        let mut query = r.clone();
        query[2] = 0;
        assert_eq!(
            announced(&query, ip("192.168.1.44")),
            Announced::default(),
            "a query"
        );
        assert_eq!(
            announced(&r[..20], ip("192.168.1.44")),
            Announced::default(),
            "cut short"
        );
        // A goodbye withdraws the name.
        let a = [0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 44];
        let at = r.windows(a.len()).position(|w| w == a).unwrap();
        let mut bye = r.clone();
        bye[at + 4..at + 8].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            announced(&bye, ip("192.168.1.44")).goodbyes,
            [ip("192.168.1.44")]
        );
    }

    #[test]
    fn a_device_cannot_name_another_devices_address() {
        let r = response();
        // Sent by 192.168.1.99, the records say 192.168.1.44 and fd00::44.
        assert_eq!(
            announced(&r, ip("192.168.1.99")),
            Announced::default(),
            "another host's addresses"
        );
        // A goodbye for an address needs to come from it as well.
        let a = [0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 44];
        let at = r.windows(a.len()).position(|w| w == a).unwrap();
        let mut bye = r.clone();
        bye[at + 4..at + 8].copy_from_slice(&[0, 0, 0, 0]);
        assert_eq!(announced(&bye, ip("192.168.1.99")), Announced::default());
        // IPv4 over a dual-stack socket arrives as an IPv4-mapped address.
        assert_eq!(
            announced(&r, ip("::ffff:192.168.1.44")).names,
            [(ip("192.168.1.44"), "Kitchen-HomePod.local".to_string())]
        );
        let mut heard = Heard::default();
        assert!(!heard.hear(&r, ip("192.168.1.99"), Instant::now()));
        assert!(heard.snapshot().is_empty());
    }

    #[test]
    fn our_own_advertisement_is_not_a_device_name() {
        crate::mdnsadvertise::remember_host_label("netronym-0badc0de");
        let host = |label: &str| {
            format!("{label}.local.")
                .parse::<Name>()
                .unwrap()
                .as_wire()
                .to_vec()
        };
        let packet = |label: &str| {
            let mut m = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
            m.extend(host(label));
            m.extend([0, 1, 0x80, 1, 0, 0, 0, 120, 0, 4, 192, 168, 1, 44]);
            m
        };
        assert_eq!(
            announced(&packet("other-device"), ip("192.168.1.44")).names,
            [(ip("192.168.1.44"), "other-device.local".to_string())]
        );
        assert_eq!(
            announced(&packet("Netronym-0BADC0DE"), ip("192.168.1.44")),
            Announced::default()
        );
    }

    #[test]
    fn names_not_heard_again_expire() {
        let r = response();
        let t0 = Instant::now();
        let mut heard = Heard::default();
        assert!(heard.hear(&r, ip("192.168.1.44"), t0));
        assert!(!heard.hear(&r, ip("192.168.1.44"), t0), "the same name");
        let at = |s: u64| t0 + Duration::from_secs(s);
        assert!(!heard.expire(at(MAX_AGE.as_secs() - 1), MAX_AGE));
        // Heard again: kept for another day.
        heard.hear(&r, ip("192.168.1.44"), at(3600));
        assert!(!heard.expire(at(MAX_AGE.as_secs() + 1), MAX_AGE));
        assert_eq!(heard.snapshot().len(), 1);
        assert!(heard.expire(at(3600 + MAX_AGE.as_secs()), MAX_AGE));
        assert!(heard.snapshot().is_empty());
    }

    #[test]
    fn the_listener_never_sends() {
        let src = include_str!("mdns.rs");
        let src = src.split(concat!("#[cfg", "(test)]")).next().unwrap();
        for call in [
            concat!(".send", "_to("),
            concat!(".send", "("),
            concat!("conn", "ect("),
        ] {
            let uses: Vec<&str> = src.lines().filter(|l| l.contains(call)).collect();
            assert!(
                uses.iter().all(|l| l.contains("tx.")),
                "mdns.rs calls {call}: {uses:?}"
            );
        }
    }

    #[tokio::test]
    async fn joining_is_retried_until_it_works() {
        use std::sync::Mutex;
        let dir = Arc::new(ClientDirectory::new(Default::default()));
        let seen = Arc::new(Mutex::new(Vec::new()));
        let bind = {
            let (dir, seen) = (dir.clone(), seen.clone());
            move |_| {
                let mut seen = seen.lock().unwrap();
                let mdns = dir.sources_status().mdns;
                seen.push((mdns.listening, mdns.error));
                if seen.len() < 3 {
                    return Err(format!("attempt {}", seen.len()));
                }
                let s = std::net::UdpSocket::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
                s.set_nonblocking(true).map_err(|e| e.to_string())?;
                Ok(Bound {
                    sockets: vec![UdpSocket::from_std(s).map_err(|e| e.to_string())?],
                    v4_error: None,
                })
            }
        };
        let task = tokio::spawn(run_with(
            dir.clone(),
            bind,
            Duration::from_millis(5),
            Duration::from_millis(20),
        ));
        tokio::time::timeout(Duration::from_secs(5), async {
            while !dir.sources_status().mdns.listening {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("listening after the retries");
        // Each try saw why the one before failed; success clears the error.
        assert_eq!(
            *seen.lock().unwrap(),
            [
                (false, None),
                (false, Some("attempt 1".into())),
                (false, Some("attempt 2".into())),
            ]
        );
        assert_eq!(dir.sources_status().mdns.error, None);
        task.abort();
    }

    #[tokio::test]
    async fn a_failed_family_is_reported_and_retried_while_the_other_listens() {
        use std::sync::Mutex;
        let dir = Arc::new(ClientDirectory::new(Default::default()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let socket = || {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.set_nonblocking(true).unwrap();
            UdpSocket::from_std(s).unwrap()
        };
        let bind = {
            let calls = calls.clone();
            move |want| {
                let mut calls = calls.lock().unwrap();
                calls.push(want);
                match (want, calls.len()) {
                    // IPv6 listens, IPv4 is refused the first two times.
                    (Want::All, _) => Ok(Bound {
                        sockets: vec![socket()],
                        v4_error: Some("IPv4: busy".into()),
                    }),
                    (Want::V4, 2) => Err("IPv4: still busy".into()),
                    (Want::V4, _) => Ok(Bound {
                        sockets: vec![socket()],
                        v4_error: None,
                    }),
                }
            }
        };
        let task = tokio::spawn(run_with(
            dir.clone(),
            bind,
            Duration::from_millis(20),
            Duration::from_millis(40),
        ));
        let status = || dir.sources_status().mdns;
        tokio::time::timeout(Duration::from_secs(5), async {
            while !status().listening {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap();
        // Listening, with the IPv4 failure shown.
        assert_eq!(status().error.as_deref(), Some("IPv4: busy"));
        tokio::time::timeout(Duration::from_secs(5), async {
            while status().error.is_some() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the error clears when IPv4 binds");
        assert!(status().listening);
        assert_eq!(
            *calls.lock().unwrap(),
            [Want::All, Want::V4, Want::V4],
            "only the failed family is retried"
        );
        task.abort();
    }

    #[tokio::test]
    async fn listening_ignores_other_ports_and_foreign_addresses() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = sock.local_addr().unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let every = Duration::from_millis(100);
        let (_late, late_rx) = tokio::sync::mpsc::channel(1);
        let task = tokio::spawn(listen(vec![sock], every, late_rx, move |names| {
            let _ = tx.send(names);
        }));
        // Only from port 5353; a test can't always bind it, so a packet from elsewhere is
        // checked to be ignored and the parse is checked above.
        let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(&response(), to).unwrap();
        let got = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
        assert!(got.is_err(), "{got:?}");
        // From port 5353 but not the address the records name.
        if let Ok(from_5353) = std::net::UdpSocket::bind(("127.0.0.1", PORT)) {
            from_5353.send_to(&response(), to).unwrap();
            let got = tokio::time::timeout(Duration::from_millis(500), rx.recv()).await;
            assert!(got.is_err(), "{got:?}");
        }
        task.abort();
    }
}
