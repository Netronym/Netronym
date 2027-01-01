//! Advertises the web service over mDNS / DNS-SD (RFC 6762, RFC 6763) as `_netronym._tcp`, so
//! Home Assistant and other tools find the server without being told its address.
//!
//! A minimal responder on its own socket; the passive listener of `clients::mdns` stays
//! listen-only. IPv4 transport only (answers carry A and AAAA records), Linux only.
//!
//! - Service `_netronym._tcp.local.`, instance `Netronym-<h8>`, host `netronym-<h8>.local.`,
//!   where `<h8>` is the first eight hex digits of the instance id. The names are unique by
//!   construction, so there is no probing or conflict resolution, and the host name never
//!   clashes with the machine's own (avahi, systemd-resolved).
//! - Records: the shared PTRs (service and service type enumeration), SRV, TXT and the host's
//!   addresses on the interface a query arrived on (unique records, cache-flush class).
//! - Announced twice, one second apart, at start and whenever the advertisement or the
//!   interface addresses change; withdrawn (TTL 0) on shutdown.
//! - The socket is bound to the group address (never `0.0.0.0:5353`), so the kernel never hands
//!   it unicast answers meant for another responder; replies take their source address and
//!   interface from `IP_PKTINFO`.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;

use netronym_proto::rdata::{Srv, Txt};
use netronym_proto::{Message, Name, Question, Rclass, Rdata, ResourceRecord, Rtype};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

use crate::clients::mdns::{GROUP_V4, PORT};

const SERVICE: &str = "_netronym._tcp.local.";
const META: &str = "_services._dns-sd._udp.local.";
/// TTL of the PTR and TXT records, and of the address and SRV records, seconds (RFC 6762 10).
const TTL_LONG: u32 = 4500;
const TTL_SHORT: u32 = 120;
/// The cache-flush bit of the class of a unique record.
const FLUSH: u16 = 0x8000;
/// The most replies waiting for their delay.
const MAX_PENDING: usize = 16;
/// How often the interface addresses are read again.
const RECHECK: std::time::Duration = std::time::Duration::from_secs(60);
/// A TXT key=value pair is at most this long.
const MAX_PAIR: usize = 255;
/// A query with more questions than this is dropped.
const MAX_QUESTIONS: usize = 16;

static OWN_HOST: OnceLock<String> = OnceLock::new();

/// This server's advertised host label (`netronym-1a2b3c4d`), once advertising started; lets
/// the passive listener ignore our own announcements.
pub fn own_host_label() -> Option<&'static str> {
    OWN_HOST.get().map(String::as_str)
}

/// Remembers `label` as this server's host label (the first one wins).
pub(crate) fn remember_host_label(label: &str) {
    let _ = OWN_HOST.set(label.to_string());
}

/// What is advertised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advertisement {
    /// The installation's id; names are derived from its first eight hex digits.
    pub instance_id: String,
    pub version: String,
    /// The API's path (`/api/v1`, with the base path in front).
    pub path: String,
    /// `https` or `http`.
    pub scheme: &'static str,
    pub port: u16,
    /// The addresses of every web listener of the advertised scheme and port; empty means
    /// every address. See [`addresses_for`].
    pub listen_ips: Vec<IpAddr>,
    /// A name for people: the host name or the server domain.
    pub name: String,
    /// In a cluster: its id, to group the nodes.
    pub cluster_id: Option<String>,
}

impl Advertisement {
    fn h8(&self) -> String {
        self.instance_id
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(8)
            .collect::<String>()
            .to_ascii_lowercase()
    }

    /// `netronym-<h8>`: the host's label under `.local`.
    pub fn host_label(&self) -> String {
        format!("netronym-{}", self.h8())
    }

    /// The service type, the instance and the host name.
    fn names(&self) -> Option<(Name, Name, Name)> {
        Some((
            Name::parse(SERVICE).ok()?,
            Name::parse(&format!("Netronym-{}.{SERVICE}", self.h8())).ok()?,
            Name::parse(&format!("{}.local.", self.host_label())).ok()?,
        ))
    }
}

/// The TXT strings of the advertisement; a value over 255 bytes is left out.
pub fn txt(ad: &Advertisement) -> Txt {
    let mut pairs = vec![
        ("instance_id", ad.instance_id.clone()),
        ("version", ad.version.clone()),
        ("path", ad.path.clone()),
        ("scheme", ad.scheme.to_string()),
        ("name", ad.name.clone()),
    ];
    if let Some(c) = &ad.cluster_id {
        pairs.push(("cluster_id", c.clone()));
    }
    let strings: Vec<Vec<u8>> = pairs
        .into_iter()
        .filter_map(|(k, v)| {
            let pair = format!("{k}={v}");
            if pair.len() > MAX_PAIR {
                tracing::warn!(key = k, "mDNS advertisement: value too long, left out");
                return None;
            }
            Some(pair.into_bytes())
        })
        .collect();
    Txt { strings }
}

/// How long the records live.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ttl {
    Normal,
    /// TTL 0 everywhere: the records are withdrawn.
    Goodbye,
}

fn rr(name: &Name, ttl: u32, unique: bool, rdata: Rdata) -> ResourceRecord {
    let mut r = ResourceRecord::new(name.clone(), ttl, rdata);
    if unique {
        r.class = Rclass(Rclass::IN.0 | FLUSH);
    }
    r
}

fn pick(ttl: Ttl, normal: u32) -> u32 {
    match ttl {
        Ttl::Normal => normal,
        Ttl::Goodbye => 0,
    }
}

fn ptr_record(ad: &Advertisement, ttl: Ttl) -> Option<ResourceRecord> {
    let (service, instance, _) = ad.names()?;
    Some(rr(
        &service,
        pick(ttl, TTL_LONG),
        false,
        Rdata::Ptr(instance),
    ))
}

fn meta_record(ad: &Advertisement, ttl: Ttl) -> Option<ResourceRecord> {
    let (service, _, _) = ad.names()?;
    let meta = Name::parse(META).ok()?;
    Some(rr(&meta, pick(ttl, TTL_LONG), false, Rdata::Ptr(service)))
}

fn srv_record(ad: &Advertisement, ttl: Ttl) -> Option<ResourceRecord> {
    let (_, instance, host) = ad.names()?;
    Some(rr(
        &instance,
        pick(ttl, TTL_SHORT),
        true,
        Rdata::Srv(Srv {
            priority: 0,
            weight: 0,
            port: ad.port,
            target: host,
        }),
    ))
}

fn txt_record(ad: &Advertisement, ttl: Ttl) -> Option<ResourceRecord> {
    let (_, instance, _) = ad.names()?;
    Some(rr(
        &instance,
        pick(ttl, TTL_LONG),
        true,
        Rdata::Txt(txt(ad)),
    ))
}

fn address_records(
    ad: &Advertisement,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
    ttl: Ttl,
) -> Vec<ResourceRecord> {
    let Some((_, _, host)) = ad.names() else {
        return Vec::new();
    };
    let t = pick(ttl, TTL_SHORT);
    v4.iter()
        .map(|a| rr(&host, t, true, Rdata::A(*a)))
        .chain(v6.iter().map(|a| rr(&host, t, true, Rdata::Aaaa(*a))))
        .collect()
}

/// Every record of the advertisement, with `v4` and `v6` as the host's addresses.
pub fn records(
    ad: &Advertisement,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
    ttl: Ttl,
) -> Vec<ResourceRecord> {
    let mut out: Vec<ResourceRecord> = [
        ptr_record(ad, ttl),
        meta_record(ad, ttl),
        srv_record(ad, ttl),
        txt_record(ad, ttl),
    ]
    .into_iter()
    .flatten()
    .collect();
    out.extend(address_records(ad, v4, v6, ttl));
    out
}

/// The addresses to advertise on an interface holding `v4` and `v6`, given the listeners: the
/// union, over every listener, of all the IPv4 addresses for one on `0.0.0.0`, all the IPv6
/// addresses for one on `::` (the web listeners are IPv6-only), and the address itself for one
/// bound to a specific address the interface has. `None` when that is nothing; every address
/// when there are no listeners.
pub fn addresses_for(
    ad: &Advertisement,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Option<(Vec<Ipv4Addr>, Vec<Ipv6Addr>)> {
    if ad.listen_ips.is_empty() {
        return Some((v4.to_vec(), v6.to_vec()));
    }
    let (mut out4, mut out6) = (Vec::new(), Vec::new());
    for ip in ad
        .listen_ips
        .iter()
        .copied()
        .map(netronym_proto::net::canonical_ip)
    {
        match ip {
            IpAddr::V4(a) if a.is_unspecified() => {
                out4.extend(
                    v4.iter()
                        .filter(|x| !out4.contains(*x))
                        .copied()
                        .collect::<Vec<_>>(),
                );
            }
            IpAddr::V6(a) if a.is_unspecified() => {
                out6.extend(
                    v6.iter()
                        .filter(|x| !out6.contains(*x))
                        .copied()
                        .collect::<Vec<_>>(),
                );
            }
            IpAddr::V4(a) => {
                if v4.contains(&a) && !out4.contains(&a) {
                    out4.push(a);
                }
            }
            IpAddr::V6(a) => {
                if v6.contains(&a) && !out6.contains(&a) {
                    out6.push(a);
                }
            }
        }
    }
    (!out4.is_empty() || !out6.is_empty()).then_some((out4, out6))
}

/// Where a reply goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Multicast,
    Unicast(SocketAddr),
}

/// An answer to a query.
#[derive(Clone, Debug)]
pub struct Reply {
    pub to: Destination,
    /// Shared records wait a random 20 to 120 ms before multicasting (RFC 6762 6).
    pub delay: bool,
    pub message: Message,
}

fn push_unique(list: &mut Vec<ResourceRecord>, r: ResourceRecord) {
    if !list.contains(&r) {
        list.push(r);
    }
}

/// Whether `query` already lists `r` (same name and data) with at least half its TTL left:
/// the querier has it (known-answer suppression, RFC 6762 7.1).
fn known(query: &Message, r: &ResourceRecord) -> bool {
    query
        .answers
        .iter()
        .any(|k| k.name == r.name && k.rdata == r.rdata && k.ttl >= r.ttl / 2)
}

/// The answer to an mDNS query, if it asks for something we have. `from` is the querier:
/// a query from another port is a legacy unicast query and is answered directly (RFC 6762 6.7).
/// `v4` and `v6` are the host's addresses on the interface the query arrived on; `on_link` says
/// whether `from` is inside one of that interface's subnets. Only an on-link querier gets a
/// unicast reply: a QU question from elsewhere is answered by multicast, a legacy query dropped.
pub fn answer(
    query: &Message,
    from: SocketAddr,
    on_link: bool,
    ad: &Advertisement,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Option<Reply> {
    if query.header.qr
        || query.header.opcode.0 != 0
        || query.questions.is_empty()
        || query.questions.len() > MAX_QUESTIONS
        || from.port() == 0
        || from.ip().is_unspecified()
        || from.ip().is_multicast()
    {
        return None;
    }
    let legacy = from.port() != PORT;
    if legacy && !on_link {
        return None;
    }
    let (service, instance, host) = ad.names()?;
    let meta = Name::parse(META).ok()?;
    let mut answers = Vec::new();
    let mut additional = Vec::new();
    let mut shared = false;
    let mut all_unicast = true;
    // The distinct questions that got an answer.
    let mut answered: Vec<Question> = Vec::new();
    for q in &query.questions {
        let class = q.qclass.0 & !FLUSH;
        if class != Rclass::IN.0 && class != Rclass::ANY.0 {
            continue;
        }
        let any = q.qtype == Rtype::ANY;
        let mut matched = false;
        if q.name == service && (q.qtype == Rtype::PTR || any) {
            if let Some(p) = ptr_record(ad, Ttl::Normal).filter(|p| !known(query, p)) {
                matched = true;
                push_unique(&mut answers, p);
                for r in [srv_record(ad, Ttl::Normal), txt_record(ad, Ttl::Normal)]
                    .into_iter()
                    .flatten()
                    .chain(address_records(ad, v4, v6, Ttl::Normal))
                {
                    push_unique(&mut additional, r);
                }
                shared = true;
            }
        } else if q.name == meta && (q.qtype == Rtype::PTR || any) {
            if let Some(p) = meta_record(ad, Ttl::Normal).filter(|p| !known(query, p)) {
                matched = true;
                push_unique(&mut answers, p);
                shared = true;
            }
        } else if q.name == instance {
            if let Some(r) = srv_record(ad, Ttl::Normal).filter(|_| q.qtype == Rtype::SRV || any) {
                matched = true;
                push_unique(&mut answers, r);
            }
            if let Some(r) = txt_record(ad, Ttl::Normal).filter(|_| q.qtype == Rtype::TXT || any) {
                matched = true;
                push_unique(&mut answers, r);
            }
            if matched {
                for r in address_records(ad, v4, v6, Ttl::Normal) {
                    push_unique(&mut additional, r);
                }
            }
        } else if q.name == host {
            for r in address_records(ad, v4, v6, Ttl::Normal) {
                let wanted = match r.rdata {
                    Rdata::A(_) => q.qtype == Rtype::A || any,
                    _ => q.qtype == Rtype::AAAA || any,
                };
                if wanted {
                    matched = true;
                    push_unique(&mut answers, r);
                }
            }
        }
        if matched {
            all_unicast &= q.qclass.0 & FLUSH != 0;
            if !answered.contains(q) {
                answered.push(q.clone());
            }
        }
    }
    if answers.is_empty() {
        return None;
    }
    // What is in the answer section need not be repeated as additional.
    additional.retain(|r| !answers.contains(r));
    let mut message = Message::default();
    message.header.qr = true;
    message.header.aa = true;
    if legacy {
        message.header.id = query.header.id;
        message.questions = answered;
        for r in answers.iter_mut().chain(&mut additional) {
            r.ttl = r.ttl.min(10);
            r.class = Rclass::IN;
        }
    }
    message.answers = answers;
    message.additional = additional;
    let unicast = legacy || (all_unicast && on_link);
    Some(Reply {
        to: if unicast {
            Destination::Unicast(from)
        } else {
            Destination::Multicast
        },
        delay: shared && !unicast,
        message,
    })
}

/// Whether `ip` is inside the subnet of `addr` with `prefix` bits.
fn in_subnet(ip: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> bool {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0);
    u32::from(ip) & mask == u32::from(addr) & mask
}

/// Changes a running advertisement.
#[derive(Clone)]
pub struct Updater(watch::Sender<Option<Advertisement>>);

impl Updater {
    /// Advertises `ad` from now on (announced again when it differs).
    pub fn update(&self, ad: Advertisement) {
        self.0.send_if_modified(|cur| {
            if cur.as_ref() == Some(&ad) {
                return false;
            }
            *cur = Some(ad);
            true
        });
    }
}

/// What runs the advertisement: the task, and the ways to change and stop it.
pub struct Advertiser {
    tx: watch::Sender<Option<Advertisement>>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl Advertiser {
    /// Starts advertising `ad`. Off Linux this logs once and does nothing.
    pub fn spawn(ad: Advertisement) -> Advertiser {
        remember_host_label(&ad.host_label());
        let (tx, rx) = watch::channel(Some(ad));
        let (stop, stop_rx) = oneshot::channel();
        #[cfg(target_os = "linux")]
        let task = tokio::spawn(linux::run(rx, stop_rx));
        #[cfg(not(target_os = "linux"))]
        let task = tokio::spawn(async move {
            let _ = (rx, stop_rx);
            tracing::info!("mDNS advertisement is only supported on Linux");
        });
        Advertiser {
            tx,
            stop: Some(stop),
            task,
        }
    }

    /// Advertises `ad` from now on (announced again when it differs).
    pub fn update(&self, ad: Advertisement) {
        self.updater().update(ad);
    }

    /// A handle that changes the advertisement from another task.
    pub fn updater(&self) -> Updater {
        Updater(self.tx.clone())
    }

    /// The advertisement now.
    pub fn current(&self) -> Option<Advertisement> {
        self.tx.borrow().clone()
    }

    /// Withdraws the records (a goodbye) and stops; waits at most a second.
    pub async fn shutdown(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if tokio::time::timeout(std::time::Duration::from_secs(1), &mut self.task)
            .await
            .is_err()
        {
            self.task.abort();
        }
    }
}

/// An interface the advertisement can go out of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Iface {
    pub(crate) index: u32,
    pub(crate) v4: Vec<Ipv4Addr>,
    /// The prefix length of each address of `v4`, in the same order.
    pub(crate) prefixes: Vec<u8>,
    pub(crate) v6: Vec<Ipv6Addr>,
}

impl Iface {
    /// Whether `ip` is inside one of the interface's IPv4 subnets, or link-local (169.254/16),
    /// which is on the link whatever the addresses here (RFC 6762 11).
    pub(crate) fn on_link(&self, ip: Ipv4Addr) -> bool {
        ip.is_link_local()
            || self
                .v4
                .iter()
                .zip(&self.prefixes)
                .any(|(a, p)| in_subnet(ip, *a, *p))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io;
    use std::net::SocketAddrV4;
    use std::time::Duration;

    use tokio::net::UdpSocket;
    use tokio::time::Instant;

    use super::*;
    use crate::dhcp::net::{Arrival, recv, send_via};

    /// The socket: bound to the group address, with packet info on.
    fn bind() -> io::Result<UdpSocket> {
        use nix::sys::socket::{setsockopt, sockopt};
        let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
        s.set_reuse_address(true)?;
        s.set_nonblocking(true)?;
        setsockopt(&s, sockopt::Ipv4PacketInfo, &true).map_err(io::Error::from)?;
        s.set_multicast_ttl_v4(255)?;
        s.set_multicast_loop_v4(true)?;
        s.bind(&SocketAddr::new(IpAddr::V4(GROUP_V4), PORT).into())?;
        let joined = interfaces()
            .iter()
            .flat_map(|i| i.v4.iter())
            .filter(|a| s.join_multicast_v4(&GROUP_V4, a).is_ok())
            .count();
        if joined == 0 {
            s.join_multicast_v4(&GROUP_V4, &Ipv4Addr::UNSPECIFIED)?;
        }
        UdpSocket::from_std(s.into())
    }

    /// The interfaces with multicast and an IPv4 address, with their addresses.
    pub(super) fn interfaces() -> Vec<Iface> {
        use nix::net::if_::InterfaceFlags as F;
        let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
            return Vec::new();
        };
        let mut out: Vec<Iface> = Vec::new();
        for a in addrs {
            if !a.flags.contains(F::IFF_MULTICAST | F::IFF_UP) || a.flags.contains(F::IFF_LOOPBACK)
            {
                continue;
            }
            let Ok(index) = nix::net::if_::if_nametoindex(a.interface_name.as_str()) else {
                continue;
            };
            let pos = match out.iter().position(|i| i.index == index) {
                Some(p) => p,
                None => {
                    out.push(Iface {
                        index,
                        v4: Vec::new(),
                        prefixes: Vec::new(),
                        v6: Vec::new(),
                    });
                    out.len() - 1
                }
            };
            if let Some(v4) = a.address.as_ref().and_then(|x| x.as_sockaddr_in()) {
                out[pos].v4.push(v4.ip());
                let prefix = a
                    .netmask
                    .as_ref()
                    .and_then(|m| m.as_sockaddr_in())
                    .map_or(32, |m| u32::from(m.ip()).count_ones() as u8);
                out[pos].prefixes.push(prefix);
            } else if let Some(v6) = a.address.as_ref().and_then(|x| x.as_sockaddr_in6()) {
                let ip = v6.ip();
                if !ip.is_loopback() && !ip.is_multicast() && !ip.is_unspecified() {
                    out[pos].v6.push(ip);
                }
            }
        }
        out.retain(|i| !i.v4.is_empty());
        out.sort_by_key(|i| i.index);
        out
    }

    /// What the responder needs from the network; the tests replace it.
    pub(super) trait Wire {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Arrival)>;
        async fn send(
            &self,
            data: &[u8],
            to: SocketAddrV4,
            ifindex: u32,
            source: Ipv4Addr,
        ) -> io::Result<()>;
        fn interfaces(&self) -> Vec<Iface>;
        /// Joins the mDNS group on the interface that has `addr`.
        fn join(&self, addr: Ipv4Addr) -> io::Result<()>;
    }

    struct Real(UdpSocket);

    impl Wire for Real {
        async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Arrival)> {
            recv(&self.0, buf).await
        }
        async fn send(
            &self,
            data: &[u8],
            to: SocketAddrV4,
            ifindex: u32,
            source: Ipv4Addr,
        ) -> io::Result<()> {
            send_via(&self.0, data, to, ifindex, source).await
        }
        fn interfaces(&self) -> Vec<Iface> {
            interfaces()
        }
        fn join(&self, addr: Ipv4Addr) -> io::Result<()> {
            self.0.join_multicast_v4(GROUP_V4, addr)
        }
    }

    pub(super) async fn run(
        rx: watch::Receiver<Option<Advertisement>>,
        stop: oneshot::Receiver<()>,
    ) {
        let socket = match bind() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "mDNS advertisement: cannot listen on 224.0.0.251:5353");
                let _ = stop.await;
                return;
            }
        };
        tracing::info!("mDNS: advertising the web service as _netronym._tcp");
        serve(Real(socket), rx, stop, RECHECK).await;
    }

    fn multicast_target() -> SocketAddrV4 {
        SocketAddrV4::new(GROUP_V4, PORT)
    }

    /// A reply waiting for its delay.
    struct Pending {
        at: Instant,
        reply: Reply,
        ifindex: u32,
        source: Ipv4Addr,
    }

    async fn send_reply<W: Wire>(w: &W, reply: &Reply, ifindex: u32, source: Ipv4Addr) {
        let to = match reply.to {
            Destination::Multicast => multicast_target(),
            Destination::Unicast(SocketAddr::V4(a)) => a,
            Destination::Unicast(_) => return,
        };
        send_message(w, &reply.message, to, ifindex, source).await;
    }

    async fn send_message<W: Wire>(
        w: &W,
        m: &Message,
        to: SocketAddrV4,
        ifindex: u32,
        source: Ipv4Addr,
    ) {
        let Ok(wire) = m.to_wire() else { return };
        if let Err(e) = w.send(&wire, to, ifindex, source).await {
            tracing::debug!(error = %e, interface = ifindex, "mDNS advertisement not sent");
        }
    }

    /// An unsolicited response with every record (`Ttl::Goodbye`: a withdrawal) on each
    /// interface that the advertisement goes out of.
    async fn announce<W: Wire>(w: &W, ad: &Advertisement, ifaces: &[Iface], ttl: Ttl) {
        for i in ifaces {
            let Some((v4, v6)) = addresses_for(ad, &i.v4, &i.v6) else {
                continue;
            };
            let Some(source) = i.v4.first().copied() else {
                continue;
            };
            let mut m = Message::default();
            m.header.qr = true;
            m.header.aa = true;
            m.answers = records(ad, &v4, &v6, ttl);
            send_message(w, &m, multicast_target(), i.index, source).await;
        }
    }

    fn jitter() -> Duration {
        let mut b = [0u8; 1];
        let _ = getrandom::fill(&mut b);
        Duration::from_millis(20 + u64::from(b[0]) * 100 / 255)
    }

    pub(super) async fn serve<W: Wire>(
        w: W,
        mut rx: watch::Receiver<Option<Advertisement>>,
        mut stop: oneshot::Receiver<()>,
        recheck: Duration,
    ) {
        let mut ad = rx.borrow_and_update().clone();
        let mut ifaces = w.interfaces();
        let mut pending: Vec<Pending> = Vec::new();
        // The second announcement, a second after the first.
        let mut repeat: Option<Instant> = None;
        if let Some(a) = &ad {
            announce(&w, a, &ifaces, Ttl::Normal).await;
            repeat = Some(Instant::now() + Duration::from_secs(1));
        }
        let mut check = tokio::time::interval(recheck);
        check.reset();
        let mut buf = vec![0u8; 9000];
        loop {
            let next = pending
                .iter()
                .map(|p| p.at)
                .chain(repeat)
                .min()
                .unwrap_or_else(|| Instant::now() + Duration::from_secs(3600));
            tokio::select! {
                _ = &mut stop => {
                    if let Some(a) = &ad {
                        announce(&w, a, &ifaces, Ttl::Goodbye).await;
                    }
                    return;
                }
                changed = rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let now = rx.borrow_and_update().clone();
                    if now != ad {
                        // An advertisement that went away is withdrawn first.
                        if let (Some(old), None) = (&ad, &now) {
                            announce(&w, old, &ifaces, Ttl::Goodbye).await;
                        }
                        ad = now;
                        if let Some(a) = &ad {
                            announce(&w, a, &ifaces, Ttl::Normal).await;
                            repeat = Some(Instant::now() + Duration::from_secs(1));
                        }
                    }
                }
                _ = check.tick() => {
                    let now = w.interfaces();
                    if now != ifaces {
                        for (index, addr) in now.iter().flat_map(|i| i.v4.iter().map(|a| (i.index, a))) {
                            if ifaces.iter().any(|i| i.index == index && i.v4.contains(addr)) {
                                continue;
                            }
                            match w.join(*addr) {
                                Ok(()) => {}
                                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
                                Err(e) => tracing::debug!(error = %e, %addr, "mDNS: cannot join the group"),
                            }
                        }
                        ifaces = now;
                        if let Some(a) = &ad {
                            announce(&w, a, &ifaces, Ttl::Normal).await;
                            repeat = Some(Instant::now() + Duration::from_secs(1));
                        }
                    }
                }
                _ = tokio::time::sleep_until(next) => {
                    let now = Instant::now();
                    if repeat.is_some_and(|r| r <= now) {
                        repeat = None;
                        if let Some(a) = &ad {
                            announce(&w, a, &ifaces, Ttl::Normal).await;
                        }
                    }
                    let (due, later): (Vec<_>, Vec<_>) = pending.drain(..).partition(|p| p.at <= now);
                    pending = later;
                    for p in due {
                        send_reply(&w, &p.reply, p.ifindex, p.source).await;
                    }
                }
                got = w.recv(&mut buf) => {
                    let Ok((n, arrival)) = got else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let Some(a) = &ad else { continue };
                    let Ok(query) = Message::from_wire(&buf[..n]) else { continue };
                    let Some(iface) = ifaces.iter().find(|i| i.index == arrival.ifindex) else {
                        continue;
                    };
                    let Some((v4, v6)) = addresses_for(a, &iface.v4, &iface.v6) else { continue };
                    let on_link = iface.on_link(*arrival.from.ip());
                    let Some(reply) =
                        answer(&query, SocketAddr::V4(arrival.from), on_link, a, &v4, &v6)
                    else {
                        continue;
                    };
                    let source = iface.v4.first().copied().unwrap_or(arrival.local);
                    if reply.delay {
                        if pending.len() < MAX_PENDING {
                            pending.push(Pending {
                                at: Instant::now() + jitter(),
                                reply,
                                ifindex: iface.index,
                                source,
                            });
                        }
                    } else {
                        send_reply(&w, &reply, iface.index, source).await;
                    }
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) mod testkit {
        use std::sync::Arc;

        use super::*;

        /// A socket on loopback standing in for the network: what it is sent is what would
        /// have been multicast, and queries are injected from a test peer.
        pub(in super::super) struct Loop {
            pub sock: Arc<UdpSocket>,
            /// Where "multicast" packets go.
            pub peer: SocketAddr,
            pub ifaces: Vec<Iface>,
        }

        impl Wire for Loop {
            async fn recv(&self, buf: &mut [u8]) -> io::Result<(usize, Arrival)> {
                let (n, from) = self.sock.recv_from(buf).await?;
                let SocketAddr::V4(from) = from else {
                    return Err(io::Error::other("v6"));
                };
                Ok((
                    n,
                    Arrival {
                        from,
                        ifindex: self.ifaces[0].index,
                        local: Ipv4Addr::LOCALHOST,
                    },
                ))
            }
            async fn send(
                &self,
                data: &[u8],
                to: SocketAddrV4,
                _ifindex: u32,
                _source: Ipv4Addr,
            ) -> io::Result<()> {
                let dest = if to == multicast_target() {
                    self.peer
                } else {
                    SocketAddr::V4(to)
                };
                self.sock.send_to(data, dest).await.map(|_| ())
            }
            fn interfaces(&self) -> Vec<Iface> {
                self.ifaces.clone()
            }
            fn join(&self, _addr: Ipv4Addr) -> io::Result<()> {
                Ok(())
            }
        }

        pub(in super::super) async fn run_loop(
            w: Loop,
            rx: watch::Receiver<Option<Advertisement>>,
            stop: oneshot::Receiver<()>,
        ) {
            serve(w, rx, stop, Duration::from_secs(3600)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ad() -> Advertisement {
        Advertisement {
            instance_id: "0badc0de-1111-4222-8333-444455556666".into(),
            version: "1.2.3".into(),
            path: "/api/v1".into(),
            scheme: "https",
            port: 8453,
            listen_ips: Vec::new(),
            name: "dns1".into(),
            cluster_id: None,
        }
    }

    const V4: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 10)];
    const V6: [Ipv6Addr; 1] = [Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0x10)];

    fn name(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn query(name_: &str, qtype: Rtype, qclass: u16) -> Message {
        let mut m = Message::default();
        m.questions.push(Question {
            name: name(name_),
            qtype,
            qclass: Rclass(qclass),
        });
        m
    }

    fn peer(port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 99], port))
    }

    /// `super::answer` for a querier on the link.
    fn answer(
        q: &Message,
        from: SocketAddr,
        ad: &Advertisement,
        v4: &[Ipv4Addr],
        v6: &[Ipv6Addr],
    ) -> Option<Reply> {
        super::answer(q, from, true, ad, v4, v6)
    }

    fn texts(t: &Txt) -> Vec<String> {
        t.strings
            .iter()
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    }

    #[test]
    fn the_records_carry_the_service() {
        let r = records(&ad(), &V4, &V6, Ttl::Normal);
        let find = |t: Rtype| r.iter().filter(|x| x.rtype == t).collect::<Vec<_>>();
        let ptr = find(Rtype::PTR);
        assert_eq!(ptr.len(), 2);
        assert_eq!(ptr[0].name, name(SERVICE));
        assert_eq!(
            ptr[0].rdata,
            Rdata::Ptr(name("Netronym-0badc0de._netronym._tcp.local."))
        );
        assert_eq!(ptr[1].name, name(META));
        let srv = find(Rtype::SRV)[0];
        assert_eq!(srv.class, Rclass(0x8001), "unique: cache flush");
        let Rdata::Srv(s) = &srv.rdata else { panic!() };
        assert_eq!(
            (s.port, &s.target),
            (8453, &name("netronym-0badc0de.local."))
        );
        let Rdata::Txt(t) = &find(Rtype::TXT)[0].rdata else {
            panic!()
        };
        assert_eq!(
            texts(t),
            [
                "instance_id=0badc0de-1111-4222-8333-444455556666",
                "version=1.2.3",
                "path=/api/v1",
                "scheme=https",
                "name=dns1"
            ]
        );
        assert_eq!(find(Rtype::A)[0].rdata, Rdata::A(V4[0]));
        assert_eq!(find(Rtype::AAAA)[0].rdata, Rdata::Aaaa(V6[0]));

        let mut clustered = ad();
        clustered.cluster_id = Some("c-1".into());
        assert!(texts(&txt(&clustered)).contains(&"cluster_id=c-1".to_string()));

        let bye = records(&ad(), &V4, &V6, Ttl::Goodbye);
        assert_eq!(bye.len(), r.len());
        assert!(bye.iter().all(|x| x.ttl == 0));
        let mut long = ad();
        long.path = format!("/{}", "x".repeat(300));
        assert!(!texts(&txt(&long)).iter().any(|s| s.starts_with("path=")));
    }

    #[test]
    fn a_service_query_is_answered_by_multicast_after_a_delay() {
        let q = query(SERVICE, Rtype::PTR, 1);
        let r = answer(&q, peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!((r.to.clone(), r.delay), (Destination::Multicast, true));
        assert!(r.message.header.qr && r.message.header.aa);
        assert_eq!(r.message.header.id, 0);
        assert_eq!(r.message.answers.len(), 1);
        let extra: Vec<Rtype> = r.message.additional.iter().map(|x| x.rtype).collect();
        assert_eq!(extra, [Rtype::SRV, Rtype::TXT, Rtype::A, Rtype::AAAA]);
        // It survives the wire.
        let back = Message::from_wire(&r.message.to_wire().unwrap()).unwrap();
        assert_eq!(back.answers, r.message.answers);
        assert_eq!(
            back.additional
                .iter()
                .find(|x| x.rtype == Rtype::SRV)
                .unwrap()
                .class,
            Rclass(0x8001)
        );

        // The QU bit asks for a unicast answer.
        let r = answer(
            &query(SERVICE, Rtype::PTR, 0x8001),
            peer(PORT),
            &ad(),
            &V4,
            &V6,
        )
        .unwrap();
        assert_eq!((r.to, r.delay), (Destination::Unicast(peer(PORT)), false));
    }

    #[test]
    fn a_legacy_unicast_query_is_answered_directly() {
        let mut q = query(SERVICE, Rtype::PTR, 1);
        q.header.id = 777;
        let r = answer(&q, peer(40000), &ad(), &V4, &V6).unwrap();
        assert_eq!(r.to, Destination::Unicast(peer(40000)));
        assert_eq!(r.message.header.id, 777);
        assert_eq!(r.message.questions, q.questions);
        let all: Vec<&ResourceRecord> = r
            .message
            .answers
            .iter()
            .chain(&r.message.additional)
            .collect();
        assert!(all.iter().all(|x| x.ttl <= 10 && x.class == Rclass::IN));
    }

    #[test]
    fn known_answers_suppress_and_others_are_ignored() {
        let mut q = query(SERVICE, Rtype::PTR, 1);
        let mut have = ptr_record(&ad(), Ttl::Normal).unwrap();
        have.ttl = 4000;
        q.answers.push(have.clone());
        assert!(answer(&q, peer(PORT), &ad(), &V4, &V6).is_none());
        q.answers[0].ttl = 100;
        assert!(
            answer(&q, peer(PORT), &ad(), &V4, &V6).is_some(),
            "stale: answer again"
        );

        assert!(
            answer(
                &query("_http._tcp.local.", Rtype::PTR, 1),
                peer(PORT),
                &ad(),
                &V4,
                &V6
            )
            .is_none()
        );
        assert!(
            answer(
                &query("someone.local.", Rtype::A, 1),
                peer(PORT),
                &ad(),
                &V4,
                &V6
            )
            .is_none()
        );
        assert!(answer(&query(SERVICE, Rtype::A, 1), peer(PORT), &ad(), &V4, &V6).is_none());
        let mut response = query(SERVICE, Rtype::PTR, 1);
        response.header.qr = true;
        assert!(answer(&response, peer(PORT), &ad(), &V4, &V6).is_none());
    }

    #[test]
    fn the_service_type_enumeration_and_the_host_are_answered() {
        let r = answer(&query(META, Rtype::PTR, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(r.message.answers[0].rdata, Rdata::Ptr(name(SERVICE)));
        assert!(r.delay);

        let host = "netronym-0badc0de.local.";
        let a = answer(&query(host, Rtype::A, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!((a.message.answers.len(), a.delay), (1, false));
        assert_eq!(a.message.answers[0].rdata, Rdata::A(V4[0]));
        let aaaa = answer(&query(host, Rtype::AAAA, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(aaaa.message.answers[0].rdata, Rdata::Aaaa(V6[0]));
        let any = answer(&query(host, Rtype::ANY, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(any.message.answers.len(), 2);

        let inst = "Netronym-0badc0de._netronym._tcp.local.";
        let srv = answer(&query(inst, Rtype::SRV, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(srv.message.answers[0].rtype, Rtype::SRV);
        assert_eq!(srv.message.additional.len(), 2, "the addresses come along");
        let txt_ = answer(&query(inst, Rtype::TXT, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(txt_.message.answers[0].rtype, Rtype::TXT);
    }

    #[test]
    fn listeners_decide_the_addresses_advertised() {
        let mut a = ad();
        let ips = |l: &[&str]| {
            l.iter()
                .map(|x| x.parse().unwrap())
                .collect::<Vec<IpAddr>>()
        };
        a.listen_ips = ips(&["192.0.2.1"]);
        let here = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        assert_eq!(addresses_for(&a, &here, &V6), Some((vec![here[0]], vec![])));
        assert_eq!(addresses_for(&a, &V4, &V6), None);
        a.listen_ips = ips(&["0.0.0.0"]);
        assert_eq!(addresses_for(&a, &V4, &V6), Some((V4.to_vec(), vec![])));
        // `[::]` alone is IPv6-only.
        a.listen_ips = ips(&["::"]);
        assert_eq!(addresses_for(&a, &V4, &V6), Some((vec![], V6.to_vec())));
        // The default pair gives both families.
        a.listen_ips = ips(&["0.0.0.0", "::"]);
        assert_eq!(
            addresses_for(&a, &V4, &V6),
            Some((V4.to_vec(), V6.to_vec()))
        );
        a.listen_ips = ips(&["fd00::10"]);
        assert_eq!(addresses_for(&a, &V4, &V6), Some((vec![], V6.to_vec())));
        // Specific addresses add up, once each, alongside a wildcard.
        a.listen_ips = ips(&[
            "192.0.2.1",
            "fd00::10",
            "192.0.2.2",
            "192.0.2.1",
            "198.51.100.1",
        ]);
        assert_eq!(
            addresses_for(&a, &here, &V6),
            Some((here.to_vec(), V6.to_vec()))
        );
        a.listen_ips = ips(&["192.0.2.2", "::"]);
        assert_eq!(
            addresses_for(&a, &here, &V6),
            Some((vec![here[1]], V6.to_vec()))
        );
        a.listen_ips = ips(&["0.0.0.0", "192.0.2.1"]);
        assert_eq!(addresses_for(&a, &here, &V6), Some((here.to_vec(), vec![])));
        a.listen_ips = ips(&["::ffff:192.0.2.1"]);
        assert_eq!(addresses_for(&a, &here, &V6), Some((vec![here[0]], vec![])));
    }

    #[test]
    fn repeated_questions_do_not_amplify() {
        let inst = "Netronym-0badc0de._netronym._tcp.local.";
        let one = query(inst, Rtype::ANY, 1).questions[0].clone();
        let unknown = query("nobody.local.", Rtype::A, 1).questions[0].clone();
        let mut q = Message {
            questions: vec![one; MAX_QUESTIONS],
            ..Message::default()
        };
        let once = answer(&query(inst, Rtype::ANY, 1), peer(PORT), &ad(), &V4, &V6).unwrap();
        let r = answer(&q, peer(PORT), &ad(), &V4, &V6).unwrap();
        assert_eq!(r.message.answers.len(), 2, "SRV and TXT once");
        assert_eq!(r.message.answers, once.message.answers);
        for list in [&r.message.answers, &r.message.additional] {
            assert!(list.iter().enumerate().all(|(i, x)| !list[..i].contains(x)));
        }
        assert_eq!(
            r.message.to_wire().unwrap().len(),
            once.message.to_wire().unwrap().len()
        );

        // A legacy reply echoes each answered question once, and not the unanswered ones.
        q.header.id = 9;
        q.questions[MAX_QUESTIONS - 1] = unknown;
        let r = answer(&q, peer(40000), &ad(), &V4, &V6).unwrap();
        assert_eq!(r.message.questions.len(), 1);
        assert_eq!(r.message.questions[0].name, name(inst));
        assert!(r.message.to_wire().unwrap().len() < 512);

        // Too many questions: dropped.
        q.questions = vec![q.questions[0].clone(); MAX_QUESTIONS + 1];
        assert!(answer(&q, peer(PORT), &ad(), &V4, &V6).is_none());
    }

    #[test]
    fn unicast_goes_only_to_the_link() {
        let mut i = Iface {
            index: 1,
            v4: vec![Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(198, 51, 100, 1)],
            prefixes: vec![24, 16],
            v6: Vec::new(),
        };
        assert!(i.on_link("192.0.2.99".parse().unwrap()));
        assert!(i.on_link("198.51.7.7".parse().unwrap()));
        assert!(!i.on_link("192.0.3.1".parse().unwrap()));
        assert!(!i.on_link("203.0.113.5".parse().unwrap()));
        assert!(
            i.on_link("169.254.7.7".parse().unwrap()),
            "link-local is on the link"
        );
        assert!(!i.on_link("169.253.7.7".parse().unwrap()));
        i.prefixes = vec![0, 32];
        assert!(
            i.on_link("203.0.113.5".parse().unwrap()),
            "/0 is everything"
        );

        let legacy = query(SERVICE, Rtype::PTR, 1);
        let qu = query(SERVICE, Rtype::PTR, 0x8001);
        // Off-link: a legacy query is dropped; a QU one is answered by multicast.
        assert!(super::answer(&legacy, peer(40000), false, &ad(), &V4, &V6).is_none());
        let r = super::answer(&qu, peer(PORT), false, &ad(), &V4, &V6).unwrap();
        assert_eq!((r.to, r.delay), (Destination::Multicast, true));
        // On-link: both are unicast.
        let r = super::answer(&qu, peer(PORT), true, &ad(), &V4, &V6).unwrap();
        assert_eq!(r.to, Destination::Unicast(peer(PORT)));
        assert!(super::answer(&legacy, peer(40000), true, &ad(), &V4, &V6).is_some());

        // Sources that are never answered.
        for from in [
            SocketAddr::from(([0, 0, 0, 0], 40000)),
            SocketAddr::from(([224, 0, 0, 251], 40000)),
            SocketAddr::from(([0, 0, 0, 0], PORT)),
            peer(0),
        ] {
            assert!(super::answer(&legacy, from, true, &ad(), &V4, &V6).is_none());
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn answers_announcements_and_goodbyes_over_sockets() {
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::net::UdpSocket;

        use super::linux::testkit::{Loop, run_loop};

        let ours = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let theirs = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let w = Loop {
            sock: ours.clone(),
            peer: theirs.local_addr().unwrap(),
            ifaces: vec![Iface {
                index: 1,
                v4: vec![Ipv4Addr::new(127, 0, 0, 1)],
                prefixes: vec![8],
                v6: Vec::new(),
            }],
        };
        let (tx, rx) = watch::channel(Some(ad()));
        let (stop, stop_rx) = oneshot::channel();
        let task = tokio::spawn(run_loop(w, rx, stop_rx));
        let mut buf = vec![0u8; 2000];
        let mut next = async |theirs: &UdpSocket| {
            let (n, _) = tokio::time::timeout(Duration::from_secs(5), theirs.recv_from(&mut buf))
                .await
                .expect("a packet")
                .unwrap();
            Message::from_wire(&buf[..n]).unwrap()
        };

        // At start: announced, twice.
        for _ in 0..2 {
            let m = next(&theirs).await;
            assert!(m.header.qr && m.header.aa && m.answers.len() >= 5, "{m:?}");
            assert!(m.answers.iter().all(|r| r.ttl > 0));
        }
        // A legacy query (from the test socket's own port) is answered to it, directly.
        let mut q = query(SERVICE, Rtype::PTR, 1);
        q.header.id = 4242;
        theirs
            .send_to(&q.to_wire().unwrap(), ours.local_addr().unwrap())
            .await
            .unwrap();
        let m = next(&theirs).await;
        assert_eq!(m.header.id, 4242);
        assert_eq!(
            m.answers[0].rdata,
            Rdata::Ptr(name("Netronym-0badc0de._netronym._tcp.local."))
        );

        // A change is announced again.
        let mut changed = ad();
        changed.port = 9000;
        tx.send(Some(changed)).unwrap();
        let m = next(&theirs).await;
        let srv = m.answers.iter().find(|r| r.rtype == Rtype::SRV).unwrap();
        assert!(matches!(&srv.rdata, Rdata::Srv(s) if s.port == 9000));

        // And withdrawn on shutdown.
        let _ = stop.send(());
        loop {
            let m = next(&theirs).await;
            if m.answers.iter().all(|r| r.ttl == 0) {
                break;
            }
        }
        task.await.unwrap();
    }
}
