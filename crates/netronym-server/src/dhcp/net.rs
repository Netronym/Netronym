//! The DHCP socket (Linux): UDP with `IP_PKTINFO`, so each request carries the interface and
//! local address it arrived on, and broadcast replies leave through that interface.

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    ControlMessage, ControlMessageOwned, MsgFlags, SockaddrIn, recvmsg, sendmsg, setsockopt,
    sockopt,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// Where a request came in.
#[derive(Debug, Clone, Copy)]
pub struct Arrival {
    pub from: SocketAddrV4,
    pub ifindex: u32,
    /// The local address the packet was for (`ipi_spec_dst`).
    pub local: Ipv4Addr,
}

/// An IPv4 address of a local interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfAddr {
    pub ifindex: u32,
    pub address: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub name: String,
}

/// Binds the DHCP socket on `bind:port`.
pub fn bind(bind: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    s.set_reuse_address(true)?;
    s.set_broadcast(true)?;
    setsockopt(&s, sockopt::Ipv4PacketInfo, &true).map_err(io::Error::from)?;
    s.set_nonblocking(true)?;
    let addr = SocketAddrV4::new(bind, port);
    s.bind(&addr.into())
        .map_err(|e| crate::listener::bind_error(addr.into(), e))?;
    UdpSocket::from_std(s.into())
}

/// Receives one datagram with its arrival information.
pub async fn recv(sock: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, Arrival)> {
    sock.async_io(Interest::READABLE, || {
        let mut iov = [io::IoSliceMut::new(buf)];
        let mut cmsg = nix::cmsg_space!(nix::libc::in_pktinfo);
        let msg = recvmsg::<SockaddrIn>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        )
        .map_err(io::Error::from)?;
        let from = msg
            .address
            .map(|a| SocketAddrV4::new(a.ip(), a.port()))
            .unwrap_or_else(|| SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
        let mut ifindex = 0;
        let mut local = Ipv4Addr::UNSPECIFIED;
        for c in msg.cmsgs().map_err(io::Error::from)? {
            if let ControlMessageOwned::Ipv4PacketInfo(p) = c {
                ifindex = p.ipi_ifindex as u32;
                local = Ipv4Addr::from(u32::from_be(p.ipi_spec_dst.s_addr));
            }
        }
        Ok((
            msg.bytes,
            Arrival {
                from,
                ifindex,
                local,
            },
        ))
    })
    .await
}

/// Sends `data` to `to`, out of interface `ifindex` from `source` (for broadcasts).
pub async fn send_via(
    sock: &UdpSocket,
    data: &[u8],
    to: SocketAddrV4,
    ifindex: u32,
    source: Ipv4Addr,
) -> io::Result<()> {
    let info = nix::libc::in_pktinfo {
        ipi_ifindex: ifindex as i32,
        ipi_spec_dst: nix::libc::in_addr {
            s_addr: u32::from(source).to_be(),
        },
        ipi_addr: nix::libc::in_addr { s_addr: 0 },
    };
    let dest = SockaddrIn::from(to);
    sock.async_io(Interest::WRITABLE, || {
        let iov = [io::IoSlice::new(data)];
        let cmsgs = [ControlMessage::Ipv4PacketInfo(&info)];
        sendmsg(
            sock.as_raw_fd(),
            &iov,
            &cmsgs,
            MsgFlags::empty(),
            Some(&dest),
        )
        .map(|_| ())
        .map_err(io::Error::from)
    })
    .await
}

/// The IPv4 addresses of the local interfaces.
pub fn interfaces() -> Vec<IfAddr> {
    let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in addrs {
        let (Some(addr), Some(mask)) = (
            a.address.as_ref().and_then(|s| s.as_sockaddr_in()),
            a.netmask.as_ref().and_then(|s| s.as_sockaddr_in()),
        ) else {
            continue;
        };
        let Ok(ifindex) = nix::net::if_::if_nametoindex(a.interface_name.as_str()) else {
            continue;
        };
        out.push(IfAddr {
            ifindex,
            address: addr.ip(),
            mask: mask.ip(),
            name: a.interface_name.clone(),
        });
    }
    out
}

/// A DHCP server that answered a probe.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ProbeAnswer {
    /// The server identifier (option 54), else the sender.
    pub server: String,
    /// The address it offered.
    pub offered: String,
}

/// Broadcasts a DISCOVER from port 68 out of the interface holding `local` and collects the
/// OFFERs that arrive within `wait` (other DHCP servers on that network). The client hardware
/// address is random and locally administered, so no real client's lease is touched; this
/// server's own scope may make a short-lived offer to it.
pub async fn probe(local: Ipv4Addr, wait: std::time::Duration) -> io::Result<Vec<ProbeAnswer>> {
    let ifindex = interfaces()
        .into_iter()
        .find(|i| i.address == local)
        .map(|i| i.ifindex)
        .ok_or_else(|| io::Error::other(format!("no interface has the address {local}")))?;
    let sock = bind(Ipv4Addr::UNSPECIFIED, 68)?;
    let mut xid = [0u8; 4];
    let mut mac = [0u8; 6];
    let _ = getrandom::fill(&mut xid);
    let _ = getrandom::fill(&mut mac);
    let xid = u32::from_be_bytes(xid);
    let wire = probe_discover(xid, mac).map_err(io::Error::other)?;
    send_via(
        &sock,
        &wire,
        SocketAddrV4::new(Ipv4Addr::BROADCAST, 67),
        ifindex,
        local,
    )
    .await?;
    let mut out: Vec<ProbeAnswer> = Vec::new();
    let mut buf = vec![0u8; 1500];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok((n, arrival))) = tokio::time::timeout_at(deadline, recv(&sock, &mut buf)).await
    {
        if let Some(a) = probe_answer(&buf[..n], xid, *arrival.from.ip())
            && !out.contains(&a)
        {
            out.push(a);
        }
    }
    Ok(out)
}

/// The probe's DISCOVER: broadcast flag set, a locally administered `mac`.
pub(super) fn probe_discover(xid: u32, mut mac: [u8; 6]) -> Result<Vec<u8>, String> {
    use netronym_dhcp::options::DhcpOption;
    mac[0] = (mac[0] & 0xfe) | 0x02;
    let mut m = netronym_dhcp::Message {
        op: netronym_dhcp::message::BOOTREQUEST,
        htype: 1,
        xid,
        flags: 0x8000,
        chaddr: mac.to_vec(),
        ..netronym_dhcp::Message::default()
    };
    m.options
        .set(DhcpOption::MessageType(
            netronym_dhcp::MessageType::Discover,
        ))
        .map_err(|e| e.to_string())?;
    m.encode(576).map_err(|e| e.to_string())
}

/// An OFFER answering the probe `xid`, from `sender`.
pub(super) fn probe_answer(data: &[u8], xid: u32, sender: Ipv4Addr) -> Option<ProbeAnswer> {
    let reply = netronym_dhcp::Message::parse(data).ok()?;
    if reply.xid != xid || reply.message_type() != Some(netronym_dhcp::MessageType::Offer) {
        return None;
    }
    Some(ProbeAnswer {
        server: reply.server_id().unwrap_or(sender).to_string(),
        offered: reply.yiaddr.to_string(),
    })
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn a_server_answers_the_probe() {
        let wire = probe_discover(0x1234_5678, [1, 2, 3, 4, 5, 6]).unwrap();
        let discover = netronym_dhcp::Message::parse(&wire).unwrap();
        assert_eq!(discover.flags, 0x8000);
        assert_eq!(
            discover.chaddr[0] & 0x03,
            0x02,
            "locally administered, unicast"
        );
        // Another DHCP server (this crate's own scope plays it) answers with an OFFER.
        let config: netronym_dhcp::ScopeConfig = toml::from_str(
            "name = \"lan\"\nrange = [\"192.168.1.100\", \"192.168.1.199\"]\nsubnet_mask = \"255.255.255.0\"\n",
        )
        .unwrap();
        let mut other =
            netronym_dhcp::Scope::new(netronym_dhcp::ScopeSettings::new(&config).unwrap());
        let server = Ipv4Addr::new(192, 168, 1, 254);
        let offer = other.process(&discover, server, 1_000).reply.unwrap();
        let bytes = offer.encode(576).unwrap();
        let a = probe_answer(&bytes, 0x1234_5678, Ipv4Addr::new(192, 168, 1, 9)).unwrap();
        assert_eq!(
            a,
            ProbeAnswer {
                server: "192.168.1.254".into(),
                offered: "192.168.1.100".into()
            }
        );
        assert!(
            probe_answer(&bytes, 1, server).is_none(),
            "another transaction"
        );
        assert!(
            probe_answer(&wire, 0x1234_5678, server).is_none(),
            "not an offer"
        );
    }
}
