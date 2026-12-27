//! The kernel's neighbour table over rtnetlink (`RTM_GETNEIGH` dump, IPv4 and IPv6).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::AsRawFd;

use nix::sys::socket::{
    AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, recv, sendto,
    setsockopt, socket, sockopt,
};
use nix::sys::time::TimeVal;

use super::Mac;

const RTM_NEWNEIGH: u16 = 28;
const RTM_GETNEIGH: u16 = 30;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_DUMP: u16 = 0x300;
const NDA_DST: u16 = 1;
const NDA_LLADDR: u16 = 2;
const NUD_INCOMPLETE: u16 = 0x01;
const NUD_FAILED: u16 = 0x20;
const NUD_NOARP: u16 = 0x40;
const HEADER: usize = 16;
const NDMSG: usize = 12;

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_ne_bytes([b[i], b[i + 1]])
}

fn u32_at(b: &[u8], i: usize) -> u32 {
    u32::from_ne_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

fn align(n: usize) -> usize {
    (n + 3) & !3
}

pub(super) fn neighbours() -> std::io::Result<Vec<(IpAddr, Mac)>> {
    let fd = socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        SockProtocol::NetlinkRoute,
    )?;
    setsockopt(&fd, sockopt::ReceiveTimeout, &TimeVal::new(2, 0))?;
    let mut req = Vec::with_capacity(HEADER + NDMSG);
    req.extend_from_slice(&((HEADER + NDMSG) as u32).to_ne_bytes());
    req.extend_from_slice(&RTM_GETNEIGH.to_ne_bytes());
    req.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req.extend_from_slice(&1u32.to_ne_bytes());
    req.extend_from_slice(&0u32.to_ne_bytes());
    req.extend_from_slice(&[0; NDMSG]);
    sendto(
        fd.as_raw_fd(),
        &req,
        &NetlinkAddr::new(0, 0),
        MsgFlags::empty(),
    )?;
    let mut out = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = recv(fd.as_raw_fd(), &mut buf, MsgFlags::empty())?;
        if n == 0 || parse(&buf[..n], &mut out)? {
            return Ok(out);
        }
    }
}

/// Parses one datagram of the dump into `out`; returns whether the dump is complete.
pub(super) fn parse(mut buf: &[u8], out: &mut Vec<(IpAddr, Mac)>) -> std::io::Result<bool> {
    while buf.len() >= HEADER {
        let len = u32_at(buf, 0) as usize;
        if len < HEADER || len > buf.len() {
            break;
        }
        let kind = u16_at(buf, 4);
        let body = &buf[HEADER..len];
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR if body.len() >= 4 => {
                let errno = u32_at(body, 0) as i32;
                if errno != 0 {
                    return Err(std::io::Error::from_raw_os_error(-errno));
                }
            }
            RTM_NEWNEIGH if body.len() >= NDMSG => {
                if let Some(e) = entry(body) {
                    out.push(e);
                }
            }
            _ => {}
        }
        buf = &buf[align(len).min(buf.len())..];
    }
    Ok(false)
}

fn entry(body: &[u8]) -> Option<(IpAddr, Mac)> {
    let state = u16_at(body, 8);
    if state == 0 || state & (NUD_INCOMPLETE | NUD_FAILED | NUD_NOARP) != 0 {
        return None;
    }
    let (mut ip, mut mac) = (None, None);
    let mut attrs = &body[NDMSG..];
    while attrs.len() >= 4 {
        let alen = u16_at(attrs, 0) as usize;
        if alen < 4 || alen > attrs.len() {
            break;
        }
        let kind = u16_at(attrs, 2) & 0x3fff;
        let data = &attrs[4..alen];
        match (kind, data.len()) {
            (NDA_DST, 4) => {
                ip = Some(IpAddr::V4(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                )))
            }
            (NDA_DST, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(data);
                ip = Some(IpAddr::V6(Ipv6Addr::from(o)));
            }
            (NDA_LLADDR, _) => mac = Mac::new(data),
            _ => {}
        }
        attrs = &attrs[align(alen).min(attrs.len())..];
    }
    Some((ip?, mac?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attr(kind: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ((4 + data.len()) as u16).to_ne_bytes().to_vec();
        v.extend_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(data);
        v.resize(align(v.len()), 0);
        v
    }

    fn message(kind: u16, body: &[u8]) -> Vec<u8> {
        let mut v = ((HEADER + body.len()) as u32).to_ne_bytes().to_vec();
        v.extend_from_slice(&kind.to_ne_bytes());
        v.extend_from_slice(&[0; 10]);
        v.extend_from_slice(body);
        v
    }

    fn neigh(state: u16, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![0u8; NDMSG];
        body[8..10].copy_from_slice(&state.to_ne_bytes());
        for a in attrs {
            body.extend_from_slice(a);
        }
        message(RTM_NEWNEIGH, &body)
    }

    #[test]
    fn dump() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let mut buf = neigh(
            0x02,
            &[attr(NDA_DST, &[192, 168, 1, 10]), attr(NDA_LLADDR, &mac)],
        );
        // Incomplete and without a link-layer address: skipped.
        buf.extend(neigh(NUD_INCOMPLETE, &[attr(NDA_DST, &[192, 168, 1, 11])]));
        buf.extend(neigh(0x04, &[attr(NDA_DST, &[192, 168, 1, 12])]));
        let v6: Ipv6Addr = "fe80::1".parse().unwrap();
        buf.extend(neigh(
            0x80,
            &[attr(NDA_DST, &v6.octets()), attr(NDA_LLADDR, &mac)],
        ));
        let mut out = Vec::new();
        assert!(!parse(&buf, &mut out).unwrap());
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, IpAddr::from([192, 168, 1, 10]));
        assert_eq!(out[0].1.to_string(), "aa:bb:cc:dd:ee:01");
        assert_eq!(out[1].0, IpAddr::V6(v6));
        assert!(parse(&message(NLMSG_DONE, &[0; 4]), &mut out).unwrap());
        assert!(parse(&message(NLMSG_ERROR, &(-1i32).to_ne_bytes()), &mut out).is_err());
        // Truncated input stops quietly.
        assert!(!parse(&buf[..20], &mut out).unwrap());
    }

    #[test]
    fn live_table() {
        // Works wherever netlink does; the table may be empty.
        let _ = neighbours();
    }
}
