//! ICMP echo ("ping") over unprivileged ping sockets, for health checks and DHCP conflict
//! detection.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// An ICMP echo over an unprivileged ping socket (Linux `net.ipv4.ping_group_range`).
pub async fn ping(ip: IpAddr, timeout: Duration) -> Result<(), String> {
    use socket2::{Domain, Protocol, Socket, Type};
    let (domain, proto, request, reply) = match ip {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8u8, 0u8),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128u8, 129u8),
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(proto)).map_err(|e| {
        format!("ping is unavailable ({e}); allow unprivileged ping (sysctl net.ipv4.ping_group_range) or use a tcp health check")
    })?;
    socket.set_nonblocking(true).map_err(|e| e.to_string())?;
    let socket = tokio::net::UdpSocket::from_std(std::net::UdpSocket::from(socket))
        .map_err(|e| e.to_string())?;
    let mut packet = vec![request, 0, 0, 0, 0, 0, 0, 1];
    packet.extend_from_slice(b"netronym");
    if ip.is_ipv4() {
        let sum = checksum(&packet);
        packet[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    socket
        .send_to(&packet, SocketAddr::new(ip, 0))
        .await
        .map_err(|e| e.to_string())?;
    let wait = async {
        let mut buf = [0u8; 1500];
        loop {
            let (len, from) = socket
                .recv_from(&mut buf)
                .await
                .map_err(|e| e.to_string())?;
            if from.ip() == ip && len >= 8 && buf[0] == reply {
                return Ok(());
            }
        }
    };
    tokio::time::timeout(timeout, wait)
        .await
        .map_err(|_| "TimedOut".to_string())?
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in data.chunks(2) {
        sum += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksums() {
        assert_eq!(checksum(&[8, 0, 0, 0, 0, 0, 0, 1]), !0x0801);
    }

    #[tokio::test]
    async fn ping_loopback() {
        // Works where unprivileged ping sockets are allowed; elsewhere it says why.
        match ping(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            Duration::from_secs(2),
        )
        .await
        {
            Ok(()) => {}
            Err(e) => assert!(e.starts_with("ping is unavailable"), "{e}"),
        }
    }
}
