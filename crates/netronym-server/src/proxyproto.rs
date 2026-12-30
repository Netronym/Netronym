//! PROXY protocol v1 and v2 (HAProxy's specification).
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/ProxyProtocol/ProxyProtocolStream.cs`
//! (GPL-3.0), translated to Rust and modified.
//!
//! A load balancer puts a header naming the client in front of the connection (TCP) or of every
//! datagram (UDP, v2 only in practice). `LOCAL` (v2) and `UNKNOWN` (v1) headers, and address
//! families other than IPv4 and IPv6, keep the proxy as the client. TLVs are skipped.
//!
//! The whole v2 header length is honoured, including headers over 256 bytes, which TLVs can
//! reach.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// The longest v1 header, CRLF included.
const V1_MAX: usize = 107;

/// A parsed header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyHeader {
    /// The client; `None` keeps the proxy as the client.
    pub source: Option<SocketAddr>,
    /// Bytes the header took.
    pub len: usize,
}

/// Why a header is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("PROXY protocol: {0}")]
pub struct ProxyError(String);

fn err<T>(msg: impl Into<String>) -> Result<T, ProxyError> {
    Err(ProxyError(msg.into()))
}

/// Parses a header at the start of `buf`; `Ok(None)` when more data is needed.
pub fn parse(buf: &[u8]) -> Result<Option<ProxyHeader>, ProxyError> {
    if buf.starts_with(b"PROXY ") {
        return parse_v1(buf);
    }
    let sig = buf.len().min(12);
    if buf[..sig] != V2_SIGNATURE[..sig] {
        if buf.len() >= 6 || !b"PROXY ".starts_with(buf) {
            return err("no PROXY protocol header");
        }
        return Ok(None);
    }
    if buf.len() < 16 {
        return Ok(None);
    }
    parse_v2(buf)
}

fn parse_v1(buf: &[u8]) -> Result<Option<ProxyHeader>, ProxyError> {
    let Some(end) = buf.windows(2).take(V1_MAX - 1).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX {
            err("v1 header too long")
        } else {
            Ok(None)
        };
    };
    let line = std::str::from_utf8(&buf[..end]).or_else(|_| err("v1 header is not ASCII"))?;
    let f: Vec<&str> = line.split(' ').collect();
    let len = end + 2;
    match f.get(1).copied() {
        Some("UNKNOWN") => Ok(Some(ProxyHeader { source: None, len })),
        Some(family @ ("TCP4" | "TCP6")) if f.len() == 6 => {
            let src: IpAddr = f[2]
                .parse()
                .or_else(|_| err(format!("bad source address {:?}", f[2])))?;
            let _: IpAddr = f[3]
                .parse()
                .or_else(|_| err(format!("bad destination address {:?}", f[3])))?;
            if src.is_ipv4() != (family == "TCP4") {
                return err(format!("{family} with address {src}"));
            }
            let port: u16 = f[4]
                .parse()
                .or_else(|_| err(format!("bad source port {:?}", f[4])))?;
            let _: u16 = f[5]
                .parse()
                .or_else(|_| err(format!("bad destination port {:?}", f[5])))?;
            Ok(Some(ProxyHeader {
                source: Some(SocketAddr::new(src, port)),
                len,
            }))
        }
        _ => err(format!("bad v1 header {line:?}")),
    }
}

fn parse_v2(buf: &[u8]) -> Result<Option<ProxyHeader>, ProxyError> {
    let version = buf[12] >> 4;
    let command = buf[12] & 0x0F;
    if version != 2 {
        return err(format!("unsupported version {version}"));
    }
    let addr_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    let len = 16 + addr_len;
    if buf.len() < len {
        return Ok(None);
    }
    let a = &buf[16..len];
    let source = match (command, buf[13] >> 4) {
        (0, _) => None,
        (1, 1) if a.len() >= 12 => {
            let ip = Ipv4Addr::new(a[0], a[1], a[2], a[3]);
            Some(SocketAddr::new(
                IpAddr::V4(ip),
                u16::from_be_bytes([a[8], a[9]]),
            ))
        }
        (1, 2) if a.len() >= 36 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&a[..16]);
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(b)),
                u16::from_be_bytes([a[32], a[33]]),
            ))
        }
        (1, 1 | 2) => return err("address block too short"),
        (1, _) => None,
        (c, _) => return err(format!("unsupported command {c}")),
    };
    Ok(Some(ProxyHeader { source, len }))
}

/// Reads exactly the header from the start of a stream, leaving the data after it unread.
pub async fn read_header<S: AsyncRead + Unpin>(s: &mut S) -> Result<ProxyHeader, ProxyError> {
    let io = |e: std::io::Error| ProxyError(e.to_string());
    let mut buf = vec![0u8; 6];
    s.read_exact(&mut buf).await.map_err(io)?;
    if buf.starts_with(b"PROXY ") {
        // v1: up to the CRLF, a byte at a time (once per connection).
        while !buf.ends_with(b"\r\n") {
            if buf.len() >= V1_MAX {
                return err("v1 header too long");
            }
            buf.push(s.read_u8().await.map_err(io)?);
        }
    } else {
        buf.resize(16, 0);
        s.read_exact(&mut buf[6..]).await.map_err(io)?;
        if buf[..12] != V2_SIGNATURE {
            return err("no PROXY protocol header");
        }
        let addr_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
        buf.resize(16 + addr_len, 0);
        s.read_exact(&mut buf[16..]).await.map_err(io)?;
    }
    parse(&buf)?.ok_or_else(|| ProxyError("incomplete header".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(command: u8, family_proto: u8, addresses: &[u8]) -> Vec<u8> {
        let mut h = V2_SIGNATURE.to_vec();
        h.push(0x20 | command);
        h.push(family_proto);
        h.extend_from_slice(&(addresses.len() as u16).to_be_bytes());
        h.extend_from_slice(addresses);
        h
    }

    #[test]
    fn version1() {
        let h = b"PROXY TCP4 192.0.2.7 198.51.100.1 56324 53\r\nDNS";
        assert_eq!(
            parse(h).unwrap(),
            Some(ProxyHeader {
                source: Some("192.0.2.7:56324".parse().unwrap()),
                len: 44
            })
        );
        let h = b"PROXY TCP6 2001:db8::7 2001:db8::1 1000 53\r\n";
        assert_eq!(
            parse(h).unwrap().unwrap().source,
            Some("[2001:db8::7]:1000".parse().unwrap())
        );
        assert_eq!(
            parse(b"PROXY UNKNOWN\r\n").unwrap(),
            Some(ProxyHeader {
                source: None,
                len: 15
            })
        );
        assert_eq!(parse(b"PROXY TCP4 192.0.2.7").unwrap(), None);
        assert_eq!(parse(b"PRO").unwrap(), None);
        for bad in [
            &b"PROXY TCP4 2001:db8::7 192.0.2.1 1 2\r\n"[..],
            b"PROXY TCP4 x y 1 2\r\n",
            b"PROXY UDP4 1.2.3.4 1.2.3.4 1 2\r\n",
            b"GET / HTTP/1.1\r\n",
        ] {
            assert!(parse(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
        assert!(
            parse(&b"PROXY x".repeat(20)).is_err(),
            "no CRLF within the v1 limit"
        );
    }

    #[test]
    fn version2() {
        let v4 = [192, 0, 2, 7, 198, 51, 100, 1, 0xDC, 0x04, 0, 53];
        let h = v2(1, 0x12, &v4);
        assert_eq!(
            parse(&h).unwrap(),
            Some(ProxyHeader {
                source: Some("192.0.2.7:56324".parse().unwrap()),
                len: 28
            })
        );
        // With TLVs past 256 bytes.
        let mut long = v4.to_vec();
        long.extend(std::iter::repeat_n(0u8, 400));
        assert_eq!(parse(&v2(1, 0x11, &long)).unwrap().unwrap().len, 16 + 412);
        let mut v6 = vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7];
        v6.extend([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x03, 0xE8, 0, 53,
        ]);
        assert_eq!(
            parse(&v2(1, 0x21, &v6)).unwrap().unwrap().source,
            Some("[2001:db8::7]:1000".parse().unwrap())
        );
        assert_eq!(
            parse(&v2(0, 0x00, &[])).unwrap(),
            Some(ProxyHeader {
                source: None,
                len: 16
            })
        );
        assert_eq!(
            parse(&v2(1, 0x31, &[0; 216])).unwrap().unwrap().source,
            None,
            "unix socket: the proxy"
        );
        assert_eq!(parse(&h[..20]).unwrap(), None);
        assert!(parse(&v2(1, 0x11, &v4[..8])).is_err());
        assert!(parse(&v2(2, 0x11, &v4)).is_err());
        let mut v1_version = h.clone();
        v1_version[12] = 0x11;
        assert!(parse(&v1_version).is_err());
    }

    #[tokio::test]
    async fn stream_reading_stops_at_the_header() {
        for header in [
            b"PROXY UNKNOWN\r\n".to_vec(),
            v2(1, 0x11, &[192, 0, 2, 7, 198, 51, 100, 1, 0, 1, 0, 53]),
        ] {
            let mut data = header.clone();
            data.extend_from_slice(b"\x00\x05hello");
            let mut r = &data[..];
            let h = read_header(&mut r).await.unwrap();
            assert_eq!(h.len, header.len());
            assert_eq!(r, b"\x00\x05hello");
        }
        let mut bad = &b"\x00\x1d not a proxy header at all"[..];
        assert!(read_header(&mut bad).await.is_err());
    }
}
