//! Outbound SOCKS5 and HTTP CONNECT proxies.
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Proxy/{NetProxy,HttpProxy,SocksProxy,NetProxyBypassItem,SocksProxyUdpAssociateHandler}.cs`. SOCKS5 (RFC 1928, RFC 1929 username/password) carries TCP
//! and, when the proxy supports UDP ASSOCIATE, UDP and QUIC. HTTP proxies only carry TCP, so UDP
//! queries through them are upgraded to TCP. Destinations on the bypass list (by default loopback,
//! link-local and `localhost`) are connected to directly.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::OnceCell;

use crate::address::{DomainEndpoint, Endpoint};
use crate::error::ClientError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProxyKind {
    Http,
    Socks5,
}

/// SOCKS5 reply code for "command not supported" (RFC 1928 section 6).
const SOCKS_COMMAND_NOT_SUPPORTED: u8 = 7;

/// One bypass entry: an address, a network in CIDR form, or a domain (matching subdomains too).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BypassItem {
    Ip(IpAddr),
    Network(IpAddr, u8),
    Domain(String),
}

impl BypassItem {
    pub fn parse(value: &str) -> Result<Self, ClientError> {
        let value = value.trim();
        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(BypassItem::Ip(ip));
        }
        if let Some((addr, prefix)) = value.split_once('/') {
            let ip: IpAddr = addr
                .parse()
                .map_err(|_| ClientError::Proxy(format!("invalid bypass value: {value}")))?;
            let prefix: u8 = prefix
                .parse()
                .ok()
                .filter(|p| *p <= if ip.is_ipv4() { 32 } else { 128 })
                .ok_or_else(|| ClientError::Proxy(format!("invalid bypass value: {value}")))?;
            let full = if ip.is_ipv4() { 32 } else { 128 };
            return Ok(if prefix == full {
                BypassItem::Ip(ip)
            } else {
                BypassItem::Network(ip, prefix)
            });
        }
        let valid = !value.is_empty()
            && value.len() <= 253
            && value.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
            });
        if valid {
            Ok(BypassItem::Domain(value.to_ascii_lowercase()))
        } else {
            Err(ClientError::Proxy(format!("invalid bypass value: {value}")))
        }
    }

    pub fn matches(&self, ep: &Endpoint) -> bool {
        match (self, ep) {
            (BypassItem::Ip(ip), Endpoint::Ip(a)) => *ip == a.ip(),
            (BypassItem::Network(net, prefix), Endpoint::Ip(a)) => {
                in_network(a.ip(), *net, *prefix)
            }
            (BypassItem::Domain(d), Endpoint::Domain(de)) => {
                let host = de.host.to_ascii_lowercase();
                host == *d || host.ends_with(&format!(".{d}"))
            }
            _ => false,
        }
    }
}

fn in_network(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

impl fmt::Display for BypassItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BypassItem::Ip(ip) => write!(f, "{ip}"),
            BypassItem::Network(ip, p) => write!(f, "{ip}/{p}"),
            BypassItem::Domain(d) => f.write_str(d),
        }
    }
}

/// The default bypass list.
pub fn default_bypass_list() -> Vec<BypassItem> {
    vec![
        BypassItem::Network(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8),
        BypassItem::Network(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16),
        BypassItem::Network(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10),
        BypassItem::Ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        BypassItem::Domain("localhost".into()),
    ]
}

/// A configured proxy server.
#[derive(Debug)]
pub struct Proxy {
    kind: ProxyKind,
    server: Endpoint,
    credentials: Option<(String, String)>,
    bypass: Vec<BypassItem>,
    udp_available: OnceCell<bool>,
}

impl Proxy {
    pub fn new(kind: ProxyKind, server: Endpoint, credentials: Option<(String, String)>) -> Self {
        Proxy {
            kind,
            server,
            credentials,
            bypass: default_bypass_list(),
            udp_available: OnceCell::new(),
        }
    }

    pub fn with_bypass_list(mut self, bypass: Vec<BypassItem>) -> Self {
        self.bypass = bypass;
        self
    }

    pub fn kind(&self) -> ProxyKind {
        self.kind
    }

    pub fn server(&self) -> &Endpoint {
        &self.server
    }

    pub fn bypass_list(&self) -> &[BypassItem] {
        &self.bypass
    }

    pub fn is_bypassed(&self, ep: &Endpoint) -> bool {
        self.bypass.iter().any(|b| b.matches(ep))
    }

    /// A key identifying this proxy for connection pooling.
    pub fn key(&self) -> String {
        let user = self
            .credentials
            .as_ref()
            .map(|(u, _)| u.as_str())
            .unwrap_or("");
        format!("{:?}://{user}@{}", self.kind, self.server)
    }

    /// Opens a TCP connection to `target` through the proxy (or directly when bypassed).
    pub async fn connect(&self, target: &Endpoint) -> Result<TcpStream, ClientError> {
        if self.is_bypassed(target) {
            return Ok(connect_direct(target).await?);
        }
        let mut s = connect_direct(&self.server).await?;
        s.set_nodelay(true)?;
        match self.kind {
            ProxyKind::Http => self.http_connect(&mut s, target).await?,
            ProxyKind::Socks5 => {
                self.socks_auth(&mut s).await?;
                socks_request(&mut s, 1, target).await?;
            }
        }
        Ok(s)
    }

    async fn http_connect(&self, s: &mut TcpStream, target: &Endpoint) -> Result<(), ClientError> {
        let mut req = format!("CONNECT {target} HTTP/1.0\r\n");
        if let Some((u, p)) = &self.credentials {
            req.push_str(&format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64(format!("{u}:{p}").as_bytes())
            ));
        }
        req.push_str("\r\n");
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            if buf.len() > 8192 || s.read(&mut byte).await? == 0 {
                return Err(ClientError::Proxy(
                    "no valid response from HTTP proxy".into(),
                ));
            }
            buf.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&buf);
        let status_line = text.lines().next().unwrap_or("");
        let mut parts = status_line.splitn(3, ' ');
        let (_, code, reason) = (parts.next(), parts.next(), parts.next().unwrap_or(""));
        match code {
            Some("200") => Ok(()),
            Some("407") => Err(ClientError::Proxy(
                "HTTP proxy authorization required".into(),
            )),
            Some(c) => Err(ClientError::Proxy(format!(
                "HTTP proxy returned {c} {reason}"
            ))),
            None => Err(ClientError::Proxy(format!(
                "invalid HTTP proxy response: {status_line}"
            ))),
        }
    }

    async fn socks_auth(&self, s: &mut TcpStream) -> Result<(), ClientError> {
        let methods: &[u8] = if self.credentials.is_some() {
            &[0, 2]
        } else {
            &[0]
        };
        let mut hello = vec![5, methods.len() as u8];
        hello.extend_from_slice(methods);
        s.write_all(&hello).await?;
        let mut reply = [0u8; 2];
        s.read_exact(&mut reply).await?;
        if reply[0] != 5 {
            return Err(ClientError::Proxy(
                "SOCKS version 5 is not supported by the proxy".into(),
            ));
        }
        match reply[1] {
            0 => Ok(()),
            2 => {
                let Some((u, p)) = &self.credentials else {
                    return Err(ClientError::Proxy(
                        "SOCKS proxy requires authentication".into(),
                    ));
                };
                let (u, p) = (u.as_bytes(), p.as_bytes());
                if u.len() > 255 || p.len() > 255 {
                    return Err(ClientError::Proxy("SOCKS credentials too long".into()));
                }
                let mut auth = vec![1, u.len() as u8];
                auth.extend_from_slice(u);
                auth.push(p.len() as u8);
                auth.extend_from_slice(p);
                s.write_all(&auth).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r[1] != 0 {
                    return Err(ClientError::Proxy(
                        "SOCKS authentication failed: invalid username or password".into(),
                    ));
                }
                Ok(())
            }
            0xff => Err(ClientError::Proxy(if self.credentials.is_some() {
                "SOCKS proxy does not support username/password authentication".into()
            } else {
                "SOCKS proxy requires authentication".into()
            })),
            m => Err(ClientError::Proxy(format!(
                "SOCKS proxy chose unknown method {m}"
            ))),
        }
    }

    /// Whether UDP can be relayed (SOCKS5 UDP ASSOCIATE), probed once and cached.
    pub async fn is_udp_available(&self) -> Result<bool, ClientError> {
        if self.kind == ProxyKind::Http {
            return Ok(false);
        }
        self.udp_available
            .get_or_try_init(|| async {
                match self.udp_associate().await {
                    Ok(_) => Ok(true),
                    Err(SocksError::Reply(SOCKS_COMMAND_NOT_SUPPORTED)) => Ok(false),
                    Err(e) => Err(ClientError::from(e)),
                }
            })
            .await
            .copied()
    }

    /// Opens a UDP relay through the proxy.
    pub async fn udp_relay(&self) -> Result<SocksUdp, ClientError> {
        if self.kind == ProxyKind::Http {
            return Err(ClientError::Unsupported("UDP through an HTTP proxy".into()));
        }
        Ok(self.udp_associate().await?)
    }

    async fn udp_associate(&self) -> Result<SocksUdp, SocksError> {
        let mut control = connect_direct(&self.server).await?;
        let proxy_ip = control.peer_addr()?.ip();
        let bind = if proxy_ip.is_ipv6() {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0))
        } else {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))
        };
        let socket = UdpSocket::bind(bind).await?;
        self.socks_auth(&mut control)
            .await
            .map_err(SocksError::Client)?;
        let local = socket.local_addr()?;
        let relay = match socks_request_raw(&mut control, 3, &Endpoint::Ip(local)).await? {
            Endpoint::Ip(a) if a.ip().is_unspecified() => SocketAddr::new(proxy_ip, a.port()),
            Endpoint::Ip(a) => a,
            Endpoint::Domain(d) => resolve_one(&d).await?,
        };
        Ok(SocksUdp {
            _control: control,
            socket,
            relay,
        })
    }
}

/// A SOCKS5 UDP association; the control connection is kept open for its lifetime.
#[derive(Debug)]
pub struct SocksUdp {
    _control: TcpStream,
    socket: UdpSocket,
    relay: SocketAddr,
}

impl SocksUdp {
    pub async fn send_to(&self, data: &[u8], target: &Endpoint) -> io::Result<()> {
        let mut pkt = vec![0, 0, 0];
        encode_endpoint(&mut pkt, target);
        pkt.extend_from_slice(data);
        self.socket.send_to(&pkt, self.relay).await.map(|_| ())
    }

    /// Receives one relayed datagram, returning its origin and payload.
    pub async fn recv_from(&self, buf: &mut Vec<u8>) -> io::Result<(Endpoint, Vec<u8>)> {
        loop {
            buf.resize(65535, 0);
            let (n, from) = self.socket.recv_from(buf).await?;
            if from != self.relay || n < 4 || buf[2] != 0 {
                continue;
            }
            let mut cur = io::Cursor::new(&buf[3..n]);
            let Some(ep) = decode_endpoint_sync(&mut cur) else {
                continue;
            };
            let start = 3 + cur.position() as usize;
            return Ok((ep, buf[start..n].to_vec()));
        }
    }
}

#[derive(Debug, thiserror::Error)]
enum SocksError {
    #[error("SOCKS proxy request failed with reply code {0}")]
    Reply(u8),
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    Client(ClientError),
}

impl From<SocksError> for ClientError {
    fn from(e: SocksError) -> Self {
        match e {
            SocksError::Reply(c) => ClientError::Proxy(format!(
                "SOCKS proxy request failed: {}",
                socks_reply_text(c)
            )),
            SocksError::Io(e) => ClientError::Io(e),
            SocksError::Client(c) => c,
        }
    }
}

fn socks_reply_text(code: u8) -> &'static str {
    match code {
        1 => "general SOCKS server failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "unknown error",
    }
}

async fn socks_request(
    s: &mut TcpStream,
    cmd: u8,
    target: &Endpoint,
) -> Result<Endpoint, ClientError> {
    Ok(socks_request_raw(s, cmd, target).await?)
}

async fn socks_request_raw(
    s: &mut TcpStream,
    cmd: u8,
    target: &Endpoint,
) -> Result<Endpoint, SocksError> {
    let mut req = vec![5, cmd, 0];
    encode_endpoint(&mut req, target);
    s.write_all(&req).await?;
    let mut head = [0u8; 3];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(SocksError::Client(ClientError::Proxy(
            "SOCKS version 5 is not supported by the proxy".into(),
        )));
    }
    if head[1] != 0 {
        return Err(SocksError::Reply(head[1]));
    }
    let mut atyp = [0u8; 1];
    s.read_exact(&mut atyp).await?;
    Ok(match atyp[0] {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            Endpoint::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            Endpoint::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes([b[16], b[17]]),
            ))
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize + 2];
            s.read_exact(&mut b).await?;
            let port = u16::from_be_bytes([b[b.len() - 2], b[b.len() - 1]]);
            b.truncate(b.len() - 2);
            Endpoint::Domain(DomainEndpoint {
                host: String::from_utf8_lossy(&b).into_owned(),
                port,
            })
        }
        _ => return Err(SocksError::Reply(8)),
    })
}

fn encode_endpoint(out: &mut Vec<u8>, ep: &Endpoint) {
    match ep {
        Endpoint::Ip(SocketAddr::V4(a)) => {
            out.push(1);
            out.extend_from_slice(&a.ip().octets());
        }
        Endpoint::Ip(SocketAddr::V6(a)) => {
            out.push(4);
            out.extend_from_slice(&a.ip().octets());
        }
        Endpoint::Domain(d) => {
            let host = d.host.as_bytes();
            out.push(3);
            out.push(host.len().min(255) as u8);
            out.extend_from_slice(&host[..host.len().min(255)]);
        }
    }
    out.extend_from_slice(&ep.port().to_be_bytes());
}

fn decode_endpoint_sync(cur: &mut io::Cursor<&[u8]>) -> Option<Endpoint> {
    let data = *cur.get_ref();
    let pos = cur.position() as usize;
    let atyp = *data.get(pos)?;
    let (ep, used) = match atyp {
        1 => {
            let b = data.get(pos + 1..pos + 7)?;
            (
                Endpoint::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                    u16::from_be_bytes([b[4], b[5]]),
                )),
                7,
            )
        }
        4 => {
            let b = data.get(pos + 1..pos + 19)?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            (
                Endpoint::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    u16::from_be_bytes([b[16], b[17]]),
                )),
                19,
            )
        }
        3 => {
            let len = *data.get(pos + 1)? as usize;
            let b = data.get(pos + 2..pos + 2 + len + 2)?;
            (
                Endpoint::Domain(DomainEndpoint {
                    host: String::from_utf8_lossy(&b[..len]).into_owned(),
                    port: u16::from_be_bytes([b[len], b[len + 1]]),
                }),
                2 + len + 2,
            )
        }
        _ => return None,
    };
    cur.set_position((pos + used) as u64);
    Some(ep)
}

async fn resolve_one(d: &DomainEndpoint) -> io::Result<SocketAddr> {
    tokio::net::lookup_host((d.host.as_str(), d.port))
        .await?
        .next()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no address for {}", d.host),
            )
        })
}

/// Connects without a proxy, looking up names with the system resolver.
pub async fn connect_direct(ep: &Endpoint) -> io::Result<TcpStream> {
    let s = match ep {
        Endpoint::Ip(a) => TcpStream::connect(*a).await?,
        Endpoint::Domain(d) => TcpStream::connect((d.host.as_str(), d.port)).await?,
    };
    s.set_nodelay(true)?;
    Ok(s)
}

fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Endpoint {
        Endpoint::Ip(s.parse().unwrap())
    }

    fn dom(s: &str) -> Endpoint {
        Endpoint::Domain(DomainEndpoint {
            host: s.into(),
            port: 53,
        })
    }

    #[test]
    fn bypass_matching() {
        let p = Proxy::new(ProxyKind::Socks5, ip("192.0.2.1:1080"), None);
        assert!(p.is_bypassed(&ip("127.0.0.53:53")));
        assert!(p.is_bypassed(&ip("[::1]:53")));
        assert!(p.is_bypassed(&ip("[fe80::1]:53")));
        assert!(p.is_bypassed(&dom("LOCALHOST")));
        assert!(p.is_bypassed(&dom("a.localhost")));
        assert!(!p.is_bypassed(&dom("notlocalhost")));
        assert!(!p.is_bypassed(&ip("1.1.1.1:53")));

        assert_eq!(
            BypassItem::parse("10.0.0.0/8").unwrap(),
            BypassItem::Network("10.0.0.0".parse().unwrap(), 8)
        );
        assert_eq!(
            BypassItem::parse("10.1.2.3/32").unwrap(),
            BypassItem::Ip("10.1.2.3".parse().unwrap())
        );
        assert!(BypassItem::parse("10.0.0.0/33").is_err());
        assert!(BypassItem::parse("bad host!").is_err());
        assert!(
            BypassItem::parse("10.0.0.0/8")
                .unwrap()
                .matches(&ip("10.200.0.1:53"))
        );
        assert!(
            !BypassItem::parse("2001:db8::/32")
                .unwrap()
                .matches(&ip("[2001:db9::1]:53"))
        );
    }

    #[test]
    fn base64_encoding() {
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"a"), "YQ==");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    #[test]
    fn socks_udp_header_round_trip() {
        for ep in [
            ip("192.0.2.1:53"),
            ip("[2001:db8::1]:853"),
            dom("dns.example"),
        ] {
            let mut buf = Vec::new();
            encode_endpoint(&mut buf, &ep);
            let mut cur = io::Cursor::new(buf.as_slice());
            assert_eq!(decode_endpoint_sync(&mut cur), Some(ep));
            assert_eq!(cur.position() as usize, buf.len());
        }
    }
}
