//! UDP transport.
//!
//! Derived from TechnitiumLibrary
//! `TechnitiumLibrary.Net/Dns/ClientConnection/UdpClientConnection.cs` (GPL-3.0), translated to
//! Rust and modified.
//!
//! Each query gets its own socket bound to a random port (RFC 5452 section 9.2), except for
//! loopback servers where the OS picks the port. Datagrams from other addresses are ignored, an
//! oversized datagram is treated as possible fragmentation spoofing, and datagrams that fail to
//! parse or match are skipped while waiting (the last such error is reported on timeout).
//!
//! DNS Cookies (RFC 7873, RFC 9018) are sent to servers that support them (see `crate::cookie`):
//! a reply with someone else's client cookie is ignored like any other non-matching datagram,
//! and BADCOOKIE is answered by resending with the new server cookie.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use netronym_proto::Message;
use netronym_proto::edns::MAX_UDP_PAYLOAD_SIZE;
use netronym_proto::message::MIN_UDP_PAYLOAD_SIZE;
use socket2::{Domain, Protocol as SockProtocol, Socket, Type};
use tokio::net::UdpSocket;
use tokio::time::timeout_at;

use super::{QueryResult, TransportContext, parse_response, validate_response};
use crate::address::{Endpoint, NameServerAddress};
use crate::error::ClientError;
use crate::proxy::{Proxy, SocksUdp};
use crate::random::random_u16;
use crate::resolve::ensure_address;

#[derive(Debug, Clone)]
pub struct UdpConnection {
    server: NameServerAddress,
    proxy: Option<Arc<Proxy>>,
    ctx: TransportContext,
}

/// The receive buffer size: the request's EDNS payload size within 512..=4096.
fn buffer_size(request: &Message) -> usize {
    match &request.edns {
        None => MIN_UDP_PAYLOAD_SIZE,
        Some(e) => {
            (e.udp_payload_size as usize).clamp(MIN_UDP_PAYLOAD_SIZE, MAX_UDP_PAYLOAD_SIZE as usize)
        }
    }
}

fn bind_random(remote: SocketAddr, source: super::SourceAddresses) -> std::io::Result<UdpSocket> {
    let any: IpAddr = source.for_remote(remote);
    let s = Socket::new(
        Domain::for_address(remote),
        Type::DGRAM,
        Some(SockProtocol::UDP),
    )?;
    s.set_nonblocking(true)?;
    let mut bound = false;
    if !remote.ip().is_loopback() {
        for _ in 0..10 {
            let port = 1024 + random_u16() % (u16::MAX - 1024);
            if s.bind(&SocketAddr::new(any, port).into()).is_ok() {
                bound = true;
                break;
            }
        }
    }
    if !bound {
        s.bind(&SocketAddr::new(any, 0).into())?;
    }
    UdpSocket::from_std(s.into())
}

enum Outcome {
    Done(Result<Message, ClientError>),
    Skip(ClientError),
}

impl UdpConnection {
    pub(crate) fn new(
        server: NameServerAddress,
        proxy: Option<Arc<Proxy>>,
        ctx: TransportContext,
    ) -> Self {
        UdpConnection { server, proxy, ctx }
    }

    fn check(&self, request: &Message, data: &[u8], limit: usize) -> Outcome {
        if data.len() > limit {
            return Outcome::Done(Err(ClientError::Spoofed {
                server: self.server.to_string(),
                reason: format!(
                    "response of {} bytes exceeds the {limit} byte buffer",
                    data.len()
                ),
            }));
        }
        let msg = match parse_response(data, &self.server) {
            Ok(m) => m,
            Err(e) => return Outcome::Skip(e),
        };
        match validate_response(request, &msg, &self.server) {
            Ok(()) => Outcome::Done(Ok(msg)),
            Err(e @ ClientError::Spoofed { .. }) => Outcome::Done(Err(e)),
            Err(e) => Outcome::Skip(e),
        }
    }

    pub async fn query(
        &self,
        request: &mut Message,
        timeout: Duration,
        retries: u32,
    ) -> Result<QueryResult, ClientError> {
        let size = buffer_size(request);
        let mut wire = request
            .to_wire()
            .map_err(|e| ClientError::Encode(e.to_string()))?;
        if wire.len() > size {
            return Err(ClientError::RequestTooLarge(size));
        }
        let started = Instant::now();
        let mut last: Option<ClientError> = None;
        let mut buf = vec![0u8; 65535];
        match &self.proxy {
            None => {
                let remote =
                    ensure_address(&self.server, self.ctx.resolver.as_ref(), self.ctx.ipv6).await?;
                let sock = bind_random(remote, self.ctx.source)?;
                let mut cookie = crate::cookie::attach(request, remote);
                if cookie.is_some() {
                    wire = request
                        .to_wire()
                        .map_err(|e| ClientError::Encode(e.to_string()))?;
                }
                let mut cookie_retry = true;
                'send: for _ in 0..retries {
                    sock.send_to(&wire, remote).await?;
                    let deadline = tokio::time::Instant::now() + timeout;
                    loop {
                        let (n, from) = match timeout_at(deadline, sock.recv_from(&mut buf)).await {
                            Err(_) => break,
                            Ok(Err(e)) => {
                                // ICMP errors (port unreachable) surface here; keep waiting.
                                last = Some(e.into());
                                continue;
                            }
                            Ok(Ok(v)) => v,
                        };
                        if from != remote {
                            continue;
                        }
                        match self.check(request, &buf[..n], size) {
                            Outcome::Done(Ok(message)) => {
                                use crate::cookie::CookieResponse;
                                match crate::cookie::check(&message, remote, cookie) {
                                    CookieResponse::Mismatch => {
                                        last = Some(ClientError::Spoofed {
                                            server: self.server.to_string(),
                                            reason: "the DNS Cookie in the response is not ours"
                                                .into(),
                                        });
                                        continue;
                                    }
                                    CookieResponse::Retry if cookie_retry => {
                                        // Once: resend with the server cookie just learned.
                                        cookie_retry = false;
                                        cookie = crate::cookie::attach(request, remote);
                                        wire = request
                                            .to_wire()
                                            .map_err(|e| ClientError::Encode(e.to_string()))?;
                                        continue 'send;
                                    }
                                    _ => {}
                                }
                                return Ok(QueryResult {
                                    message,
                                    rtt: started.elapsed(),
                                });
                            }
                            Outcome::Done(Err(e)) => return Err(e),
                            Outcome::Skip(e) => last = Some(e),
                        }
                    }
                }
            }
            Some(proxy) => {
                let target =
                    self.server
                        .endpoint()
                        .ok_or_else(|| ClientError::NameServerLookup {
                            host: self.server.to_string(),
                            reason: "no address or name".into(),
                        })?;
                let relay: SocksUdp = proxy.udp_relay().await?;
                for _ in 0..retries {
                    relay.send_to(&wire, &target).await?;
                    let deadline = tokio::time::Instant::now() + timeout;
                    loop {
                        let (from, data) =
                            match timeout_at(deadline, relay.recv_from(&mut buf)).await {
                                Err(_) => break,
                                Ok(Err(e)) => {
                                    last = Some(e.into());
                                    continue;
                                }
                                Ok(Ok(v)) => v,
                            };
                        if matches!(target, Endpoint::Ip(_)) && from != target {
                            continue;
                        }
                        match self.check(request, &data, size) {
                            Outcome::Done(r) => {
                                return r.map(|message| QueryResult {
                                    message,
                                    rtt: started.elapsed(),
                                });
                            }
                            Outcome::Skip(e) => last = Some(e),
                        }
                    }
                }
            }
        }
        Err(last
            .filter(|e| !matches!(e, ClientError::Io(_)))
            .unwrap_or_else(|| ClientError::NoResponse(self.server.to_string())))
    }
}
