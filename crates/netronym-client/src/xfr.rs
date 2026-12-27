//! Zone transfer client: AXFR (RFC 5936) and IXFR (RFC 1995) over TCP or TLS (RFC 9103), with
//! optional TSIG.
//!
//! A transfer uses a fresh connection of its own and reads messages until the transfer is
//! complete: for AXFR, when the opening SOA appears again; for IXFR, after a single-SOA "up to
//! date" answer, or when the incremental form's closing SOA (the third with the new serial) or
//! the AXFR form's closing SOA arrives.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use netronym_proto::tsig::{ResponseVerifier, TsigKey, sign_request};
use netronym_proto::{Message, Rcode, Rdata, ResourceRecord, Rtype};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::address::{NameServerAddress, Protocol};
use crate::client::Ipv6Mode;
use crate::connection::{TLS_HANDSHAKE_TIMEOUT, TransportContext, stream::open_tcp};
use crate::error::ClientError;
use crate::proxy::Proxy;
use crate::random::random_u16;
use crate::resolve::HostResolver;
use crate::tls::{TlsSettings, server_name};

pub const DEFAULT_XFR_TIMEOUT: Duration = Duration::from_secs(120);

/// How a transfer connects.
#[derive(Clone)]
pub struct XfrSettings {
    /// Whole-transfer deadline.
    pub timeout: Duration,
    pub proxy: Option<Arc<Proxy>>,
    pub tls: Arc<TlsSettings>,
    pub resolver: Arc<dyn HostResolver>,
    pub ipv6_mode: Ipv6Mode,
    /// Sign the request and verify the response with this key and fudge.
    pub tsig: Option<(TsigKey, u16)>,
}

impl std::fmt::Debug for XfrSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XfrSettings")
            .field("timeout", &self.timeout)
            .field("tsig", &self.tsig.as_ref().map(|(k, _)| k.name.to_string()))
            .finish_non_exhaustive()
    }
}

impl Default for XfrSettings {
    fn default() -> Self {
        XfrSettings {
            timeout: DEFAULT_XFR_TIMEOUT,
            proxy: None,
            tls: TlsSettings::system(),
            resolver: Arc::new(crate::resolve::SystemResolver),
            ipv6_mode: Ipv6Mode::Disabled,
            tsig: None,
        }
    }
}

/// A complete transfer: the first message's header, question, rcode and OPT record, with the
/// answers of every message joined.
#[derive(Debug, Clone)]
pub struct XfrResponse {
    pub message: Message,
    pub messages: usize,
    pub server: NameServerAddress,
}

trait Duplex: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Duplex for T {}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn serial(r: &ResourceRecord) -> Option<u32> {
    match &r.rdata {
        Rdata::Soa(s) => Some(s.serial),
        _ => None,
    }
}

/// Tracks the records received so far and decides when the transfer is complete.
#[derive(Debug, Default)]
struct Completion {
    ixfr: bool,
    first_serial: Option<u32>,
    count: usize,
    /// IXFR: the second record told us the form (`Some(true)` incremental, `Some(false)` AXFR).
    incremental: Option<bool>,
    /// SOA records seen carrying the opening serial (including the opening one).
    first_serial_soas: usize,
    done: bool,
}

impl Completion {
    fn push(&mut self, r: &ResourceRecord) -> Result<(), String> {
        if self.done {
            return Err("records after the end of the transfer".into());
        }
        self.count += 1;
        if self.count == 1 {
            let s = serial(r).ok_or("transfer does not start with an SOA record")?;
            self.first_serial = Some(s);
            self.first_serial_soas = 1;
            return Ok(());
        }
        if self.count == 2 && self.ixfr {
            self.incremental = Some(r.rtype == Rtype::SOA);
        }
        if r.rtype == Rtype::SOA && serial(r) == self.first_serial {
            self.first_serial_soas += 1;
            let needed = if self.ixfr && self.incremental == Some(true) {
                3
            } else {
                2
            };
            if self.first_serial_soas >= needed {
                self.done = true;
            }
        }
        Ok(())
    }

    /// After a whole message: an IXFR answer that is a lone SOA means "up to date".
    fn end_of_message(&mut self) {
        if self.ixfr && self.count == 1 {
            self.done = true;
        }
    }
}

/// Runs one zone transfer against `server`. `request` must be an AXFR or IXFR query (its ID is
/// replaced). A non-NOERROR first response is returned as-is for the caller to inspect.
pub async fn zone_transfer(
    server: &NameServerAddress,
    request: &Message,
    settings: &XfrSettings,
) -> Result<XfrResponse, ClientError> {
    timeout(settings.timeout, transfer(server, request, settings))
        .await
        .map_err(|_| ClientError::NoResponse(server.to_string()))?
}

async fn connect(
    server: &NameServerAddress,
    settings: &XfrSettings,
) -> Result<Box<dyn Duplex>, ClientError> {
    let ctx = TransportContext {
        tls: settings.tls.clone(),
        resolver: settings.resolver.clone(),
        ipv6: settings.ipv6_mode,
        source: Default::default(),
    };
    let tcp = open_tcp(server, settings.proxy.as_ref(), &ctx).await?;
    if server.protocol() != Protocol::Tls {
        return Ok(Box::new(tcp));
    }
    // RFC 9103: XoT uses the "dot" ALPN like DNS-over-TLS.
    let connector = TlsConnector::from(settings.tls.dot());
    let name = server_name(&server.host())?;
    let tls = timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| ClientError::Tls(format!("handshake with {server} timed out")))?
        .map_err(|e| ClientError::Tls(format!("{server}: {e}")))?;
    Ok(Box::new(tls))
}

async fn transfer(
    server: &NameServerAddress,
    request: &Message,
    settings: &XfrSettings,
) -> Result<XfrResponse, ClientError> {
    let malformed = |reason: String| ClientError::Malformed {
        server: server.to_string(),
        reason,
    };
    let question = request
        .question()
        .cloned()
        .ok_or_else(|| ClientError::Encode("no question".into()))?;
    let mut request = request.clone();
    request.header.id = random_u16();
    let id = request.header.id;
    let mut wire = request
        .to_wire()
        .map_err(|e| ClientError::Encode(e.to_string()))?;
    let mut verifier = None;
    if let Some((key, fudge)) = &settings.tsig {
        let (signed, mac) = sign_request(&wire, key, *fudge, now())
            .map_err(|e| ClientError::Encode(e.to_string()))?;
        wire = signed;
        verifier = Some(ResponseVerifier::new(key.clone(), mac));
    }
    let len =
        u16::try_from(wire.len()).map_err(|_| ClientError::Encode("request too large".into()))?;
    let mut stream = connect(server, settings).await?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    stream.write_all(&framed).await?;

    let mut completion = Completion {
        ixfr: question.qtype == Rtype::IXFR,
        ..Completion::default()
    };
    let mut first: Option<Message> = None;
    let mut messages = 0;
    while !completion.done {
        let mut len = [0u8; 2];
        stream.read_exact(&mut len).await?;
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
        stream.read_exact(&mut buf).await?;
        if buf.len() < 2 || u16::from_be_bytes([buf[0], buf[1]]) != id {
            return Err(ClientError::Validation {
                server: server.to_string(),
                reason: "response ID does not match".into(),
            });
        }
        let message = match verifier.as_mut() {
            Some(v) => match v.verify(&buf, now()) {
                Ok(Some(m)) => m,
                // An unsigned intermediate message, covered by the next signature.
                Ok(None) => Message::from_wire(&buf).map_err(|e| malformed(e.to_string()))?,
                Err(e) => return Err(ClientError::Tsig(e.to_string())),
            },
            None => Message::from_wire(&buf).map_err(|e| malformed(e.to_string()))?,
        };
        messages += 1;
        if !message.header.qr {
            return Err(malformed("not a response".into()));
        }
        if first.is_none() {
            if message
                .questions
                .first()
                .is_some_and(|q| q.name != question.name || q.qtype != question.qtype)
            {
                return Err(ClientError::Validation {
                    server: server.to_string(),
                    reason: "question does not match".into(),
                });
            }
            if message.rcode != Rcode::NOERROR {
                return Ok(XfrResponse {
                    message,
                    messages,
                    server: server.clone(),
                });
            }
            if message.answers.is_empty() {
                return Err(malformed("empty zone transfer response".into()));
            }
        } else if message.rcode != Rcode::NOERROR {
            return Err(malformed(format!(
                "RCODE {} in the middle of a zone transfer",
                message.rcode
            )));
        }
        for r in &message.answers {
            completion.push(r).map_err(malformed)?;
        }
        completion.end_of_message();
        match first.as_mut() {
            None => first = Some(message),
            Some(f) => f.answers.extend(message.answers),
        }
    }
    if let Some(v) = &verifier {
        v.finish().map_err(|e| ClientError::Tsig(e.to_string()))?;
    }
    let message = first.ok_or_else(|| malformed("no response".into()))?;
    Ok(XfrResponse {
        message,
        messages,
        server: server.clone(),
    })
}

/// Sends one request over a fresh TCP or TLS connection to `server` and reads one response,
/// signing and verifying it when `settings.tsig` is set. The response keeps the request's ID.
pub async fn stream_exchange(
    server: &NameServerAddress,
    request: &Message,
    settings: &XfrSettings,
) -> Result<Message, ClientError> {
    timeout(settings.timeout, exchange(server, request, settings))
        .await
        .map_err(|_| ClientError::NoResponse(server.to_string()))?
}

async fn exchange(
    server: &NameServerAddress,
    request: &Message,
    settings: &XfrSettings,
) -> Result<Message, ClientError> {
    let original_id = request.header.id;
    let mut request = request.clone();
    request.header.id = random_u16();
    let id = request.header.id;
    let mut wire = request
        .to_wire()
        .map_err(|e| ClientError::Encode(e.to_string()))?;
    let mut verifier = None;
    if let Some((key, fudge)) = &settings.tsig {
        let (signed, mac) = sign_request(&wire, key, *fudge, now())
            .map_err(|e| ClientError::Encode(e.to_string()))?;
        wire = signed;
        verifier = Some(ResponseVerifier::new(key.clone(), mac));
    }
    let len =
        u16::try_from(wire.len()).map_err(|_| ClientError::Encode("request too large".into()))?;
    let mut stream = connect(server, settings).await?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    stream.write_all(&framed).await?;
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).await?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
    stream.read_exact(&mut buf).await?;
    if buf.len() < 2 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return Err(ClientError::Validation {
            server: server.to_string(),
            reason: "response ID does not match".into(),
        });
    }
    let malformed = |e: String| ClientError::Malformed {
        server: server.to_string(),
        reason: e,
    };
    let mut message = match verifier.as_mut() {
        Some(v) => match v.verify(&buf, now()) {
            Ok(Some(m)) => m,
            Ok(None) => return Err(ClientError::Tsig("unsigned response".into())),
            Err(e) => return Err(ClientError::Tsig(e.to_string())),
        },
        None => Message::from_wire(&buf).map_err(|e| malformed(e.to_string()))?,
    };
    if !message.header.qr {
        return Err(malformed("not a response".into()));
    }
    message.header.id = original_id;
    Ok(message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::Name;

    fn soa(serial: u32) -> ResourceRecord {
        ResourceRecord::parse(
            &format!("z. 60 SOA ns.z. h.z. {serial} 1 1 1 1"),
            &Name::root(),
            0,
        )
        .unwrap()
    }

    fn a() -> ResourceRecord {
        ResourceRecord::parse("a.z. 60 A 192.0.2.1", &Name::root(), 0).unwrap()
    }

    fn run(ixfr: bool, recs: &[ResourceRecord]) -> (bool, Result<(), String>) {
        let mut c = Completion {
            ixfr,
            ..Completion::default()
        };
        for r in recs {
            if let Err(e) = c.push(r) {
                return (c.done, Err(e));
            }
        }
        c.end_of_message();
        (c.done, Ok(()))
    }

    #[test]
    fn completion_rules() {
        assert!(run(false, &[soa(5), a(), soa(5)]).0);
        assert!(!run(false, &[soa(5), a()]).0);
        assert!(run(false, &[a()]).1.is_err());
        assert!(
            run(false, &[soa(5), soa(5), a()]).1.is_err(),
            "records after the end"
        );
        // IXFR, up to date.
        assert!(run(true, &[soa(5)]).0);
        // IXFR, incremental: the added SOA of the last sequence is not the end.
        assert!(!run(true, &[soa(5), soa(4), a(), soa(5)]).0);
        assert!(run(true, &[soa(5), soa(4), a(), soa(5), soa(5)]).0);
        // IXFR answered with a full transfer.
        assert!(run(true, &[soa(5), a(), soa(5)]).0);
    }
}
