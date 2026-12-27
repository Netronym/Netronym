//! TSIG (RFC 8945): HMAC-signed DNS messages.
//!
//! Derived from TechnitiumLibrary `Dns/DnsDatagram.cs` (`SignRequest`, `VerifySignedRequest`,
//! `SignResponse`, `VerifySignedResponse`, `ComputeTsig*Mac`, `GetTsigMacSize`) and
//! `Dns/TsigKey.cs`. Signing works on encoded messages: the caller encodes (and, for UDP,
//! truncates) the unsigned message first, and the TSIG record is appended to those exact bytes,
//! so the MAC always covers what is sent (RFC 8945 section 5.3).
//!
//! The digest for a request is the message (with the original ID and without the TSIG record)
//! followed by the TSIG variables; a response adds the request MAC in front; later messages of a
//! multi-message response (AXFR) cover the prior MAC, the messages since then and the timers
//! (RFC 8945 sections 4.3.1–4.3.3).

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};

use crate::message::{HEADER_LEN, Message, MessageError};
use crate::rdata::{Rdata, Tsig};
use crate::wire::{Canonical, Compression, WireError, Writer};
use crate::{Name, Rclass, Rcode, ResourceRecord, Rtype};

/// Fudge used when signing requests.
pub const DEFAULT_FUDGE: u16 = 300;

/// TSIG algorithms (RFC 8945 section 6, plus truncated variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TsigAlgorithm {
    HmacMd5,
    HmacSha1,
    HmacSha224,
    HmacSha256,
    HmacSha256_128,
    HmacSha384,
    HmacSha384_192,
    HmacSha512,
    HmacSha512_256,
}

impl TsigAlgorithm {
    pub const ALL: [TsigAlgorithm; 9] = [
        TsigAlgorithm::HmacMd5,
        TsigAlgorithm::HmacSha1,
        TsigAlgorithm::HmacSha224,
        TsigAlgorithm::HmacSha256,
        TsigAlgorithm::HmacSha256_128,
        TsigAlgorithm::HmacSha384,
        TsigAlgorithm::HmacSha384_192,
        TsigAlgorithm::HmacSha512,
        TsigAlgorithm::HmacSha512_256,
    ];

    /// The algorithm name as written in TSIG records.
    pub fn name(self) -> &'static str {
        match self {
            TsigAlgorithm::HmacMd5 => "hmac-md5.sig-alg.reg.int",
            TsigAlgorithm::HmacSha1 => "hmac-sha1",
            TsigAlgorithm::HmacSha224 => "hmac-sha224",
            TsigAlgorithm::HmacSha256 => "hmac-sha256",
            TsigAlgorithm::HmacSha256_128 => "hmac-sha256-128",
            TsigAlgorithm::HmacSha384 => "hmac-sha384",
            TsigAlgorithm::HmacSha384_192 => "hmac-sha384-192",
            TsigAlgorithm::HmacSha512 => "hmac-sha512",
            TsigAlgorithm::HmacSha512_256 => "hmac-sha512-256",
        }
    }

    /// Parses an algorithm name (case-insensitive, trailing dot optional; `hmac-md5` is
    /// accepted for HMAC-MD5).
    pub fn from_name(s: &str) -> Option<Self> {
        let s = s.trim_end_matches('.').to_ascii_lowercase();
        if s == "hmac-md5" {
            return Some(TsigAlgorithm::HmacMd5);
        }
        Self::ALL.into_iter().find(|a| a.name() == s)
    }

    fn from_wire_name(n: &Name) -> Option<Self> {
        Self::from_name(&n.to_string())
    }

    /// The algorithm name as a domain name.
    pub fn domain_name(self) -> Name {
        // The names are static and valid.
        Name::parse(self.name()).unwrap_or_else(|_| Name::root())
    }

    /// Expected MAC length in octets: the full HMAC output, or the
    /// truncated length for the `-128`/`-192`/`-256` variants.
    pub fn mac_size(self) -> usize {
        match self {
            TsigAlgorithm::HmacMd5 => 16,
            TsigAlgorithm::HmacSha1 => 20,
            TsigAlgorithm::HmacSha224 => 28,
            TsigAlgorithm::HmacSha256 => 32,
            TsigAlgorithm::HmacSha256_128 => 16,
            TsigAlgorithm::HmacSha384 => 48,
            TsigAlgorithm::HmacSha384_192 => 24,
            TsigAlgorithm::HmacSha512 => 64,
            TsigAlgorithm::HmacSha512_256 => 32,
        }
    }

    /// Full HMAC over `parts`.
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            // HMAC accepts keys of any length, so this cannot fail.
            let Ok(mut m) = <M as KeyInit>::new_from_slice(key) else {
                return Vec::new();
            };
            for p in parts {
                m.update(p);
            }
            m.finalize().into_bytes().to_vec()
        }
        match self {
            TsigAlgorithm::HmacMd5 => run::<Hmac<md5::Md5>>(key, parts),
            TsigAlgorithm::HmacSha1 => run::<Hmac<sha1::Sha1>>(key, parts),
            TsigAlgorithm::HmacSha224 => run::<Hmac<sha2::Sha224>>(key, parts),
            TsigAlgorithm::HmacSha256 | TsigAlgorithm::HmacSha256_128 => {
                run::<Hmac<sha2::Sha256>>(key, parts)
            }
            TsigAlgorithm::HmacSha384 | TsigAlgorithm::HmacSha384_192 => {
                run::<Hmac<sha2::Sha384>>(key, parts)
            }
            TsigAlgorithm::HmacSha512 | TsigAlgorithm::HmacSha512_256 => {
                run::<Hmac<sha2::Sha512>>(key, parts)
            }
        }
    }

    /// The MAC to send: the HMAC truncated to [`Self::mac_size`].
    fn mac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut m = self.hmac(key, parts);
        m.truncate(self.mac_size());
        m
    }

    /// Constant-time check that `mac` is a prefix of the HMAC over `parts`.
    fn verify(self, key: &[u8], parts: &[&[u8]], mac: &[u8]) -> bool {
        let full = self.hmac(key, parts);
        if mac.is_empty() || mac.len() > full.len() {
            return false;
        }
        full.iter().zip(mac).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
    }
}

impl std::fmt::Display for TsigAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A shared TSIG key.
#[derive(Clone, PartialEq, Eq)]
pub struct TsigKey {
    pub name: Name,
    pub algorithm: TsigAlgorithm,
    secret: Vec<u8>,
}

impl std::fmt::Debug for TsigKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TsigKey")
            .field("name", &self.name)
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl TsigKey {
    pub fn new(name: Name, algorithm: TsigAlgorithm, secret: Vec<u8>) -> Self {
        TsigKey {
            name: name.to_lowercase(),
            algorithm,
            secret,
        }
    }

    /// The shared secret: base64 when it decodes, else the UTF-8 bytes.
    pub fn from_secret_str(name: Name, algorithm: TsigAlgorithm, secret: &str) -> Self {
        let bytes = data_encoding::BASE64
            .decode(secret.as_bytes())
            .unwrap_or_else(|_| secret.as_bytes().to_vec());
        Self::new(name, algorithm, bytes)
    }

    pub fn secret(&self) -> &[u8] {
        &self.secret
    }

    pub fn secret_base64(&self) -> String {
        data_encoding::BASE64.encode(&self.secret)
    }
}

/// Keys by lowercase name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TsigKeys(HashMap<Name, TsigKey>);

impl TsigKeys {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: TsigKey) -> Option<TsigKey> {
        self.0.insert(key.name.clone(), key)
    }

    pub fn get(&self, name: &Name) -> Option<&TsigKey> {
        self.0.get(&name.to_lowercase())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = &TsigKey> {
        self.0.values()
    }
}

impl FromIterator<TsigKey> for TsigKeys {
    fn from_iter<I: IntoIterator<Item = TsigKey>>(iter: I) -> Self {
        let mut k = TsigKeys::new();
        for key in iter {
            k.insert(key);
        }
        k
    }
}

/// The TSIG variables that follow the message in the digest (RFC 8945 section 4.3.3): names in
/// canonical (lowercase, uncompressed) form.
fn variables(
    key_name: &Name,
    alg: TsigAlgorithm,
    time_signed: u64,
    fudge: u16,
    error: Rcode,
    other: &[u8],
) -> Vec<u8> {
    let mut w = Writer::new();
    w.name(key_name, Compression::Never, Canonical::Lowercase);
    w.u16(Rclass::ANY.0);
    w.u32(0);
    w.name(&alg.domain_name(), Compression::Never, Canonical::Lowercase);
    w.u48(time_signed);
    w.u16(fudge);
    w.u16(error.0);
    w.u16(other.len() as u16);
    w.bytes(other);
    w.into_bytes()
}

fn timers(time_signed: u64, fudge: u16) -> Vec<u8> {
    let mut w = Writer::new();
    w.u48(time_signed);
    w.u16(fudge);
    w.into_bytes()
}

fn length_prefixed(mac: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(mac.len() + 2);
    v.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    v.extend_from_slice(mac);
    v
}

/// `wire` with its ID replaced, as the digest uses the original ID.
fn with_id(wire: &[u8], id: u16) -> Vec<u8> {
    let mut v = wire.to_vec();
    if v.len() >= 2 {
        v[..2].copy_from_slice(&id.to_be_bytes());
    }
    v
}

/// The TSIG record that signs a message.
fn tsig_record(key: &TsigKey, tsig: Tsig) -> ResourceRecord {
    ResourceRecord::with_type(
        key.name.clone(),
        Rtype::TSIG,
        Rclass::ANY,
        0,
        Rdata::Tsig(tsig),
    )
}

/// Appends `record` to the encoded message `wire` and bumps ARCOUNT.
fn append(wire: &[u8], record: &ResourceRecord) -> Result<Vec<u8>, MessageError> {
    if wire.len() < HEADER_LEN {
        return Err(WireError::UnexpectedEnd.into());
    }
    let mut w = Writer::new();
    record.write(&mut w)?;
    let mut out = wire.to_vec();
    let ar = u16::from_be_bytes([out[10], out[11]])
        .checked_add(1)
        .ok_or(MessageError::TooManyRecords)?;
    out[10..12].copy_from_slice(&ar.to_be_bytes());
    out.extend_from_slice(w.as_slice());
    Ok(out)
}

/// Octets a TSIG record for `key` with `other_len` octets of other data adds to a message.
pub fn record_len(key: &TsigKey, other_len: usize) -> usize {
    let name_len = |n: &Name| n.as_wire().len();
    name_len(&key.name)
        + 10
        + name_len(&key.algorithm.domain_name())
        + 16
        + key.algorithm.mac_size()
        + other_len
}

/// The unsigned form of a received signed message: the octets before the TSIG record with
/// ARCOUNT reduced by one and the original ID.
fn unsigned_octets(raw: &[u8], tsig_offset: usize, arcount: u16, original_id: u16) -> Vec<u8> {
    let mut v = with_id(&raw[..tsig_offset], original_id);
    v[10..12].copy_from_slice(&arcount.saturating_sub(1).to_be_bytes());
    v
}

/// A signed message as received: the parsed message without its TSIG record (ID set to the
/// original ID), the TSIG record, and the octets the MAC covers.
#[derive(Debug, Clone)]
pub struct SignedMessage {
    pub message: Message,
    pub key_name: Name,
    pub tsig: Tsig,
    unsigned: Vec<u8>,
}

impl SignedMessage {
    /// Splits a received message; `None` when it is not signed. A TSIG record without TSIG
    /// RDATA (empty, as allowed for other types in UPDATE) is malformed.
    pub fn parse(raw: &[u8]) -> Result<Option<Self>, MessageError> {
        let (mut m, info) = Message::from_wire_info(raw)?;
        let Some(offset) = info.tsig_offset else {
            return Ok(None);
        };
        let Some(ResourceRecord {
            name: key_name,
            rdata: Rdata::Tsig(tsig),
            ..
        }) = m.additional.pop()
        else {
            return Err(WireError::Invalid("TSIG RDATA").into());
        };
        let unsigned = unsigned_octets(raw, offset, info.arcount, tsig.original_id);
        m.header.id = tsig.original_id;
        Ok(Some(SignedMessage {
            message: m,
            key_name,
            tsig,
            unsigned,
        }))
    }

    /// The octets covered by the MAC.
    pub fn unsigned_octets(&self) -> &[u8] {
        &self.unsigned
    }
}

/// Signs an encoded request (exactly one message, nothing after it). Returns the signed octets
/// and the request MAC (needed to verify the response).
pub fn sign_request(
    wire: &[u8],
    key: &TsigKey,
    fudge: u16,
    now: u64,
) -> Result<(Vec<u8>, Vec<u8>), MessageError> {
    let (_, info) = Message::from_wire_info(wire)?;
    if info.tsig_offset.is_some() {
        return Err(MessageError::MisplacedTsig);
    }
    if info.size != wire.len() {
        return Err(WireError::Invalid("trailing data after message").into());
    }
    let id = wire
        .get(..2)
        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let vars = variables(&key.name, key.algorithm, now, fudge, Rcode::NOERROR, &[]);
    let mac = key.algorithm.mac(&key.secret, &[wire, &vars]);
    let tsig = Tsig {
        algorithm: key.algorithm.domain_name(),
        time_signed: now,
        fudge,
        mac: mac.clone(),
        original_id: id,
        error: Rcode::NOERROR,
        other: Vec::new(),
    };
    Ok((append(wire, &tsig_record(key, tsig))?, mac))
}

/// Why a signed request was rejected, and the response to send (RFC 8945 section 5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestFailure {
    /// Unknown key or algorithm: NOTAUTH with an unsigned TSIG carrying BADKEY.
    BadKey,
    /// MAC too long or too short: FORMERR without TSIG.
    BadMacSize,
    /// MAC mismatch: NOTAUTH with an unsigned TSIG carrying BADSIG.
    BadSig,
    /// Time outside the fudge window: signed NOTAUTH with BADTIME and the server time.
    BadTime,
    /// MAC truncated below what the algorithm allows: signed NOTAUTH with BADTRUNC.
    BadTrunc,
}

impl RequestFailure {
    /// The TSIG error code reported.
    pub fn error(&self) -> Rcode {
        match self {
            RequestFailure::BadKey => Rcode::BADKEY,
            RequestFailure::BadMacSize => Rcode::FORMERR,
            RequestFailure::BadSig => Rcode::BADSIG,
            RequestFailure::BadTime => Rcode::BADTIME,
            RequestFailure::BadTrunc => Rcode::BADTRUNC,
        }
    }
}

/// A verified request: answer it, then sign the response with [`Self::sign_response`].
#[derive(Debug, Clone)]
pub struct VerifiedRequest {
    pub key: TsigKey,
    pub request_mac: Vec<u8>,
    pub fudge: u16,
    pub original_id: u16,
    /// The request's wire ID (the response is sent with it).
    pub wire_id: u16,
}

fn time_ok(time_signed: u64, fudge: u16, now: u64) -> bool {
    let fudge = u64::from(fudge);
    now >= time_signed.saturating_sub(fudge) && now <= time_signed.saturating_add(fudge)
}

fn mac_size_ok(mac: &[u8], expected: usize) -> bool {
    mac.len() <= expected && mac.len() >= (expected / 2).max(10)
}

/// Checks key, MAC size, MAC, time and truncation, in RFC 8945
/// order. On failure, the returned octets are the complete error response.
pub fn verify_request(
    raw: &[u8],
    signed: &SignedMessage,
    keys: &TsigKeys,
    now: u64,
) -> Result<VerifiedRequest, (RequestFailure, Vec<u8>)> {
    let tsig = &signed.tsig;
    let wire_id = raw.get(..2).map_or(0, |b| u16::from_be_bytes([b[0], b[1]]));
    let alg = TsigAlgorithm::from_wire_name(&tsig.algorithm);
    let key = alg.and_then(|a| keys.get(&signed.key_name).filter(|k| k.algorithm == a));
    let Some(key) = key else {
        return Err((
            RequestFailure::BadKey,
            unsigned_error(signed, wire_id, Rcode::BADKEY),
        ));
    };
    let expected = key.algorithm.mac_size();
    if !mac_size_ok(&tsig.mac, expected) {
        return Err((
            RequestFailure::BadMacSize,
            plain_error(signed, wire_id, Rcode::FORMERR),
        ));
    }
    let vars = variables(
        &key.name,
        key.algorithm,
        tsig.time_signed,
        tsig.fudge,
        tsig.error,
        &tsig.other,
    );
    if !key
        .algorithm
        .verify(&key.secret, &[&signed.unsigned, &vars], &tsig.mac)
    {
        return Err((
            RequestFailure::BadSig,
            unsigned_error(signed, wire_id, Rcode::BADSIG),
        ));
    }
    let verified = VerifiedRequest {
        key: key.clone(),
        request_mac: tsig.mac.clone(),
        fudge: tsig.fudge,
        original_id: tsig.original_id,
        wire_id,
    };
    let fail_signed = |failure: RequestFailure| {
        let error = failure.error();
        let wire = error_message(signed, Rcode::NOTAUTH)
            .to_wire()
            .unwrap_or_default();
        let wire = verified
            .sign_error(&wire, error, tsig.time_signed, now)
            .unwrap_or_default();
        Err((failure, wire))
    };
    if !time_ok(tsig.time_signed, tsig.fudge, now) {
        return fail_signed(RequestFailure::BadTime);
    }
    if tsig.mac.len() < expected {
        return fail_signed(RequestFailure::BadTrunc);
    }
    Ok(verified)
}

/// The header and question of the request, as a response with `rcode`.
fn error_message(signed: &SignedMessage, rcode: Rcode) -> Message {
    let mut m = Message::response_to(&signed.message);
    m.header = signed.message.header;
    m.header.qr = true;
    m.rcode = rcode;
    m.edns = None;
    m
}

fn plain_error(signed: &SignedMessage, wire_id: u16, rcode: Rcode) -> Vec<u8> {
    let mut m = error_message(signed, rcode);
    m.header.id = wire_id;
    m.to_wire().unwrap_or_default()
}

/// NOTAUTH with a TSIG record that carries `error` and no MAC.
fn unsigned_error(signed: &SignedMessage, wire_id: u16, error: Rcode) -> Vec<u8> {
    let mut m = error_message(signed, Rcode::NOTAUTH);
    m.header.id = wire_id;
    m.additional.push(ResourceRecord::with_type(
        signed.key_name.clone(),
        Rtype::TSIG,
        Rclass::ANY,
        0,
        Rdata::Tsig(Tsig {
            mac: Vec::new(),
            error,
            other: Vec::new(),
            ..signed.tsig.clone()
        }),
    ));
    m.to_wire().unwrap_or_default()
}

impl VerifiedRequest {
    /// Signs an encoded response. `wire` must carry the original ID.
    pub fn sign_response(&self, wire: &[u8], now: u64) -> Result<Vec<u8>, MessageError> {
        self.sign_with(wire, Rcode::NOERROR, now, Vec::new())
    }

    fn sign_error(
        &self,
        wire: &[u8],
        error: Rcode,
        request_time: u64,
        now: u64,
    ) -> Result<Vec<u8>, MessageError> {
        if error == Rcode::BADTIME {
            // The request's time goes in Time Signed and the server's time in Other Data.
            let mut w = Writer::new();
            w.u48(now);
            return self.sign_with(wire, error, request_time, w.into_bytes());
        }
        self.sign_with(wire, error, now, Vec::new())
    }

    fn sign_with(
        &self,
        wire: &[u8],
        error: Rcode,
        time_signed: u64,
        other: Vec<u8>,
    ) -> Result<Vec<u8>, MessageError> {
        let digest_msg = with_id(wire, self.original_id);
        let vars = variables(
            &self.key.name,
            self.key.algorithm,
            time_signed,
            self.fudge,
            error,
            &other,
        );
        let mac = self.key.algorithm.mac(
            &self.key.secret,
            &[&length_prefixed(&self.request_mac), &digest_msg, &vars],
        );
        let tsig = Tsig {
            algorithm: self.key.algorithm.domain_name(),
            time_signed,
            fudge: self.fudge,
            mac,
            original_id: self.original_id,
            error,
            other,
        };
        append(&with_id(wire, self.wire_id), &tsig_record(&self.key, tsig))
    }

    /// Signs the messages of a multi-message response (zone transfer) in order.
    pub fn stream_signer(&self) -> StreamSigner {
        StreamSigner {
            request: self.clone(),
            prior_mac: None,
        }
    }
}

/// Signs each message of a multi-message response, chaining MACs (RFC 8945 section 5.3.1).
#[derive(Debug, Clone)]
pub struct StreamSigner {
    request: VerifiedRequest,
    prior_mac: Option<Vec<u8>>,
}

impl StreamSigner {
    /// Signs the next encoded message (with the original ID).
    pub fn sign(&mut self, wire: &[u8], now: u64) -> Result<Vec<u8>, MessageError> {
        let r = &self.request;
        let signed = match &self.prior_mac {
            None => r.sign_response(wire, now)?,
            Some(prior) => {
                let digest_msg = with_id(wire, r.original_id);
                let mac = r.key.algorithm.mac(
                    &r.key.secret,
                    &[&length_prefixed(prior), &digest_msg, &timers(now, r.fudge)],
                );
                let tsig = Tsig {
                    algorithm: r.key.algorithm.domain_name(),
                    time_signed: now,
                    fudge: r.fudge,
                    mac,
                    original_id: r.original_id,
                    error: Rcode::NOERROR,
                    other: Vec::new(),
                };
                append(&with_id(wire, r.wire_id), &tsig_record(&r.key, tsig))?
            }
        };
        if let Ok(Some(s)) = SignedMessage::parse(&signed) {
            self.prior_mac = Some(s.tsig.mac);
        }
        Ok(signed)
    }
}

/// The TSIG error mnemonic for `error` (16 is BADSIG here, not BADVERS).
pub fn error_name(error: Rcode) -> String {
    match error {
        Rcode::BADSIG => "BADSIG".into(),
        e => e.to_string(),
    }
}

/// Why a signed response was not accepted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResponseError {
    #[error("response is not signed")]
    Unsigned,
    #[error("key name or algorithm mismatch")]
    BadKey,
    #[error("TSIG MAC length mismatch")]
    BadMacSize,
    #[error("bad signature")]
    BadSig,
    #[error("server/client time mismatch")]
    BadTime,
    #[error("bad MAC truncation in response")]
    BadTrunc,
    /// The server rejected the request (FORMERR/NOTAUTH with a TSIG error).
    #[error("request rejected by server: {rcode}, TSIG error {}", error_name(*.error))]
    Rejected { rcode: Rcode, error: Rcode },
    #[error("more than 99 messages without a TSIG")]
    TooManyUnsigned,
    #[error("last message of the response was unsigned")]
    LastUnsigned,
    #[error("malformed message: {0}")]
    Malformed(String),
}

/// Verifies the response(s) to a request signed with [`sign_request`] (client side).
#[derive(Debug, Clone)]
pub struct ResponseVerifier {
    key: TsigKey,
    prior_mac: Vec<u8>,
    first: bool,
    /// Unsigned messages since the last signed one.
    pending: Vec<Vec<u8>>,
}

impl ResponseVerifier {
    pub fn new(key: TsigKey, request_mac: Vec<u8>) -> Self {
        ResponseVerifier {
            key,
            prior_mac: request_mac,
            first: true,
            pending: Vec::new(),
        }
    }

    /// Checks the next message. Returns the message without its TSIG record, or `None` for an
    /// accepted intermediate message without TSIG (allowed after the first message, up to 99 in
    /// a row). Call [`Self::finish`] after the last message.
    pub fn verify(&mut self, raw: &[u8], now: u64) -> Result<Option<Message>, ResponseError> {
        let signed =
            SignedMessage::parse(raw).map_err(|e| ResponseError::Malformed(e.to_string()))?;
        let Some(signed) = signed else {
            if self.first {
                return Err(ResponseError::Unsigned);
            }
            if self.pending.len() >= 99 {
                return Err(ResponseError::TooManyUnsigned);
            }
            self.pending.push(raw.to_vec());
            return Ok(None);
        };
        let tsig = &signed.tsig;
        let alg = TsigAlgorithm::from_wire_name(&tsig.algorithm);
        if alg != Some(self.key.algorithm) || signed.key_name != self.key.name {
            return Err(ResponseError::BadKey);
        }
        let rcode = signed.message.rcode;
        let rejected = matches!(rcode, Rcode::FORMERR | Rcode::NOTAUTH);
        if self.first && tsig.mac.is_empty() && rejected {
            return Err(ResponseError::Rejected {
                rcode,
                error: tsig.error,
            });
        }
        let expected = self.key.algorithm.mac_size();
        if !mac_size_ok(&tsig.mac, expected) {
            return Err(ResponseError::BadMacSize);
        }
        let ok = if self.first {
            let vars = variables(
                &self.key.name,
                self.key.algorithm,
                tsig.time_signed,
                tsig.fudge,
                tsig.error,
                &tsig.other,
            );
            self.key.algorithm.verify(
                &self.key.secret,
                &[&length_prefixed(&self.prior_mac), &signed.unsigned, &vars],
                &tsig.mac,
            )
        } else {
            let prior = length_prefixed(&self.prior_mac);
            let mut parts: Vec<&[u8]> = vec![&prior];
            parts.extend(self.pending.iter().map(Vec::as_slice));
            parts.push(&signed.unsigned);
            let t = timers(tsig.time_signed, tsig.fudge);
            parts.push(&t);
            self.key
                .algorithm
                .verify(&self.key.secret, &parts, &tsig.mac)
        };
        if !ok {
            return Err(ResponseError::BadSig);
        }
        if self.first && rejected {
            return Err(ResponseError::Rejected {
                rcode,
                error: tsig.error,
            });
        }
        if !time_ok(tsig.time_signed, tsig.fudge, now) {
            return Err(ResponseError::BadTime);
        }
        if tsig.mac.len() < expected {
            return Err(ResponseError::BadTrunc);
        }
        self.first = false;
        self.pending.clear();
        self.prior_mac = tsig.mac.clone();
        Ok(Some(signed.message))
    }

    /// Fails when the stream ended with unsigned messages.
    pub fn finish(&self) -> Result<(), ResponseError> {
        if self.first {
            return Err(ResponseError::Unsigned);
        }
        if !self.pending.is_empty() {
            return Err(ResponseError::LastUnsigned);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
