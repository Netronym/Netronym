//! Bounds-checked wire reader and compression-aware wire writer.
//!
//! Derived from the stream helpers in TechnitiumLibrary `Dns/DnsDatagram.cs`
//! (`ReadUInt16NetworkOrder`, `SerializeDomainName`, ...).

use crate::name::Name;

/// Errors produced while decoding wire-format data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("unexpected end of data")]
    UnexpectedEnd,
    #[error("label exceeds 63 octets")]
    LabelTooLong,
    #[error("domain name exceeds 255 octets")]
    NameTooLong,
    #[error("invalid compression pointer")]
    BadPointer,
    #[error("unsupported label type 0x{0:02x}")]
    BadLabelType(u8),
    #[error("RDATA length mismatch for {0}")]
    RdataLength(&'static str),
    #[error("invalid {0}")]
    Invalid(&'static str),
}

/// A cursor over a complete DNS message. Sub-readers created with [`Reader::sub`] keep access to the
/// whole message so that compression pointers inside RDATA resolve correctly.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader {
            buf,
            pos: 0,
            end: buf.len(),
        }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.end - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    /// The whole underlying message (used for decompression).
    pub(crate) fn message(&self) -> &'a [u8] {
        self.buf
    }

    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.bytes(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u48(&mut self) -> Result<u64, WireError> {
        let b = self.bytes(6)?;
        Ok(u64::from_be_bytes([
            0, 0, b[0], b[1], b[2], b[3], b[4], b[5],
        ]))
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.remaining() {
            return Err(WireError::UnexpectedEnd);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Reads all remaining bytes up to the reader's end.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..self.end];
        self.pos = self.end;
        s
    }

    /// Reads a `<character-string>` (length octet followed by data).
    pub fn char_string(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u8()? as usize;
        self.bytes(len)
    }

    /// Splits off a reader limited to the next `len` bytes and advances past them.
    pub fn sub(&mut self, len: usize) -> Result<Reader<'a>, WireError> {
        if len > self.remaining() {
            return Err(WireError::UnexpectedEnd);
        }
        let r = Reader {
            buf: self.buf,
            pos: self.pos,
            end: self.pos + len,
        };
        self.pos += len;
        Ok(r)
    }

    pub fn name(&mut self) -> Result<Name, WireError> {
        Name::read(self)
    }

    pub(crate) fn advance_to(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub(crate) fn end(&self) -> usize {
        self.end
    }
}

/// Name compression policy for a single name write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Name may be compressed (owner names and the RFC 1035 well-known RDATA types).
    Allowed,
    /// Name must not be compressed (RFC 3597 section 4).
    Never,
}

/// Lowercasing policy for a name when the writer is in canonical mode (RFC 4034 section 6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Canonical {
    Lowercase,
    /// RFC 6840 section 5.1: e.g. NSEC next-domain names keep their case.
    Preserve,
}

/// Serializes wire data, optionally applying name compression or canonical form.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
    /// Offsets of the name suffixes written so far, in order, for compression pointers. Matched
    /// against the bytes already written, so writing a name allocates nothing.
    compression: Option<Vec<u16>>,
    canonical: bool,
}

impl Writer {
    /// Plain writer: no compression, no canonicalization.
    pub fn new() -> Self {
        Writer::default()
    }

    /// Writer for DNS messages: compresses eligible names.
    pub fn with_compression() -> Self {
        Writer {
            // Most responses fit (RFC 9715's 1232 and the classic 512 octets).
            buf: Vec::with_capacity(512),
            compression: Some(Vec::with_capacity(16)),
            ..Writer::default()
        }
    }

    /// Writer producing RFC 4034 canonical form (no compression, eligible names lowercased).
    pub fn canonical() -> Self {
        Writer {
            canonical: true,
            ..Writer::default()
        }
    }

    pub fn is_canonical(&self) -> bool {
        self.canonical
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn u48(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes()[2..]);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// Writes a `<character-string>`. Data longer than 255 octets is an error.
    pub fn char_string(&mut self, b: &[u8]) -> Result<(), WireError> {
        let len = u8::try_from(b.len()).map_err(|_| WireError::Invalid("character-string"))?;
        self.u8(len);
        self.bytes(b);
        Ok(())
    }

    pub fn set_u16_at(&mut self, pos: usize, v: u16) {
        self.buf[pos..pos + 2].copy_from_slice(&v.to_be_bytes());
    }

    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
        if let Some(offsets) = &mut self.compression {
            offsets.retain(|off| (*off as usize) < len);
        }
    }

    /// Writes a domain name.
    pub fn name(&mut self, name: &Name, compression: Compression, canonical: Canonical) {
        if self.canonical {
            if canonical == Canonical::Lowercase {
                self.buf
                    .extend(name.as_wire().iter().map(u8::to_ascii_lowercase));
            } else {
                self.buf.extend_from_slice(name.as_wire());
            }
            return;
        }
        let compress = compression == Compression::Allowed;
        let Some(offsets) = self.compression.as_mut() else {
            self.buf.extend_from_slice(name.as_wire());
            return;
        };
        let wire = name.as_wire();
        let mut i = 0;
        while wire[i] != 0 {
            let suffix = &wire[i..];
            // The first offset holding an equal suffix (ignoring case): the first one written
            // wins, as with a map keyed by the lowercased suffix.
            let found = offsets
                .iter()
                .copied()
                .find(|&off| suffix_at(&self.buf, usize::from(off), suffix));
            if compress && let Some(off) = found {
                self.buf.extend_from_slice(&(0xC000 | off).to_be_bytes());
                return;
            }
            let pos = self.buf.len();
            if pos <= 0x3FFF && found.is_none() {
                offsets.push(pos as u16);
            }
            let len = wire[i] as usize;
            self.buf.extend_from_slice(&wire[i..i + 1 + len]);
            i += 1 + len;
        }
        self.buf.push(0);
    }

    /// Reserves two bytes for a length prefix; finish with [`Writer::end_length`].
    pub fn begin_length(&mut self) -> usize {
        let pos = self.buf.len();
        self.u16(0);
        pos
    }

    pub fn end_length(&mut self, pos: usize) -> Result<(), WireError> {
        let len = self.buf.len() - pos - 2;
        let len = u16::try_from(len).map_err(|_| WireError::Invalid("RDATA length"))?;
        self.set_u16_at(pos, len);
        Ok(())
    }
}

/// Whether the name written at `pos` in `buf` (following compression pointers) equals the
/// uncompressed `suffix`, ignoring ASCII case.
fn suffix_at(buf: &[u8], mut pos: usize, suffix: &[u8]) -> bool {
    let mut i = 0;
    // Pointers in a buffer being written only go backwards; the bound guards anyway.
    for _ in 0..256 {
        let Some(&len) = buf.get(pos) else {
            return false;
        };
        if len & 0xC0 == 0xC0 {
            let Some(&lo) = buf.get(pos + 1) else {
                return false;
            };
            pos = (usize::from(len & 0x3F) << 8) | usize::from(lo);
            continue;
        }
        if suffix.get(i) != Some(&len) {
            return false;
        }
        if len == 0 {
            return true;
        }
        let n = usize::from(len);
        let (Some(a), Some(b)) = (buf.get(pos + 1..pos + 1 + n), suffix.get(i + 1..i + 1 + n))
        else {
            return false;
        };
        if !a.eq_ignore_ascii_case(b) {
            return false;
        }
        pos += 1 + n;
        i += 1 + n;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn compression_ignores_case_and_points_at_the_first_copy() {
        let mut w = Writer::with_compression();
        w.u16(0); // a header-like prefix, so offsets aren't 0
        w.name(
            &n("www.Example.COM."),
            Compression::Allowed,
            Canonical::Lowercase,
        );
        w.name(
            &n("mail.example.com."),
            Compression::Allowed,
            Canonical::Lowercase,
        );
        w.name(
            &n("EXAMPLE.com."),
            Compression::Allowed,
            Canonical::Lowercase,
        );
        w.name(
            &n("x.mail.EXAMPLE.com."),
            Compression::Allowed,
            Canonical::Lowercase,
        );
        w.name(&n("example.org."), Compression::Never, Canonical::Lowercase);
        w.name(
            &n("example.org."),
            Compression::Allowed,
            Canonical::Lowercase,
        );
        let mut want = vec![0, 0];
        want.extend(b"\x03www\x07Example\x03COM\x00"); // offsets 2, 6, 14
        want.extend(b"\x04mail\xC0\x06"); // 19: "mail" then example.com at 6
        want.extend(b"\xC0\x06"); // example.com: the first copy (6), whatever its case
        want.extend(b"\x01x\xC0\x13"); // mail.example.com at 19, through its pointer
        want.extend(b"\x07example\x03org\x00"); // 32: not compressed, but remembered
        want.extend(b"\xC0\x20");
        assert_eq!(w.as_slice(), &want[..]);
    }

    #[test]
    fn truncation_forgets_later_names() {
        let mut w = Writer::with_compression();
        w.name(&n("a.example."), Compression::Allowed, Canonical::Lowercase);
        let len = w.len();
        w.name(&n("b.test."), Compression::Allowed, Canonical::Lowercase);
        w.truncate(len);
        w.name(&n("b.test."), Compression::Allowed, Canonical::Lowercase);
        assert_eq!(&w.as_slice()[len..], b"\x01b\x04test\x00");
    }
}
