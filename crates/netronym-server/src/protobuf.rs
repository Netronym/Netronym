//! A small protobuf writer for the dnstap and OpenTelemetry exports: varints, keys and the few
//! field types those schemas use. Nothing is read back outside the tests.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/dnstap.rs` (Apache-2.0 OR MIT; used here under
//! the MIT license, see NOTICE): the varint, key, bytes, uint and fixed32 helpers and the test
//! reader, extended with the string, fixed64, double, packed and nested message writers.

/// Wire types.
const VARINT: u8 = 0;
const FIXED64: u8 = 1;
const LEN: u8 = 2;
const FIXED32: u8 = 5;

pub(crate) fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub(crate) fn key(out: &mut Vec<u8>, field: u32, wire: u8) {
    varint(out, (u64::from(field) << 3) | u64::from(wire));
}

pub(crate) fn bytes(out: &mut Vec<u8>, field: u32, b: &[u8]) {
    key(out, field, LEN);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

pub(crate) fn string(out: &mut Vec<u8>, field: u32, s: &str) {
    bytes(out, field, s.as_bytes());
}

pub(crate) fn uint(out: &mut Vec<u8>, field: u32, v: u64) {
    key(out, field, VARINT);
    varint(out, v);
}

pub(crate) fn fixed32(out: &mut Vec<u8>, field: u32, v: u32) {
    key(out, field, FIXED32);
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn fixed64(out: &mut Vec<u8>, field: u32, v: u64) {
    key(out, field, FIXED64);
    out.extend_from_slice(&v.to_le_bytes());
}

pub(crate) fn double(out: &mut Vec<u8>, field: u32, v: f64) {
    fixed64(out, field, v.to_bits());
}

/// A repeated `fixed64` field, packed.
pub(crate) fn packed_fixed64(out: &mut Vec<u8>, field: u32, values: &[u64]) {
    key(out, field, LEN);
    varint(out, values.len() as u64 * 8);
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// A repeated `double` field, packed.
pub(crate) fn packed_double(out: &mut Vec<u8>, field: u32, values: &[f64]) {
    key(out, field, LEN);
    varint(out, values.len() as u64 * 8);
    for v in values {
        out.extend_from_slice(&v.to_bits().to_le_bytes());
    }
}

/// A nested message: `body` writes its fields.
pub(crate) fn message(out: &mut Vec<u8>, field: u32, body: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    body(&mut inner);
    bytes(out, field, &inner);
}

/// A decoded field value (tests).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Field {
    Varint(u64),
    Fixed64(u64),
    Bytes(Vec<u8>),
    Fixed32(u32),
}

#[cfg(test)]
impl Field {
    pub(crate) fn varint(&self) -> u64 {
        match self {
            Field::Varint(v) | Field::Fixed64(v) => *v,
            Field::Fixed32(v) => u64::from(*v),
            Field::Bytes(_) => panic!("not a number: {self:?}"),
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Field::Bytes(b) => b,
            _ => panic!("not bytes: {self:?}"),
        }
    }

    pub(crate) fn string(&self) -> String {
        String::from_utf8(self.bytes().to_vec()).unwrap()
    }

    pub(crate) fn double(&self) -> f64 {
        match self {
            Field::Fixed64(v) => f64::from_bits(*v),
            _ => panic!("not a double: {self:?}"),
        }
    }
}

/// A decoded message (tests).
#[cfg(test)]
pub(crate) type Fields = Vec<(u32, Field)>;

/// Reads every field of a message, in order (wire types 0, 1, 2 and 5).
#[cfg(test)]
pub(crate) fn fields(mut b: &[u8]) -> Fields {
    fn read_varint(b: &mut &[u8]) -> u64 {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let x = b[0];
            *b = &b[1..];
            v |= u64::from(x & 0x7f) << shift;
            if x & 0x80 == 0 {
                return v;
            }
            shift += 7;
        }
    }
    let mut out = Vec::new();
    while !b.is_empty() {
        let k = read_varint(&mut b);
        let f = u32::try_from(k >> 3).unwrap();
        match k & 7 {
            0 => out.push((f, Field::Varint(read_varint(&mut b)))),
            1 => {
                out.push((
                    f,
                    Field::Fixed64(u64::from_le_bytes(b[..8].try_into().unwrap())),
                ));
                b = &b[8..];
            }
            2 => {
                let n = usize::try_from(read_varint(&mut b)).unwrap();
                out.push((f, Field::Bytes(b[..n].to_vec())));
                b = &b[n..];
            }
            5 => {
                out.push((
                    f,
                    Field::Fixed32(u32::from_le_bytes(b[..4].try_into().unwrap())),
                ));
                b = &b[4..];
            }
            w => panic!("wire type {w}"),
        }
    }
    out
}

/// The first field `n` of a decoded message (tests).
#[cfg(test)]
pub(crate) fn first(f: &[(u32, Field)], n: u32) -> Option<&Field> {
    f.iter().find(|(k, _)| *k == n).map(|(_, v)| v)
}

/// Every field `n` of a decoded message (tests).
#[cfg(test)]
pub(crate) fn all(f: &[(u32, Field)], n: u32) -> Vec<&Field> {
    f.iter().filter(|(k, _)| *k == n).map(|(_, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_edges() {
        for (v, enc) in [
            (0u64, vec![0u8]),
            (127, vec![0x7f]),
            (128, vec![0x80, 0x01]),
            (
                u64::MAX,
                vec![0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
            ),
        ] {
            let mut out = Vec::new();
            varint(&mut out, v);
            assert_eq!(out, enc, "{v}");
            let mut framed = Vec::new();
            uint(&mut framed, 1, v);
            assert_eq!(first(&fields(&framed), 1).unwrap().varint(), v);
        }
    }

    #[test]
    fn nested_message_round_trip() {
        let mut out = Vec::new();
        message(&mut out, 3, |m| {
            string(m, 1, "abc");
            fixed32(m, 2, 7);
            fixed64(m, 3, 9);
            double(m, 4, 1.5);
            packed_fixed64(m, 5, &[1, 2]);
            packed_double(m, 6, &[0.5]);
        });
        uint(&mut out, 4, 300);
        let top = fields(&out);
        assert_eq!(first(&top, 4).unwrap().varint(), 300);
        let inner = fields(first(&top, 3).unwrap().bytes());
        assert_eq!(first(&inner, 1).unwrap().string(), "abc");
        assert_eq!(first(&inner, 2), Some(&Field::Fixed32(7)));
        assert_eq!(first(&inner, 3), Some(&Field::Fixed64(9)));
        assert_eq!(first(&inner, 4).unwrap().double(), 1.5);
        let packed = first(&inner, 5).unwrap().bytes();
        assert_eq!(packed, [1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(first(&inner, 6).unwrap().bytes(), 0.5f64.to_le_bytes());
    }
}
