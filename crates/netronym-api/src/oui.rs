//! MAC address vendors from the IEEE MA-L registry (`data/oui.tsv.gz`, refreshed by
//! `scripts/update-oui.sh`), loaded on first use.

use std::io::Read;
use std::sync::OnceLock;

static DATA: &[u8] = include_bytes!("../data/oui.tsv.gz");

fn table() -> &'static [(u32, Box<str>)] {
    static TABLE: OnceLock<Vec<(u32, Box<str>)>> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut text = String::new();
        if flate2::read::GzDecoder::new(DATA)
            .read_to_string(&mut text)
            .is_err()
        {
            return Vec::new();
        }
        let mut rows: Vec<(u32, Box<str>)> = text
            .lines()
            .filter_map(|l| {
                let (prefix, name) = l.split_once('\t')?;
                Some((u32::from_str_radix(prefix, 16).ok()?, name.into()))
            })
            .collect();
        rows.sort_by_key(|r| r.0);
        rows
    })
}

/// The organisation a MAC address (`aa:bb:cc:dd:ee:ff` or 6 bytes) was assigned to, or
/// "private address" for locally administered (randomised) addresses.
pub fn vendor(mac: &[u8]) -> Option<&'static str> {
    let [a, b, c, ..] = *mac else { return None };
    if a & 0x02 != 0 {
        return Some("private address");
    }
    let key = u32::from_be_bytes([0, a, b, c]);
    let t = table();
    t.binary_search_by_key(&key, |r| r.0).ok().map(|i| &*t[i].1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn vendors() {
        assert!(table().len() > 30_000);
        // 00:00:0C is Cisco's first block; 3C:22:FB is Apple's.
        assert!(
            vendor(&[0x00, 0x00, 0x0c, 1, 2, 3])
                .unwrap()
                .contains("Cisco")
        );
        assert!(
            vendor(&[0x3c, 0x22, 0xfb, 1, 2, 3])
                .unwrap()
                .contains("Apple")
        );
        assert_eq!(
            vendor(&[0xda, 0xa1, 0x19, 1, 2, 3]),
            Some("private address")
        );
        assert_eq!(vendor(&[0x00, 0x00]), None);
    }
}
