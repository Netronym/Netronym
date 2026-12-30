//! Reading a downloaded filter list (AdGuard Home `internal/filtering/rulelist/parser.go`).
//!
//! Derived from AdGuard Home `internal/filtering/rulelist/parser.go` (GPL-3.0), translated to Rust
//! and modified.
//!
//! Comments and empty lines are dropped, the `! Title:` header (looked for before the first
//! rule) names the list, and content that is clearly not a rule list is refused: an HTML page
//! (a captive portal or an error page) or binary data.

/// A cleaned filter list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedList {
    /// The rule lines, one per line.
    pub text: String,
    /// From the `! Title:` header.
    pub title: Option<String>,
    /// Rule lines (not necessarily valid rules).
    pub rule_lines: usize,
    /// CRC-32 of the rule lines, to notice changes.
    pub checksum: u32,
}

/// Why a download is not a rule list.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ListError {
    #[error("the data is an HTML page, not a rule list")]
    Html,
    #[error("line {line}: character {column}: likely binary data")]
    Binary { line: usize, column: usize },
}

/// Cleans `data`.
pub fn parse_list(data: &[u8]) -> Result<ParsedList, ListError> {
    let mut out = ParsedList {
        text: String::new(),
        title: None,
        rule_lines: 0,
        checksum: 0,
    };
    let mut crc = Crc32::default();
    for (i, raw) in data.split(|&b| b == b'\n').enumerate() {
        let start = raw
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(raw.len());
        let end = raw
            .iter()
            .rposition(|b| !b.is_ascii_whitespace())
            .map_or(start, |e| e + 1);
        let line = &raw[start..end.max(start)];
        if out.rule_lines == 0 && out.title.is_none() && is_html(line) {
            return Err(ListError::Html);
        }
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        if line[0] == b'!' {
            if out.title.is_none()
                && out.rule_lines == 0
                && let Some(t) = line.strip_prefix(b"! Title: ")
            {
                let t = String::from_utf8_lossy(t).trim().to_string();
                if !t.is_empty() {
                    out.title = Some(t);
                }
            }
            continue;
        }
        if let Some(bad) = line
            .iter()
            .position(|&b| (b < b' ' || b == 0x7f) && b != b'\t' && b != b'\r')
        {
            return Err(ListError::Binary {
                line: i + 1,
                column: start + bad + 1,
            });
        }
        crc.update(line);
        out.text.push_str(&String::from_utf8_lossy(line));
        out.text.push('\n');
        out.rule_lines += 1;
    }
    out.checksum = crc.finish();
    Ok(out)
}

fn is_html(line: &[u8]) -> bool {
    let starts = |p: &[u8]| line.len() >= p.len() && line[..p.len()].eq_ignore_ascii_case(p);
    starts(b"<html") || starts(b"<!doctype")
}

/// CRC-32 (IEEE), as AdGuard Home's checksum.
#[derive(Default)]
struct Crc32(u32);

impl Crc32 {
    const TABLE: [u32; 256] = {
        let mut t = [0u32; 256];
        let mut i = 0;
        while i < 256 {
            let mut c = i as u32;
            let mut k = 0;
            while k < 8 {
                c = if c & 1 != 0 {
                    0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >> 1
                };
                k += 1;
            }
            t[i] = c;
            i += 1;
        }
        t
    };

    fn update(&mut self, data: &[u8]) {
        let mut c = !self.0;
        for &b in data {
            c = Self::TABLE[((c ^ b as u32) & 0xff) as usize] ^ (c >> 8);
        }
        self.0 = !c;
    }

    fn finish(&self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleaning() {
        let p = parse_list(b"! Title: My List\r\n! Version: 3\n# comment\n\n  ||a.example^  \r\n0.0.0.0 b.example\n! Title: Not this\n").unwrap();
        assert_eq!(p.title.as_deref(), Some("My List"));
        assert_eq!(p.text, "||a.example^\n0.0.0.0 b.example\n");
        assert_eq!(p.rule_lines, 2);
        let mut crc = Crc32::default();
        crc.update(b"123456789");
        assert_eq!(crc.finish(), 0xCBF4_3926);
        assert_ne!(p.checksum, parse_list(b"||a.example^\n").unwrap().checksum);
        assert_eq!(
            parse_list(b"\n<!DOCTYPE html>\n<html>").unwrap_err(),
            ListError::Html
        );
        assert_eq!(parse_list(b"<HTML><body>").unwrap_err(), ListError::Html);
        assert_eq!(
            parse_list(b"||a.example^\nab\x01cd\n").unwrap_err(),
            ListError::Binary { line: 2, column: 3 }
        );
        assert!(parse_list(b"||a.example^\n<html> is a rule now").is_ok());
        assert_eq!(parse_list(b"").unwrap().rule_lines, 0);
    }
}
