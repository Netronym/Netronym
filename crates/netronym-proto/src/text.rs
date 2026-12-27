//! Presentation (zone file) format helpers: tokenizer, token conversions and encoders.
//!
//! The tokenizer follows RFC 1035 section 5.1 (quoted strings, `\X` and `\DDD` escapes, `;`
//! comments, parentheses for line continuation). Tokens keep their raw text so that names can
//! distinguish an escaped `\.` from a label separator.

use std::fmt;
use std::str::FromStr;

use data_encoding::{BASE32HEX_NOPAD, BASE64, HEXUPPER_PERMISSIVE};

use crate::name::{Name, NameError};

/// Error parsing presentation format.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    #[error("unexpected end of input, expected {0}")]
    Missing(&'static str),
    #[error("invalid {what}: {value}")]
    Invalid { what: &'static str, value: String },
    #[error("unterminated quoted string")]
    UnterminatedQuote,
    #[error("unbalanced parentheses")]
    Parentheses,
    #[error("unexpected trailing data: {0}")]
    Trailing(String),
    #[error("invalid name: {0}")]
    Name(#[from] NameError),
    #[error("record type {0} cannot be expressed in presentation format")]
    Unsupported(String),
}

impl ParseError {
    pub fn invalid(what: &'static str, value: impl Into<String>) -> Self {
        ParseError::Invalid {
            what,
            value: value.into(),
        }
    }
}

/// One presentation-format token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Raw text without surrounding quotes; escapes are preserved.
    pub raw: String,
    pub quoted: bool,
}

impl Token {
    pub fn new(raw: impl Into<String>) -> Self {
        Token {
            raw: raw.into(),
            quoted: false,
        }
    }

    /// Decodes `\X` and `\DDD` escapes into raw octets.
    pub fn unescape(&self) -> Result<Vec<u8>, ParseError> {
        unescape(&self.raw)
    }
}

pub fn unescape(s: &str) -> Result<Vec<u8>, ParseError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let next = *b
                .get(i + 1)
                .ok_or_else(|| ParseError::invalid("escape", s))?;
            if next.is_ascii_digit() {
                let d = b
                    .get(i + 1..i + 4)
                    .filter(|d| d.iter().all(u8::is_ascii_digit))
                    .ok_or_else(|| ParseError::invalid("escape", s))?;
                let v =
                    (d[0] - b'0') as u16 * 100 + (d[1] - b'0') as u16 * 10 + (d[2] - b'0') as u16;
                out.push(u8::try_from(v).map_err(|_| ParseError::invalid("escape", s))?);
                i += 4;
            } else {
                out.push(next);
                i += 2;
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Splits one logical entry into tokens. Parentheses are dropped (they only allow an entry to span
/// lines) and comments run to end of line.
pub fn tokenize(s: &str) -> Result<Vec<Token>, ParseError> {
    let mut tokens = Vec::new();
    let mut chars = s.char_indices().peekable();
    let mut depth = 0i32;
    while let Some(&(_, c)) = chars.peek() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                chars.next();
            }
            ';' => {
                for (_, c) in chars.by_ref() {
                    if c == '\n' {
                        break;
                    }
                }
            }
            '(' => {
                depth += 1;
                chars.next();
            }
            ')' => {
                depth -= 1;
                if depth < 0 {
                    return Err(ParseError::Parentheses);
                }
                chars.next();
            }
            '"' => {
                chars.next();
                let mut raw = String::new();
                let mut closed = false;
                while let Some((_, c)) = chars.next() {
                    match c {
                        '\\' => {
                            raw.push('\\');
                            if let Some((_, n)) = chars.next() {
                                raw.push(n);
                            }
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        c => raw.push(c),
                    }
                }
                if !closed {
                    return Err(ParseError::UnterminatedQuote);
                }
                tokens.push(Token { raw, quoted: true });
            }
            _ => {
                let mut raw = String::new();
                while let Some(&(_, c)) = chars.peek() {
                    match c {
                        ' ' | '\t' | '\r' | '\n' | ';' | '(' | ')' | '"' => break,
                        '\\' => {
                            raw.push('\\');
                            chars.next();
                            if let Some((_, n)) = chars.next() {
                                raw.push(n);
                            }
                        }
                        c => {
                            raw.push(c);
                            chars.next();
                        }
                    }
                }
                tokens.push(Token { raw, quoted: false });
            }
        }
    }
    if depth != 0 {
        return Err(ParseError::Parentheses);
    }
    Ok(tokens)
}

/// A cursor over tokens used by RDATA parsers.
pub struct Tokens<'a> {
    tokens: &'a [Token],
    pos: usize,
    pub origin: &'a Name,
}

impl<'a> Tokens<'a> {
    pub fn new(tokens: &'a [Token], origin: &'a Name) -> Self {
        Tokens {
            tokens,
            pos: 0,
            origin,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.tokens.len()
    }

    pub fn peek(&self) -> Option<&'a Token> {
        self.tokens.get(self.pos)
    }

    pub fn next(&mut self, what: &'static str) -> Result<&'a Token, ParseError> {
        let t = self.tokens.get(self.pos).ok_or(ParseError::Missing(what))?;
        self.pos += 1;
        Ok(t)
    }

    pub fn str(&mut self, what: &'static str) -> Result<&'a str, ParseError> {
        Ok(&self.next(what)?.raw)
    }

    pub fn num<T: FromStr>(&mut self, what: &'static str) -> Result<T, ParseError> {
        let s = self.str(what)?;
        s.parse().map_err(|_| ParseError::invalid(what, s))
    }

    pub fn name(&mut self, what: &'static str) -> Result<Name, ParseError> {
        let s = self.str(what)?;
        Ok(Name::parse_relative(s, self.origin)?)
    }

    pub fn char_string(&mut self, what: &'static str) -> Result<Vec<u8>, ParseError> {
        let b = self.next(what)?.unescape()?;
        if b.len() > 255 {
            return Err(ParseError::invalid(what, "longer than 255 octets"));
        }
        Ok(b)
    }

    /// Concatenates all remaining tokens (for base64/hex fields that may contain spaces).
    pub fn rest_joined(&mut self) -> String {
        let s: String = self.tokens[self.pos..]
            .iter()
            .map(|t| t.raw.as_str())
            .collect();
        self.pos = self.tokens.len();
        s
    }

    pub fn rest(&mut self) -> &'a [Token] {
        let r = &self.tokens[self.pos..];
        self.pos = self.tokens.len();
        r
    }

    pub fn base64_rest(&mut self, what: &'static str) -> Result<Vec<u8>, ParseError> {
        let s = self.rest_joined();
        decode_base64(&s).ok_or_else(|| ParseError::invalid(what, s))
    }

    pub fn hex_rest(&mut self, what: &'static str) -> Result<Vec<u8>, ParseError> {
        let s = self.rest_joined();
        decode_hex(&s).ok_or_else(|| ParseError::invalid(what, s))
    }

    pub fn finish(&self) -> Result<(), ParseError> {
        match self.peek() {
            None => Ok(()),
            Some(t) => Err(ParseError::Trailing(t.raw.clone())),
        }
    }
}

pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    BASE64.decode(s.as_bytes()).ok()
}

pub fn encode_base64(b: &[u8]) -> String {
    BASE64.encode(b)
}

pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    HEXUPPER_PERMISSIVE.decode(s.as_bytes()).ok()
}

pub fn encode_hex(b: &[u8]) -> String {
    data_encoding::HEXUPPER.encode(b)
}

pub fn decode_base32hex(s: &str) -> Option<Vec<u8>> {
    BASE32HEX_NOPAD
        .decode(s.to_ascii_uppercase().as_bytes())
        .ok()
}

pub fn encode_base32hex(b: &[u8]) -> String {
    BASE32HEX_NOPAD.encode(b)
}

/// Displays a `<character-string>` quoted, escaping `"`, `\` and non-printable octets.
pub struct CharStr<'a>(pub &'a [u8]);

impl fmt::Display for CharStr<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"")?;
        for &b in self.0 {
            match b {
                b'"' | b'\\' => write!(f, "\\{}", b as char)?,
                0x20..=0x7E => write!(f, "{}", b as char)?,
                _ => write!(f, "\\{b:03}")?,
            }
        }
        f.write_str("\"")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_quotes_comments_parens() {
        let t = tokenize(
            r#"a "b c" ( d ; comment
            e\ f ) "x\"y""#,
        )
        .unwrap();
        let raw: Vec<_> = t.iter().map(|t| t.raw.as_str()).collect();
        assert_eq!(raw, ["a", "b c", "d", r"e\ f", r#"x\"y"#]);
        assert!(t[1].quoted);
        assert_eq!(t[4].unescape().unwrap(), b"x\"y");
        assert_eq!(t[3].unescape().unwrap(), b"e f");
        assert!(tokenize("(a").is_err());
        assert!(tokenize("\"a").is_err());
    }

    #[test]
    fn char_string_display() {
        assert_eq!(CharStr(b"a\"b\\c\x01").to_string(), r#""a\"b\\c\001""#);
    }

    #[test]
    fn unescape_decimal() {
        assert_eq!(unescape(r"\065\066").unwrap(), b"AB");
        assert!(unescape(r"\300").is_err());
    }
}
