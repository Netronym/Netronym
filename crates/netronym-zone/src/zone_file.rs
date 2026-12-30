//! RFC 1035 section 5 master (zone) file parser.
//!
//! Derived from TechnitiumLibrary `TechnitiumLibrary.Net/Dns/ZoneFile.cs`
//! (`ReadZoneFileFromAsync`). Behavior:
//!
//! - an entry starting with a space or tab reuses the previous owner (or the origin before any
//!   owner was seen); `@` is the origin; relative names get the origin appended;
//! - TTL and class may appear in either order. A missing TTL takes `$TTL` when that is non-zero,
//!   otherwise the previous record's TTL; a missing class takes the previous record's class
//!   (`IN` for the first record);
//! - owner names and `$ORIGIN` must pass [`Name::is_valid_domain_name`];
//! - a `;` comment after the end of an entry is kept as the record's comments;
//! - `TYPEnnn`/`CLASSnnn` generic forms and RFC 3597 `\# len hex` RDATA are accepted.
//!
//! Extensions:
//!
//! - `$INCLUDE <file> [origin]` (RFC 1035 section 5.1) when parsing through [`parse_file`] or with
//!   an include loader. The origin reverts after the included file ends. Nesting is limited to
//!   [`MAX_INCLUDE_DEPTH`].
//! - `$GENERATE start-stop[/step] lhs [ttl] [class] type rhs` (BIND), with `$`, `${offset}`,
//!   `${offset,width}` and `${offset,width,base}` (base `d`, `o`, `x`, `X`) substitutions and
//!   `\$` for a literal dollar. At most [`MAX_GENERATE_RECORDS`] records per directive.

use std::path::{Path, PathBuf};

use netronym_proto::rdata::parse_ttl;
use netronym_proto::text::{Token, tokenize};
use netronym_proto::{Name, ParseError, Rclass, Rdata, ResourceRecord, Rtype};

pub const MAX_INCLUDE_DEPTH: usize = 8;
pub const MAX_GENERATE_RECORDS: u64 = 65_536;

/// A parsed record and the comment that followed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneFileEntry {
    pub record: ResourceRecord,
    pub comment: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ZoneFileError {
    #[error("{file}line {line}: {msg}")]
    Syntax {
        file: String,
        line: usize,
        msg: String,
    },
    #[error("{file}line {line}: {source}")]
    Parse {
        file: String,
        line: usize,
        source: ParseError,
    },
    #[error("cannot read {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

/// Loads `$INCLUDE` targets: receives the file name as written and returns its path (for error
/// messages and nested includes) and contents.
pub type IncludeLoader<'a> =
    dyn FnMut(&str, Option<&Path>) -> Result<(PathBuf, String), ZoneFileError> + 'a;

/// Parser settings.
#[derive(Debug, Clone, Default)]
pub struct ParseOptions {
    /// Initial `$ORIGIN`; required for relative names and `@` until a `$ORIGIN` appears.
    pub origin: Option<Name>,
    /// Initial `$TTL` (0 means "use the previous record's TTL").
    pub default_ttl: u32,
}

/// Parses zone file text. `$INCLUDE` is rejected.
pub fn parse_str(text: &str, opts: &ParseOptions) -> Result<Vec<ZoneFileEntry>, ZoneFileError> {
    let mut parser = Parser::new(opts, None);
    parser.run(text, None, 0)?;
    Ok(parser.out)
}

/// Parses zone file text, loading `$INCLUDE` files through `loader`.
pub fn parse_str_with_includes(
    text: &str,
    opts: &ParseOptions,
    loader: &mut IncludeLoader<'_>,
) -> Result<Vec<ZoneFileEntry>, ZoneFileError> {
    let mut parser = Parser::new(opts, Some(loader));
    parser.run(text, None, 0)?;
    Ok(parser.out)
}

/// Reads and parses a zone file. Relative `$INCLUDE` paths resolve against the including file's
/// directory.
pub fn parse_file(path: &Path, opts: &ParseOptions) -> Result<Vec<ZoneFileEntry>, ZoneFileError> {
    let text = read(path)?;
    let mut loader = |name: &str, from: Option<&Path>| {
        let target = Path::new(name);
        let full = match from.and_then(Path::parent) {
            Some(dir) if target.is_relative() => dir.join(target),
            _ => target.to_path_buf(),
        };
        let text = read(&full)?;
        Ok((full, text))
    };
    let mut parser = Parser::new(opts, Some(&mut loader));
    parser.run(&text, Some(path), 0)?;
    Ok(parser.out)
}

fn read(path: &Path) -> Result<String, ZoneFileError> {
    std::fs::read_to_string(path).map_err(|source| ZoneFileError::Io {
        path: path.display().to_string(),
        source,
    })
}

/// One logical entry: possibly several physical lines joined by parentheses.
struct Entry {
    line: usize,
    blank_owner: bool,
    text: String,
    comment: Option<String>,
}

/// Splits text into logical entries, tracking quotes, comments and parentheses.
fn entries(text: &str) -> Result<Vec<Entry>, (usize, String)> {
    let mut out = Vec::new();
    let mut cur: Option<Entry> = None;
    let mut depth = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = line.strip_suffix('\r').unwrap_or(line);
        if cur.is_none() {
            cur = Some(Entry {
                line: line_no,
                blank_owner: line.starts_with([' ', '\t']),
                text: String::new(),
                comment: None,
            });
        }
        let Some(entry) = cur.as_mut() else {
            continue;
        };
        entry.comment = None;
        let mut chars = line.char_indices();
        let mut in_quote = false;
        let mut kept_end = line.len();
        while let Some((i, c)) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => in_quote = !in_quote,
                ';' if !in_quote => {
                    if depth == 0 {
                        entry.comment = Some(line[i + 1..].to_string());
                    }
                    kept_end = i;
                    break;
                }
                '(' if !in_quote => depth += 1,
                ')' if !in_quote => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or((line_no, "unbalanced ')'".to_string()))?;
                }
                _ => {}
            }
        }
        if in_quote {
            return Err((line_no, "closing double quotes are missing".to_string()));
        }
        entry.text.push_str(&line[..kept_end]);
        entry.text.push('\n');
        if depth == 0
            && let Some(e) = cur.take()
            && !e.text.trim().is_empty()
        {
            out.push(e);
        }
    }
    if depth != 0 {
        let line = cur.map_or(0, |e| e.line);
        return Err((line, "missing ')'".to_string()));
    }
    Ok(out)
}

struct Parser<'o, 'l> {
    origin: Option<Name>,
    default_ttl: u32,
    last_owner: Option<Name>,
    last_ttl: u32,
    last_class: Option<Rclass>,
    loader: Option<&'o mut IncludeLoader<'l>>,
    out: Vec<ZoneFileEntry>,
    file_label: String,
}

impl<'o, 'l> Parser<'o, 'l> {
    fn new(opts: &ParseOptions, loader: Option<&'o mut IncludeLoader<'l>>) -> Self {
        Parser {
            origin: opts.origin.clone(),
            default_ttl: opts.default_ttl,
            last_owner: opts.origin.clone(),
            last_ttl: 0,
            last_class: None,
            loader,
            out: Vec::new(),
            file_label: String::new(),
        }
    }

    fn syntax(&self, line: usize, msg: impl Into<String>) -> ZoneFileError {
        ZoneFileError::Syntax {
            file: self.file_label.clone(),
            line,
            msg: msg.into(),
        }
    }

    fn parse_err(&self, line: usize, source: ParseError) -> ZoneFileError {
        ZoneFileError::Parse {
            file: self.file_label.clone(),
            line,
            source,
        }
    }

    fn run(&mut self, text: &str, path: Option<&Path>, depth: usize) -> Result<(), ZoneFileError> {
        let saved_label = std::mem::replace(
            &mut self.file_label,
            path.map(|p| format!("{}: ", p.display()))
                .unwrap_or_default(),
        );
        let entries = entries(text).map_err(|(line, msg)| self.syntax(line, msg))?;
        for entry in entries {
            self.entry(&entry, path, depth)?;
        }
        self.file_label = saved_label;
        Ok(())
    }

    fn owner(&self, raw: &str, line: usize) -> Result<Name, ZoneFileError> {
        let name = match &self.origin {
            Some(origin) => Name::parse_relative(raw, origin),
            None if raw.ends_with('.') && !raw.ends_with("\\.") => Name::parse(raw),
            None => return Err(self.syntax(line, "relative name without $ORIGIN")),
        }
        .map_err(|e| self.parse_err(line, e.into()))?;
        if !name.is_valid_domain_name() {
            return Err(self.syntax(line, format!("invalid domain name '{raw}'")));
        }
        Ok(name)
    }

    fn entry(
        &mut self,
        entry: &Entry,
        path: Option<&Path>,
        depth: usize,
    ) -> Result<(), ZoneFileError> {
        let line = entry.line;
        let tokens = tokenize(&entry.text).map_err(|e| self.parse_err(line, e))?;
        let Some(first) = tokens.first() else {
            return Ok(());
        };
        if !entry.blank_owner && !first.quoted && first.raw.starts_with('$') {
            return self.directive(&tokens, line, path, depth);
        }
        let (owner, rest) = if entry.blank_owner {
            let owner = self
                .last_owner
                .clone()
                .ok_or_else(|| self.syntax(line, "no previous owner name"))?;
            (owner, &tokens[..])
        } else {
            (self.owner(&first.raw, line)?, &tokens[1..])
        };
        let record = self.record(owner, rest, line)?;
        self.last_owner = Some(record.name.clone());
        self.last_ttl = record.ttl;
        self.last_class = Some(record.class);
        self.out.push(ZoneFileEntry {
            record,
            comment: entry.comment.clone(),
        });
        Ok(())
    }

    /// Parses `[ttl] [class] type rdata...` for `owner`.
    fn record(
        &self,
        owner: Name,
        tokens: &[Token],
        line: usize,
    ) -> Result<ResourceRecord, ZoneFileError> {
        let mut ttl = None;
        let mut class = None;
        let mut i = 0;
        let rtype = loop {
            let tok = tokens
                .get(i)
                .ok_or_else(|| self.syntax(line, "missing record type"))?;
            i += 1;
            if ttl.is_none()
                && let Ok(t) = parse_ttl(&tok.raw)
            {
                ttl = Some(t);
            } else if class.is_none()
                && let Some(c) = Rclass::from_mnemonic(&tok.raw)
            {
                class = Some(c);
            } else if let Some(t) = Rtype::from_mnemonic(&tok.raw) {
                break t;
            } else {
                return Err(self.syntax(line, format!("unexpected '{}'", tok.raw)));
            }
        };
        if matches!(rtype, Rtype::OPT | Rtype::TSIG) || rtype.is_meta() {
            return Err(self.syntax(line, format!("{rtype} is not allowed in a zone file")));
        }
        let ttl = ttl.unwrap_or(if self.default_ttl > 0 {
            self.default_ttl
        } else {
            self.last_ttl
        });
        let class = class.or(self.last_class).unwrap_or(Rclass::IN);
        let origin = self.origin.clone().unwrap_or_else(Name::root);
        let rdata =
            Rdata::parse(rtype, &tokens[i..], &origin).map_err(|e| self.parse_err(line, e))?;
        Ok(ResourceRecord::with_type(owner, rtype, class, ttl, rdata))
    }

    fn directive(
        &mut self,
        tokens: &[Token],
        line: usize,
        path: Option<&Path>,
        depth: usize,
    ) -> Result<(), ZoneFileError> {
        let arg = |i: usize, what: &str| {
            tokens
                .get(i)
                .map(|t| t.raw.as_str())
                .ok_or_else(|| self.syntax(line, format!("missing {what}")))
        };
        let name = tokens[0].raw.to_ascii_uppercase();
        match name.as_str() {
            "$ORIGIN" => {
                let origin = self.owner(arg(1, "$ORIGIN domain name")?, line)?;
                self.last_owner = Some(origin.clone());
                self.origin = Some(origin);
            }
            "$TTL" => {
                let raw = arg(1, "$TTL value")?;
                self.default_ttl = parse_ttl(raw).map_err(|e| self.parse_err(line, e))?;
            }
            "$INCLUDE" => {
                let file = arg(1, "$INCLUDE file name")?.to_string();
                let include_origin = match tokens.get(2) {
                    Some(t) => Some(self.owner(&t.raw, line)?),
                    None => None,
                };
                if depth + 1 > MAX_INCLUDE_DEPTH {
                    return Err(self.syntax(line, "$INCLUDE nested too deeply"));
                }
                let loaded = match self.loader.as_mut() {
                    Some(loader) => loader(&file, path)?,
                    None => return Err(self.syntax(line, "$INCLUDE is not supported here")),
                };
                let saved_origin = self.origin.clone();
                if let Some(o) = include_origin {
                    self.last_owner = Some(o.clone());
                    self.origin = Some(o);
                }
                let (inc_path, text) = loaded;
                self.run(&text, Some(&inc_path), depth + 1)?;
                // RFC 1035 section 5.1: the origin reverts after the included file.
                self.origin = saved_origin;
            }
            "$GENERATE" => self.generate(tokens, line)?,
            _ => return Err(self.syntax(line, format!("unknown directive {}", tokens[0].raw))),
        }
        Ok(())
    }

    fn generate(&mut self, tokens: &[Token], line: usize) -> Result<(), ZoneFileError> {
        let range = tokens
            .get(1)
            .ok_or_else(|| self.syntax(line, "missing $GENERATE range"))?;
        let (start, stop, step) =
            parse_range(&range.raw).ok_or_else(|| self.syntax(line, "invalid $GENERATE range"))?;
        let template = tokens
            .get(2..)
            .filter(|t| t.len() >= 3)
            .ok_or_else(|| self.syntax(line, "$GENERATE needs owner, type and rdata templates"))?;
        if (stop - start) / step >= MAX_GENERATE_RECORDS {
            return Err(self.syntax(line, "$GENERATE range too large"));
        }
        let mut i = start;
        while i <= stop {
            let mut expanded = Vec::with_capacity(template.len());
            for tok in template {
                let raw = substitute(&tok.raw, i)
                    .ok_or_else(|| self.syntax(line, format!("invalid template '{}'", tok.raw)))?;
                expanded.push(Token {
                    raw,
                    quoted: tok.quoted,
                });
            }
            let owner = self.owner(&expanded[0].raw, line)?;
            let record = self.record(owner, &expanded[1..], line)?;
            self.last_owner = Some(record.name.clone());
            self.last_ttl = record.ttl;
            self.last_class = Some(record.class);
            self.out.push(ZoneFileEntry {
                record,
                comment: None,
            });
            i += step;
        }
        Ok(())
    }
}

fn parse_range(s: &str) -> Option<(u64, u64, u64)> {
    let (range, step) = match s.split_once('/') {
        Some((r, st)) => (r, st.parse().ok()?),
        None => (s, 1),
    };
    let (a, b) = range.split_once('-')?;
    let (a, b): (u64, u64) = (a.parse().ok()?, b.parse().ok()?);
    (step > 0 && a <= b).then_some((a, b, step))
}

/// Widest `${offset,width}` field: a label holds 63 characters, and `format!` panics on
/// absurd widths.
const MAX_GENERATE_WIDTH: usize = 255;

/// Expands `$GENERATE` iterator references in one template token.
fn substitute(s: &str, i: u64) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let next = chars.next()?;
                if next == '$' {
                    out.push('$');
                } else {
                    out.push('\\');
                    out.push(next);
                }
            }
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                let spec: String = chars.by_ref().take_while(|&c| c != '}').collect();
                let mut parts = spec.split(',');
                let offset: i64 = parts.next()?.trim().parse().ok()?;
                let width: usize = match parts.next() {
                    Some(w) => w.trim().parse().ok().filter(|&w| w <= MAX_GENERATE_WIDTH)?,
                    None => 0,
                };
                let base = parts.next().map(str::trim).unwrap_or("d");
                if parts.next().is_some() {
                    return None;
                }
                let v = u64::try_from(i64::try_from(i).ok()?.checked_add(offset)?).ok()?;
                let formatted = match base {
                    "d" => format!("{v:0width$}"),
                    "o" => format!("{v:0width$o}"),
                    "x" => format!("{v:0width$x}"),
                    "X" => format!("{v:0width$X}"),
                    _ => return None,
                };
                out.push_str(&formatted);
            }
            '$' => out.push_str(&i.to_string()),
            c => out.push(c),
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::rdata::Soa;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    fn opts(origin: &str) -> ParseOptions {
        ParseOptions {
            origin: Some(n(origin)),
            default_ttl: 0,
        }
    }

    fn records(text: &str, origin: &str) -> Vec<ResourceRecord> {
        parse_str(text, &opts(origin))
            .unwrap()
            .into_iter()
            .map(|e| e.record)
            .collect()
    }

    const RFC1035_EXAMPLE: &str = r#"
$ORIGIN example.com.
@   IN  SOA     VENERA      Action\.domains (
                                 20     ; SERIAL
                                 7200   ; REFRESH
                                 600    ; RETRY
                                 3600000; EXPIRE
                                 60)    ; MINIMUM

        NS      A.ISI.EDU.
        NS      VENERA
        NS      VAXA
        MX      10      VENERA
        MX      20      VAXA

A       A       26.3.0.103

VENERA  A       10.1.0.52
        A       128.9.0.32

VAXA    A       10.2.0.27
        A       128.9.0.33
"#;

    #[test]
    fn rfc1035_section_5_3_example() {
        let entries = parse_str(RFC1035_EXAMPLE, &ParseOptions::default()).unwrap();
        let rrs: Vec<&ResourceRecord> = entries.iter().map(|e| &e.record).collect();
        assert_eq!(rrs.len(), 11);
        assert_eq!(rrs[0].name, n("example.com."));
        assert_eq!(
            rrs[0].rdata,
            Rdata::Soa(Soa {
                mname: n("venera.example.com."),
                rname: n("action\\.domains.example.com."),
                serial: 20,
                refresh: 7200,
                retry: 600,
                expire: 3_600_000,
                minimum: 60,
            })
        );
        assert_eq!(entries[0].comment.as_deref(), Some(" MINIMUM"));
        // Blank owner reuses the previous owner; TTL falls back to the previous record (0 here).
        assert_eq!(rrs[1].name, n("example.com."));
        assert_eq!(rrs[1].rdata, Rdata::Ns(n("a.isi.edu.")));
        assert_eq!(rrs[2].rdata, Rdata::Ns(n("venera.example.com.")));
        assert_eq!(rrs[6].name, n("a.example.com."));
        assert_eq!(rrs[8].name, n("venera.example.com."));
        assert_eq!(rrs[8].rdata, Rdata::A(Ipv4Addr::new(128, 9, 0, 32)));
        assert!(rrs.iter().all(|r| r.class == Rclass::IN && r.ttl == 0));
    }

    #[test]
    fn ttl_and_class_defaults() {
        let rrs = records(
            "$TTL 1h\n\
             a 300 IN A 192.0.2.1\n\
             b A 192.0.2.2\n\
             $TTL 0\n\
             c CH A 192.0.2.3\n\
             d A 192.0.2.4\n\
             e IN 1d2h TXT \"x y\" z\n",
            "example.",
        );
        assert_eq!(rrs[0].ttl, 300);
        assert_eq!(rrs[1].ttl, 3600, "$TTL wins over the previous TTL");
        assert_eq!(rrs[2].ttl, 3600, "$TTL 0 falls back to the previous TTL");
        assert_eq!(rrs[3].class, Rclass::CH, "class inherited");
        assert_eq!(rrs[4].ttl, 93_600);
        assert_eq!(rrs[4].rdata.to_string(), "\"x y\" \"z\"");
    }

    #[test]
    fn origin_at_and_absolute_names() {
        let rrs = records(
            "@ 60 NS ns1\n\
             $ORIGIN sub.example.\n\
             www 60 CNAME @\n\
             \t60 TXT hi\n\
             x.other. 60 A 192.0.2.9\n",
            "example.",
        );
        assert_eq!(rrs[0].name, n("example."));
        assert_eq!(rrs[0].rdata, Rdata::Ns(n("ns1.example.")));
        assert_eq!(rrs[1].name, n("www.sub.example."));
        assert_eq!(rrs[1].rdata, Rdata::Cname(n("sub.example.")));
        assert_eq!(rrs[2].name, n("www.sub.example."));
        assert_eq!(rrs[3].name, n("x.other."));
    }

    #[test]
    fn generic_type_class_and_rfc3597() {
        let rrs = records(
            "a 60 CLASS1 TYPE1 \\# 4 C0000201\nb 60 TYPE65000 \\# 2 abcd\n",
            "example.",
        );
        assert_eq!(rrs[0].rdata, Rdata::A(Ipv4Addr::new(192, 0, 2, 1)));
        assert_eq!(rrs[1].rtype, Rtype(65000));
        assert_eq!(rrs[1].rdata, Rdata::Unknown(vec![0xab, 0xcd]));
    }

    #[test]
    fn comments_and_quotes() {
        let entries = parse_str(
            "; header\n\
             a 60 TXT \"semi;colon\" ; trailing note\n\
             b 60 TXT \"paren ( inside\"\n",
            &opts("example."),
        )
        .unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].record.rdata.to_string(), "\"semi;colon\"");
        assert_eq!(entries[0].comment.as_deref(), Some(" trailing note"));
        assert_eq!(entries[1].comment, None);
    }

    #[test]
    fn errors_carry_line_numbers() {
        let cases = [
            ("a 60 A 192.0.2.1\nb 60 BOGUS x\n", 2),
            ("a 60 A (192.0.2.1\n", 1),
            ("\n\na 60 TXT \"open\n", 3),
            ("a b c 60 A 192.0.2.1\n", 1),
            ("bad!name 60 A 192.0.2.1\n", 1),
            ("a 60 OPT \\# 0\n", 1),
            ("a 60 A 300.1.1.1\n", 1),
            ("$INCLUDE other.zone\n", 1),
        ];
        for (text, want) in cases {
            let err = parse_str(text, &opts("example.")).unwrap_err();
            let line = match err {
                ZoneFileError::Syntax { line, .. } | ZoneFileError::Parse { line, .. } => line,
                ZoneFileError::Io { .. } => 0,
            };
            assert_eq!(line, want, "{text:?}: {err}");
        }
        assert!(parse_str("a 60 A 192.0.2.1\n", &ParseOptions::default()).is_err());
        assert!(parse_str("@ 60 A 192.0.2.1\n", &ParseOptions::default()).is_err());
    }

    #[test]
    fn include_with_origin_reverts() {
        let mut loader = |name: &str, _from: Option<&Path>| {
            assert_eq!(name, "hosts.inc");
            Ok((PathBuf::from(name), "www 60 A 192.0.2.1\n".to_string()))
        };
        let entries = parse_str_with_includes(
            "$INCLUDE hosts.inc sub.example.\nafter 60 A 192.0.2.2\n",
            &opts("example."),
            &mut loader,
        )
        .unwrap();
        assert_eq!(entries[0].record.name, n("www.sub.example."));
        assert_eq!(entries[1].record.name, n("after.example."));
    }

    #[test]
    fn include_depth_limited() {
        let mut loader =
            |name: &str, _: Option<&Path>| Ok((PathBuf::from(name), format!("$INCLUDE {name}\n")));
        let err =
            parse_str_with_includes("$INCLUDE loop\n", &opts("example."), &mut loader).unwrap_err();
        assert!(err.to_string().contains("nested too deeply"), "{err}");
    }

    #[test]
    fn parse_file_resolves_relative_includes() {
        let dir = std::env::temp_dir().join(format!("netronym-zf-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("inc")).unwrap();
        std::fs::write(dir.join("inc/a.inc"), "a 60 A 192.0.2.1\n").unwrap();
        std::fs::write(dir.join("main.zone"), "$INCLUDE inc/a.inc\n").unwrap();
        let entries = parse_file(&dir.join("main.zone"), &opts("example.")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(entries[0].record.name, n("a.example."));
    }

    #[test]
    fn generate_directive() {
        let rrs = records(
            "$GENERATE 1-3 host-$ 60 A 192.0.2.$\n\
             $GENERATE 10-14/2 ${-9,3,d} PTR h${0,2,x}.example.\n\
             $GENERATE 0-0 x 60 TXT \"\\$${1,4,X}\"\n",
            "example.",
        );
        let shown: Vec<String> = rrs.iter().map(ToString::to_string).collect();
        assert_eq!(
            shown,
            [
                "host-1.example. 60 IN A 192.0.2.1",
                "host-2.example. 60 IN A 192.0.2.2",
                "host-3.example. 60 IN A 192.0.2.3",
                "001.example. 60 IN PTR h0a.example.",
                "003.example. 60 IN PTR h0c.example.",
                "005.example. 60 IN PTR h0e.example.",
                "x.example. 60 IN TXT \"$0001\"",
            ]
        );
        // `x$` is not a valid owner name.
        assert!(parse_str("$GENERATE 0-0 x\\$ 60 TXT a\n", &opts("example.")).is_err());
        assert!(parse_str("$GENERATE 5-1 a 60 A 192.0.2.1\n", &opts("example.")).is_err());
        // An absurd field width is an error, not a panic (found by fuzzing).
        assert!(
            parse_str(
                "$GENERATE 1-2 h${0,3800000000000000} 60 A 192.0.2.1\n",
                &opts("example.")
            )
            .is_err()
        );
        let ok = parse_str("$GENERATE 1-1 h${0,3} 60 A 192.0.2.1\n", &opts("example.")).unwrap();
        assert_eq!(ok[0].record.name.to_string(), "h001.example.");
        assert!(parse_str("$GENERATE 0-100000 a$ 60 A 192.0.2.1\n", &opts("example.")).is_err());
    }
}
