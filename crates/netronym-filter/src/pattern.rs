//! Rule patterns (urlfilter `rules/regexp.go` and the pattern parts of `rules/network.go`).
//!
//! Derived from urlfilter v0.23.4 `rules/regexp.go` and `rules/network.go` (GPL-3.0), translated to
//! Rust and modified.
//!
//! A DNS request is matched as the URL `http://<host>`: patterns starting with `||`, `http://`,
//! `https://` or `://` see that URL, other patterns the bare host name. Patterns become regular
//! expressions (case-insensitive), except `||domain^`, by far the most common form, which is
//! matched by looking the host's suffixes up in a map (see [`domain_candidates`]).

use std::sync::OnceLock;

use regex::Regex;

/// The regular expression for `^` (separator): any character but letters, digits and
/// `.%_-` (and space), or the end.
const SEPARATOR: &str = "([^ a-zA-Z0-9.%_-]|$)";
const START_URL: &str = r"^(http|https|ws|wss)://([a-z0-9-_.]+\.)?";

#[derive(Debug)]
pub(crate) enum Matcher {
    Nothing,
    All,
    /// `||domain^` whose domain, already lowercase, is the bytes `start..end` of the rule text.
    DomainAt {
        start: u32,
        end: u32,
    },
    /// `||domain^`, the domain lowercased.
    Domain(Box<Box<str>>),
    Regex(Box<RegexMatcher>),
}

#[derive(Debug)]
pub(crate) struct RegexMatcher {
    source: Box<str>,
    on_hostname: bool,
    /// A literal the URL must contain (lowercased), for patterns that aren't regexes.
    pub(crate) shortcut: Option<Box<str>>,
    re: OnceLock<Option<Regex>>,
}

impl Matcher {
    pub(crate) fn new(pattern: &str) -> Matcher {
        if pattern == "^" {
            return Matcher::Nothing;
        }
        if let Some(d) = pattern.strip_prefix("||").and_then(|p| p.strip_suffix('^'))
            && !d.is_empty()
            && d.bytes().all(is_url_host_byte)
        {
            return Matcher::Domain(Box::new(d.to_ascii_lowercase().into()));
        }
        let source = to_regex(pattern);
        if source == ".*" {
            return Matcher::All;
        }
        let url_prefix = ["||", "http://", "https://", "://"]
            .iter()
            .any(|p| pattern.starts_with(p));
        let b = pattern.as_bytes();
        let on_hostname = !url_prefix && (b.len() < 4 || b[0] != b'/' || b[b.len() - 1] != b'.');
        let shortcut = if is_regex(pattern) {
            None
        } else {
            shortcut(pattern)
        };
        Matcher::Regex(Box::new(RegexMatcher {
            source: format!("(?i){source}").into(),
            on_hostname,
            shortcut: shortcut.map(String::into_boxed_str),
            re: OnceLock::new(),
        }))
    }

    /// The domain of a `||domain^` pattern; `text` is the text of the rule holding the matcher.
    pub(crate) fn domain<'a>(&'a self, text: &'a str) -> Option<&'a str> {
        match self {
            Matcher::DomainAt { start, end } => text.get(*start as usize..*end as usize),
            Matcher::Domain(d) => Some(d),
            _ => None,
        }
    }

    /// Whether the pattern matches; `text` is the rule's text, `host` is lowercase and `url` is
    /// `http://<host>`.
    pub(crate) fn matches(&self, text: &str, host: &str, url: &str) -> bool {
        match self {
            Matcher::Nothing => false,
            Matcher::All => true,
            Matcher::DomainAt { .. } | Matcher::Domain(_) => {
                let d = self.domain(text);
                domain_candidates(host).any(|c| Some(c) == d)
            }
            Matcher::Regex(r) => {
                let RegexMatcher {
                    source,
                    on_hostname,
                    shortcut,
                    re,
                } = &**r;
                if shortcut.as_ref().is_some_and(|s| !url.contains(&**s)) {
                    return false;
                }
                // An invalid regular expression matches nothing, as in urlfilter.
                let Some(re) = re.get_or_init(|| Regex::new(source).ok()) else {
                    return false;
                };
                re.is_match(if *on_hostname { host } else { url })
            }
        }
    }
}

/// `[a-z0-9-_.]` (case-insensitive), the characters of the optional subdomain part of `||`.
fn is_url_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')
}

/// Not a separator: letters, digits, space and `.%_-`.
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b' ' | b'.' | b'%' | b'_' | b'-')
}

/// The domains `d` for which `||d^` matches `host`: the regex
/// `^(http|https|ws|wss)://([a-z0-9-_.]+\.)?d([^ a-zA-Z0-9.%_-]|$)` on `http://host`. The match
/// starts at the beginning of the host or after a dot preceded by a non-empty run of
/// `[a-z0-9-_.]`, and `d` (made of such characters) must run up to the first separator.
pub(crate) fn domain_candidates(host: &str) -> impl Iterator<Item = &str> {
    let b = host.as_bytes();
    let end = b.iter().position(|&c| !is_word_byte(c)).unwrap_or(b.len());
    let prefix_ok = b
        .iter()
        .position(|&c| !is_url_host_byte(c))
        .unwrap_or(b.len());
    std::iter::once(0)
        .chain((1..prefix_ok).filter(move |&i| b[i] == b'.').map(|i| i + 1))
        .filter(move |&s| s < end)
        .map(move |s| &host[s..end])
}

fn is_regex(pattern: &str) -> bool {
    pattern.len() > 1 && pattern.starts_with('/') && pattern.ends_with('/')
}

/// urlfilter `patternToRegexp`.
pub(crate) fn to_regex(pattern: &str) -> String {
    if matches!(pattern, "||" | "|" | "*" | "") {
        return ".*".into();
    }
    if is_regex(pattern) {
        return pattern[1..pattern.len() - 1].to_string();
    }
    let mut re = Vec::with_capacity(pattern.len() * 2);
    for &c in pattern.as_bytes() {
        if matches!(
            c,
            b'.' | b'+' | b'?' | b'$' | b'{' | b'}' | b'(' | b')' | b'[' | b']' | b'/' | b'\\'
        ) {
            re.push(b'\\');
        }
        re.push(c);
    }
    // Pipes other than the leading `|`/`||` and a trailing `|` are literal.
    if re.len() > 1 {
        let prefix = if re.starts_with(b"||") { 2 } else { 1 };
        let last = re.len() - 1;
        if prefix <= last {
            let mut out = re[..prefix].to_vec();
            for &c in &re[prefix..last] {
                if c == b'|' {
                    out.push(b'\\');
                }
                out.push(c);
            }
            out.push(re[last]);
            re = out;
        }
    }
    let mut out = String::with_capacity(re.len() * 2);
    for c in String::from_utf8(re).unwrap_or_default().chars() {
        match c {
            '*' => out.push_str(".*"),
            '^' => out.push_str(SEPARATOR),
            c => out.push(c),
        }
    }
    let out = if let Some(rest) = out.strip_prefix("||") {
        format!("{START_URL}{rest}")
    } else if let Some(rest) = out.strip_prefix('|') {
        format!("^{rest}")
    } else {
        out
    };
    match out.strip_suffix('|') {
        Some(rest) => format!("{rest}$"),
        None => out,
    }
}

/// urlfilter `findShortcut`: the longest run without `*`, `^` or `|`, if longer than one byte.
fn shortcut(pattern: &str) -> Option<String> {
    let longest = pattern
        .split(['*', '^', '|'])
        .max_by_key(|s| s.len())
        .unwrap_or("");
    (longest.len() > 1).then(|| longest.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(pattern: &str, host: &str) -> bool {
        Matcher::new(pattern).matches("", host, &format!("http://{host}"))
    }

    #[test]
    fn regex_conversion() {
        assert_eq!(
            to_regex("||example.org^"),
            format!(r"{START_URL}example\.org{SEPARATOR}")
        );
        assert_eq!(to_regex("|ads.*|"), r"^ads\..*$");
        assert_eq!(to_regex("a|b|c"), r"a\|b\|c");
        assert_eq!(to_regex("/ad[0-9]+/"), "ad[0-9]+");
    }

    #[test]
    fn domain_fast_path_equals_the_regex() {
        let re = Regex::new(&format!("(?i){START_URL}ex-a_mple\\.org{SEPARATOR}")).unwrap();
        let hosts = [
            "ex-a_mple.org",
            "sub.ex-a_mple.org",
            "a.b.ex-a_mple.org",
            "ex-a_mple.org.evil",
            "notex-a_mple.org",
            ".ex-a_mple.org",
            "a..ex-a_mple.org",
            "ex-a_mple.org*x",
            "a*b.ex-a_mple.org",
            "ex-a_mple.org%",
            "ex-a_mple.orgx",
            "x%y.ex-a_mple.org",
            "ex-a_mple.org/x",
            "ex-a_mple.org ",
            "ex-a_mple.org.ex-a_mple.org",
            "_.ex-a_mple.org",
        ];
        for h in hosts {
            let expected = re.is_match(&format!("http://{h}"));
            assert_eq!(m("||ex-a_mple.org^", h), expected, "{h}");
            assert_eq!(
                domain_candidates(h).any(|c| c == "ex-a_mple.org"),
                expected,
                "{h}"
            );
        }
    }

    #[test]
    fn matching() {
        assert!(m("||example.org^", "example.org") && m("||example.org^", "a.example.org"));
        assert!(!m("||example.org^", "badexample.org"));
        assert!(m("||example.org", "example.organic.net"));
        assert!(m("|example.org^", "example.org") && !m("|example.org^", "a.example.org"));
        assert!(m("example.org^", "badexample.org"));
        assert!(m("*.example.org", "a.example.org.net"));
        assert!(m("/^ads?\\d+\\./", "ad1.example") && !m("/^ads?\\d+\\./", "x.ad1.example"));
        assert!(m("/EXAMPLE/", "example.org"));
        assert!(!m("/[/", "anything"));
        assert!(m("ample", "example.org"));
        assert!(m("http://example", "example.org") && !m("http://example", "a.example.org"));
        assert!(!m("|http://example", "example.org"));
        assert!(!m("^", "example.org"));
        assert!(m("*", "example.org"));
    }
}
