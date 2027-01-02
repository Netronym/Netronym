//! Filter list mirrors: where else a list can be fetched when its own address fails, and what a
//! copy from another address has to pass.
//!
//! Adapted from TelltaleDNS `crates/telltale-filter/src/fetch/mirror.rs` (`publication`,
//! `judge_copy`, `other_size`), `crates/telltale-filter/src/fetch/mod.rs` (the fallback order) and
//! `crates/telltale-config/src/mirrors.rs` (`classify`, `addresses`: the primary and mirror
//! prefixes of a family and the order of their fallbacks) (Apache-2.0 OR MIT, used under MIT, see
//! NOTICE): when another address is tried, the checks on a mirror's copy against the last copy
//! from the list's own address, and the publication dates read from a list's header.
//!
//! Pure functions; [`super::ListStore`] does the downloading. Nothing here is on the query path.

use netronym_filter::catalog::{ListCatalog, MirrorFamily};
use netronym_filter::{ListKind, Rule};
use serde::Serialize;

use super::{FilterListConfig, ListMeta, is_remote, same_list_url};

/// A mirror's copy this much older than the copy in use is ordinary lag, not a copy rolled back:
/// the newer copy stays.
pub const LAG_SECS: u64 = 48 * 3600;
/// A publication date further ahead of the clock than this is ignored.
pub const FUTURE_SECS: u64 = 86_400;
/// A mirror's copy with fewer rules than this share (percent) of the last copy from the list's
/// own address is kept out.
pub const MAX_SHRINK_PERCENT: u64 = 50;
/// A mirror's copy with more than this many times the rules is kept out...
pub const MAX_GROWTH: u64 = 2;
/// ...when the last copy from the list's own address has at least this many rules.
pub const GROWTH_MIN_RULES: u64 = 1_000;
/// The most `mirrors` a list may name.
pub const MAX_MIRRORS: usize = 4;
/// The most addresses taken from the catalog (the catalog's other address and the mirror
/// families) for one list.
pub const MAX_DERIVED: usize = 6;
/// How far into a list its header is read.
pub const HEADER_LINES: usize = 100;

/// Where an address comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressOrigin {
    /// `mirrors` of the list.
    Config,
    /// The other address of the list's catalog entry. The copy must hold plain block rules only.
    Catalog,
    /// Another address of the same author, from the catalog index's mirror families (reported
    /// as `catalog`). The copy must hold plain block rules only.
    #[serde(rename = "catalog")]
    Family,
}

impl AddressOrigin {
    /// Whether the user never typed the address: its copy has to be plain block rules only.
    pub fn derived(self) -> bool {
        self != AddressOrigin::Config
    }
}

/// An address a list can be fetched from after its `url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
    pub url: String,
    pub origin: AddressOrigin,
}

/// Checks the `mirrors` of list `l`: `http(s)` URLs, at most [`MAX_MIRRORS`], none equal to the
/// list's `url`, no duplicates.
///
/// # Errors
/// What is wrong, naming the list.
pub fn check_mirrors(l: &FilterListConfig) -> Result<(), String> {
    let Some(mirrors) = &l.mirrors else {
        return Ok(());
    };
    let fail = |why: &str| Err(format!("filter list {}: mirrors: {why}", l.id));
    if mirrors.len() > MAX_MIRRORS {
        return fail(&format!("at most {MAX_MIRRORS} are allowed"));
    }
    if !mirrors.is_empty() && !is_remote(&l.url) {
        return fail("only a list downloaded over http(s) has mirrors");
    }
    for (i, m) in mirrors.iter().enumerate() {
        let shown = netronym_client::http::redact_url(m).unwrap_or_else(|| "<url>".into());
        if !is_remote(m) || url::Url::parse(m).is_err() {
            return fail(&format!("{shown:?} is not an http(s) URL"));
        }
        if same_list_url(m, &l.url) {
            return fail(&format!("{shown:?} is the list's own URL"));
        }
        if mirrors[..i].iter().any(|o| same_list_url(o, m)) {
            return fail(&format!("{shown:?} is listed twice"));
        }
    }
    Ok(())
}

/// The other address of the catalog entry whose `downloadUrl` or `subscriptionUrl` is `url`.
pub fn catalog_pair(catalog: &ListCatalog, url: &str) -> Option<String> {
    catalog.lists.iter().find_map(|c| {
        let source = c.source_url.as_deref()?;
        if same_list_url(&c.url, url) {
            Some(source.to_owned())
        } else if same_list_url(source, url) {
            Some(c.url.clone())
        } else {
            None
        }
    })
}

/// Whether `url` is an `https://` address.
fn is_https(url: &str) -> bool {
    url.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// The addresses to try after `l.url`, in order: the list's `mirrors` when it has the key, else
/// (with `use_catalog`, for a block list) what the catalog knows, over https only and at most
/// [`MAX_DERIVED`].
pub fn addresses(l: &FilterListConfig, catalog: &ListCatalog, use_catalog: bool) -> Vec<Address> {
    if !is_remote(&l.url) {
        return Vec::new();
    }
    if let Some(mirrors) = &l.mirrors {
        return mirrors
            .iter()
            .map(|m| Address {
                url: m.clone(),
                origin: AddressOrigin::Config,
            })
            .collect();
    }
    if !use_catalog || l.kind != ListKind::Block {
        return Vec::new();
    }
    let mut out: Vec<Address> = Vec::new();
    let mut push = |url: String, origin| {
        if is_https(&url)
            && !same_list_url(&url, &l.url)
            && !out.iter().any(|a| same_list_url(&a.url, &url))
        {
            out.push(Address { url, origin });
        }
    };
    let pair = catalog_pair(catalog, &l.url);
    if let Some(other) = &pair {
        push(other.clone(), AddressOrigin::Catalog);
    }
    // The siblings of the list's address, and of the catalog's other address for it.
    for known in std::iter::once(l.url.as_str()).chain(pair.as_deref()) {
        for sibling in family_siblings(&catalog.mirrors, known) {
            push(sibling, AddressOrigin::Family);
        }
    }
    out.truncate(MAX_DERIVED);
    out
}

/// Whether `path` (what follows a prefix) could climb out of the family's directory: a `.` or
/// `..` segment, also spelled with percent-encoding (`%2e`, any case) or a backslash.
fn has_dot_segment(path: &str) -> bool {
    let decoded = path
        .to_ascii_lowercase()
        .replace("%2e", ".")
        .replace("%2f", "/")
        .replace("%5c", "/")
        .replace('\\', "/");
    decoded.split('/').any(|seg| seg == "." || seg == "..")
}

/// The other addresses of the family that `url` belongs to, in the order they are tried (after
/// TelltaleDNS `MirrorTable::addresses`): `url`'s path below the longest prefix that matches,
/// at the family's mirrors other than `url`'s own; when `url` is on a mirror, also at the first
/// primary prefix. `url` must have a file path after the prefix (no dot segments) and no query
/// or fragment.
pub fn family_siblings(families: &[MirrorFamily], url: &str) -> Vec<String> {
    if url.contains(['?', '#']) {
        return Vec::new();
    }
    let best = families
        .iter()
        .flat_map(|f| {
            let primary = f.primary.iter().map(move |p| (f, p, None));
            let mirrors = f
                .mirrors
                .iter()
                .enumerate()
                .map(move |(i, p)| (f, p, Some(i)));
            primary.chain(mirrors)
        })
        .filter(|(_, p, _)| url.starts_with(p.as_str()))
        .max_by_key(|(_, p, _)| p.len());
    let Some((family, prefix, mirror)) = best else {
        return Vec::new();
    };
    let path = &url[prefix.len()..];
    if path.is_empty() || path.ends_with('/') || has_dot_segment(path) {
        return Vec::new();
    }
    let at = |p: &String| format!("{p}{path}");
    let mut out: Vec<String> = family
        .mirrors
        .iter()
        .enumerate()
        .filter(|(i, _)| mirror != Some(*i))
        .map(|(_, p)| at(p))
        .collect();
    if mirror.is_some()
        && let Some(p) = family.primary.first()
    {
        out.push(at(p));
    }
    out
}

/// Top-level domains that a copy from a built-in mirror may not block as a whole.
const PROTECTED_SUFFIXES: [&str; 4] = ["com", "net", "org", "arpa"];

/// Whether `text` (a cleaned list, one rule per line) holds nothing but plain block rules: what a
/// copy from a mirror the user never chose may say. It can only block names, spelled out
/// (`$denyallow` and `$dnstype` only narrow a block), and not a whole one of the largest
/// top-level domains.
///
/// # Errors
/// The first line that is more, naming its number and what it is (not its text).
pub fn plain_block_only(text: &str) -> Result<(), String> {
    for (i, line) in text.lines().enumerate() {
        if let Some(what) = beyond_plain_block(line) {
            return Err(format!(
                "it holds more than plain block rules (line {}: {what})",
                i + 1
            ));
        }
    }
    Ok(())
}

fn whole_suffix(domain: &str) -> bool {
    let d = domain.trim_matches('.').to_ascii_lowercase();
    PROTECTED_SUFFIXES.contains(&d.as_str())
}

/// Whether `d` is a spelled-out name: dot-separated labels of letters, digits, `-` and `_`
/// (a trailing dot is allowed).
fn plain_name(d: &str) -> bool {
    let d = d.strip_suffix('.').unwrap_or(d);
    !d.is_empty()
        && d.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
        })
}

/// Whether `domain` (the part of a network rule between `||` and `^`) is a plain name, or one
/// `*.` label in front of a real domain of at least two labels.
fn plain_pattern(domain: &str) -> bool {
    match domain.strip_prefix("*.") {
        Some(rest) => {
            let rest = rest.strip_suffix('.').unwrap_or(rest);
            plain_name(rest) && rest.contains('.')
        }
        None => plain_name(domain),
    }
}

fn beyond_plain_block(line: &str) -> Option<&'static str> {
    let rule = match Rule::parse(line, 0) {
        Ok(Some(r)) => r,
        // Comments, cosmetic rules and lines that are not rules block nothing.
        Ok(None) | Err(_) => return None,
    };
    match rule {
        Rule::Host(h) => {
            if !(h.ip.is_unspecified() || h.ip.is_loopback()) {
                return Some("a rule that answers an address");
            }
            let fields: Vec<&str> = h
                .text
                .split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect();
            let names = if fields.len() > 1 {
                &fields[1..]
            } else {
                &fields[..]
            };
            if !names.iter().all(|n| plain_name(n)) {
                return Some("a rule that is not a plain domain");
            }
            names
                .iter()
                .any(|n| whole_suffix(n))
                .then_some("a rule for a whole top-level domain")
        }
        Rule::Network(n) => {
            if n.allow {
                return Some("an exception rule");
            }
            if n.dnsrewrite.is_some() {
                return Some("a rule with a modifier other than $denyallow and $dnstype");
            }
            let text: &str = &n.text;
            let (pattern, options) = match text.rfind('$') {
                Some(i) if !text[i + 1..].contains('/') => (&text[..i], &text[i + 1..]),
                _ => (text, ""),
            };
            if pattern.len() > 1 && pattern.starts_with('/') && pattern.ends_with('/') {
                return Some("a regex rule");
            }
            if options.split(',').filter(|o| !o.is_empty()).any(|o| {
                let name = o.split('=').next().unwrap_or("").trim_start_matches('~');
                !["denyallow", "dnstype"].contains(&name)
            }) {
                return Some("a rule with a modifier other than $denyallow and $dnstype");
            }
            // Anchored at both ends (`||name^`): anything else is a substring match.
            let Some(domain) = pattern.strip_prefix("||").and_then(|d| d.strip_suffix('^')) else {
                return Some("a rule that is not a plain domain");
            };
            if whole_suffix(domain.strip_prefix("*.").unwrap_or(domain)) {
                return Some("a rule for a whole top-level domain");
            }
            (!plain_pattern(domain)).then_some("a rule that is not a plain domain")
        }
    }
}

/// The host (and port) of an address, without anything that may be a secret: what the log and the
/// pages name.
pub fn host_of(address: &str) -> &str {
    let rest = address.split_once("://").map_or(address, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    authority.rsplit_once('@').map_or(authority, |(_, h)| h)
}

/// What the checks make of a copy from another address than a list's `url`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judged {
    /// Store it.
    Take,
    /// The stored copy stays, for this reason.
    KeepStored(String),
}

/// Judges a copy of `copy_rules` rules published at `copy_published` (unix seconds, when its
/// header says) from another address than the list's `url`, against the stored copy `meta`.
/// `have_copy`: there is a stored copy. `force`: a Refresh now takes a copy whose size is off (an
/// older copy is never taken).
pub fn judge(
    copy_rules: usize,
    copy_published: Option<u64>,
    meta: &ListMeta,
    have_copy: bool,
    force: bool,
) -> Judged {
    if !have_copy {
        return Judged::Take;
    }
    if let (Some(new), Some(stored)) = (copy_published, meta.published)
        && new + LAG_SECS < stored
    {
        return Judged::KeepStored("the mirror's copy is older than the one in use".into());
    }
    let baseline = if meta.url_rule_lines > 0 {
        meta.url_rule_lines
    } else {
        meta.rule_lines
    } as u64;
    let copy = copy_rules as u64;
    if baseline > 0 && !force {
        let fewer = copy * 100 < baseline * MAX_SHRINK_PERCENT;
        let more = baseline >= GROWTH_MIN_RULES && copy > MAX_GROWTH * baseline;
        if fewer || more {
            return Judged::KeepStored(format!(
                "{copy} rules against {baseline} from the list's own address; Refresh takes it"
            ));
        }
    }
    Judged::Take
}

/// When the list says it was published (unix seconds): a `Last modified:` or `TimeUpdated:` line,
/// else a `Version:` line that is a date, among its first [`HEADER_LINES`] lines. A date more than
/// a day ahead of `now` is ignored; one less than that ahead counts as `now`.
pub fn publication(data: &[u8], now: u64) -> Option<u64> {
    let mut version = None;
    for line in data.split(|&b| b == b'\n').take(HEADER_LINES) {
        let line = String::from_utf8_lossy(line);
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some(comment) = line.strip_prefix('!').or_else(|| line.strip_prefix('#')) else {
            break;
        };
        let Some((key, value)) = comment.trim_start_matches(['!', '#']).split_once(':') else {
            continue;
        };
        let key = key.trim();
        if key.eq_ignore_ascii_case("last modified") || key.eq_ignore_ascii_case("timeupdated") {
            if let Some(t) = date_time(value.trim()) {
                return ahead(t, now);
            }
        } else if key.eq_ignore_ascii_case("version") && version.is_none() {
            let value = value.trim();
            version = date_time(value).or_else(|| version_date(value));
        }
    }
    version.and_then(|t| ahead(t, now))
}

fn ahead(t: u64, now: u64) -> Option<u64> {
    (t <= now.saturating_add(FUTURE_SECS)).then(|| t.min(now))
}

/// `31 Dec 2026 07:54 UTC`, or `2026-12-31T07:54:00Z` and its variants (a space, no seconds, an
/// offset).
#[allow(clippy::many_single_char_names)] // the parts of a date, by their usual letters
fn date_time(s: &str) -> Option<u64> {
    let mut words = s.split_ascii_whitespace();
    let mut first = words.next()?;
    let mut joined_time = None;
    if first.contains('-')
        && let Some((date, time)) = first.split_once('T')
    {
        first = date;
        joined_time = Some(time);
    }
    let (y, m, d) = if let Some((y, rest)) = first.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        (y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)
    } else {
        let d = first.parse().ok()?;
        let name = words.next()?.get(..3)?.to_ascii_lowercase();
        let m = 1 + [
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ]
        .iter()
        .position(|n| *n == name)?;
        (words.next()?.parse().ok()?, u32::try_from(m).ok()?, d)
    };
    let time = joined_time.or_else(|| words.next()).unwrap_or("00:00");
    let (time, mut zone) = match time.find(['Z', '+', '-']) {
        Some(i) => time.split_at(i),
        None => (time, ""),
    };
    if zone.is_empty() {
        zone = words.next().unwrap_or("");
    }
    let mut parts = time.split(':');
    let h: u64 = parts.next()?.parse().ok()?;
    let min: u64 = parts.next()?.parse().ok()?;
    let secs: u64 = parts
        .next()
        .map_or(Some(0), |s| s.split('.').next()?.parse().ok())?;
    if h > 23 || min > 59 || secs > 60 {
        return None;
    }
    let local = days_since_epoch(y, m, d)? * 86_400 + h * 3600 + min * 60 + secs;
    match zone {
        "" | "Z" | "UTC" | "GMT" => Some(local),
        other => {
            let (sign, rest) = other.split_at_checked(1)?;
            let (oh, om) = rest.split_once(':').or_else(|| rest.split_at_checked(2))?;
            let off = oh.parse::<u64>().ok()?.min(14) * 3600 + om.parse::<u64>().ok()?.min(59) * 60;
            match sign {
                "+" => local.checked_sub(off),
                "-" => local.checked_add(off),
                _ => None,
            }
        }
    }
}

/// `2026.1231.0754.10` (year, month and day, time) or `202612310754`.
fn version_date(s: &str) -> Option<u64> {
    let mut parts = s.split('.');
    let first = parts.next()?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (y, md, hm) = if first.len() == 4 {
        (first, parts.next()?, parts.next()?)
    } else if first.len() == 12 || first.len() == 14 {
        (first.get(..4)?, first.get(4..8)?, first.get(8..12)?)
    } else {
        return None;
    };
    if md.len() != 4 || hm.len() != 4 || ![y, md, hm].iter().all(|p| digits(p)) {
        return None;
    }
    let (h, min): (u64, u64) = (hm.get(..2)?.parse().ok()?, hm.get(2..)?.parse().ok()?);
    let days = days_since_epoch(
        y.parse().ok()?,
        md.get(..2)?.parse().ok()?,
        md.get(2..)?.parse().ok()?,
    )?;
    (h < 24 && min < 60).then_some(days * 86_400 + h * 3600 + min * 60)
}

/// Days from 1970-01-01 to a date of the proleptic Gregorian calendar, 2000 to 2200.
fn days_since_epoch(y: u64, m: u32, d: u32) -> Option<u64> {
    if !(2000..=2200).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = u64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + u64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 31 Dec 2026 07:54 UTC.
    const T: u64 = 1_798_703_640;
    const NOW: u64 = T + 7 * 3600;

    #[test]
    fn publication_dates() {
        for header in [
            "! Title: x\n! Last modified: 31 Dec 2026 07:54 UTC\n! Version: 2026.1230.0000.01\n",
            "[Adblock Plus]\r\n! Last modified: 31 Dec 2026 07:54 UTC\r\n",
            "# Last modified: 31 December 2026 07:54 UTC\n0.0.0.0 a.example\n",
            "! Version: 2026.1231.0754.10\n||a.example^\n",
            "! Version: 202612310754\n",
            "! Last modified: 2026-12-31T07:54:00Z\n",
            "# TimeUpdated: 2026-12-31T07:54:00Z\n",
            "! Last modified: 2026-12-31 07:54 UTC\n",
            "! Last modified: 2026-12-31T08:54:00+01:00\n",
            "! Last modified: today\n! Version: 2026.1231.0754.10\n",
        ] {
            assert_eq!(publication(header.as_bytes(), NOW), Some(T), "{header:?}");
        }
        for header in [
            "",
            "||a.example^\n! Last modified: 31 Dec 2026 07:54 UTC\n",
            "! Version: 1.2.3\n",
            "! Version: 2026.1331.0754\n",
            "! Last modified: 31 Dec 2026 07:54 CET\n",
            "! Last modified: 1 Jan 2099 00:00 UTC\n",
        ] {
            assert_eq!(publication(header.as_bytes(), NOW), None, "{header:?}");
        }
        // Less than a day ahead (a clock a little behind): counts as now.
        let soon = b"! Last modified: 31 Dec 2026 07:54 UTC\n";
        assert_eq!(publication(soon, T - 3600), Some(T - 3600));
        // Nothing is read past the first 100 lines.
        let far = format!(
            "{}! Last modified: 31 Dec 2026 07:54 UTC\n",
            "! x: y\n".repeat(100)
        );
        assert_eq!(publication(far.as_bytes(), NOW), None);
    }

    fn meta(url_rules: usize, published: Option<u64>) -> ListMeta {
        ListMeta {
            rule_lines: url_rules,
            url_rule_lines: url_rules,
            published,
            ..ListMeta::default()
        }
    }

    #[test]
    fn a_mirror_copy_is_compared_with_the_last_copy_from_the_url() {
        let m = meta(2000, Some(T));
        let j = |rules, published, force| judge(rules, published, &m, true, force);
        assert_eq!(j(2000, Some(T), false), Judged::Take);
        assert_eq!(j(1000, Some(T + 3600), false), Judged::Take, "exactly half");
        assert_eq!(j(4000, None, false), Judged::Take, "exactly twice; no date");
        assert!(
            matches!(j(999, None, false), Judged::KeepStored(e) if e.contains("999 rules against 2000"))
        );
        assert!(matches!(j(4001, None, false), Judged::KeepStored(_)));
        assert_eq!(j(999, None, true), Judged::Take, "Refresh takes it");
        assert_eq!(j(4001, None, true), Judged::Take);
        // 48 hours of lag is fine, more is a copy rolled back, whatever the force.
        assert_eq!(j(2000, Some(T - LAG_SECS), false), Judged::Take);
        for force in [false, true] {
            assert!(
                matches!(j(2000, Some(T - LAG_SECS - 1), force), Judged::KeepStored(e) if e.contains("older"))
            );
        }
        // A copy without a date is never refused for it.
        assert_eq!(j(2000, None, false), Judged::Take);
        // A short list may grow.
        let short = meta(10, None);
        assert_eq!(judge(100, None, &short, true, false), Judged::Take);
        assert!(matches!(
            judge(4, None, &short, true, false),
            Judged::KeepStored(_)
        ));
        // No stored copy: anything goes. The baseline is the copy from `url`, not the mirror's.
        assert_eq!(judge(1, None, &m, false, false), Judged::Take);
        let served = ListMeta {
            rule_lines: 500,
            url_rule_lines: 2000,
            ..ListMeta::default()
        };
        assert!(matches!(
            judge(500, None, &served, true, false),
            Judged::KeepStored(_)
        ));
        let unknown = ListMeta {
            rule_lines: 2000,
            ..ListMeta::default()
        };
        assert_eq!(judge(1500, None, &unknown, true, false), Judged::Take);
    }

    fn list(url: &str, mirrors: Option<Vec<&str>>) -> FilterListConfig {
        FilterListConfig {
            id: 1,
            name: None,
            url: url.into(),
            kind: ListKind::Block,
            mode: netronym_filter::ListMode::Enforce,
            enabled: true,
            comment: None,
            stale_after_days: None,
            mirrors: mirrors.map(|m| m.into_iter().map(String::from).collect()),
        }
    }

    #[test]
    fn mirrors_are_checked() {
        let ok = |m: Vec<&str>| check_mirrors(&list("https://a.test/l.txt", Some(m)));
        assert!(ok(vec![]).is_ok());
        assert!(ok(vec!["https://b.test/l.txt", "http://c.test/l.txt"]).is_ok());
        assert!(ok(vec!["ftp://b.test/l"]).unwrap_err().contains("http(s)"));
        assert!(ok(vec!["/etc/hosts"]).is_err());
        assert!(
            ok(vec!["https://A.test/l.txt"])
                .unwrap_err()
                .contains("own URL")
        );
        assert!(
            ok(vec!["https://b.test/", "https://b.test/"])
                .unwrap_err()
                .contains("twice")
        );
        let five: Vec<&str> = vec![
            "https://1.test/",
            "https://2.test/",
            "https://3.test/",
            "https://4.test/",
            "https://5.test/",
        ];
        assert!(ok(five).unwrap_err().contains("at most 4"));
        let secret = ok(vec!["gopher://u:pw@b.test/x?k=SECRET"]).unwrap_err();
        assert!(
            !secret.contains("SECRET") && !secret.contains("pw"),
            "{secret}"
        );
        assert!(check_mirrors(&list("/local.txt", Some(vec!["https://b.test/"]))).is_err());
        assert!(check_mirrors(&list("/local.txt", Some(vec![]))).is_ok());
    }

    fn catalog(pairs: &[(&str, &str)]) -> ListCatalog {
        let lists = pairs
            .iter()
            .map(|(url, source)| netronym_filter::catalog::CatalogList {
                key: "s:k".into(),
                source: "s".into(),
                name: "n".into(),
                description: String::new(),
                group: String::new(),
                group_order: 0,
                display: 0,
                tags: Vec::new(),
                languages: Vec::new(),
                homepage: None,
                url: (*url).into(),
                source_url: Some((*source).into()),
                deprecated: false,
                updated: None,
            })
            .collect();
        ListCatalog {
            lists,
            ..ListCatalog::default()
        }
    }

    #[test]
    fn the_catalog_pair_is_found_from_both_sides() {
        let c = catalog(&[(
            "https://registry.test/f1.txt",
            "https://author.test/list.txt",
        )]);
        let from = |url: &str, mirrors: Option<Vec<&str>>, use_catalog| {
            addresses(&list(url, mirrors), &c, use_catalog)
                .into_iter()
                .map(|a| a.url)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            from("https://registry.test/f1.txt", None, true),
            ["https://author.test/list.txt"]
        );
        assert_eq!(
            from("https://author.test/list.txt", None, true),
            ["https://registry.test/f1.txt"]
        );
        assert_eq!(
            from("https://REGISTRY.test/f1.txt", None, true),
            ["https://author.test/list.txt"]
        );
        assert!(from("https://other.test/x", None, true).is_empty());
        assert!(
            from("https://registry.test/f1.txt", None, false).is_empty(),
            "catalog_mirrors off"
        );
        assert!(
            from("https://registry.test/f1.txt", Some(vec![]), true).is_empty(),
            "mirrors = [] turns it off"
        );
        assert_eq!(
            from(
                "https://registry.test/f1.txt",
                Some(vec!["https://m.test/x"]),
                true
            ),
            ["https://m.test/x"],
            "mirrors of the list replace the catalog's"
        );
        assert!(
            from("/etc/list.txt", None, true).is_empty(),
            "local files have none"
        );
        let mut allow = list("https://registry.test/f1.txt", None);
        allow.kind = ListKind::Allow;
        assert!(
            addresses(&allow, &c, true).is_empty(),
            "an allowlist only has the mirrors it names"
        );
        allow.mirrors = Some(vec!["https://m.test/x".into()]);
        assert_eq!(addresses(&allow, &c, true).len(), 1);
    }

    fn families() -> Vec<MirrorFamily> {
        vec![MirrorFamily {
            name: "hg".into(),
            primary: [
                "https://raw.test/hg/main/",
                "https://raw.test/hg/refs/heads/main/",
                "https://cdn.test/gh/hg@latest/",
            ]
            .map(String::from)
            .to_vec(),
            mirrors: [
                "https://gitlab.test/hg/mirror/dns/",
                "https://codeberg.test/hg/mirror2/dns/",
            ]
            .map(String::from)
            .to_vec(),
        }]
    }

    #[test]
    fn a_family_falls_back_like_telltale() {
        let f = families();
        // On a primary spelling: the mirrors only.
        assert_eq!(
            family_siblings(&f, "https://cdn.test/gh/hg@latest/adblock/pro.txt"),
            [
                "https://gitlab.test/hg/mirror/dns/adblock/pro.txt",
                "https://codeberg.test/hg/mirror2/dns/adblock/pro.txt",
            ]
        );
        // On a mirror: the other mirrors, then the first primary.
        assert_eq!(
            family_siblings(&f, "https://gitlab.test/hg/mirror/dns/a.txt"),
            [
                "https://codeberg.test/hg/mirror2/dns/a.txt",
                "https://raw.test/hg/main/a.txt",
            ]
        );
        // Nothing after the prefix, a directory, a query, a fragment, another host: not a
        // family address.
        for not in [
            "https://cdn.test/gh/hg@latest/",
            "https://cdn.test/gh/hg@latest/dir/",
            "https://cdn.test/gh/hg@latest/a.txt?x=1",
            "https://cdn.test/gh/hg@latest/a.txt#f",
            "https://cdn.test/gh/hg@main/a.txt",
            "https://other.test/hg/main/a.txt",
        ] {
            assert!(family_siblings(&f, not).is_empty(), "{not}");
        }
        // The longest prefix decides where the path starts.
        assert_eq!(
            family_siblings(&f, "https://raw.test/hg/refs/heads/main/x.txt")[0],
            "https://gitlab.test/hg/mirror/dns/x.txt"
        );
    }

    #[test]
    fn a_family_path_may_not_climb_out_of_its_directory() {
        let f = families();
        for path in [
            "../x.txt",
            "a/../../x.txt",
            "./x.txt",
            "a/./x.txt",
            "a/..",
            "%2e%2e/x.txt",
            "%2E%2E/x.txt",
            "%2e./x.txt",
            ".%2E/x.txt",
            "a/%2e/x.txt",
            "a%2f..%2fx.txt",
            "a%2F%2e%2e%2Fx.txt",
            "..\\x.txt",
            "a%5c..%5cx.txt",
        ] {
            let url = format!("https://cdn.test/gh/hg@latest/{path}");
            assert!(family_siblings(&f, &url).is_empty(), "{path}");
        }
        // Dots inside a name are fine.
        assert_eq!(
            family_siblings(&f, "https://cdn.test/gh/hg@latest/a..b/x.tar.gz").len(),
            2
        );
    }

    #[test]
    fn family_addresses_follow_the_catalog_pair_and_are_found_through_it() {
        let mut c = catalog(&[(
            "https://registry.test/f1.txt",
            "https://cdn.test/gh/hg@latest/adblock/pro.txt",
        )]);
        c.mirrors = families();
        let origin = |a: &Address| a.origin;
        let own = addresses(&list("https://registry.test/f1.txt", None), &c, true);
        // The catalog's other address first, then its family.
        assert_eq!(own[0].url, "https://cdn.test/gh/hg@latest/adblock/pro.txt");
        assert_eq!(origin(&own[0]), AddressOrigin::Catalog);
        assert_eq!(
            own[1..].iter().map(|a| a.url.as_str()).collect::<Vec<_>>(),
            [
                "https://gitlab.test/hg/mirror/dns/adblock/pro.txt",
                "https://codeberg.test/hg/mirror2/dns/adblock/pro.txt",
            ]
        );
        assert!(own[1..].iter().all(|a| origin(a) == AddressOrigin::Family));
        // A list added with an address of the family: its siblings, and no repeat of itself.
        let direct = addresses(
            &list("https://raw.test/hg/main/adblock/pro.txt", None),
            &c,
            true,
        );
        assert_eq!(direct.len(), 2);
        assert!(
            direct
                .iter()
                .all(|a| a.url != "https://raw.test/hg/main/adblock/pro.txt")
        );
        // Off with `mirrors = []` or `catalog_mirrors = false`; an allowlist has its own only.
        assert!(
            addresses(
                &list("https://raw.test/hg/main/a.txt", Some(vec![])),
                &c,
                true
            )
            .is_empty()
        );
        assert!(addresses(&list("https://raw.test/hg/main/a.txt", None), &c, false).is_empty());
        let mut allow = list("https://raw.test/hg/main/a.txt", None);
        allow.kind = ListKind::Allow;
        assert!(addresses(&allow, &c, true).is_empty());
        // The origin is shown as `catalog`.
        assert_eq!(
            serde_json::to_string(&AddressOrigin::Family).unwrap(),
            "\"catalog\""
        );
    }

    #[test]
    fn a_family_copy_holds_plain_block_rules_only() {
        for ok in [
            "||ads.example^\n",
            "0.0.0.0 ads.example\n",
            "127.0.0.1 ads.example other.example\n",
            "ads.example\n",
            "||*.ads.example^\n",
            "||zip^\n",
            "||top^$denyallow=good.top\n",
            "||ads.example^$dnstype=AAAA\n",
            "||ads.example^$denyallow=a.test,dnstype=A\n",
            "! comment\n||ads.example^\n##.banner\n",
        ] {
            assert_eq!(plain_block_only(ok), Ok(()), "{ok:?}");
        }
        for (bad, why) in [
            ("@@||ok.example^", "an exception rule"),
            ("/ads[0-9]+/", "a regex rule"),
            ("/ads[0-9]+/$important", "a regex rule"),
            ("||a.example^$important", "a modifier"),
            ("||a.example^$badfilter", "a modifier"),
            ("||a.example^$client=10.0.0.1", "a modifier"),
            ("||a.example^$dnsrewrite=192.0.2.1", "a modifier"),
            ("||a.example^$denyallow=b.test,important", "a modifier"),
            ("||com^", "top-level domain"),
            ("||net^$denyallow=a.net", "top-level domain"),
            ("||*.org^", "top-level domain"),
            ("*.org", "not a plain domain"),
            ("*.ads.example", "not a plain domain"),
            ("||co", "not a plain domain"),
            ("e.c", "not a plain domain"),
            ("c$dnstype=A", "not a plain domain"),
            ("ads.example^", "not a plain domain"),
            ("0.0.0.0 arpa", "top-level domain"),
            ("COM", "top-level domain"),
            ("192.0.2.1 a.example", "answers an address"),
            ("||a.example/path^", "not a plain domain"),
            ("||*^", "not a plain domain"),
            ("*$dnstype=A", "not a plain domain"),
            ("||**.com^", "not a plain domain"),
            ("*com^", "not a plain domain"),
            ("||*^$denyallow=x.test", "not a plain domain"),
            ("||*.*.example^", "not a plain domain"),
            ("||a.*.example^", "not a plain domain"),
            ("||ads.*^", "not a plain domain"),
            ("||*.example^", "not a plain domain"),
            ("||*.*.com^", "not a plain domain"),
            ("0.0.0.0 *", "not a plain domain"),
            ("0.0.0.0 *.example", "not a plain domain"),
        ] {
            let e = plain_block_only(&format!("||x.example^\n{bad}\n")).unwrap_err();
            assert!(e.contains(why) && e.contains("line 2"), "{bad}: {e}");
            assert!(!e.contains("example"), "no text of the line: {e}");
        }
    }

    #[test]
    fn a_catalog_address_must_be_https_and_the_derived_ones_are_capped() {
        // An http pair is refused; the list's own http address is not the catalog's concern.
        let c = catalog(&[(
            "http://registry.test/f1.txt",
            "https://author.test/list.txt",
        )]);
        assert!(addresses(&list("https://author.test/list.txt", None), &c, true).is_empty());
        let c = catalog(&[(
            "https://registry.test/f1.txt",
            "HTTP://author.test/list.txt",
        )]);
        assert!(addresses(&list("https://registry.test/f1.txt", None), &c, true).is_empty());
        let c = catalog(&[(
            "http://registry.test/f1.txt",
            "https://author.test/list.txt",
        )]);
        let http_own = addresses(&list("http://registry.test/f1.txt", None), &c, true);
        assert_eq!(http_own.len(), 1);
        assert_eq!(http_own[0].url, "https://author.test/list.txt");
        // The user's own `mirrors` are not capped here (check_mirrors does) nor held to https.
        let own = addresses(
            &list("https://a.test/x", Some(vec!["http://m.test/x"])),
            &c,
            true,
        );
        assert_eq!(own[0].origin, AddressOrigin::Config);
        assert!(!own[0].origin.derived());
        assert!(AddressOrigin::Catalog.derived() && AddressOrigin::Family.derived());
        // Many siblings: no more than MAX_DERIVED.
        let mirrors: Vec<String> = (0..20).map(|i| format!("https://m{i}.test/d/")).collect();
        let mut c = catalog(&[]);
        c.mirrors = vec![MirrorFamily {
            name: "big".into(),
            primary: vec!["https://p.test/d/".into()],
            mirrors,
        }];
        let got = addresses(&list("https://p.test/d/x.txt", None), &c, true);
        assert_eq!(got.len(), MAX_DERIVED);
        assert_eq!(got[0].url, "https://m0.test/d/x.txt");
    }

    #[test]
    fn hosts_are_named_without_credentials() {
        assert_eq!(host_of("https://u:p@h.example:8/x?y"), "h.example:8");
        assert_eq!(host_of("https://gitlab.com/a/b"), "gitlab.com");
    }
}
