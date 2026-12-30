//! One filtering rule (urlfilter `rules/{rule,host,network,clients}.go`).
//!
//! Derived from urlfilter v0.23.4 `rules/rule.go`, `rules/host.go`, `rules/network.go` and
//! `rules/clients.go` (GPL-3.0), translated to Rust and modified.
//!
//! A line is, in this order: empty or a comment (`!`, `#`), a cosmetic rule (skipped: it only
//! means something to browsers), a hosts-file line (`IP name...`, or a bare domain name, which
//! blocks with `0.0.0.0`), or an adblock-style network rule (`[@@]pattern[$modifiers]`).
//!
//! Only network rules that make sense for a host name are kept ("host-level" rules: no
//! `$domain`, no browser-only modifiers); [`NetworkRule::is_host_level`] tells them apart.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use netronym_proto::Rtype;

use crate::engine::ListSet;
use crate::pattern::Matcher;
use crate::rewrite::DnsRewrite;

/// Identifies the rule list a rule came from.
pub type ListId = u32;

/// Why a line is not a valid rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RuleError(String);

impl RuleError {
    pub(crate) fn new(msg: impl Into<String>) -> RuleError {
        RuleError(msg.into())
    }
}

/// A parsed rule.
#[derive(Debug)]
pub enum Rule {
    /// A hosts-file line or a bare domain name.
    Host(HostRule),
    /// An adblock-style rule.
    Network(Box<NetworkRule>),
}

impl Rule {
    /// Parses one line. `Ok(None)` for empty lines, comments and cosmetic rules.
    pub fn parse(line: &str, list: ListId) -> Result<Option<Rule>, RuleError> {
        let line = line.trim();
        if line.is_empty() || is_comment(line) || is_cosmetic(line) {
            return Ok(None);
        }
        if let Some(h) = HostRule::parse(line, list) {
            return Ok(Some(Rule::Host(h)));
        }
        NetworkRule::parse(line, list).map(|r| Some(Rule::Network(Box::new(r))))
    }
}

fn is_comment(line: &str) -> bool {
    match line.as_bytes()[0] {
        b'!' => true,
        b'#' => line.len() == 1 || !COSMETIC_MARKERS.iter().any(|m| line.starts_with(m)),
        _ => false,
    }
}

/// Longest first, as urlfilter tries them.
const COSMETIC_MARKERS: [&str; 12] = [
    "#@$?#", "#@?#", "#@$#", "#$?#", "#@%#", "#@#", "#?#", "#$#", "#%#", "$@$", "##", "$$",
];

/// urlfilter's `isCosmetic`: looks at the first `#` and the first `$` only, and not when a
/// space precedes them (`0.0.0.0 host ## comment` is a hosts line).
fn is_cosmetic(line: &str) -> bool {
    b"#$".iter().any(|&c| {
        let Some(i) = line.bytes().position(|b| b == c) else {
            return false;
        };
        if i > 0 && line.as_bytes()[i - 1] == b' ' {
            return false;
        }
        COSMETIC_MARKERS.iter().any(|m| line[i..].starts_with(m))
    })
}

/// urlfilter's `ufnet.IsDomainName`: LDH labels, a final label of two or more characters that
/// starts and ends with a letter, `xn--` labels at least 8 characters long.
pub(crate) fn is_domain_name(name: &str) -> bool {
    fn label_ok(l: &str) -> bool {
        !l.is_empty()
            && l.len() <= 63
            && !(l.starts_with("xn--") && l.len() < 8)
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    }
    if name.len() > 253 {
        return false;
    }
    let mut labels = name.split('.').peekable();
    while let Some(l) = labels.next() {
        if !label_ok(l) {
            return false;
        }
        if labels.peek().is_none() {
            let b = l.as_bytes();
            return b.len() >= 2
                && b[0].is_ascii_alphabetic()
                && b[b.len() - 1].is_ascii_alphabetic();
        }
    }
    false
}

/// A hosts-file rule: the names resolve to (are blocked with) the address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRule {
    /// `0.0.0.0` for a bare domain name.
    pub ip: IpAddr,
    /// The rule as written.
    pub text: Box<str>,
    /// The first list it came from.
    pub list: ListId,
    /// The other lists holding the same rule, in order.
    pub(crate) also: Box<[ListId]>,
    /// The text lowercased, when that differs from the text (the names come from it).
    lower: Option<Box<str>>,
}

/// The fields of a hosts line, up to a `#` that isn't the first character.
fn host_fields(line: &str) -> impl Iterator<Item = &str> + Clone {
    let body = match line.find('#') {
        Some(i) if i > 0 => &line[..i],
        _ => line,
    };
    body.split([' ', '\t']).filter(|f| !f.is_empty())
}

impl HostRule {
    fn parse(line: &str, list: ListId) -> Option<HostRule> {
        let mut fields = host_fields(line);
        let first = fields.next()?;
        let ip = if fields.next().is_none() {
            if !is_domain_name(first) {
                return None;
            }
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            first.parse().ok()?
        };
        Some(HostRule {
            ip,
            text: line.into(),
            list,
            also: Box::default(),
            lower: line
                .bytes()
                .any(|b| b.is_ascii_uppercase())
                .then(|| line.to_ascii_lowercase().into()),
        })
    }

    /// The names, lowercased.
    pub fn hostnames(&self) -> impl Iterator<Item = &str> {
        let mut fields = host_fields(self.lower.as_deref().unwrap_or(&self.text));
        let first = fields.next();
        let bare = fields.clone().next().is_none();
        first.filter(|_| bare).into_iter().chain(fields)
    }

    /// The lists holding the rule: [`HostRule::list`] first.
    pub fn lists(&self) -> impl Iterator<Item = ListId> + '_ {
        std::iter::once(self.list).chain(self.also.iter().copied())
    }

    /// The first of the rule's lists in `set`, else [`HostRule::list`].
    pub fn list_in(&self, set: Option<&ListSet>) -> ListId {
        first_list_in(self.lists(), self.list, set)
    }
}

fn first_list_in(
    mut lists: impl Iterator<Item = ListId>,
    first: ListId,
    set: Option<&ListSet>,
) -> ListId {
    set.and_then(|s| lists.find(|&l| s.contains(l)))
        .unwrap_or(first)
}

/// Adds `list` to a rule's lists (`first` and `also`) unless it is there already.
pub(crate) fn add_list(first: ListId, also: &mut Box<[ListId]>, list: ListId) {
    if first != list && !also.contains(&list) {
        let mut v = std::mem::take(also).into_vec();
        v.push(list);
        *also = v.into_boxed_slice();
    }
}

/// Modifier flags (urlfilter `NetworkRuleOption`).
pub(crate) mod opt {
    pub const THIRD_PARTY: u32 = 1 << 0;
    pub const MATCH_CASE: u32 = 1 << 1;
    pub const IMPORTANT: u32 = 1 << 2;
    pub const BADFILTER: u32 = 1 << 3;
    pub const ELEMHIDE: u32 = 1 << 4;
    pub const GENERICHIDE: u32 = 1 << 5;
    pub const GENERICBLOCK: u32 = 1 << 6;
    pub const JSINJECT: u32 = 1 << 7;
    pub const URLBLOCK: u32 = 1 << 8;
    pub const CONTENT: u32 = 1 << 9;
    pub const EXTENSION: u32 = 1 << 10;
    pub const STEALTH: u32 = 1 << 11;
    pub const EMPTY: u32 = 1 << 12;
    pub const MP4: u32 = 1 << 13;
    pub const POPUP: u32 = 1 << 14;
    pub const BLOCK_ONLY: u32 = EMPTY | MP4 | POPUP;
    pub const ALLOW_ONLY: u32 =
        CONTENT | ELEMHIDE | EXTENSION | GENERICBLOCK | GENERICHIDE | JSINJECT | STEALTH | URLBLOCK;
    pub const HOST_LEVEL: u32 = IMPORTANT | BADFILTER;
}

/// Request types (urlfilter `RequestType`). A DNS query is always a document request.
pub(crate) mod rtypes {
    pub const DOCUMENT: u16 = 1 << 0;
    pub const NAMES: [&str; 12] = [
        "document",
        "subdocument",
        "script",
        "stylesheet",
        "object",
        "image",
        "xmlhttprequest",
        "media",
        "font",
        "websocket",
        "ping",
        "other",
    ];
}

/// `$client` values: names (persistent client names) and networks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Clients {
    names: BTreeSet<String>,
    nets: Vec<(IpAddr, u8)>,
}

impl Clients {
    fn add(&mut self, client: &str) {
        let net = match client.parse::<IpAddr>() {
            Ok(ip) => Some((ip, if ip.is_ipv4() { 32 } else { 128 })),
            Err(_) => client.split_once('/').and_then(|(a, l)| {
                let ip: IpAddr = a.parse().ok()?;
                let len: u8 = l
                    .parse()
                    .ok()
                    .filter(|&l| l <= if ip.is_ipv4() { 32 } else { 128 })?;
                Some((ip, len))
            }),
        };
        match net {
            Some((ip, len)) => {
                let n = (mask(ip, len), len);
                if !self.nets.contains(&n) {
                    self.nets.push(n);
                    self.nets.sort_by(cmp_net);
                }
            }
            None => {
                self.names.insert(client.to_string());
            }
        }
    }

    fn matches(&self, name: Option<&str>, ip: Option<IpAddr>) -> bool {
        name.is_some_and(|n| self.names.contains(n))
            || ip.is_some_and(|ip| self.nets.iter().any(|&(net, len)| contains(net, len, ip)))
    }
}

fn cmp_net(a: &(IpAddr, u8), b: &(IpAddr, u8)) -> Ordering {
    (a.0.is_ipv6(), a.1, a.0).cmp(&(b.0.is_ipv6(), b.1, b.0))
}

pub(crate) fn mask(ip: IpAddr, len: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => {
            let m = if len == 0 {
                0
            } else {
                u32::MAX << (32 - len as u32)
            };
            IpAddr::V4((u32::from(a) & m).into())
        }
        IpAddr::V6(a) => {
            let m = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len as u32)
            };
            IpAddr::V6((u128::from(a) & m).into())
        }
    }
}

pub(crate) fn contains(net: IpAddr, len: u8, ip: IpAddr) -> bool {
    net.is_ipv4() == ip.is_ipv4() && mask(ip, len) == net
}

/// The modifiers most rules don't have, kept out of line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Modifiers {
    pub has_domains: bool,
    pub permitted_types: u16,
    pub restricted_types: u16,
    pub permitted_dnstypes: Vec<Rtype>,
    pub restricted_dnstypes: Vec<Rtype>,
    pub denyallow: Vec<String>,
    pub permitted_tags: BTreeSet<String>,
    pub restricted_tags: BTreeSet<String>,
    pub permitted_clients: Option<Clients>,
    pub restricted_clients: Option<Clients>,
}

/// What a rule without modifiers has.
static NO_MODIFIERS: Modifiers = Modifiers {
    has_domains: false,
    permitted_types: 0,
    restricted_types: 0,
    permitted_dnstypes: Vec::new(),
    restricted_dnstypes: Vec::new(),
    denyallow: Vec::new(),
    permitted_tags: BTreeSet::new(),
    restricted_tags: BTreeSet::new(),
    permitted_clients: None,
    restricted_clients: None,
};

impl Modifiers {
    fn has_restrictions(&self) -> bool {
        self.has_domains
            || self.permitted_clients.is_some()
            || self.restricted_clients.is_some()
            || !self.permitted_tags.is_empty()
            || !self.restricted_tags.is_empty()
            || !self.permitted_dnstypes.is_empty()
            || !self.restricted_dnstypes.is_empty()
            || !self.denyallow.is_empty()
    }
}

/// An adblock-style rule.
#[derive(Debug)]
pub struct NetworkRule {
    /// The rule as written.
    pub text: Box<str>,
    /// The first list it came from.
    pub list: ListId,
    /// The other lists holding the same rule, in order.
    pub(crate) also: Box<[ListId]>,
    /// An exception (`@@`).
    pub allow: bool,
    /// The `$dnsrewrite` value, if any.
    pub dnsrewrite: Option<Box<DnsRewrite>>,
    pub(crate) enabled: u32,
    pub(crate) disabled: u32,
    /// `None` when the rule has no such modifiers.
    mods: Option<Box<Modifiers>>,
    pub(crate) matcher: Matcher,
}

/// The pattern and the options of a rule without its `@@`.
fn split_rule(body: &str) -> (&str, Cow<'_, str>) {
    if body.len() > 1 && body.starts_with('/') && body.ends_with('/') && !body.contains("replace=")
    {
        (body, Cow::Borrowed(""))
    } else {
        split_options(body)
    }
}

/// The pattern as matched: `/*` at the end stands for `^`.
fn normalize_pattern(pattern: &str) -> Cow<'_, str> {
    match pattern.strip_suffix("/*") {
        Some(p) => Cow::Owned(format!("{p}^")),
        None => Cow::Borrowed(pattern),
    }
}

impl NetworkRule {
    fn parse(text: &str, list: ListId) -> Result<NetworkRule, RuleError> {
        if text.is_empty() || text == "@@" {
            return Err(RuleError::new("the rule is too short"));
        }
        let (body, allow) = match text.strip_prefix("@@") {
            Some(b) => (b, true),
            None => (text, false),
        };
        let (original, options) = split_rule(body);
        let mut rule = NetworkRule {
            text: Box::default(),
            list,
            also: Box::default(),
            allow,
            dnsrewrite: None,
            enabled: 0,
            disabled: 0,
            mods: None,
            matcher: Matcher::Nothing,
        };
        rule.load_options(&options)?;
        let too_wide = matches!(original, "||" | "|" | "*" | "") || original.len() < 3;
        if too_wide && !rule.mods().has_restrictions() {
            return Err(RuleError::new("the rule matches too much"));
        }
        rule.matcher = Matcher::new(&normalize_pattern(original));
        if let Matcher::Domain(d) = &rule.matcher {
            // The domain starts after `[@@]||`; it can be taken from the text when it is
            // lowercase there.
            let start = text.len() - body.len() + 2;
            let end = start + d.len();
            if text.get(start..end) == Some(&***d)
                && let (Ok(start), Ok(end)) = (u32::try_from(start), u32::try_from(end))
            {
                rule.matcher = Matcher::DomainAt { start, end };
            }
        }
        if rule.mods.as_deref() == Some(&NO_MODIFIERS) {
            rule.mods = None;
        }
        rule.text = text.into();
        Ok(rule)
    }

    /// The pattern as matched (`[@@]pattern[$modifiers]`, `/*` at the end read as `^`).
    pub(crate) fn pattern(&self) -> Cow<'_, str> {
        let body = self.text.strip_prefix("@@").unwrap_or(&self.text);
        normalize_pattern(split_rule(body).0)
    }

    /// The modifiers kept out of line.
    pub(crate) fn mods(&self) -> &Modifiers {
        self.mods.as_deref().unwrap_or(&NO_MODIFIERS)
    }

    fn mods_mut(&mut self) -> &mut Modifiers {
        self.mods.get_or_insert_with(Box::default)
    }

    /// The domain of a `||domain^` rule.
    pub(crate) fn domain(&self) -> Option<&str> {
        self.matcher.domain(&self.text)
    }

    /// The lists holding the rule: [`NetworkRule::list`] first.
    pub fn lists(&self) -> impl Iterator<Item = ListId> + '_ {
        std::iter::once(self.list).chain(self.also.iter().copied())
    }

    /// The first of the rule's lists in `set`, else [`NetworkRule::list`].
    pub fn list_in(&self, set: Option<&ListSet>) -> ListId {
        first_list_in(self.lists(), self.list, set)
    }

    /// Whether the rule applies to host names at all (urlfilter `IsHostLevelNetworkRule`).
    pub fn is_host_level(&self) -> bool {
        let m = self.mods();
        !m.has_domains
            && !(m.permitted_types != 0 && m.restricted_types != 0)
            && self.disabled == 0
            && self.enabled & !opt::HOST_LEVEL == 0
    }

    /// `$important`.
    pub fn is_important(&self) -> bool {
        self.enabled & opt::IMPORTANT != 0
    }

    /// `$badfilter`.
    pub fn is_badfilter(&self) -> bool {
        self.enabled & opt::BADFILTER != 0
    }

    fn set_option(&mut self, option: u32, enabled: bool) -> Result<(), RuleError> {
        if self.allow && option & opt::BLOCK_ONLY == option {
            return Err(RuleError::new("the modifier cannot be used in exceptions"));
        }
        if !self.allow && option & opt::ALLOW_ONLY == option {
            return Err(RuleError::new(
                "the modifier can only be used in exceptions",
            ));
        }
        if enabled {
            self.enabled |= option;
        } else {
            self.disabled |= option;
        }
        Ok(())
    }

    fn load_options(&mut self, options: &str) -> Result<(), RuleError> {
        if options.is_empty() {
            return Ok(());
        }
        for o in split_escaped(options, ',') {
            let (name, value) = match o.find('=') {
                Some(i) if i > 0 => (&o[..i], &o[i + 1..]),
                _ => (o.as_str(), ""),
            };
            self.set_modifier(name, value)?;
        }
        let document_only = opt::JSINJECT
            | opt::ELEMHIDE
            | opt::CONTENT
            | opt::URLBLOCK
            | opt::GENERICBLOCK
            | opt::GENERICHIDE
            | opt::EXTENSION
            | opt::POPUP;
        if self.enabled & document_only != 0 {
            self.mods_mut().permitted_types = rtypes::DOCUMENT;
        }
        Ok(())
    }

    fn set_modifier(&mut self, name: &str, value: &str) -> Result<(), RuleError> {
        let flag = |n: &str| -> Option<(u32, bool)> {
            Some(match n {
                "third-party" | "~first-party" => (opt::THIRD_PARTY, true),
                "~third-party" | "first-party" => (opt::THIRD_PARTY, false),
                "match-case" => (opt::MATCH_CASE, true),
                "~match-case" => (opt::MATCH_CASE, false),
                "important" => (opt::IMPORTANT, true),
                "badfilter" => (opt::BADFILTER, true),
                "elemhide" => (opt::ELEMHIDE, true),
                "generichide" => (opt::GENERICHIDE, true),
                "genericblock" => (opt::GENERICBLOCK, true),
                "jsinject" => (opt::JSINJECT, true),
                "urlblock" => (opt::URLBLOCK, true),
                "content" => (opt::CONTENT, true),
                "stealth" => (opt::STEALTH, true),
                "popup" => (opt::POPUP, true),
                "empty" => (opt::EMPTY, true),
                "mp4" => (opt::MP4, true),
                "extension" => (opt::EXTENSION, true),
                _ => return None,
            })
        };
        if let Some((o, enabled)) = flag(name) {
            return self.set_option(o, enabled);
        }
        let (negated, bare) = match name.strip_prefix('~') {
            Some(b) => (true, b),
            None => (false, name),
        };
        if let Some(i) = rtypes::NAMES.iter().skip(1).position(|&n| n == bare) {
            let bit = 1u16 << (i + 1);
            if negated {
                self.mods_mut().restricted_types |= bit;
            } else {
                self.mods_mut().permitted_types |= bit;
            }
            return Ok(());
        }
        match name {
            "~extension" => self.enabled ^= opt::EXTENSION,
            "document" => {
                let r = self.set_option(opt::ELEMHIDE, true);
                for o in [opt::JSINJECT, opt::URLBLOCK, opt::CONTENT, opt::EXTENSION] {
                    let _ = self.set_option(o, true);
                }
                r?;
            }
            "dnstype" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $dnstype"));
                }
                for t in value.split('|') {
                    let (restricted, t) = match t.strip_prefix('~') {
                        Some(t) => (true, t),
                        None => (false, t),
                    };
                    let rt = rtype_from_name(t)?;
                    if restricted {
                        self.mods_mut().restricted_dnstypes.push(rt);
                    } else {
                        self.mods_mut().permitted_dnstypes.push(rt);
                    }
                }
            }
            "dnsrewrite" => self.dnsrewrite = Some(Box::new(DnsRewrite::parse(value)?)),
            "domain" => {
                parse_domains(value)?;
                self.mods_mut().has_domains = true;
            }
            "denyallow" => {
                let (permitted, restricted) = parse_domains(value)?;
                if !restricted.is_empty() || permitted.is_empty() {
                    return Err(RuleError::new(format!(
                        "invalid $denyallow value {value:?}"
                    )));
                }
                if permitted.iter().any(|d| d.ends_with(".*")) {
                    return Err(RuleError::new("$denyallow does not take wildcard TLDs"));
                }
                self.mods_mut().denyallow = permitted;
            }
            "ctag" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $ctag"));
                }
                for t in value.split('|') {
                    let (restricted, t) = match t.strip_prefix('~') {
                        Some(t) => (true, t),
                        None => (false, t),
                    };
                    if !t
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    {
                        return Err(RuleError::new(format!("invalid $ctag {value:?}")));
                    }
                    if restricted {
                        self.mods_mut().restricted_tags.insert(t.to_string());
                    } else {
                        self.mods_mut().permitted_tags.insert(t.to_string());
                    }
                }
            }
            "client" => {
                if value.is_empty() {
                    return Err(RuleError::new("empty $client"));
                }
                for c in split_escaped(value, '|') {
                    let (restricted, c) = parse_client(&c)?;
                    let set = if restricted {
                        &mut self.mods_mut().restricted_clients
                    } else {
                        &mut self.mods_mut().permitted_clients
                    };
                    set.get_or_insert_with(Clients::default).add(&c);
                }
            }
            "respgeo" => return Err(RuleError::new("$respgeo is not supported")),
            _ => return Err(RuleError::new(format!("unknown modifier {name:?}"))),
        }
        Ok(())
    }

    /// urlfilter `calcRuleSpecs`: how specific the rule is, for ties.
    fn specificity(&self) -> u32 {
        let m = self.mods();
        self.enabled.count_ones()
            + self.disabled.count_ones()
            + m.permitted_types.count_ones()
            + m.restricted_types.count_ones()
            + u32::from(m.has_domains)
            + u32::from(!m.permitted_dnstypes.is_empty() || !m.restricted_dnstypes.is_empty())
            + u32::from(!m.permitted_tags.is_empty() || !m.restricted_tags.is_empty())
            + u32::from(m.permitted_clients.is_some() || m.restricted_clients.is_some())
            + u32::from(!m.denyallow.is_empty())
    }

    /// urlfilter `IsHigherPriority`: important exceptions, then important rules, then exceptions,
    /// then the more specific rule.
    pub(crate) fn outranks(&self, other: &NetworkRule) -> bool {
        let (imp, other_imp) = (self.is_important(), other.is_important());
        if imp && self.allow && !other.allow {
            return true;
        }
        if other_imp && other.allow && !self.allow {
            return false;
        }
        if imp != other_imp {
            return imp;
        }
        if self.allow != other.allow {
            return self.allow;
        }
        if self.mods().has_domains && !other.mods().has_domains {
            return true;
        }
        self.specificity() > other.specificity()
    }

    /// Whether this `$badfilter` rule disables `other`: the same rule apart from `$badfilter`.
    pub(crate) fn negates(&self, other: &NetworkRule) -> bool {
        self.is_badfilter()
            && self.allow == other.allow
            && self.enabled ^ opt::BADFILTER == other.enabled
            && self.disabled == other.disabled
            && self.mods == other.mods
            && self.dnsrewrite == other.dnsrewrite
            && self.pattern() == other.pattern()
    }

    /// The modifier checks of urlfilter's `NetworkRule.Match` that apply to DNS requests.
    pub(crate) fn matches_modifiers(&self, req: &crate::engine::Request<'_>, host: &str) -> bool {
        let m = self.mods();
        // Third-party requests never happen for host names.
        if self.enabled & opt::THIRD_PARTY != 0 {
            return false;
        }
        if m.permitted_types != 0 && m.permitted_types & rtypes::DOCUMENT == 0 {
            return false;
        }
        if m.restricted_types & rtypes::DOCUMENT != 0 {
            return false;
        }
        if !m.denyallow.is_empty()
            && (host.parse::<IpAddr>().is_ok()
                || m.denyallow.iter().any(|d| is_same_or_sub(host, d)))
        {
            return false;
        }
        if m.restricted_dnstypes.contains(&req.qtype)
            || (!m.permitted_dnstypes.is_empty() && !m.permitted_dnstypes.contains(&req.qtype))
        {
            return false;
        }
        if !m.permitted_tags.is_empty() || !m.restricted_tags.is_empty() {
            let has = |set: &BTreeSet<String>| req.client_tags.iter().any(|t| set.contains(t));
            if has(&m.restricted_tags) {
                return false;
            }
            if !m.permitted_tags.is_empty() && !has(&m.permitted_tags) {
                return false;
            }
        }
        if let Some(c) = &m.restricted_clients
            && c.matches(req.client_name, req.client_ip)
        {
            return false;
        }
        if let Some(c) = &m.permitted_clients {
            return c.matches(req.client_name, req.client_ip);
        }
        true
    }
}

fn is_same_or_sub(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len()
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Splits at the last `$` that isn't escaped; `\$` in the options becomes `$`.
fn split_options(body: &str) -> (&str, Cow<'_, str>) {
    let b = body.as_bytes();
    let mut escaped = false;
    for i in (0..b.len()).rev() {
        if b[i] != b'$' {
            continue;
        }
        if i > 0 && b[i - 1] == b'\\' {
            escaped = true;
            continue;
        }
        let options = &body[i + 1..];
        let options = if escaped {
            Cow::Owned(options.replace("\\$", "$"))
        } else {
            Cow::Borrowed(options)
        };
        return (&body[..i], options);
    }
    (body, Cow::Borrowed(""))
}

/// urlfilter `splitWithEscapeCharacter` with `\` as the escape: empty parts are dropped.
fn split_escaped(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&sep) {
            cur.push(sep);
            chars.next();
        } else if c == sep {
            if !cur.is_empty() {
                parts.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        parts.push(cur);
    }
    parts
}

/// `$domain`/`$denyallow` lists: `a.com|~b.com`, wildcard TLDs (`example.*`) allowed.
fn parse_domains(value: &str) -> Result<(Vec<String>, Vec<String>), RuleError> {
    if value.is_empty() {
        return Err(RuleError::new("no domains specified"));
    }
    let (mut permitted, mut restricted) = (Vec::new(), Vec::new());
    for d in value.split('|') {
        let (neg, d) = match d.strip_prefix('~') {
            Some(d) => (true, d),
            None => (false, d),
        };
        if !is_domain_name(d) && !d.ends_with(".*") {
            return Err(RuleError::new(format!("invalid domain in {value:?}")));
        }
        let d = d.to_ascii_lowercase();
        if neg {
            restricted.push(d);
        } else {
            permitted.push(d);
        }
    }
    Ok((permitted, restricted))
}

/// urlfilter `parseClient`: `~` negates; quotes are removed; `\,` and escaped quotes unescaped.
fn parse_client(input: &str) -> Result<(bool, String), RuleError> {
    let (restricted, mut c) = match input.strip_prefix('~') {
        Some(c) => (true, c.to_string()),
        None => (false, input.to_string()),
    };
    let b = c.as_bytes();
    let quote = (b.len() >= 2 && (b[0] == b'\'' || b[0] == b'"') && b[0] == b[b.len() - 1])
        .then(|| b[0] as char);
    if quote.is_some() {
        c = c[1..c.len() - 1].to_string();
    }
    c = c.replace("\\,", ",");
    if let Some(q) = quote {
        c = c.replace(&format!("\\{q}"), &q.to_string());
    }
    if c.is_empty() {
        return Err(RuleError::new(format!("invalid $client value {input:?}")));
    }
    Ok((restricted, c))
}

/// Record types by mnemonic; `NONE` and `RESERVED` are refused (urlfilter `strToRRType`).
pub(crate) fn rtype_from_name(s: &str) -> Result<Rtype, RuleError> {
    if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("reserved") {
        return Err(RuleError::new("the record type is none or reserved"));
    }
    Rtype::from_mnemonic(s)
        .filter(|t| t.0 != 0)
        .ok_or_else(|| RuleError::new(format!("unknown record type {s:?}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> NetworkRule {
        match Rule::parse(s, 1) {
            Ok(Some(Rule::Network(r))) => *r,
            other => panic!("{s}: {other:?}"),
        }
    }

    #[test]
    fn line_kinds() {
        for skip in [
            "",
            "   ",
            "! comment",
            "#",
            "# comment",
            "example.org##.ad",
            "##.banner",
            "example.org#@#.x",
            "example.org$$script",
        ] {
            assert!(matches!(Rule::parse(skip, 1), Ok(None)), "{skip}");
        }
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 Ads.Example  tracker.example # c", 1)
        else {
            panic!()
        };
        assert_eq!(
            h.hostnames().collect::<Vec<_>>(),
            ["ads.example", "tracker.example"]
        );
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 a.example#c", 1) else {
            panic!()
        };
        assert_eq!(h.hostnames().collect::<Vec<_>>(), ["a.example"]);
        let Ok(Some(Rule::Host(h))) = Rule::parse("example.org", 1) else {
            panic!()
        };
        assert_eq!(h.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let Ok(Some(Rule::Host(h))) = Rule::parse("0.0.0.0 jackbootedroom.com  ## phishing", 1)
        else {
            panic!()
        };
        assert_eq!(h.hostnames().collect::<Vec<_>>(), ["jackbootedroom.com"]);
        assert!(matches!(
            Rule::parse("||example.org^", 1),
            Ok(Some(Rule::Network(_)))
        ));
        assert!(matches!(Rule::parse("example", 1), Ok(Some(Rule::Host(_)))));
        assert!(matches!(Rule::parse("ample", 1), Ok(Some(Rule::Host(_)))));
        assert!(matches!(
            Rule::parse("amp_le", 1),
            Ok(Some(Rule::Network(_)))
        ));
    }

    #[test]
    fn domain_names() {
        assert!(
            is_domain_name("example.org")
                && is_domain_name("localhost")
                && is_domain_name("xn--d1acufc.xn--p1ai")
        );
        assert!(
            !is_domain_name("example.o")
                && !is_domain_name("example.org.")
                && !is_domain_name("ex_ample.org")
        );
        assert!(
            !is_domain_name("xn--a.org") && !is_domain_name("-a.org") && !is_domain_name("a.1org")
        );
    }

    #[test]
    fn modifiers() {
        let r = net(
            "@@||example.org^$important,dnstype=A|~AAAA,client='Frank\\'s laptop'|10.0.0.0/8,ctag=device_pc",
        );
        assert!(r.allow && r.is_important() && r.is_host_level());
        assert_eq!(r.mods().permitted_dnstypes, [Rtype::A]);
        assert_eq!(r.mods().restricted_dnstypes, [Rtype::AAAA]);
        let c = r.mods().permitted_clients.as_ref().unwrap();
        assert!(c.matches(Some("Frank's laptop"), None));
        assert!(c.matches(None, Some("10.1.2.3".parse().unwrap())));
        assert!(!c.matches(Some("frank's laptop"), Some("11.0.0.1".parse().unwrap())));
        assert!(!net("||example.org^$domain=example.com").is_host_level());
        assert!(!net("||example.org^$~third-party").is_host_level());
        assert!(!net("||example.org^$match-case").is_host_level());
        assert!(net("||example.org^$script").is_host_level());
        assert!(!net("||example.org^$script,~image").is_host_level());
        assert_eq!(net("||example.org/*").pattern(), "||example.org^");
        assert_eq!(net(r"/ads\$/").pattern(), r"/ads\$/");
        assert_eq!(net("@@||a.org^$important").pattern(), "||a.org^");
        assert_eq!(
            net(r"||x.org^$dnsrewrite=NOERROR;TXT;a\$b")
                .dnsrewrite
                .unwrap()
                .value
                .unwrap()
                .to_string(),
            "\"a$b\""
        );
        for bad in [
            "@@",
            "||",
            "*",
            "a_",
            "||example.org^$unknown",
            "||example.org^$respgeo=us",
            "||example.org^$denyallow=~a.com",
            "||example.org^$denyallow=a.*",
            "||example.org^$ctag=Bad",
            "||example.org^$dnstype=NONE",
            "||example.org^$client=",
            "@@||example.org^$popup",
            "||example.org^$elemhide",
            "||example.org^$document",
            "||x.org^$dnsrewrite=a;b",
        ] {
            assert!(Rule::parse(bad, 1).is_err(), "{bad}");
        }
        assert!(Rule::parse("*$client=127.0.0.1", 1).is_ok());
    }

    #[test]
    fn priority() {
        let block = net("||example.org^");
        let allow = net("@@||example.org^");
        let important = net("||example.org^$important");
        let important_allow = net("@@||example.org^$important");
        let specific = net("||example.org^$dnstype=A");
        assert!(allow.outranks(&block) && !block.outranks(&allow));
        assert!(important.outranks(&allow) && !allow.outranks(&important));
        assert!(important_allow.outranks(&important) && !important.outranks(&important_allow));
        assert!(specific.outranks(&block) && !block.outranks(&specific));
        assert!(net("||example.org^$badfilter").negates(&block));
        assert!(!net("||example.org^$badfilter").negates(&specific));
        assert!(!net("@@||example.org^$badfilter").negates(&block));
        assert!(net("||example.org/*$badfilter").negates(&block));
        assert!(net("||example.org^$badfilter").negates(&net("||example.org/*")));
        assert!(!net("||example.com^$badfilter").negates(&block));
        assert!(
            net("@@||A.org^$dnstype=A,important,badfilter")
                .negates(&net("@@||A.org^$dnstype=A,important"))
        );
        assert!(
            !net("@@||a.org^$dnstype=A,important,badfilter")
                .negates(&net("@@||A.org^$dnstype=A,important"))
        );
        assert!(net(r"/ads\$/$badfilter").negates(&net(r"/ads\$/")));
    }
}
