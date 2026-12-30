//! Scoring a device against the signatures: pure and deterministic (f32 arithmetic in a fixed
//! order over sorted inputs), so every node and architecture gives the same answer for the same
//! inputs.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/identify/score.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the scoring weights and levels.

use netronym_filter::clients::DeviceClass;

use super::catalog::Signature;

/// Weights of the three kinds of evidence.
pub const W_DOMAINS: f32 = 0.60;
pub const W_VENDOR: f32 = 0.25;
pub const W_NAME: f32 = 0.15;
/// Levels.
pub const LIKELY: f32 = 0.60;
pub const POSSIBLY: f32 = 0.35;
/// A runner-up this close is reported ("could also be …").
const RUNNER_UP_WITHIN: f32 = 0.10;
/// What the OUI table says for a locally administered (randomised) address: no maker.
const PRIVATE_ADDRESS: &str = "private address";

/// What is known about one device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inputs {
    /// The MAC's registered vendor (none for an unknown address).
    pub vendor: Option<String>,
    /// The MAC's registry prefix (`D0:4D:2C`), shown with the vendor.
    pub mac_prefix: Option<String>,
    /// Names it announces (DHCP, mDNS, …), as given.
    pub names: Vec<String>,
    /// Catalog domains it asked for, with the number of queries, sorted by name.
    pub domains: Vec<(String, u32)>,
}

impl Inputs {
    /// Sorted and deduplicated, so the result doesn't depend on the order they were found.
    pub fn normalized(mut self) -> Self {
        self.names.sort();
        self.names.dedup();
        for d in &mut self.domains {
            d.0 = d.0.trim_end_matches('.').to_ascii_lowercase();
        }
        self.domains.sort();
        let mut merged: Vec<(String, u32)> = Vec::with_capacity(self.domains.len());
        for (name, n) in self.domains {
            match merged.last_mut() {
                Some(last) if last.0 == name => last.1 = last.1.saturating_add(n),
                _ => merged.push((name, n)),
            }
        }
        self.domains = merged;
        self
    }

    /// The vendor, unless it is the placeholder for a randomised address.
    fn known_vendor(&self) -> Option<&str> {
        self.vendor
            .as_deref()
            .filter(|v| !v.eq_ignore_ascii_case(PRIVATE_ADDRESS))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Likely,
    Possibly,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Likely => "likely",
            Self::Possibly => "possibly",
        }
    }
}

/// The best guess, with its evidence.
#[derive(Debug, Clone, PartialEq)]
pub struct Guess {
    pub product_id: String,
    pub product: String,
    pub class: DeviceClass,
    pub level: Level,
    pub score: f32,
    /// The vendor, when it is a real one (not a randomised address).
    pub vendor: Option<String>,
    pub mac_prefix: Option<String>,
    /// Matched domains: (name, weight, queries).
    pub matched_domains: Vec<(String, f32, u32)>,
    /// The sum of all the signature's domain weights.
    pub domain_total: f32,
    /// Whether the vendor is one the signature names.
    pub vendor_matched: bool,
    /// The announced name that matched.
    pub matched_name: Option<String>,
    /// A known vendor that isn't the product's maker halved the score.
    pub vendor_mismatch: bool,
    /// The next best, when it's close: (id, product, score).
    pub runner_up: Option<(String, String, f32)>,
}

/// Case-insensitive glob with `*` and `?` (`pattern` lowercase).
#[cfg(test)]
pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    glob_chars(&p, &t)
}

/// [`glob`] over characters already lowercased: no allocation.
fn glob_chars(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Whether `word` (lowercase) appears in `vendor` as whole words ("ring" in "Ring LLC", not
/// in "Engineering").
#[cfg(test)]
pub fn vendor_matches(word: &str, vendor: &str) -> bool {
    word_in(word, &vendor.to_lowercase())
}

/// [`vendor_matches`] with the vendor already lowercased.
fn word_in(word: &str, v: &str) -> bool {
    let mut from = 0;
    while let Some(i) = v[from..].find(word) {
        let start = from + i;
        let end = start + word.len();
        let before = v[..start].chars().next_back();
        let after = v[end..].chars().next();
        if !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric) {
            return true;
        }
        from = start + word.len().max(1);
        if from >= v.len() {
            break;
        }
    }
    false
}

/// One device's inputs, prepared once for every signature.
struct Prepared<'a> {
    inp: &'a Inputs,
    /// Each announced name and its first label (`pauls-watch` of `Pauls-Watch.local` or of a
    /// reverse-DNS name), lowercased, with the index of the announced name it came from.
    names: Vec<(Vec<char>, usize)>,
    vendor: Option<String>,
}

/// The candidates a name is matched as: itself, and its first label when it has a domain.
fn name_candidates(i: usize, name: &str, out: &mut Vec<(Vec<char>, usize)>) {
    let lower = name.to_lowercase();
    out.push((lower.chars().collect(), i));
    if let Some((label, _)) = lower.trim_end_matches('.').split_once('.')
        && !label.is_empty()
    {
        out.push((label.chars().collect(), i));
    }
}

impl Prepared<'_> {
    /// The first announced name (they're sorted) a signature's globs match, as itself or as its
    /// first label.
    fn name_match(&self, sig: &Signature) -> Option<usize> {
        self.names
            .iter()
            .find(|(n, _)| sig.hostname_globs.iter().any(|p| glob_chars(p, n)))
            .map(|(_, i)| *i)
    }

    fn domain_queries(&self, name: &str) -> Option<u32> {
        self.inp
            .domains
            .binary_search_by(|d| d.0.as_str().cmp(name))
            .ok()
            .map(|i| self.inp.domains[i].1)
    }

    /// `Some(whether it matches)` when the device has a vendor.
    fn vendor_match(&self, sig: &Signature) -> Option<bool> {
        self.vendor
            .as_deref()
            .map(|v| sig.vendors.iter().any(|w| word_in(w, v)))
    }
}

/// A signature's score for the device. The arithmetic and its order are fixed.
fn score_value(sig: &Signature, d: &Prepared<'_>) -> f32 {
    let matched: f32 = sig
        .domains
        .iter()
        .filter(|(dom, _)| d.domain_queries(dom).is_some())
        .map(|x| x.1)
        .sum();
    let domain_score = if sig.total_weight > 0.0 {
        matched / sig.total_weight
    } else {
        0.0
    };
    let vendor_match = d.vendor_match(sig);
    let vendor_score = if vendor_match == Some(true) { 1.0 } else { 0.0 };
    let name_score = if d.name_match(sig).is_some() {
        1.0
    } else {
        0.0
    };
    let mut score = W_DOMAINS * domain_score + W_VENDOR * vendor_score + W_NAME * name_score;
    // A known vendor that isn't this product's maker: a Samsung TV running the Roku app is
    // still a Samsung TV.
    if !sig.vendors.is_empty() && vendor_match == Some(false) {
        score *= 0.5;
    }
    if sig.vendor_required && vendor_match != Some(true) {
        score = 0.0;
    }
    score
}

/// The best signature for `inp` (signatures sorted by `id`; ties go to the first), when it
/// reaches [`POSSIBLY`].
pub fn score(sigs: &[Signature], inp: &Inputs) -> Option<Guess> {
    let d = Prepared {
        inp,
        names: {
            let mut v = Vec::with_capacity(inp.names.len() * 2);
            for (i, n) in inp.names.iter().enumerate() {
                name_candidates(i, n, &mut v);
            }
            v
        },
        vendor: inp.known_vendor().map(str::to_lowercase),
    };
    // Best and runner-up in one pass; strictly greater keeps the earlier `id` on a tie.
    let mut best: Option<(usize, f32)> = None;
    let mut second: Option<(usize, f32)> = None;
    for (i, sig) in sigs.iter().enumerate() {
        let s = score_value(sig, &d);
        match best {
            Some((_, b)) if s <= b => {
                if second.is_none_or(|(_, x)| s > x) {
                    second = Some((i, s));
                }
            }
            _ => {
                second = best;
                best = Some((i, s));
            }
        }
    }
    let (bi, bs) = best?;
    if bs < POSSIBLY {
        return None;
    }
    let sig = &sigs[bi];
    let second = second.filter(|(_, s)| *s > 0.0).map(|(i, s)| (&sigs[i], s));
    let mut level = if bs >= LIKELY {
        Level::Likely
    } else {
        Level::Possibly
    };
    // A tie with another kind of device isn't "likely".
    if level == Level::Likely && second.is_some_and(|(o, s)| s >= bs && o.class != sig.class) {
        level = Level::Possibly;
    }
    let vendor_match = d.vendor_match(sig);
    Some(Guess {
        product_id: sig.id.clone(),
        product: sig.name.clone(),
        class: sig.class,
        level,
        score: bs,
        vendor: inp.known_vendor().map(str::to_owned),
        mac_prefix: inp.mac_prefix.clone(),
        matched_domains: sig
            .domains
            .iter()
            .filter_map(|(dom, w)| d.domain_queries(dom).map(|n| (dom.clone(), *w, n)))
            .collect(),
        domain_total: sig.total_weight,
        vendor_matched: vendor_match == Some(true),
        matched_name: d.name_match(sig).map(|i| inp.names[i].clone()),
        vendor_mismatch: !sig.vendors.is_empty() && vendor_match == Some(false),
        runner_up: second
            .filter(|(_, s)| bs - s <= RUNNER_UP_WITHIN)
            .map(|(o, s)| (o.id.clone(), o.name.clone(), s)),
    })
}
