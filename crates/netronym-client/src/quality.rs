//! Per-upstream answer quality: DNSSEC verdicts, Extended DNS Errors and second-opinion results.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/upstream_checks.rs` (Apache-2.0 OR MIT; used here
//! under the MIT license, see NOTICE): the per-upstream DNSSEC verdict and Extended DNS Error
//! counts, the comparison results and the RFC 8914 code names.
//!
//! Every [`crate::health::UpstreamEntry`] holds a [`Quality`]. The client notes the Extended DNS
//! Error codes of each raw answer and the DNSSEC verdict of each validated one; the server notes
//! the result of each second opinion (`[upstream_check]`) on the upstream that gave the answer.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use netronym_proto::edns::EdnsOption;
use netronym_proto::{DnssecStatus, Message, Rtype};

/// Distinct Extended DNS Error codes counted per upstream; later ones are dropped.
pub const MAX_EDE_CODES: usize = 32;
/// Second-opinion results the recent window covers.
pub const CHECK_WINDOW: u32 = 64;

/// The DNSSEC verdict on one upstream answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnssecVerdict {
    Secure,
    Insecure,
    Bogus,
    Indeterminate,
}

/// How a second opinion compared with the answer being checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckResult {
    Same,
    /// Both resolved, with no network or CNAME target in common.
    DifferentAddresses,
    /// Different response codes, neither side filtering.
    DifferentRcode,
    /// The checked upstream gave no real address where the other did.
    Filtered,
    /// The other upstream gave no real address where the checked one did.
    ReferenceFiltered,
    /// The other side did not give a usable answer.
    Unanswered,
}

impl CheckResult {
    pub const ALL: [Self; 6] = [
        Self::Same,
        Self::DifferentAddresses,
        Self::DifferentRcode,
        Self::Filtered,
        Self::ReferenceFiltered,
        Self::Unanswered,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Same => "same",
            Self::DifferentAddresses => "different_addresses",
            Self::DifferentRcode => "different_rcode",
            Self::Filtered => "filtered",
            Self::ReferenceFiltered => "reference_filtered",
            Self::Unanswered => "unanswered",
        }
    }

    /// Results that point at the checked upstream: it filtered, or answered another code.
    pub const fn significant(self) -> bool {
        matches!(self, Self::Filtered | Self::DifferentRcode)
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What one upstream's answers have looked like since start.
#[derive(Debug, Default)]
pub struct Quality {
    /// Secure, insecure, bogus, indeterminate.
    dnssec: [AtomicU64; 4],
    /// By [`CheckResult::ALL`].
    checks: [AtomicU64; 6],
    ede: Mutex<BTreeMap<u16, u64>>,
    /// Whether each of the last [`CHECK_WINDOW`] results was significant (newest is bit 0), and
    /// how many there are.
    window: Mutex<(u64, u32)>,
}

impl Quality {
    /// Counts each distinct Extended DNS Error code in an answer's OPT record. The lock is taken
    /// only when there is one.
    pub fn note_ede(&self, m: &Message) {
        let Some(edns) = &m.edns else {
            return;
        };
        let mut seen = [0u16; 8];
        let mut n = 0;
        for o in &edns.options {
            if let EdnsOption::ExtendedError { info_code, .. } = o
                && !seen[..n].contains(info_code)
                && n < seen.len()
            {
                seen[n] = *info_code;
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        let mut ede = lock(&self.ede);
        for code in &seen[..n] {
            if let Some(c) = ede.get_mut(code) {
                *c += 1;
            } else if ede.len() < MAX_EDE_CODES {
                ede.insert(*code, 1);
            }
        }
    }

    pub fn note_dnssec(&self, v: DnssecVerdict) {
        self.dnssec[v as usize].fetch_add(1, Ordering::Relaxed);
    }

    /// Counts a second opinion; every result but `Unanswered` enters the recent window.
    pub fn note_check(&self, r: CheckResult) {
        self.checks[r as usize].fetch_add(1, Ordering::Relaxed);
        if r == CheckResult::Unanswered {
            return;
        }
        let mut w = lock(&self.window);
        w.0 = (w.0 << 1) | u64::from(r.significant());
        w.1 = (w.1 + 1).min(CHECK_WINDOW);
    }

    pub fn snapshot(&self) -> QualitySnapshot {
        let (bits, len) = *lock(&self.window);
        let mask = if len >= 64 {
            u64::MAX
        } else {
            (1u64 << len) - 1
        };
        let mut ede: Vec<(u16, u64)> = lock(&self.ede).iter().map(|(k, v)| (*k, *v)).collect();
        ede.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        QualitySnapshot {
            dnssec: std::array::from_fn(|i| self.dnssec[i].load(Ordering::Relaxed)),
            checks: std::array::from_fn(|i| self.checks[i].load(Ordering::Relaxed)),
            ede,
            recent_checks: len,
            recent_significant: (bits & mask).count_ones(),
        }
    }
}

/// A copy of [`Quality`] for the API and metrics.
#[derive(Debug, Clone, Default)]
pub struct QualitySnapshot {
    /// Secure, insecure, bogus, indeterminate.
    pub dnssec: [u64; 4],
    /// By [`CheckResult::ALL`].
    pub checks: [u64; 6],
    /// Most first, then by code.
    pub ede: Vec<(u16, u64)>,
    pub recent_checks: u32,
    pub recent_significant: u32,
}

impl QualitySnapshot {
    /// At least 20 recent checks, a quarter or more of them significant.
    pub fn disagrees(&self) -> bool {
        self.recent_checks >= 20 && self.recent_significant * 4 >= self.recent_checks
    }

    /// Whether an upstream that was raised still disagrees: cleared only once fewer than a fifth
    /// of the recent checks are significant, so a share near the threshold does not flap.
    pub fn still_disagrees(&self) -> bool {
        self.recent_checks >= 20 && self.recent_significant * 5 >= self.recent_checks
    }
}

/// The RFC 8914 registry's name for an Extended DNS Error info code.
pub fn ede_name(code: u16) -> &'static str {
    const NAMES: [&str; 31] = [
        "Other Error",
        "Unsupported DNSKEY Algorithm",
        "Unsupported DS Digest Type",
        "Stale Answer",
        "Forged Answer",
        "DNSSEC Indeterminate",
        "DNSSEC Bogus",
        "Signature Expired",
        "Signature Not Yet Valid",
        "DNSKEY Missing",
        "RRSIGs Missing",
        "No Zone Key Bit Set",
        "NSEC Missing",
        "Cached Error",
        "Not Ready",
        "Blocked",
        "Censored",
        "Filtered",
        "Prohibited",
        "Stale NXDOMAIN Answer",
        "Not Authoritative",
        "Not Supported",
        "No Reachable Authority",
        "Network Error",
        "Invalid Data",
        "Signature Expired before Valid",
        "Too Early",
        "Unsupported NSEC3 Iterations Value",
        "Unable to conform to policy",
        "Synthesized",
        "Invalid Query Type",
    ];
    NAMES.get(usize::from(code)).copied().unwrap_or("Unknown")
}

/// The DNSSEC verdict of a validated answer, from its records' statuses: the answer section, or
/// the authority section when there is no answer. `None` when nothing was validated.
pub fn verdict_of(m: &Message) -> Option<DnssecVerdict> {
    let records = if m.answers.is_empty() {
        &m.authority
    } else {
        &m.answers
    };
    let (mut insecure, mut indeterminate, mut counted) = (0, 0, 0);
    for r in records
        .iter()
        .filter(|r| !matches!(r.rtype, Rtype::RRSIG | Rtype::OPT))
    {
        match r.dnssec {
            DnssecStatus::Bogus => return Some(DnssecVerdict::Bogus),
            DnssecStatus::Secure => {}
            DnssecStatus::Insecure => insecure += 1,
            DnssecStatus::Indeterminate => indeterminate += 1,
            DnssecStatus::Unknown | DnssecStatus::Disabled => continue,
        }
        counted += 1;
    }
    if counted == 0 {
        None
    } else if indeterminate > 0 {
        Some(DnssecVerdict::Indeterminate)
    } else if insecure > 0 {
        Some(DnssecVerdict::Insecure)
    } else {
        Some(DnssecVerdict::Secure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::edns::Edns;
    use netronym_proto::{Name, Rdata, ResourceRecord};

    fn with_ede(codes: &[u16]) -> Message {
        Message {
            edns: Some(Edns {
                options: codes
                    .iter()
                    .map(|c| EdnsOption::ExtendedError {
                        info_code: *c,
                        extra_text: String::new(),
                    })
                    .collect(),
                ..Edns::default()
            }),
            ..Message::default()
        }
    }

    #[test]
    fn ede_codes_are_counted_once_per_message() {
        let q = Quality::default();
        q.note_ede(&with_ede(&[15, 15, 17]));
        q.note_ede(&with_ede(&[15]));
        q.note_ede(&Message::default());
        assert_eq!(q.snapshot().ede, [(15, 2), (17, 1)]);
    }

    #[test]
    fn ede_codes_are_bounded() {
        let q = Quality::default();
        for code in 0..40 {
            q.note_ede(&with_ede(&[code]));
        }
        q.note_ede(&with_ede(&[3]));
        let s = q.snapshot();
        assert_eq!(s.ede.len(), MAX_EDE_CODES);
        assert_eq!(s.ede[0], (3, 2), "a known code still counts");
    }

    fn checks(q: &Quality, significant: u32, total: u32) {
        for i in 0..total {
            q.note_check(if i < significant {
                CheckResult::Filtered
            } else {
                CheckResult::Same
            });
        }
    }

    #[test]
    fn disagreement_needs_enough_checks_and_a_quarter() {
        for (significant, total, want) in [
            (5, 20, true),
            (4, 20, false),
            (19, 19, false),
            (30, 64, true),
        ] {
            let q = Quality::default();
            checks(&q, significant, total);
            let s = q.snapshot();
            assert_eq!(s.disagrees(), want, "{significant} of {total}");
            assert_eq!(s.recent_checks, total);
            assert_eq!(s.recent_significant, significant);
        }
    }

    #[test]
    fn a_raised_disagreement_clears_below_a_fifth() {
        for (significant, total, raise, keep) in [
            (16, 64, true, true),
            (13, 64, false, true),
            (12, 64, false, false),
            (4, 20, false, true),
            (3, 20, false, false),
        ] {
            let q = Quality::default();
            checks(&q, significant, total);
            let s = q.snapshot();
            assert_eq!(
                (s.disagrees(), s.still_disagrees()),
                (raise, keep),
                "{significant} of {total}"
            );
        }
    }

    #[test]
    fn the_window_forgets_old_results_and_ignores_unanswered() {
        let q = Quality::default();
        checks(&q, 64, 64);
        for _ in 0..10 {
            q.note_check(CheckResult::Unanswered);
        }
        assert_eq!(q.snapshot().recent_significant, 64);
        for _ in 0..64 {
            q.note_check(CheckResult::Same);
        }
        let s = q.snapshot();
        assert_eq!((s.recent_checks, s.recent_significant), (64, 0));
        assert_eq!(s.checks[CheckResult::Unanswered as usize], 10);
        assert_eq!(s.checks[CheckResult::Filtered as usize], 64);
    }

    fn rr(rtype: Rtype, status: DnssecStatus) -> ResourceRecord {
        let mut r = ResourceRecord::new(
            Name::parse("a.example.").unwrap(),
            60,
            Rdata::A("192.0.2.1".parse().unwrap()),
        );
        r.rtype = rtype;
        r.dnssec = status;
        r
    }

    #[test]
    fn verdicts() {
        use DnssecStatus as S;
        let of = |answers: Vec<ResourceRecord>, authority: Vec<ResourceRecord>| {
            verdict_of(&Message {
                answers,
                authority,
                ..Message::default()
            })
        };
        let a = |s| rr(Rtype::A, s);
        assert_eq!(
            of(vec![a(S::Secure), a(S::Secure)], vec![]),
            Some(DnssecVerdict::Secure)
        );
        assert_eq!(
            of(vec![a(S::Secure), a(S::Bogus), a(S::Insecure)], vec![]),
            Some(DnssecVerdict::Bogus)
        );
        assert_eq!(
            of(vec![a(S::Secure), a(S::Insecure)], vec![]),
            Some(DnssecVerdict::Insecure)
        );
        assert_eq!(
            of(vec![a(S::Insecure), a(S::Indeterminate)], vec![]),
            Some(DnssecVerdict::Indeterminate)
        );
        assert_eq!(
            of(vec![a(S::Secure), rr(Rtype::RRSIG, S::Bogus)], vec![]),
            Some(DnssecVerdict::Secure),
            "RRSIGs are skipped"
        );
        assert_eq!(of(vec![a(S::Unknown), a(S::Disabled)], vec![]), None);
        assert_eq!(of(vec![], vec![]), None);
        assert_eq!(
            of(vec![], vec![rr(Rtype::SOA, S::Secure)]),
            Some(DnssecVerdict::Secure),
            "the authority section speaks for a negative answer"
        );
        assert_eq!(
            of(vec![a(S::Insecure)], vec![rr(Rtype::SOA, S::Bogus)]),
            Some(DnssecVerdict::Insecure),
            "authority is ignored when there are answers"
        );
    }

    #[test]
    fn ede_names() {
        assert_eq!(ede_name(15), "Blocked");
        assert_eq!(ede_name(30), "Invalid Query Type");
        assert_eq!(ede_name(999), "Unknown");
    }
}
