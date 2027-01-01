//! DNSSEC validation of responses (RFC 4035 section 5).
//!
//! Derived from TechnitiumLibrary `Dns/DnsClient.cs`: `DnssecValidateResponseAsync`,
//! `DnssecValidateSignatureAsync`, `FindDnsKeyForAsync`, `GetDnsKeyForAsync`, `GetDSForAsync`,
//! `TryGetDSFromResponseAsync`, `GetValidatedProofOfNonExistenceAsync`, `FindSignersNames` and
//! `SanitizeResponseAfterDnssecValidation`. Behavior:
//!
//! - The chain of trust starts at the DS records of the current zone cut (the root trust anchors
//!   at first). DNSKEYs are fetched from the server that answered and must match a DS (at most 4
//!   key tag collisions per key, revoked keys skipped); signers below the zone cut are reached
//!   by fetching DS and DNSKEY label by label, other signers from the root.
//! - Every RRset needs a valid RRSIG, except referral NS and additional records, which become
//!   indeterminate (and are dropped). A CNAME synthesized from a signed DNAME is secure. Zones
//!   proven unsigned and DNSKEY sets without a supported algorithm make the response insecure.
//! - Negative answers and wildcard expansions need NSEC/NSEC3 proofs; NSEC3 with more than 100
//!   iterations is treated as insecure (RFC 9276) and reported with EDE 27.
//! - KeyTrap and NSEC3 hashing limits per resolution (CVE-2023-50387, CVE-2023-50868).
//! - A response that fails validation is cached as a bad cache entry and reported with
//!   Extended DNS Errors; the next server is tried.

use std::sync::{Arc, Mutex};

use netronym_client::client::{Rejection, ResponseValidator};
use netronym_client::{ClientError, DnsClient, DnssecFailure, ExtendedError, NameServerAddress};
use netronym_dnssec::denial::{Proof, nsec_proof, nsec3_proof};
use netronym_dnssec::digest::dnskey_matches_ds;
use netronym_dnssec::ede;
use netronym_dnssec::rrsig::{
    RrsigError, label_count, signed_owner, verify_rrsig, wildcard_next_closer,
};
use netronym_dnssec::{Algorithm, DigestType};
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::{
    DnssecStatus, Header, Message, Name, Question, Rcode, Rdata, ResourceRecord, Rtype,
};

use crate::cache::{QueryOptions, first_authority};
use crate::forward::usable_cache_response;
use crate::recursive::{ResolverCache, ResolverContext, ValidationStep};

/// Why validation stopped: a DNSSEC failure, or an error fetching DNSKEY/DS records.
#[derive(Debug)]
pub enum ValidationError {
    Dnssec(Box<DnssecFailure>),
    Client(ClientError),
}

impl ValidationError {
    pub fn into_rejection(self) -> Rejection {
        match self {
            ValidationError::Dnssec(f) => Rejection::Dnssec(f),
            ValidationError::Client(e) => Rejection::Error(Box::new(e)),
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn add_error(errors: &mut Vec<ExtendedError>, code: u16, text: String) {
    let e = ExtendedError::new(code, text);
    if !errors.contains(&e) {
        errors.push(e);
    }
}

fn merge_errors(errors: &mut Vec<ExtendedError>, more: &[ExtendedError]) {
    for e in more {
        if !errors.contains(e) {
            errors.push(e.clone());
        }
    }
}

/// The Extended DNS Errors a message carries in its OPT record.
fn edns_errors(m: &Message) -> Vec<ExtendedError> {
    m.edns
        .as_ref()
        .map(|e| {
            e.options
                .iter()
                .filter_map(|o| match o {
                    EdnsOption::ExtendedError {
                        info_code,
                        extra_text,
                    } => Some(ExtendedError::new(*info_code, extra_text.clone())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn failure(reason: String, response: &Message, errors: &[ExtendedError]) -> ValidationError {
    ValidationError::Dnssec(Box::new(DnssecFailure {
        reason,
        response: response.clone(),
        extended_errors: errors.to_vec(),
        upstream: None,
    }))
}

fn server_name(server: &NameServerAddress) -> String {
    server.to_string()
}

fn any_dnskey_supported(records: &[ResourceRecord]) -> bool {
    records.iter().any(|r| match &r.rdata {
        Rdata::Dnskey(k) if r.rtype == Rtype::DNSKEY => Algorithm(k.algorithm).is_supported(),
        _ => false,
    })
}

fn ds_of(r: &ResourceRecord) -> Option<&netronym_proto::rdata::Ds> {
    match &r.rdata {
        Rdata::Ds(d) if r.rtype == Rtype::DS => Some(d),
        _ => None,
    }
}

fn any_ds_algorithm_supported(records: &[ResourceRecord]) -> bool {
    records
        .iter()
        .filter_map(ds_of)
        .any(|d| Algorithm(d.algorithm).is_supported())
}

fn any_ds_digest_supported(records: &[ResourceRecord]) -> bool {
    records
        .iter()
        .filter_map(ds_of)
        .any(|d| DigestType(d.digest_type).is_supported())
}

fn is_unsigned(name: &Name, unsigned: &[Name]) -> bool {
    unsigned.iter().any(|z| name.is_subdomain_of(z))
}

/// RRsets at one owner: each type with the indices of its records.
type OwnerRRsets = (Name, Vec<(Rtype, Vec<usize>)>);

/// Record indices by owner, then by type, in order of appearance.
fn group(records: &[ResourceRecord]) -> Vec<OwnerRRsets> {
    let mut out: Vec<OwnerRRsets> = Vec::new();
    for (i, r) in records.iter().enumerate() {
        let owner = match out.iter_mut().find(|(n, _)| *n == r.name) {
            Some(o) => o,
            None => {
                out.push((r.name.clone(), Vec::new()));
                out.last_mut().unwrap_or_else(|| unreachable!())
            }
        };
        match owner.1.iter_mut().find(|(t, _)| *t == r.rtype) {
            Some((_, idx)) => {
                if !idx.iter().any(|&j| records[j] == *r) {
                    idx.push(i);
                }
            }
            None => owner.1.push((r.rtype, vec![i])),
        }
    }
    out
}

/// The zones whose keys are needed for the response (the owner of
/// an unsigned record stands for its own zone).
fn signers_names(m: &Message) -> Vec<Name> {
    if m.answers.is_empty() && m.authority.is_empty() {
        return match m.rcode {
            Rcode::NOERROR | Rcode::NXDOMAIN => m.questions.first().map(|q| vec![q.name.clone()]),
            _ => None,
        }
        .unwrap_or_default();
    }
    let mut out: Vec<Name> = Vec::new();
    for (records, is_authority) in [(&m.answers, false), (&m.authority, true)] {
        for r in records.iter().filter(|r| r.rtype != Rtype::RRSIG) {
            if r.name.is_root() {
                continue;
            }
            let mut covered = false;
            for sig in records.iter().filter(|s| s.rtype == Rtype::RRSIG) {
                let Rdata::Rrsig(rrsig) = &sig.rdata else {
                    continue;
                };
                if !rrsig.signer_name.is_root() && !sig.name.is_subdomain_of(&rrsig.signer_name) {
                    continue;
                }
                if sig.name == r.name {
                    if rrsig.type_covered == r.rtype {
                        if !out.contains(&rrsig.signer_name) {
                            out.push(rrsig.signer_name.clone());
                        }
                        covered = true;
                        break;
                    }
                } else if r.rtype == Rtype::CNAME
                    && r.name.is_subdomain_of(&sig.name)
                    && rrsig.type_covered == Rtype::DNAME
                {
                    covered = true;
                    break;
                }
            }
            if !covered && !(is_authority && r.rtype == Rtype::NS) && !out.contains(&r.name) {
                out.push(r.name.clone());
            }
        }
    }
    out
}

/// Drops indeterminate records (except
/// referral NS in the authority section).
pub fn sanitize_after_validation(mut m: Message) -> Message {
    m.answers
        .retain(|r| r.dnssec != DnssecStatus::Indeterminate);
    m.authority
        .retain(|r| r.dnssec != DnssecStatus::Indeterminate || r.rtype == Rtype::NS);
    m
}

/// Validation of the records in one section. `Err` carries the reason the response is bogus.
#[allow(clippy::too_many_arguments)]
async fn validate_section(
    records: &mut [ResourceRecord],
    answer_count: usize,
    dnskeys: &[ResourceRecord],
    unsigned: &[Name],
    is_authority: bool,
    is_additional: bool,
    errors: &mut Vec<ExtendedError>,
    context: &ResolverContext,
) -> Result<(), String> {
    let now = now_secs();
    for (owner, rrsets) in group(records) {
        if is_unsigned(&owner, unsigned) {
            for (_, idx) in &rrsets {
                for &i in idx {
                    records[i].set_dnssec_status(DnssecStatus::Insecure, false);
                }
            }
            continue;
        }
        for (rtype, idx) in rrsets {
            if rtype == Rtype::RRSIG {
                continue;
            }
            if is_authority && answer_count == 0 && rtype == Rtype::NS {
                // Referral NS records are never signed.
                for &i in &idx {
                    records[i].set_dnssec_status(DnssecStatus::Indeterminate, false);
                }
                continue;
            }
            let class = records[idx[0]].class;
            let rrset: Vec<ResourceRecord> = idx.iter().map(|&i| records[i].clone()).collect();
            let mut found_valid = false;
            let mut last = ede::RRSIGS_MISSING;
            let sig_indices: Vec<usize> = (0..records.len())
                .filter(|&i| records[i].rtype == Rtype::RRSIG)
                .collect();
            for si in sig_indices {
                let (sig_name, sig_class) = (records[si].name.clone(), records[si].class);
                let Rdata::Rrsig(rrsig) = records[si].rdata.clone() else {
                    continue;
                };
                if sig_name != owner || sig_class != class {
                    continue;
                }
                // The signer must be the zone holding the RRset.
                if !rrsig.signer_name.is_root() && !owner.is_subdomain_of(&rrsig.signer_name) {
                    continue;
                }
                if rrsig.type_covered != rtype {
                    continue;
                }
                match context.take_validation() {
                    ValidationStep::Go => {}
                    ValidationStep::Yield => tokio::task::yield_now().await,
                    ValidationStep::Exhausted => {
                        last = ede::TOO_MANY_CRYPTO_VALIDATIONS;
                        break;
                    }
                }
                let result = {
                    let mut budget = context.crypto();
                    verify_rrsig(&rrsig, &rrset, dnskeys, now, &mut budget)
                };
                match result {
                    Ok(()) => {
                        found_valid = true;
                        records[si].set_dnssec_status(DnssecStatus::Secure, false);
                        if rtype == Rtype::NSEC && rrsig.labels < label_count(&owner) {
                            // A wildcard-expanded NSEC proves things only about the wildcard.
                            if let Some(w) = signed_owner(&owner, rrsig.labels) {
                                for &i in &idx {
                                    records[i].name = w.clone();
                                }
                            }
                        }
                    }
                    Err(e) => {
                        last = e.ede();
                        let status = match e {
                            RrsigError::UnsupportedAlgorithm => DnssecStatus::Insecure,
                            RrsigError::ExpiredBeforeValid => DnssecStatus::Indeterminate,
                            _ => DnssecStatus::Bogus,
                        };
                        records[si].set_dnssec_status(status, false);
                        if e == RrsigError::TooManyFailures {
                            break;
                        }
                    }
                }
            }
            let what = format!("{} {} {}", owner.to_lowercase(), rtype, class);
            if found_valid {
                for &i in &idx {
                    records[i].set_dnssec_status(DnssecStatus::Secure, false);
                }
                continue;
            }
            if is_authority && rtype == Rtype::NS && last == ede::RRSIGS_MISSING {
                // Authority NS of a non-referral response without RRSIG.
                for &i in &idx {
                    records[i].set_dnssec_status(DnssecStatus::Indeterminate, false);
                }
                continue;
            }
            let bogus = |records: &mut [ResourceRecord]| {
                for &i in &idx {
                    records[i].set_dnssec_status(DnssecStatus::Bogus, false);
                }
            };
            match last {
                ede::DNSSEC_BOGUS | ede::SIGNATURE_EXPIRED | ede::SIGNATURE_NOT_YET_VALID => {
                    bogus(records);
                    add_error(errors, last, format!("Attack detected! {what}"));
                    if !is_additional {
                        return Err(format!(
                            "DNSSEC validation failed due to invalid signature for owner name: {what}"
                        ));
                    }
                }
                ede::UNSUPPORTED_DNSKEY_ALGORITHM => {
                    bogus(records);
                    add_error(
                        errors,
                        ede::RRSIGS_MISSING,
                        format!(
                            "Attack detected! Missing RRSIG with a supported algorithm for {what}"
                        ),
                    );
                    if !is_additional {
                        return Err(format!(
                            "DNSSEC validation failed due missing RRSIG with a supported algorithm for owner name: {what}"
                        ));
                    }
                }
                ede::RRSIGS_MISSING => {
                    if rtype == Rtype::CNAME {
                        // A CNAME synthesized from a DNAME carries no RRSIG.
                        let cname = records[idx[0]].clone();
                        let synthesized = records.iter().any(|d| match (&d.rdata, &cname.rdata) {
                            (Rdata::Dname(target), Rdata::Cname(t)) => {
                                d.rtype == Rtype::DNAME
                                    && cname.name != d.name
                                    && cname.name.is_subdomain_of(&d.name)
                                    && cname
                                        .name
                                        .replace_suffix(&d.name, target)
                                        .is_ok_and(|s| s == *t)
                            }
                            _ => false,
                        });
                        if synthesized {
                            records[idx[0]].set_dnssec_status(DnssecStatus::Secure, false);
                            continue;
                        }
                    }
                    if is_additional {
                        for &i in &idx {
                            records[i].set_dnssec_status(DnssecStatus::Indeterminate, false);
                        }
                    } else {
                        bogus(records);
                        add_error(errors, last, format!("Attack detected! {what}"));
                        return Err(format!(
                            "DNSSEC validation failed due to missing RRSIG for owner name: {what}"
                        ));
                    }
                }
                _ => {
                    bogus(records);
                    add_error(errors, last, format!("Attack detected! {what}"));
                    if !is_additional {
                        return Err(format!(
                            "DNSSEC validation failed (EDE {last}) for owner name: {what}"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Checks the signatures of every
/// section and gives each record a status.
pub(crate) async fn validate_signatures(
    response: &mut Message,
    dnskeys: &[ResourceRecord],
    unsigned: &[Name],
    errors: &mut Vec<ExtendedError>,
    context: &ResolverContext,
) -> Result<(), String> {
    if !any_dnskey_supported(dnskeys)
        || dnskeys
            .iter()
            .any(|k| k.rtype == Rtype::DNSKEY && k.dnssec == DnssecStatus::Insecure)
    {
        response.set_dnssec_status_all(DnssecStatus::Insecure);
        return Ok(());
    }
    let answer_count = response.answers.len();
    let qtype = response.questions.first().map(|q| q.qtype);
    let mut keys = dnskeys.to_vec();
    if answer_count > 0 {
        validate_section(
            &mut response.answers,
            answer_count,
            &keys,
            unsigned,
            false,
            false,
            errors,
            context,
        )
        .await?;
        if qtype == Some(Rtype::DNSKEY) {
            keys = response.answers.clone();
        }
    }
    if !response.authority.is_empty() {
        validate_section(
            &mut response.authority,
            answer_count,
            &keys,
            unsigned,
            true,
            false,
            errors,
            context,
        )
        .await?;
    }
    if !response.additional.is_empty() {
        validate_section(
            &mut response.additional,
            answer_count,
            &keys,
            unsigned,
            false,
            true,
            errors,
            context,
        )
        .await?;
    }
    response.set_dnssec_status_all(DnssecStatus::Indeterminate);
    Ok(())
}

fn proof(
    response: &Message,
    domain: &Name,
    qtype: Rtype,
    wildcard: Option<(&Name, &Name)>,
    errors: &mut Vec<ExtendedError>,
    context: &ResolverContext,
) -> Proof {
    let has_nsec = response.authority.iter().any(|r| r.rtype == Rtype::NSEC);
    let has_nsec3 = response.authority.iter().any(|r| r.rtype == Rtype::NSEC3);
    if has_nsec {
        let p = nsec_proof(&response.authority, domain, qtype, wildcard.is_some());
        if p != Proof::NoProof {
            return p;
        }
    }
    if has_nsec3 {
        let p = {
            let mut budget = context.nsec3();
            nsec3_proof(&response.authority, domain, qtype, wildcard, &mut budget)
        };
        if p == Proof::UnsupportedNsec3Iterations
            && let Some(a) = response
                .authority
                .iter()
                .find(|r| matches!(r.rtype, Rtype::SOA | Rtype::NS))
        {
            add_error(
                errors,
                ede::UNSUPPORTED_NSEC3_ITERATIONS_VALUE,
                format!(
                    "NSEC3 iterations > {} not supported for {}.",
                    netronym_dnssec::denial::MAX_NSEC3_ITERATIONS,
                    a.name.to_lowercase().to_string().trim_end_matches('.')
                ),
            );
        }
        return p;
    }
    Proof::NoProof
}

/// DS records found in a response: `found` is false when the response neither has them nor
/// proves their absence; `ds` is `None` for a zone proven unsigned and empty for a name that is
/// not a zone cut.
pub(crate) struct DsLookup {
    pub found: bool,
    pub ds: Option<Vec<ResourceRecord>>,
    pub errors: Vec<ExtendedError>,
}

fn checked_ds(ds: Vec<ResourceRecord>, owner: &Name, errors: &mut Vec<ExtendedError>) -> DsLookup {
    // RFC 4035 section 5.2: without a supported algorithm or digest the zone is treated as
    // unsigned.
    let unsigned = if !any_ds_digest_supported(&ds) {
        add_error(
            errors,
            ede::UNSUPPORTED_DS_DIGEST_TYPE,
            owner.to_lowercase().to_string(),
        );
        true
    } else if !any_ds_algorithm_supported(&ds) {
        add_error(
            errors,
            ede::UNSUPPORTED_DNSKEY_ALGORITHM,
            owner.to_lowercase().to_string(),
        );
        true
    } else {
        ds.iter().any(|r| r.dnssec == DnssecStatus::Insecure)
    };
    DsLookup {
        found: true,
        ds: (!unsigned).then_some(ds),
        errors: std::mem::take(errors),
    }
}

pub(crate) fn try_get_ds(response: &Message, owner: &Name, context: &ResolverContext) -> DsLookup {
    let mut errors = Vec::new();
    let found = |ds: Option<Vec<ResourceRecord>>, errors: Vec<ExtendedError>| DsLookup {
        found: true,
        ds,
        errors,
    };
    let filter = |records: &[ResourceRecord]| -> Vec<ResourceRecord> {
        records
            .iter()
            .filter(|r| r.rtype == Rtype::DS && r.name == *owner)
            .cloned()
            .collect()
    };
    match response.rcode {
        Rcode::NXDOMAIN => return found(None, errors),
        Rcode::NOERROR => {
            let is_ds_query = response
                .questions
                .first()
                .is_some_and(|q| q.qtype == Rtype::DS && q.name == *owner);
            if is_ds_query {
                if !response.answers.is_empty() {
                    let ds = filter(&response.answers);
                    if !ds.is_empty() {
                        return checked_ds(ds, owner, &mut errors);
                    }
                    if let Some(c) = response
                        .answers
                        .iter()
                        .find(|r| r.rtype == Rtype::CNAME && r.name == *owner)
                        && c.dnssec == DnssecStatus::Secure
                    {
                        // A secure CNAME instead of DS: no zone cut here.
                        return found(Some(Vec::new()), errors);
                    }
                } else if !response.authority.is_empty() {
                    match proof(response, owner, Rtype::DS, None, &mut errors, context) {
                        Proof::InsecureDelegation
                        | Proof::OptOut
                        | Proof::UnsupportedNsec3Iterations => return found(None, errors),
                        Proof::NoData => return found(Some(Vec::new()), errors),
                        _ => {}
                    }
                    if first_authority(response).is_some_and(|f| {
                        f.rtype == Rtype::SOA && f.dnssec == DnssecStatus::Insecure
                    }) {
                        return found(None, errors);
                    }
                }
            } else {
                // A referral.
                if first_authority(response)
                    .is_some_and(|f| f.rtype == Rtype::NS && f.dnssec == DnssecStatus::Insecure)
                {
                    return found(None, errors);
                }
                let ds = filter(&response.authority);
                if !ds.is_empty() {
                    return checked_ds(ds, owner, &mut errors);
                }
                match proof(response, owner, Rtype::DS, None, &mut errors, context) {
                    Proof::InsecureDelegation
                    | Proof::OptOut
                    | Proof::UnsupportedNsec3Iterations => {
                        return found(None, errors);
                    }
                    Proof::NoData => return found(Some(Vec::new()), errors),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    DsLookup {
        found: false,
        ds: None,
        errors,
    }
}

/// Validates responses: fetches DNSKEY and DS records through `client` and caches them.
#[derive(Clone)]
pub struct Validator {
    pub client: DnsClient,
    pub cache: Arc<dyn ResolverCache>,
    pub udp_payload_size: u16,
    pub context: Arc<ResolverContext>,
    pub root_anchors: Arc<Vec<ResourceRecord>>,
}

impl std::fmt::Debug for Validator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Validator").finish_non_exhaustive()
    }
}

/// A query for DNSKEY/DS with RD, CD and DO set.
fn chain_query(q: Question, udp_payload_size: u16) -> Message {
    Message {
        header: Header {
            rd: true,
            cd: true,
            ..Header::default()
        },
        questions: vec![q],
        edns: Some(Edns {
            udp_payload_size,
            dnssec_ok: true,
            ..Edns::default()
        }),
        ..Message::default()
    }
}

/// A cache lookup without CD (so bad cache entries are not used), with DO when `dnssec_ok`.
fn cache_query(q: Question, udp_payload_size: u16, dnssec_ok: bool) -> Message {
    Message {
        header: Header {
            rd: true,
            ..Header::default()
        },
        questions: vec![q],
        edns: Some(Edns {
            udp_payload_size,
            dnssec_ok,
            ..Edns::default()
        }),
        ..Message::default()
    }
}

impl Validator {
    /// The validated DNSKEY RRset of the zone the DS records
    /// `last_ds` belong to.
    pub(crate) async fn dnskey_for(
        &self,
        last_ds: &[ResourceRecord],
    ) -> Result<Vec<ResourceRecord>, ValidationError> {
        let Some(first) = last_ds.first() else {
            return Err(ValidationError::Client(ClientError::Unsupported(
                "no DS records to find DNSKEY for".into(),
            )));
        };
        let owner = first.name.clone();
        let question = Question {
            name: owner.clone(),
            qtype: Rtype::DNSKEY,
            qclass: first.class,
        };
        let req = cache_query(question.clone(), self.udp_payload_size, false);
        if let Some(c) = usable_cache_response(
            self.cache
                .query_resolving(&req, None, QueryOptions::default())
                .await,
        ) && !c.answers.is_empty()
        {
            return Ok(c.answers);
        }

        let last_ds = last_ds.to_vec();
        let cache = self.cache.clone();
        let context = self.context.clone();
        let validator: ResponseValidator = Arc::new(move |mut resp: Message, server| {
            let last_ds = last_ds.clone();
            let cache = cache.clone();
            let context = context.clone();
            let owner = owner.clone();
            Box::pin(async move {
                let mut errors = Vec::new();
                let reject = |reason: String, resp: &Message, errors: &[ExtendedError]| {
                    cache.cache_bad(resp, None, errors);
                    server.metadata().mark_misconfigured();
                    Err(failure(reason, resp, errors).into_rejection())
                };
                let o = owner.to_lowercase();
                if resp.answers.is_empty() {
                    let text = if resp.rcode == Rcode::NOERROR {
                        format!(
                            "Attack detected! {} returned no DNSKEYs for {o}",
                            server_name(&server)
                        )
                    } else {
                        format!(
                            "Attack detected! {} returned RCODE={} for {o} DNSKEY",
                            server_name(&server),
                            resp.rcode
                        )
                    };
                    add_error(&mut errors, ede::DNSKEY_MISSING, text);
                    return reject(
                        format!(
                            "DNSSEC validation failed due to missing DNSKEY records for owner name: {o}"
                        ),
                        &resp,
                        &errors,
                    );
                }
                let mut ds_sorted = last_ds.clone();
                ds_sorted.sort_by_key(|r| std::cmp::Reverse(ds_of(r).map_or(0, |d| d.digest_type)));
                let mut sep: Vec<ResourceRecord> = Vec::new();
                let mut too_many = false;
                for k in &resp.answers {
                    let Rdata::Dnskey(key) = &k.rdata else {
                        continue;
                    };
                    if k.rtype != Rtype::DNSKEY
                        || key.flags & netronym_proto::rdata::Dnskey::FLAG_REVOKE != 0
                    {
                        continue;
                    }
                    let mut collisions = 4;
                    for d in &ds_sorted {
                        let Some(ds) = ds_of(d) else { continue };
                        if d.name != owner {
                            continue;
                        }
                        if ds.key_tag == key.key_tag()
                            && ds.algorithm == key.algorithm
                            && DigestType(ds.digest_type).is_supported()
                        {
                            if dnskey_matches_ds(&k.name, key, ds) {
                                sep.push(k.clone());
                                break;
                            }
                            collisions -= 1;
                            if collisions < 1 {
                                too_many = true;
                                break;
                            }
                        }
                    }
                }
                if sep.is_empty() {
                    if too_many {
                        add_error(
                            &mut errors,
                            ede::TOO_MANY_CRYPTO_VALIDATIONS,
                            format!(
                                "Attack detected! Too many Key Tag collisions detected for {o}"
                            ),
                        );
                    } else {
                        add_error(
                            &mut errors,
                            ede::DNSKEY_MISSING,
                            format!("Attack detected! No SEP matching the DS found for {o}"),
                        );
                    }
                    return reject(
                        format!(
                            "DNSSEC validation failed due to unable to find a SEP DNSKEY matching the DS for owner name: {o}"
                        ),
                        &resp,
                        &errors,
                    );
                }
                if any_ds_algorithm_supported(&last_ds) && !any_dnskey_supported(&sep) {
                    for k in &sep {
                        if let Rdata::Dnskey(key) = &k.rdata {
                            add_error(
                                &mut errors,
                                ede::UNSUPPORTED_DNSKEY_ALGORITHM,
                                format!("{}; keyTag: {}", k.name.to_lowercase(), key.key_tag()),
                            );
                        }
                    }
                    add_error(
                        &mut errors,
                        ede::DNSKEY_MISSING,
                        format!("Attack detected! No SEP matching the DS found for {o}"),
                    );
                    return reject(
                        format!(
                            "DNSSEC validation failed due to unable to find a SEP DNSKEY matching the DS for owner name: {o}"
                        ),
                        &resp,
                        &errors,
                    );
                }
                if let Err(reason) =
                    validate_signatures(&mut resp, &sep, &[], &mut errors, &context).await
                {
                    cache.cache_bad(&resp, None, &errors);
                    return Err(failure(reason, &resp, &errors).into_rejection());
                }
                Ok((resp, errors))
            })
        });
        let resp = self
            .client
            .internal_resolve_validated(
                &chain_query(question, self.udp_payload_size),
                false,
                Some(validator),
            )
            .await
            .map_err(client_error)?;
        self.cache
            .cache_response(&resp.message, None, None, &resp.extended_errors);
        Ok(resp.message.answers)
    }

    /// DS records for `owner` (a name below the zone of
    /// `current_keys`), validated with those keys. `None` when the zone is proven unsigned;
    /// empty when `owner` is not a zone cut.
    async fn ds_for(
        &self,
        owner: &Name,
        class: netronym_proto::Rclass,
        current_keys: &[ResourceRecord],
        original_errors: &mut Vec<ExtendedError>,
    ) -> Result<Option<Vec<ResourceRecord>>, ValidationError> {
        let key_owner = current_keys
            .first()
            .map(|k| k.name.clone())
            .unwrap_or_else(Name::root);
        if *owner == key_owner || !owner.is_subdomain_of(&key_owner) {
            return Err(ValidationError::Client(ClientError::Unsupported(format!(
                "cannot find DS for {owner} with the keys of {key_owner}"
            ))));
        }
        let question = Question {
            name: owner.clone(),
            qtype: Rtype::DS,
            qclass: class,
        };
        let req = cache_query(question.clone(), self.udp_payload_size, true);
        if let Some(c) = usable_cache_response(
            self.cache
                .query_resolving(&req, None, QueryOptions::default())
                .await,
        ) {
            let r = try_get_ds(&c, owner, &self.context);
            if r.found {
                if r.ds.is_none() {
                    merge_errors(original_errors, &r.errors);
                    merge_errors(original_errors, &edns_errors(&c));
                }
                return Ok(r.ds);
            }
        }

        type Slot = Arc<Mutex<Option<(Option<Vec<ResourceRecord>>, Vec<ExtendedError>)>>>;
        let slot: Slot = Arc::default();
        let (keys, cache, context, owner2, slot2) = (
            current_keys.to_vec(),
            self.cache.clone(),
            self.context.clone(),
            owner.clone(),
            slot.clone(),
        );
        let validator: ResponseValidator = Arc::new(move |mut resp: Message, server| {
            let (keys, cache, context, owner, slot) = (
                keys.clone(),
                cache.clone(),
                context.clone(),
                owner2.clone(),
                slot2.clone(),
            );
            Box::pin(async move {
                let mut errors = Vec::new();
                if let Err(reason) =
                    validate_signatures(&mut resp, &keys, &[], &mut errors, &context).await
                {
                    return Err(failure(reason, &resp, &errors).into_rejection());
                }
                let r = try_get_ds(&resp, &owner, &context);
                if r.found {
                    merge_errors(&mut errors, &r.errors);
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some((r.ds, errors.clone()));
                    cache.cache_response(&resp, None, None, &errors);
                    return Ok((resp, errors));
                }
                let o = owner.to_lowercase();
                let text = match resp.rcode {
                    Rcode::NOERROR | Rcode::NXDOMAIN => {
                        format!("{} returned no DS for {o}", server_name(&server))
                    }
                    rcode => format!(
                        "Attack detected! {} returned RCODE={rcode} for {o} DS",
                        server_name(&server)
                    ),
                };
                add_error(&mut errors, ede::DNSSEC_INDETERMINATE, text);
                cache.cache_bad(&resp, None, &errors);
                Err(failure(
                    format!(
                        "DNSSEC validation failed due to missing DS records for owner name: {o}"
                    ),
                    &resp,
                    &errors,
                )
                .into_rejection())
            })
        });
        let result = self
            .client
            .internal_resolve_validated(
                &chain_query(question, self.udp_payload_size),
                false,
                Some(validator),
            )
            .await;
        match result {
            Ok(_) => {
                let (ds, errors) = slot
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or((Some(Vec::new()), Vec::new()));
                if ds.is_none() {
                    merge_errors(original_errors, &errors);
                }
                Ok(ds)
            }
            Err(ClientError::Dnssec(f)) => {
                if f.response
                    .answers
                    .iter()
                    .find(|r| r.rtype == Rtype::CNAME && r.name == *owner)
                    .is_some_and(|c| c.dnssec == DnssecStatus::Secure)
                {
                    return Ok(Some(Vec::new()));
                }
                self.cache.cache_bad(&f.response, None, &f.extended_errors);
                Err(ValidationError::Dnssec(f))
            }
            Err(e) => Err(ValidationError::Client(e)),
        }
    }

    /// The DNSKEYs of `owner`'s zone, walking down label by label
    /// from the zone of `current_keys`. `None` when an unsigned zone is found on the way.
    async fn find_dnskey_for(
        &self,
        owner: &Name,
        class: netronym_proto::Rclass,
        current_keys: &[ResourceRecord],
        original_errors: &mut Vec<ExtendedError>,
    ) -> Result<Option<Vec<ResourceRecord>>, ValidationError> {
        let key_owner = current_keys
            .first()
            .map(|k| k.name.clone())
            .unwrap_or_else(Name::root);
        if *owner == key_owner || !owner.is_subdomain_of(&key_owner) {
            return Err(ValidationError::Client(ClientError::Unsupported(format!(
                "cannot find DNSKEY for {owner} below {key_owner}"
            ))));
        }
        let mut current = current_keys.to_vec();
        for n in key_owner.label_count() + 1..=owner.label_count() {
            let next = owner.trim_to(n);
            match self.ds_for(&next, class, &current, original_errors).await? {
                None => return Ok(None),
                Some(ds) if !ds.is_empty() => current = self.dnskey_for(&ds).await?,
                Some(_) => {}
            }
        }
        Ok(Some(current))
    }

    /// Validates `response` given the DS records of the
    /// zone cut it came from. Extended errors noted on the way are added to `errors`.
    pub async fn validate_response(
        &self,
        response: &mut Message,
        last_ds: &[ResourceRecord],
        errors: &mut Vec<ExtendedError>,
    ) -> Result<(), ValidationError> {
        let current = self.dnskey_for(last_ds).await?;
        let last_owner = last_ds
            .first()
            .map(|r| r.name.clone())
            .unwrap_or_else(Name::root);
        let class = response
            .questions
            .first()
            .map(|q| q.qclass)
            .unwrap_or(netronym_proto::Rclass::IN);
        let mut all_keys = current.clone();
        let mut unsigned: Vec<Name> = Vec::new();
        for signer in signers_names(response) {
            if signer == last_owner {
                continue;
            }
            let keys = if signer.is_subdomain_of(&last_owner) {
                self.find_dnskey_for(&signer, class, &current, errors)
                    .await?
            } else {
                let root_keys = self.dnskey_for(&self.root_anchors).await?;
                if signer.is_root() {
                    Some(root_keys)
                } else {
                    self.find_dnskey_for(&signer, class, &root_keys, errors)
                        .await?
                }
            };
            match keys {
                None => unsigned.push(signer),
                Some(k) => all_keys.extend(k),
            }
        }
        if let Err(reason) = self
            .check_response(response, &all_keys, &unsigned, errors)
            .await
        {
            self.cache.cache_bad(response, None, errors);
            return Err(failure(reason, response, errors));
        }
        Ok(())
    }

    /// The signature and proof checks of [`Self::validate_response`].
    async fn check_response(
        &self,
        response: &mut Message,
        keys: &[ResourceRecord],
        unsigned: &[Name],
        errors: &mut Vec<ExtendedError>,
    ) -> Result<(), String> {
        validate_signatures(response, keys, unsigned, errors, &self.context).await?;
        let Some(question) = response.questions.first().cloned() else {
            return Ok(());
        };
        let ctx = &self.context;
        let qname_after_cname = |response: &Message| {
            response
                .last_answer()
                .and_then(|r| match &r.rdata {
                    Rdata::Cname(t) => Some(t.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| question.name.clone())
        };
        let too_many = |errors: &mut Vec<ExtendedError>, what: &str| {
            add_error(
                errors,
                ede::TOO_MANY_CRYPTO_VALIDATIONS,
                format!("Attack detected! Too many NSEC3 hash operations for {what}"),
            );
            format!(
                "DNSSEC validation failed due to too many NSEC3 hash operations for owner name: {what}"
            )
        };
        let missing = |errors: &mut Vec<ExtendedError>, kind: &str, what: &str| {
            add_error(
                errors,
                ede::NSEC_MISSING,
                format!("Attack detected! Missing non-existence proof ({kind}) for {what}"),
            );
            format!(
                "DNSSEC validation failed as the response was unable to prove non-existence ({kind}) for owner name: {what}"
            )
        };
        match response.rcode {
            Rcode::NOERROR => {
                let wildcards: Vec<(Name, netronym_proto::rdata::Rrsig)> = response
                    .answers
                    .iter()
                    .filter_map(|r| match &r.rdata {
                        Rdata::Rrsig(s) => Some((r.name.clone(), s.clone())),
                        _ => None,
                    })
                    .collect();
                for (owner, sig) in wildcards {
                    let Some(next_closer) = wildcard_next_closer(&owner, &sig) else {
                        continue;
                    };
                    let what = format!(
                        "{}. {} {}",
                        owner.to_lowercase(),
                        sig.type_covered,
                        question.qclass
                    );
                    match proof(
                        response,
                        &owner,
                        sig.type_covered,
                        Some((&next_closer, &sig.signer_name)),
                        errors,
                        ctx,
                    ) {
                        Proof::OptOut | Proof::NxDomain | Proof::UnsupportedNsec3Iterations => {}
                        Proof::TooManyNsec3Hashes => return Err(too_many(errors, &what)),
                        _ => return Err(missing(errors, "Wildcard", &what)),
                    }
                }
                if !response.authority.is_empty() {
                    let first = first_authority(response).map(|f| f.rtype);
                    match first {
                        Some(Rtype::SOA) => {
                            let qname = if response.answers.is_empty() {
                                question.name.clone()
                            } else {
                                qname_after_cname(response)
                            };
                            if !is_unsigned(&qname, unsigned) {
                                let what = format!(
                                    "{}. {} {}",
                                    qname.to_lowercase(),
                                    question.qtype,
                                    question.qclass
                                );
                                match proof(response, &qname, question.qtype, None, errors, ctx) {
                                    Proof::OptOut
                                    | Proof::NoData
                                    | Proof::InsecureDelegation
                                    | Proof::UnsupportedNsec3Iterations => {}
                                    Proof::TooManyNsec3Hashes => {
                                        return Err(too_many(errors, &what));
                                    }
                                    _ => return Err(missing(errors, "No Data", &what)),
                                }
                            }
                        }
                        Some(Rtype::NS) => {
                            if matches!(
                                proof(response, &question.name, Rtype::DS, None, errors, ctx),
                                Proof::InsecureDelegation
                                    | Proof::OptOut
                                    | Proof::NoData
                                    | Proof::UnsupportedNsec3Iterations
                            ) {
                                // The delegation is proven unsigned: mark its NS records.
                                for r in response.authority.iter_mut() {
                                    if r.rtype == Rtype::NS {
                                        r.set_dnssec_status(DnssecStatus::Insecure, true);
                                    }
                                }
                            }
                        }
                        _ => {
                            if response.answers.is_empty() {
                                return Err(missing(errors, "No Data", &question.to_string()));
                            }
                        }
                    }
                } else if response.answers.is_empty() && !is_unsigned(&question.name, unsigned) {
                    return Err(missing(errors, "No Data", &question.to_string()));
                }
            }
            Rcode::NXDOMAIN => {
                let qname = qname_after_cname(response);
                if !is_unsigned(&qname, unsigned) {
                    let what = format!(
                        "{}. {} {}",
                        qname.to_lowercase(),
                        question.qtype,
                        question.qclass
                    );
                    match proof(response, &qname, question.qtype, None, errors, ctx) {
                        Proof::OptOut | Proof::NxDomain | Proof::UnsupportedNsec3Iterations => {}
                        Proof::TooManyNsec3Hashes => return Err(too_many(errors, &what)),
                        _ => return Err(missing(errors, "NX Domain", &what)),
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn client_error(e: ClientError) -> ValidationError {
    match e {
        ClientError::Dnssec(f) => ValidationError::Dnssec(f),
        other => ValidationError::Client(other),
    }
}

#[cfg(test)]
mod tests;
