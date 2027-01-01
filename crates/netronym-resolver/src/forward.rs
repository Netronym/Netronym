//! Resolution through forwarders.
//!
//! Derived from TechnitiumLibrary `Dns/DnsClient.cs` `ResolveAsync` with a cache
//! (`InternalCachedResolveQueryAsync`, `InternalNoDnssecResolveAsync`, `QueryCacheAsync`) as used
//! by `DefaultRecursiveResolveAsync` of Technitium DNS Server `DnsServerCore/Dns/DnsServer.cs`. The
//! server sets the conditional forwarding zone cut to the question itself, so answers are trimmed
//! to the asked name and CNAME targets outside it are left for the server to resolve separately
//! (that lets a locally hosted or forwarded zone answer for a CNAME target). Responses are cached
//! without referral NS or glue; failures are cached as failure entries with an extended error.
//!
//! With DNSSEC validation on for the client, queries are
//! sent with DO and CD, each response is validated from the root trust anchors (DNSKEY and DS
//! records are fetched through the same forwarders), a response missing RRSIGs is retried once,
//! and a response that fails validation is cached as bad cache.

use std::sync::Arc;

use netronym_client::client::{Rejection, ResponseValidator};
use netronym_client::{ClientError, ClientResponse, ClientSettings, DnsClient, ExtendedError};
use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::net::Subnet;
use netronym_proto::{DnssecStatus, Header, Message, Name, Question, Rcode, Rtype};

use crate::cache::{
    EDE_NETWORK_ERROR, EDE_NO_REACHABLE_AUTHORITY, EDE_OTHER, QueryOptions, first_authority,
    response_scope,
};
use crate::recursive::{
    Resolution, ResolveError, ResolveErrorKind, ResolverCache, ResolverContext, follow_cnames,
    minimal_response, sanitize_additional_for_zone_cut, sanitize_answer_for_zone_cut,
    sanitize_authority_for_zone_cut,
};
use crate::validate::{ValidationError, Validator, sanitize_after_validation};

/// A cached answer, negative answer or failure, but not a bare
/// referral.
pub fn usable_cache_response(m: Option<Message>) -> Option<Message> {
    let m = m?;
    let referral_only = m.rcode == Rcode::NOERROR
        && m.answers.is_empty()
        && !m.authority.is_empty()
        && first_authority(&m).is_none_or(|f| f.rtype != Rtype::SOA);
    (!referral_only).then_some(m)
}

fn request_for(
    q: &Question,
    udp_payload_size: u16,
    ecs: Option<&ClientSubnet>,
    dnssec: bool,
) -> Message {
    let mut edns = Edns {
        udp_payload_size,
        dnssec_ok: dnssec,
        ..Edns::default()
    };
    if let Some(c) = ecs {
        edns.options.push(EdnsOption::ClientSubnet(c.clone()));
    }
    Message {
        header: Header {
            rd: true,
            cd: dnssec,
            ..Header::default()
        },
        questions: vec![q.clone()],
        edns: Some(edns),
        ..Message::default()
    }
}

/// Response sanitizing for a conditional forwarding zone cut (or just the question).
fn sanitize(mut m: Message, zone_cut: Option<&Name>) -> Message {
    match zone_cut {
        Some(cut) => {
            m = sanitize_answer_for_zone_cut(m, cut);
            m = netronym_client::client::sanitize_answer_for_qname(m);
            if m.answers
                .iter()
                .any(|a| a.rtype == Rtype::CNAME && a.name.is_subdomain_of(cut))
            {
                // Keep a negative SOA from being cached for the CNAME's target.
                m = sanitize_authority_for_zone_cut(m, cut);
            }
            sanitize_additional_for_zone_cut(m, cut)
        }
        None => netronym_client::client::sanitize_answer_for_qname(m),
    }
}

/// `client` with DNSSEC validation on (no EDNS fallbacks).
fn validating(client: &DnsClient) -> DnsClient {
    client.with_settings(ClientSettings {
        dnssec_validation: true,
        ..client.settings().clone()
    })
}

/// Resolves `q` through `client` and validates the
/// response from the root trust anchors. Retries once when RRSIGs were missing.
pub(crate) async fn dnssec_resolve(
    client: &DnsClient,
    q: &Question,
    cache: Arc<dyn ResolverCache>,
    ecs: Option<&ClientSubnet>,
    zone_cut: Option<&Name>,
    anchors: Arc<Vec<netronym_proto::ResourceRecord>>,
    context: Arc<ResolverContext>,
) -> Result<ClientResponse, ClientError> {
    let client = validating(client);
    let request = request_for(q, client.settings().udp_payload_size, ecs, true);
    let validator_for = |client: DnsClient| -> ResponseValidator {
        let (cache, anchors, context, zone_cut, q) = (
            cache.clone(),
            anchors.clone(),
            context.clone(),
            zone_cut.cloned(),
            q.clone(),
        );
        Arc::new(move |m: Message, _server| {
            let v = Validator {
                udp_payload_size: client.settings().udp_payload_size,
                client: client.clone(),
                cache: cache.clone(),
                context: context.clone(),
                root_anchors: anchors.clone(),
            };
            let (anchors, zone_cut, q) = (anchors.clone(), zone_cut.clone(), q.clone());
            Box::pin(async move {
                let mut m = sanitize(m, zone_cut.as_ref());
                let mut errs: Vec<ExtendedError> = Vec::new();
                match v.validate_response(&mut m, &anchors, &mut errs).await {
                    Ok(()) => Ok((sanitize_after_validation(m), errs)),
                    Err(ValidationError::Dnssec(mut f)) => {
                        if f.response.questions.first() != Some(&q) {
                            for e in std::mem::take(&mut f.extended_errors) {
                                if !errs.contains(&e) {
                                    errs.push(e);
                                }
                            }
                            f.response = m;
                            f.extended_errors = errs;
                        }
                        Err(Rejection::Dnssec(f))
                    }
                    Err(ValidationError::Client(e)) => Err(Rejection::Error(Box::new(e))),
                }
            })
        })
    };
    let mut retried = false;
    loop {
        match client
            .internal_resolve_validated(&request, false, Some(validator_for(client.clone())))
            .await
        {
            Err(ClientError::Dnssec(f)) if !retried && f.missing_rrsigs() => {
                retried = true;
            }
            other => {
                // The client left the Bogus count of a missing-RRSIGs failure to the last try.
                if let Err(ClientError::Dnssec(f)) = &other
                    && f.missing_rrsigs()
                {
                    f.note_bogus();
                }
                return other;
            }
        }
    }
}

fn failure_error(q: &Question, e: &ClientError) -> ExtendedError {
    match e {
        ClientError::NoResponse(_) => ExtendedError::new(
            EDE_NO_REACHABLE_AUTHORITY,
            format!("No valid response from name servers for {q}"),
        ),
        ClientError::Io(io) => {
            ExtendedError::new(EDE_NETWORK_ERROR, format!("Socket error for {q}: {io}"))
        }
        other => ExtendedError::new(EDE_OTHER, format!("Resolver exception for {q}: {other}")),
    }
}

/// Queries `client`'s forwarders for one question (no CNAME following), using and filling the
/// cache. `zone_cut` restricts accepted answers (the server passes the question name). The
/// client's `dnssec_validation` setting turns validation on.
async fn forward_once(
    client: &DnsClient,
    q: &Question,
    cache: &Arc<dyn ResolverCache>,
    ecs: Option<&ClientSubnet>,
    zone_cut: Option<&Name>,
    context: &Arc<ResolverContext>,
) -> Result<Option<Resolution>, ResolveError> {
    if let Some(cut) = zone_cut
        && !q.name.is_subdomain_of(cut)
    {
        return Ok(None);
    }
    let dnssec = client.settings().dnssec_validation;
    let request = request_for(q, client.settings().udp_payload_size, ecs, dnssec);
    // The cache is asked without CD, so an entry that failed validation is a SERVFAIL.
    let mut cache_request = request.clone();
    cache_request.header.cd = false;
    if let Some(m) = usable_cache_response(
        cache
            .query_resolving(&cache_request, ecs, QueryOptions::default())
            .await,
    ) {
        return Ok(Some(Resolution {
            message: m,
            extended_errors: Vec::new(),
            server: None,
            upstream: None,
            one_server: false,
        }));
    }
    let ecs_subnet = ecs.map(|c| Subnet::new(c.address, c.source_prefix));
    let result = if dnssec {
        dnssec_resolve(
            client,
            q,
            cache.clone(),
            ecs,
            zone_cut,
            crate::anchors::root_trust_anchors(),
            context.clone(),
        )
        .await
    } else {
        client.raw_resolve(&request).await.map(|mut r| {
            r.message = sanitize(std::mem::take(&mut r.message), zone_cut);
            r.message.set_dnssec_status_all(DnssecStatus::Disabled);
            r
        })
    };
    match result {
        Ok(resp) => {
            let m = minimal_response(resp.message);
            cache.cache_response(&m, None, response_scope(ecs, &m), &resp.extended_errors);
            Ok(Some(Resolution {
                message: m,
                extended_errors: resp.extended_errors,
                one_server: resp.server.is_some(),
                server: resp.server,
                upstream: resp.upstream,
            }))
        }
        Err(ClientError::Dnssec(f)) => {
            cache.cache_bad(
                &f.response,
                response_scope(ecs, &f.response),
                &f.extended_errors,
            );
            Err(ResolveError {
                kind: ResolveErrorKind::Dnssec,
                message: format!("failed to resolve {q} using forwarders: {}", f.reason),
                extended_errors: f.extended_errors,
            })
        }
        Err(e) => {
            let ee = failure_error(q, &e);
            cache.cache_failure(
                q,
                ecs_subnet.map(|n| Subnet::new(n.address(), n.prefix())),
                std::slice::from_ref(&ee),
            );
            Err(ResolveError {
                kind: ResolveErrorKind::NoResponse,
                message: format!("failed to resolve {q} using forwarders: {e}"),
                extended_errors: vec![ee],
            })
        }
    }
}

/// Resolves `question` through the forwarders in `client`, with a cache and the question's name
/// as the conditional forwarding zone cut.
pub async fn forward_resolve(
    client: &DnsClient,
    question: &Question,
    cache: Arc<dyn ResolverCache>,
    ecs: Option<ClientSubnet>,
) -> Result<Resolution, ResolveError> {
    forward_resolve_within(client, question, cache, ecs, question.name.clone()).await
}

/// [`forward_resolve`] with an explicit conditional forwarding zone cut: a conditional forwarder
/// passes the name owning its FWD record, so CNAME targets inside that zone go to the same
/// forwarder.
pub async fn forward_resolve_within(
    client: &DnsClient,
    question: &Question,
    cache: Arc<dyn ResolverCache>,
    ecs: Option<ClientSubnet>,
    zone_cut: Name,
) -> Result<Resolution, ResolveError> {
    let context = Arc::new(ResolverContext::default());
    let first = forward_once(
        client,
        question,
        &cache,
        ecs.as_ref(),
        Some(&zone_cut),
        &context,
    )
    .await?
    .ok_or_else(|| ResolveError {
        kind: ResolveErrorKind::NoResponse,
        message: format!("{question} is outside the forwarding zone cut"),
        extended_errors: Vec::new(),
    })?;
    follow_cnames(question, first, |q| {
        let cache = cache.clone();
        let ecs = ecs.clone();
        let zone_cut = zone_cut.clone();
        let context = context.clone();
        async move {
            forward_once(client, &q, &cache, ecs.as_ref(), Some(&zone_cut), &context)
                .await
                .ok()
                .flatten()
        }
    })
    .await
}
