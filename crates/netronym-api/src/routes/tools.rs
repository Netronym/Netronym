//! Tools: the DNS client and TSIG key
//! generation (`netronymd tsig generate`).

use std::sync::Arc;
use std::time::Instant;

use axum::Json;
use axum::extract::State;
use netronym_client::address::{NameServerAddress, Protocol};
use netronym_client::client::DnsClient;
use netronym_proto::edns::{Edns, EdnsOption};
use netronym_proto::tsig::TsigAlgorithm;
use netronym_proto::{Message, Name, Question, ResourceRecord, Rtype};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::{Access, Auth, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(dns_query))
        .routes(routes!(tsig_key))
        .routes(routes!(test_upstreams))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTest {
    /// Name server addresses as in `forwarders`; `[/domain/]` prefixes and
    /// `;weight=N`/`;backup` options are ignored. At most 20.
    servers: Vec<String>,
    /// The name to ask for (default `example.com`).
    #[serde(default)]
    name: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct UpstreamResult {
    server: String,
    ok: bool,
    /// Milliseconds, when it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    time_ms: Option<f64>,
    /// The RCODE and addresses, or why it failed.
    detail: String,
}

/// Asks each server for a name's A records (AdGuard Home's "Test upstreams"): whether it
/// answers, how fast, and what.
#[utoipa::path(post, path = "/tools/test-upstreams", tag = "tools", request_body = UpstreamTest,
    responses((status = 200, body = Vec<UpstreamResult>), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn test_upstreams(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(t): Body<UpstreamTest>,
) -> ApiResult<Json<Vec<UpstreamResult>>> {
    auth.require(Section::Settings, Access::View)?;
    if t.servers.len() > 20 {
        return Err(ApiError::bad_request("at most 20 servers at once"));
    }
    let text = t
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or("example.com");
    let text = if text.ends_with('.') {
        text.to_string()
    } else {
        format!("{text}.")
    };
    let name: Name = text
        .parse()
        .map_err(|e| ApiError::bad_request(format!("invalid name {text:?}: {e}")))?;
    let recursor = s.server()?.pipeline.recursor().clone();
    let servers: Vec<String> = t
        .servers
        .iter()
        .map(
            |s| match s.trim().strip_prefix("[/").and_then(|r| r.split_once("/]")) {
                Some((_, rest)) => rest.trim().to_string(),
                None => s.trim().to_string(),
            },
        )
        .filter(|s| !s.is_empty())
        .map(|s| match netronym_client::parse_entry(&s) {
            Ok((address, _)) => address.original().to_string(),
            Err(_) => s,
        })
        .collect();
    let tests = servers.into_iter().map(|server| {
        let (recursor, name) = (recursor.clone(), name.clone());
        async move {
            match recursor.test_upstream(&server, &name).await {
                Ok((took, detail)) => UpstreamResult {
                    server,
                    ok: true,
                    time_ms: Some(took.as_secs_f64() * 1000.0),
                    detail,
                },
                Err(detail) => UpstreamResult {
                    server,
                    ok: false,
                    time_ms: None,
                    detail,
                },
            }
        }
    });
    Ok(Json(futures_join_all(tests).await))
}

/// Runs the futures at once (as tasks) and collects their results in order.
async fn futures_join_all<F>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futs.into_iter().map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(v) = h.await {
            out.push(v);
        }
    }
    out
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsQuery {
    /// `this` (this server, as a client on loopback would see it), or a name server as in
    /// `forwarders`: `1.1.1.1`, `[2606:4700::1111]:53`, `tls://dns.quad9.net`,
    /// `https://cloudflare-dns.com/dns-query`, `quic://dns.adguard-dns.com`.
    server: String,
    name: String,
    /// Default A.
    #[serde(default, rename = "type")]
    qtype: Option<String>,
    /// `udp`, `tcp`, `tls`, `https` or `quic`; default: from the server's form.
    #[serde(default)]
    protocol: Option<String>,
    /// Ask for DNSSEC records (the DO bit).
    #[serde(default)]
    dnssec: bool,
    /// Ask for recursion (default true).
    #[serde(default = "yes")]
    recursion: bool,
    /// EDNS Client Subnet to send, `192.0.2.0/24` or `2001:db8::/56` (a bare address means
    /// /24 or /56).
    #[serde(default)]
    ecs: Option<String>,
    /// Adds the answer's records that belong to this primary zone to it; needs Modify on the
    /// zone.
    #[serde(default)]
    import_zone: Option<String>,
}

fn parse_ecs(s: &str) -> ApiResult<netronym_proto::edns::ClientSubnet> {
    let bad = || {
        ApiError::bad_request(format!(
            "invalid ecs {s:?}: expected an address or address/prefix"
        ))
    };
    let (addr, prefix) = match s.trim().split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().map_err(|_| bad())?)),
        None => (s.trim(), None),
    };
    let addr: std::net::IpAddr = addr.parse().map_err(|_| bad())?;
    let (default, max) = if addr.is_ipv4() { (24, 32) } else { (56, 128) };
    let prefix = prefix.unwrap_or(default);
    if prefix > max {
        return Err(bad());
    }
    Ok(netronym_proto::edns::ClientSubnet::new(addr, prefix, 0))
}

fn yes() -> bool {
    true
}

#[derive(Serialize, ToSchema)]
pub struct AnswerRecord {
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    ttl: u32,
    /// The data in zone file form.
    rdata: String,
    /// `secure`, `insecure`, `bogus` ... when this server validated it.
    #[serde(skip_serializing_if = "Option::is_none")]
    dnssec: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct ExtendedErrorInfo {
    code: u16,
    #[serde(skip_serializing_if = "String::is_empty")]
    text: String,
}

#[derive(Serialize, ToSchema)]
pub struct DnsQueryResult {
    /// The server that answered.
    server: String,
    protocol: String,
    rtt_ms: f64,
    rcode: String,
    /// Header flags set: `aa`, `tc`, `rd`, `ra`, `ad`, `cd`.
    flags: Vec<&'static str>,
    answer: Vec<AnswerRecord>,
    authority: Vec<AnswerRecord>,
    additional: Vec<AnswerRecord>,
    /// Extended DNS Errors (RFC 8914).
    extended_errors: Vec<ExtendedErrorInfo>,
    /// The response size, bytes.
    size: usize,
    /// With `import_zone`: how many records were added (records already there count as not
    /// added).
    #[serde(skip_serializing_if = "Option::is_none")]
    imported: Option<usize>,
    /// With `import_zone`: records that could not be added, and why.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    import_errors: Vec<String>,
}

fn records(list: &[ResourceRecord]) -> Vec<AnswerRecord> {
    list.iter()
        .filter(|r| r.rtype != Rtype::OPT)
        .map(|r| {
            let text = r.to_string();
            AnswerRecord {
                name: r.name.to_string(),
                rtype: r.rtype.to_string(),
                ttl: r.ttl,
                rdata: text
                    .splitn(5, char::is_whitespace)
                    .nth(4)
                    .unwrap_or_default()
                    .to_string(),
                dnssec: match r.dnssec {
                    netronym_proto::DnssecStatus::Unknown => None,
                    s => Some(format!("{s:?}").to_ascii_lowercase()),
                },
            }
        })
        .collect()
}

fn protocol(s: &str) -> ApiResult<Protocol> {
    Ok(match s.to_ascii_lowercase().as_str() {
        "udp" => Protocol::Udp,
        "tcp" => Protocol::Tcp,
        "tls" => Protocol::Tls,
        "https" => Protocol::Https,
        "quic" => Protocol::Quic,
        p => return Err(ApiError::bad_request(format!("unknown protocol {p:?}"))),
    })
}

fn protocol_name(p: Protocol) -> &'static str {
    match p {
        Protocol::Udp => "udp",
        Protocol::Tcp => "tcp",
        Protocol::Tls => "tls",
        Protocol::Https => "https",
        Protocol::Quic => "quic",
    }
}

/// Sends a query to this server or another name server and shows the answer.
#[utoipa::path(post, path = "/tools/dns-query", tag = "tools", request_body = DnsQuery,
    responses((status = 200, body = DnsQueryResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 502, body = ErrorBody, description = "The server did not answer")),
    security(("session" = []), ("token" = [])))]
async fn dns_query(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(q): Body<DnsQuery>,
) -> ApiResult<Json<DnsQueryResult>> {
    auth.require(Section::DnsClient, Access::View)?;
    let server = s.server()?;
    let import_zone = match q.import_zone.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(z) => {
            auth.require_zone(&s.auth, z, Access::Modify)?;
            Some(super::zones::existing(server, z, true)?)
        }
    };
    let ecs = match q.ecs.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(e) => Some(parse_ecs(e)?),
    };
    let name = Name::from_api_str(q.name.trim().trim_end_matches('.'))
        .map_err(|e| ApiError::bad_request(format!("invalid name {:?}: {e}", q.name)))?;
    let qtype = match q.qtype.as_deref() {
        None | Some("") => Rtype::A,
        Some(t) => t
            .trim()
            .to_ascii_uppercase()
            .parse()
            .map_err(|_| ApiError::bad_request(format!("unknown type {t:?}")))?,
    };
    let mut request = Message::query(fastrand_id(), Question::new(name, qtype));
    request.header.rd = q.recursion;
    request.edns = Some(Edns {
        dnssec_ok: q.dnssec,
        options: ecs.map(EdnsOption::ClientSubnet).into_iter().collect(),
        ..Edns::default()
    });
    let started = Instant::now();
    let (message, shown, proto, size) = if q.server.trim().eq_ignore_ascii_case("this") {
        let ctx = netronym_server::RequestContext {
            remote: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
            local: (std::net::Ipv4Addr::LOCALHOST, 53).into(),
            protocol: netronym_server::Protocol::Udp,
            client_id: None,
        };
        let wire = request
            .to_wire()
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        let reply = server.pipeline.handle(&ctx, &wire).await.ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "bad_gateway",
                "no answer",
            )
        })?;
        let m = Message::from_wire(&reply).map_err(|e| ApiError::internal(e.to_string()))?;
        (m, "this server".to_string(), "internal", reply.len())
    } else {
        let ns = match q.protocol.as_deref() {
            Some(p) => NameServerAddress::parse_with_protocol(&q.server, protocol(p)?),
            None => NameServerAddress::parse(&q.server),
        }
        .map_err(|e| ApiError::bad_request(format!("invalid server {:?}: {e}", q.server)))?;
        let proto = protocol_name(ns.protocol());
        let client = DnsClient::new(
            vec![ns],
            server.pipeline.recursor().tool_client_settings().clone(),
        );
        let r = client.raw_resolve(&request).await.map_err(|e| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                "bad_gateway",
                e.to_string(),
            )
        })?;
        let size = r.message.to_wire().map(|w| w.len()).unwrap_or(0);
        let shown = r
            .server
            .as_ref()
            .map_or(q.server.clone(), ToString::to_string);
        (r.message, shown, proto, size)
    };
    let h = &message.header;
    let flags = [
        (h.aa, "aa"),
        (h.tc, "tc"),
        (h.rd, "rd"),
        (h.ra, "ra"),
        (h.ad, "ad"),
        (h.cd, "cd"),
    ]
    .into_iter()
    .filter_map(|(on, f)| on.then_some(f))
    .collect();
    let extended_errors = message
        .edns
        .iter()
        .flat_map(|e| e.options.iter())
        .filter_map(|o| match o {
            EdnsOption::ExtendedError {
                info_code,
                extra_text,
            } => Some(ExtendedErrorInfo {
                code: *info_code,
                text: extra_text.clone(),
            }),
            _ => None,
        })
        .collect();
    let (imported, import_errors) = match import_zone {
        None => (None, Vec::new()),
        Some(zone) => {
            let (n, errors) = import_answer(server, zone, message.answers.clone()).await?;
            (Some(n), errors)
        }
    };
    Ok(Json(DnsQueryResult {
        server: shown,
        protocol: proto.into(),
        rtt_ms: started.elapsed().as_secs_f64() * 1000.0,
        rcode: message.rcode.to_string(),
        flags,
        answer: records(&message.answers),
        authority: records(&message.authority),
        additional: records(&message.additional),
        extended_errors,
        size,
        imported,
        import_errors,
    }))
}

/// Adds the answer records that belong to `zone` (signatures and NSEC records are left out:
/// the zone signs itself). Returns how many were new, and the failures.
async fn import_answer(
    server: &crate::Server,
    zone: Name,
    answers: Vec<ResourceRecord>,
) -> ApiResult<(usize, Vec<String>)> {
    let zones = server.zones.clone();
    super::zones::blocking(move || {
        zones
            .edit(|z| {
                let mut added = 0;
                let mut errors = Vec::new();
                for r in answers {
                    if matches!(
                        r.rtype,
                        Rtype::OPT | Rtype::RRSIG | Rtype::NSEC | Rtype::NSEC3
                    ) {
                        continue;
                    }
                    let shown = format!("{} {}", r.name, r.rtype);
                    match z.add_record(&zone, r, netronym_zone::record::RecordInfo::new()) {
                        Ok(true) => added += 1,
                        Ok(false) => {}
                        Err(e) => errors.push(format!("{shown}: {e}")),
                    }
                }
                let changed = if added > 0 {
                    vec![zone.clone()]
                } else {
                    Vec::new()
                };
                Ok(((added, errors), changed))
            })
            .map_err(ApiError::bad_request)
    })
    .await
}

fn fastrand_id() -> u16 {
    let mut b = [0u8; 2];
    crate::random(&mut b);
    u16::from_be_bytes(b)
}

#[derive(Deserialize, ToSchema)]
pub struct TsigKeyRequest {
    /// The key name (`xfr.example.com`).
    name: String,
    /// Default `hmac-sha256`.
    #[serde(default)]
    algorithm: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct TsigKeyResult {
    name: String,
    algorithm: String,
    /// Base64. Add it with `PATCH /settings` (`tsig_key`) and give it to the other server.
    secret: String,
}

/// Generates a random TSIG key (not saved).
#[utoipa::path(post, path = "/tools/tsig-key", tag = "tools", request_body = TsigKeyRequest,
    responses((status = 200, body = TsigKeyResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn tsig_key(auth: Auth, Body(r): Body<TsigKeyRequest>) -> ApiResult<Json<TsigKeyResult>> {
    auth.require(Section::Settings, Access::View)?;
    let name = Name::from_api_str(r.name.trim().trim_end_matches('.'))
        .map_err(|_| ApiError::bad_request(format!("invalid key name {:?}", r.name)))?;
    let alg = match r.algorithm.as_deref() {
        Some(a) => TsigAlgorithm::from_name(a)
            .ok_or_else(|| ApiError::bad_request(format!("unsupported algorithm {a:?}")))?,
        None => TsigAlgorithm::HmacSha256,
    };
    let key = netronym_server::tsigcmd::generate(&name, alg).map_err(ApiError::internal)?;
    Ok(Json(TsigKeyResult {
        name: name.to_string().trim_end_matches('.').to_string(),
        algorithm: alg.to_string(),
        secret: key.secret_base64(),
    }))
}
