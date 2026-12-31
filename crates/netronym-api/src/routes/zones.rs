//! Hosted zones: list, create (every kind), options, enable/disable, delete; records; zone file
//! import and export; refresh of transferred zones; DNSSEC signing and key management.
//!
//! Zones from `[[zone]]` files in the configuration are read-only here: their file is the
//! source. Changes go to the running server at once, are saved to the zone store and announced
//! to secondaries.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use netronym_proto::{Name, ResourceRecord, Rtype};
use netronym_server::config::ZoneOptionsConfig;
use netronym_server::zoneops;
use netronym_zone::auth::{AuthZones, DnssecStatus};
use netronym_zone::options::ZoneKind;
use netronym_zone::record::RecordInfo;
use netronym_zone::store::OptionsDoc;
use netronym_zone::zone_file::{ParseOptions, parse_str};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::auth::store::ZoneAccess;
use crate::auth::{Access, Auth, ClientAddr, Section};
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::{ApiState, Body, Server};

pub fn router() -> OpenApiRouter<Arc<ApiState>> {
    OpenApiRouter::new()
        .routes(routes!(list_zones, create_zone))
        .routes(routes!(get_zone, update_zone, delete_zone))
        .routes(routes!(
            list_records,
            add_record,
            update_record,
            delete_record
        ))
        .routes(routes!(get_zone_access, set_zone_access))
        .routes(routes!(export_zone))
        .routes(routes!(import_zone))
        .routes(routes!(refresh_zone))
        .routes(routes!(convert_zone))
        .routes(routes!(clone_zone))
        .routes(routes!(sign_zone))
        .routes(routes!(unsign_zone))
        .routes(routes!(cancel_unsign))
        .routes(routes!(set_nx_proof))
        .routes(routes!(set_dnskey_ttl))
        .routes(routes!(ds_records))
        .routes(routes!(generate_key))
        .routes(routes!(import_key))
        .routes(routes!(publish_keys))
        .routes(routes!(delete_key))
        .routes(routes!(key_action))
        .routes(routes!(set_rollover_days))
}

/// Runs a zone operation off the async workers (signing and RSA key generation take a while).
pub(crate) async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, ApiError> + Send + 'static,
) -> ApiResult<T> {
    netronym_server::audit::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
}

/// Zone names are kept in lower case (see [`crate::auth::canonical_zone`]).
fn zone_name(s: &str) -> ApiResult<Name> {
    crate::auth::canonical_zone(s)
}

/// The zone, which must exist and not come from a configured zone file when `edit`.
pub(crate) fn existing(server: &Server, zone: &str, edit: bool) -> ApiResult<Name> {
    let name = zone_name(zone)?;
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if zones.apex(&name).is_none() {
        return Err(ApiError::not_found(format!("no zone {name}")));
    }
    if edit && server.zones.is_file_zone(&name) {
        return Err(ApiError::conflict(format!(
            "{name} comes from a zone file in the configuration; edit the file instead"
        )));
    }
    Ok(name)
}

fn kind_name(k: ZoneKind) -> &'static str {
    match k {
        ZoneKind::Primary => "primary",
        ZoneKind::Secondary => "secondary",
        ZoneKind::Stub => "stub",
        ZoneKind::Forwarder => "forwarder",
        ZoneKind::SecondaryForwarder => "secondary_forwarder",
        ZoneKind::Catalog => "catalog",
        ZoneKind::SecondaryCatalog => "secondary_catalog",
    }
}

/// The kind of a zone.
#[derive(Debug, Clone, Copy, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Primary,
    Secondary,
    Stub,
    Forwarder,
    SecondaryForwarder,
    Catalog,
    SecondaryCatalog,
}

impl From<Kind> for ZoneKind {
    fn from(k: Kind) -> ZoneKind {
        match k {
            Kind::Primary => ZoneKind::Primary,
            Kind::Secondary => ZoneKind::Secondary,
            Kind::Stub => ZoneKind::Stub,
            Kind::Forwarder => ZoneKind::Forwarder,
            Kind::SecondaryForwarder => ZoneKind::SecondaryForwarder,
            Kind::Catalog => ZoneKind::Catalog,
            Kind::SecondaryCatalog => ZoneKind::SecondaryCatalog,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Zones

#[derive(Serialize, ToSchema)]
pub struct ZoneSummary {
    name: String,
    /// `primary`, `secondary`, `stub`, `forwarder`, `secondary_forwarder`, `catalog`,
    /// `secondary_catalog`.
    kind: &'static str,
    /// `store` (managed here) or `file` (a `[[zone]]` file in the configuration, read-only).
    source: &'static str,
    serial: u32,
    records: usize,
    disabled: bool,
    /// `unsigned`, `nsec` or `nsec3`.
    dnssec: &'static str,
    /// The catalog zone it is a member of.
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog: Option<String>,
}

fn dnssec_name(s: DnssecStatus) -> &'static str {
    match s {
        DnssecStatus::Unsigned => "unsigned",
        DnssecStatus::SignedWithNsec => "nsec",
        DnssecStatus::SignedWithNsec3 => "nsec3",
    }
}

fn summary(server: &Server, zones: &AuthZones, name: &Name) -> Option<ZoneSummary> {
    let apex = zones.apex(name)?;
    Some(ZoneSummary {
        name: name.to_string(),
        kind: kind_name(apex.kind),
        source: if server.zones.is_file_zone(name) {
            "file"
        } else {
            "store"
        },
        serial: apex.soa_data().map_or(0, |s| s.serial),
        records: zones.zone_records(name).len(),
        disabled: apex.data.disabled(),
        dnssec: dnssec_name(apex.dnssec_status),
        catalog: apex.options.catalog.as_ref().map(ToString::to_string),
    })
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ZoneListQuery {
    /// Only names containing this text, or matching it with `*` wildcards (`*.example.com`).
    #[serde(default)]
    filter: Option<String>,
    /// Only this kind (`primary`, `secondary`, `forwarder`, ...).
    #[serde(default)]
    kind: Option<String>,
    /// Skip this many zones (after filtering).
    #[serde(default)]
    offset: Option<usize>,
    /// At most this many zones.
    #[serde(default)]
    limit: Option<usize>,
}

/// `*` matches any run of characters; without one, a substring match.
fn name_matches(name: &str, pattern: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let pattern = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if !pattern.contains('*') {
        return name.contains(&pattern);
    }
    let parts: Vec<&str> = pattern.split('*').collect();
    let mut rest = name.as_str();
    for (i, p) in parts.iter().enumerate() {
        if i == 0 {
            match rest.strip_prefix(p) {
                Some(r) => rest = r,
                None => return false,
            }
        } else if i == parts.len() - 1 {
            return rest.ends_with(p);
        } else {
            match rest.find(p) {
                Some(pos) => rest = &rest[pos + p.len()..],
                None => return false,
            }
        }
    }
    rest.is_empty() || parts.last().is_some_and(|p| p.is_empty())
}

/// The hosted zones, by name; filters and paging are optional.
#[utoipa::path(get, path = "/zones", tag = "zones", params(ZoneListQuery),
    responses((status = 200, body = Vec<ZoneSummary>), (status = 401, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_zones(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<ZoneListQuery>,
) -> ApiResult<Json<Vec<ZoneSummary>>> {
    let server = s.server()?;
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let mut names: Vec<Name> = zones
        .zone_names()
        .filter(|n| s.auth.zone_allows(&auth.0, &n.to_string(), Access::View))
        .cloned()
        .collect();
    names.sort();
    if let Some(f) = q.filter.as_deref().filter(|f| !f.trim().is_empty()) {
        names.retain(|n| name_matches(&n.to_string(), f));
    }
    let kind = q.kind.as_deref().filter(|k| !k.is_empty());
    Ok(Json(
        names
            .iter()
            .filter(|n| kind.is_none_or(|k| zones.apex(n).is_some_and(|a| kind_name(a.kind) == k)))
            .skip(q.offset.unwrap_or(0))
            .take(q.limit.unwrap_or(usize::MAX))
            .filter_map(|n| summary(server, &zones, n))
            .collect(),
    ))
}

#[derive(Serialize, ToSchema)]
pub struct KeyInfo {
    tag: u16,
    /// `ksk`, `zsk` or `csk`.
    #[serde(rename = "type")]
    key_type: &'static str,
    /// DNSSEC algorithm number.
    algorithm: u8,
    /// `generated`, `published`, `ready`, `active`, `retired`, `revoked`, `removed`.
    state: &'static str,
    retiring: bool,
    /// Seconds until the next state change.
    #[serde(skip_serializing_if = "Option::is_none")]
    next_state_in: Option<u64>,
    /// Automatic rollover period; 0 never.
    rollover_days: u16,
}

#[derive(Serialize, ToSchema)]
pub struct RefreshInfo {
    /// Seconds until the zone expires without a successful refresh (negative: expired).
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_in: Option<i64>,
    /// The last refresh failed.
    failed: bool,
    running: bool,
    /// The last transfer failed ZONEMD verification.
    validation_failed: bool,
}

#[derive(Serialize, ToSchema)]
pub struct ZoneDetails {
    #[serde(flatten)]
    summary: ZoneSummary,
    options: OptionsDoc,
    /// Deleted records kept for IXFR.
    history_records: usize,
    keys: Vec<KeyInfo>,
    /// The DNSKEY TTL of a signed zone.
    #[serde(skip_serializing_if = "Option::is_none")]
    dnskey_ttl: Option<u32>,
    /// Unsigning in progress (RFC 8078 delete CDS published).
    #[serde(skip_serializing_if = "Option::is_none")]
    unsigning: Option<String>,
    /// Zones transferred from a primary.
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh: Option<RefreshInfo>,
    /// The kinds the zone can be converted to (`POST /zones/{zone}/convert`).
    conversions: Vec<&'static str>,
}

fn details(server: &Server, name: &Name) -> ApiResult<ZoneDetails> {
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let summary = summary(server, &zones, name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let apex = zones
        .apex(name)
        .ok_or_else(|| ApiError::not_found(format!("no zone {name}")))?;
    let now = netronym_zone::record::now_secs();
    let refresh = apex.kind.is_refreshed().then(|| {
        let status = server.pipeline.refresher().status(name);
        RefreshInfo {
            expires_in: apex
                .expiry
                .map(|e| i64::try_from(e).unwrap_or(i64::MAX) - i64::try_from(now).unwrap_or(0)),
            failed: status.as_ref().is_some_and(|s| s.failed),
            running: status.as_ref().is_some_and(|s| s.running),
            validation_failed: apex.validation_failed,
        }
    });
    let conversions = netronym_zone::auth::convert::conversions(apex.kind)
        .into_iter()
        .map(kind_name)
        .collect();
    Ok(ZoneDetails {
        conversions,
        summary,
        options: OptionsDoc::from(&apex.options),
        history_records: apex.history.len(),
        dnskey_ttl: (!apex.dnssec_keys.is_empty()).then(|| zones.dnskey_ttl(name)),
        keys: apex
            .dnssec_keys
            .iter()
            .map(|k| KeyInfo {
                tag: k.key_tag(),
                key_type: k.key_type.as_str(),
                algorithm: k.algorithm().0,
                state: k.state.as_str(),
                retiring: k.retiring,
                next_state_in: (k.state_transition_by > now).then(|| k.state_transition_by - now),
                rollover_days: k.rollover_days,
            })
            .collect(),
        unsigning: apex.unsign.as_ref().map(|u| {
            if u.ds_gone_since == 0 {
                "waiting for the parent to remove the DS".to_string()
            } else {
                format!(
                    "the parent removed the DS; unsigned in {}s",
                    (u.ds_gone_since + u64::from(u.ds_hold)).saturating_sub(now)
                )
            }
        }),
        refresh,
    })
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewZone {
    name: String,
    kind: Kind,
    /// Zone options (as in `[[zone]]`); secondary, stub and secondary forwarder/catalog zones
    /// need `primary_name_servers`.
    #[serde(default)]
    options: Option<ZoneOptionsConfig>,
    /// Forwarder zones: the apex forwarder, `"PROTOCOL ADDRESS"` (`"udp 192.0.2.1"`,
    /// `"https https://dns.example/dns-query"`).
    #[serde(default)]
    forwarder: Option<String>,
    /// Primary zones: the zone file to start from instead of a new SOA and NS.
    #[serde(default)]
    zone_file: Option<String>,
    /// Secondary and stub zones: create the zone even if the primary does not answer yet.
    #[serde(default)]
    ignore_soa_failure: bool,
}

/// Creates a zone. Transferred kinds probe the primary first and are transferred at once.
#[utoipa::path(post, path = "/zones", tag = "zones", request_body = NewZone,
    responses((status = 201, body = ZoneDetails), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 409, body = ErrorBody), (status = 502, body = ErrorBody, description = "The primary did not answer")),
    security(("session" = []), ("token" = [])))]
async fn create_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Body(req): Body<NewZone>,
) -> ApiResult<(StatusCode, Json<ZoneDetails>)> {
    auth.require(Section::Zones, Access::Modify)?;
    let server = s.server()?;
    let name = zone_name(&req.name)?;
    let kind = ZoneKind::from(req.kind);
    let opts = req.options.unwrap_or_default();
    // New primary and forwarder zones join the cluster catalog unless a catalog is named.
    let cluster_catalog = s.cluster.catalog_for_new_zones().filter(|_| {
        matches!(kind, ZoneKind::Primary | ZoneKind::Forwarder) && opts.catalog.is_none()
    });
    if server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .apex(&name)
        .is_some()
    {
        return Err(ApiError::conflict(format!("zone {name} exists")));
    }
    if req.zone_file.is_some() && kind != ZoneKind::Primary {
        return Err(ApiError::bad_request(
            "zone_file applies to primary zones only",
        ));
    }
    if kind.is_refreshed() {
        if req.forwarder.is_some() {
            return Err(ApiError::bad_request(
                "forwarder applies to forwarder zones only",
            ));
        }
        let options = {
            let zones = server
                .zones
                .zones()
                .read()
                .unwrap_or_else(|e| e.into_inner());
            zoneops::new_zone_options(&zones, kind, &opts).map_err(ApiError::bad_request)?
        };
        server
            .pipeline
            .refresher()
            .create_zone(
                &name,
                kind,
                options,
                req.ignore_soa_failure,
                &server.zone_defaults.server_domain,
            )
            .await
            .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "bad_gateway", e))?;
        server
            .zones
            .edit(|z| Ok(((), z.sync_all_catalogs())))
            .map_err(ApiError::bad_request)?;
    } else {
        let defaults = server.zone_defaults.clone();
        let zones = server.zones.clone();
        let n = name.clone();
        blocking(move || {
            zones
                .edit(|z| {
                    let mut catalogs = match req.zone_file {
                        Some(text) => {
                            let entries = parse_str(
                                &text,
                                &ParseOptions {
                                    origin: Some(n.clone()),
                                    default_ttl: 0,
                                },
                            )
                            .map_err(|e| e.to_string())?;
                            z.load_primary(&n, entries).map_err(|e| e.to_string())?;
                            if let Err(e) = zoneops::set_zone_options(z, &n, &opts) {
                                z.remove_zone(&n);
                                return Err(e);
                            }
                            z.sync_all_catalogs()
                        }
                        None => zoneops::create_local_zone(
                            z,
                            &n,
                            kind,
                            &opts,
                            req.forwarder.as_deref(),
                            &defaults,
                        )?,
                    };
                    if let Some(cat) = &cluster_catalog
                        && netronym_cluster::zones::join_zone(z, &n, cat)?
                    {
                        catalogs.extend(z.sync_all_catalogs());
                    }
                    catalogs.push(n.clone());
                    Ok(((), catalogs))
                })
                .map_err(ApiError::bad_request)
        })
        .await?;
    }
    tracing::info!(user = %auth.0.username, zone = %name, kind = %kind, "zone created");
    Ok((StatusCode::CREATED, Json(details(server, &name)?)))
}

/// A zone with its options, keys and refresh state.
#[utoipa::path(get, path = "/zones/{zone}", tag = "zones", params(("zone" = String, Path)),
    responses((status = 200, body = ZoneView), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Json<ZoneView>> {
    auth.require_zone(&s.auth, &zone, Access::View)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    let key = name.to_string();
    Ok(Json(ZoneView {
        details: details(server, &name)?,
        my_access: [Access::View, Access::Modify, Access::Delete]
            .into_iter()
            .filter(|a| s.auth.zone_allows(&auth.0, &key, *a))
            .collect(),
    }))
}

#[derive(Serialize, ToSchema)]
pub struct ZoneView {
    #[serde(flatten)]
    details: ZoneDetails,
    /// What the requesting user may do in this zone.
    my_access: Vec<Access>,
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ZoneUpdate {
    /// A disabled zone is not answered (nor refreshed).
    #[serde(default)]
    disabled: Option<bool>,
    /// The options to change; others stay.
    #[serde(default)]
    options: Option<ZoneOptionsConfig>,
}

/// Enables or disables a zone and changes its options.
#[utoipa::path(patch, path = "/zones/{zone}", tag = "zones", params(("zone" = String, Path)),
    request_body = ZoneUpdate,
    responses((status = 200, body = ZoneDetails), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<ZoneUpdate>,
) -> ApiResult<Json<ZoneDetails>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let n = name.clone();
    server
        .zones
        .edit(|z| {
            let mut changed = vec![n.clone()];
            if let Some(opts) = &req.options {
                changed.extend(zoneops::set_zone_options(z, &n, opts)?);
            }
            if let Some(d) = req.disabled {
                z.set_zone_disabled(&n, d).map_err(|e| e.to_string())?;
            }
            Ok(((), changed))
        })
        .map_err(ApiError::bad_request)?;
    if req.disabled == Some(false) {
        server.pipeline.refresher().trigger(&name);
    }
    Ok(Json(details(server, &name)?))
}

/// Deletes a zone (members leave a deleted catalog; a secondary catalog's members go with it).
#[utoipa::path(delete, path = "/zones/{zone}", tag = "zones", params(("zone" = String, Path)),
    responses((status = 204), (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<StatusCode> {
    auth.require_zone(&s.auth, &zone, Access::Delete)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    if s.cluster.is_catalog(&name) {
        return Err(ApiError::conflict(
            "the cluster catalog zone goes with the cluster: delete the cluster instead",
        ));
    }
    let n = name.clone();
    let gone = server
        .zones
        .edit(|z| {
            let d = zoneops::delete_zone(z, &n)?;
            let mut changed = d.released;
            changed.extend(d.catalogs);
            changed.extend(d.deleted.iter().cloned());
            changed.push(n.clone());
            let mut gone = d.deleted;
            gone.push(n.clone());
            Ok((gone, changed))
        })
        .map_err(ApiError::bad_request)?;
    for z in &gone {
        server.pipeline.refresher().forget(z);
    }
    s.auth
        .forget_zones(&gone.iter().map(ToString::to_string).collect::<Vec<_>>());
    tracing::info!(user = %auth.0.username, zone = %name, "zone deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize, ToSchema)]
pub struct ZoneAccessDoc {
    /// The zone's own access list; `null`: the Zones section permissions apply. Members of
    /// Administrators always have full access.
    access: Option<ZoneAccess>,
}

/// Who may view, modify and delete in the zone.
#[utoipa::path(get, path = "/zones/{zone}/access", tag = "zones", params(("zone" = String, Path)),
    responses((status = 200, body = ZoneAccessDoc), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn get_zone_access(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Json<ZoneAccessDoc>> {
    auth.require(Section::Administration, Access::View)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    Ok(Json(ZoneAccessDoc {
        access: s.auth.zone_access(&name.to_string()),
    }))
}

/// Sets the zone's access list, or removes it with `null`.
#[utoipa::path(put, path = "/zones/{zone}/access", tag = "zones", params(("zone" = String, Path)),
    request_body = ZoneAccessDoc,
    responses((status = 200, body = ZoneAccessDoc), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_zone_access(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<ZoneAccessDoc>,
) -> ApiResult<Json<ZoneAccessDoc>> {
    auth.require(Section::Administration, Access::Modify)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?.to_string();
    s.auth.set_zone_access(&name, req.access)?;
    tracing::info!(user = %auth.0.username, zone = %name, "zone access changed");
    Ok(Json(ZoneAccessDoc {
        access: s.auth.zone_access(&name),
    }))
}

// ---------------------------------------------------------------------------------------------
// Records

#[derive(Serialize, ToSchema)]
pub struct RecordOut {
    /// Owner name (absolute).
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    ttl: u32,
    /// The record data in zone file form (`10 mail.example.com.`).
    rdata: String,
    /// The record data as fields, for per-type forms.
    #[schema(value_type = Object)]
    data: serde_json::Value,
    disabled: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    comments: String,
    /// Deleted this many seconds after the last change; 0 never.
    expiry_ttl: u32,
    /// When an answer last used it (Unix seconds); absent: not since the server started.
    #[serde(skip_serializing_if = "Option::is_none")]
    last_used: Option<u64>,
    /// NS records: addresses of the name server kept with it (glue).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    glue: Vec<String>,
    /// SVCB/HTTPS records: address hints filled in from the target's A/AAAA records here.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    auto_ipv4_hint: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    auto_ipv6_hint: bool,
    /// Built-in record kind of a Technitium APP record (`failover_address`, ...); absent when
    /// unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    kind: Option<String>,
}

fn record_out(r: &ResourceRecord, info: &RecordInfo) -> RecordOut {
    let rdata = r.to_string();
    // "name ttl class type data": the data is what follows the type.
    let data_text = rdata
        .splitn(5, char::is_whitespace)
        .nth(4)
        .unwrap_or_default()
        .to_string();
    RecordOut {
        name: r.name.to_string(),
        rtype: r.rtype.to_string(),
        ttl: r.ttl,
        rdata: data_text,
        data: r.rdata.to_zone_json(true),
        disabled: info.disabled,
        comments: info.comments.clone(),
        expiry_ttl: info.expiry_ttl,
        last_used: Some(info.last_used.get()).filter(|t| *t > 0),
        glue: info
            .glue
            .iter()
            .filter_map(|g| match &g.rdata {
                netronym_proto::Rdata::A(a) => Some(a.to_string()),
                netronym_proto::Rdata::Aaaa(a) => Some(a.to_string()),
                _ => None,
            })
            .collect(),
        auto_ipv4_hint: info.auto_ipv4_hint,
        auto_ipv6_hint: info.auto_ipv6_hint,
        kind: match &r.rdata {
            netronym_proto::Rdata::App(a) => {
                netronym_server::recordtypes::kind_of(&a.app_name, &a.class_path)
                    .map(|k| k.id.to_string())
            }
            _ => None,
        },
    }
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct RecordFilter {
    /// Only this owner (relative to the zone, `@` for the apex, or absolute).
    #[serde(default)]
    name: Option<String>,
    /// Only this type.
    #[serde(default, rename = "type")]
    #[param(rename = "type")]
    rtype: Option<String>,
}

fn owner(zone: &Name, name: &str) -> ApiResult<Name> {
    let name = name.trim();
    if name.is_empty() || name == "@" {
        return Ok(zone.clone());
    }
    let parsed = if name.ends_with('.') {
        Name::parse(name)
    } else {
        Name::parse_relative(name, zone)
    };
    parsed.map_err(|e| ApiError::bad_request(format!("invalid name {name:?}: {e}")))
}

fn rtype(s: &str) -> ApiResult<Rtype> {
    s.trim()
        .to_ascii_uppercase()
        .parse()
        .map_err(|_| ApiError::bad_request(format!("unknown record type {s:?}")))
}

/// A zone's records.
#[utoipa::path(get, path = "/zones/{zone}/records", tag = "zones",
    params(("zone" = String, Path), RecordFilter),
    responses((status = 200, body = Vec<RecordOut>), (status = 401, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn list_records(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Query(f): Query<RecordFilter>,
) -> ApiResult<Json<Vec<RecordOut>>> {
    auth.require_zone(&s.auth, &zone, Access::View)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    let only_name = f.name.as_deref().map(|n| owner(&name, n)).transpose()?;
    let only_type = f.rtype.as_deref().map(rtype).transpose()?;
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    Ok(Json(
        zones
            .zone_records(&name)
            .iter()
            .filter(|(r, _)| only_name.as_ref().is_none_or(|n| &r.name == n))
            .filter(|(r, _)| only_type.is_none_or(|t| r.rtype == t))
            .map(|(r, i)| record_out(r, i))
            .collect(),
    ))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RecordIn {
    /// Owner: relative to the zone, `@` for the apex, or absolute with a final dot.
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    /// Default: the server's `default_record_ttl`.
    #[serde(default)]
    ttl: Option<u32>,
    /// The record data in zone file form (`192.0.2.1`, `10 mail`, `"text"`); for A and AAAA
    /// records `request-ip` means the address the request came from (dynamic DNS).
    rdata: String,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    comments: String,
    /// Delete the record this many seconds after it is added; 0 never.
    #[serde(default)]
    expiry_ttl: u32,
    /// NS records: addresses of the name server (glue), used when it is inside the zone.
    #[serde(default)]
    glue: Vec<String>,
    /// SVCB/HTTPS records: fill the address hints from the target's A/AAAA records.
    #[serde(default)]
    auto_ipv4_hint: bool,
    #[serde(default)]
    auto_ipv6_hint: bool,
    /// A/AAAA records: also add the PTR record in the hosted reverse zone.
    #[serde(default)]
    ptr: bool,
    /// With `ptr`: create the reverse zone (/24 or /64) when none is hosted.
    #[serde(default)]
    create_ptr_zone: bool,
}

impl RecordIn {
    /// `request-ip` as A/AAAA data stands for the caller's address (for dynamic DNS from
    /// scripts).
    fn with_request_ip(mut self, ip: std::net::IpAddr) -> ApiResult<RecordIn> {
        let data = self.rdata.trim();
        if data != "request-ip" && data != "request-ip-address" {
            return Ok(self);
        }
        let ip = netronym_proto::net::canonical_ip(ip);
        match (self.rtype.trim().to_ascii_uppercase().as_str(), ip) {
            ("A", std::net::IpAddr::V4(a)) => self.rdata = a.to_string(),
            ("AAAA", std::net::IpAddr::V6(a)) => self.rdata = a.to_string(),
            ("A" | "AAAA", _) => {
                return Err(ApiError::bad_request(format!(
                    "request-ip: the request came from {ip}, which is not an address for a {} record",
                    self.rtype
                )));
            }
            _ => {
                return Err(ApiError::bad_request(
                    "request-ip is for A and AAAA records",
                ));
            }
        }
        Ok(self)
    }

    fn parse(&self, zone: &Name, default_ttl: u32) -> ApiResult<(ResourceRecord, RecordInfo)> {
        let owner = owner(zone, &self.name)?;
        let ttl = self.ttl.unwrap_or(default_ttl);
        let t = rtype(&self.rtype)?;
        let r = ResourceRecord::parse(&format!("{owner} {ttl} IN {t} {}", self.rdata), zone, ttl)
            .map_err(|e| ApiError::bad_request(format!("invalid {t} record data: {e}")))?;
        if !self.glue.is_empty() && t != Rtype::NS {
            return Err(ApiError::bad_request("glue is for NS records"));
        }
        if (self.auto_ipv4_hint || self.auto_ipv6_hint) && !matches!(t, Rtype::SVCB | Rtype::HTTPS)
        {
            return Err(ApiError::bad_request(
                "address hints are for SVCB and HTTPS records",
            ));
        }
        let glue = match &r.rdata {
            netronym_proto::Rdata::Ns(target) => self
                .glue
                .iter()
                .map(|g| {
                    let ip: std::net::IpAddr = g.trim().parse().map_err(|_| {
                        ApiError::bad_request(format!("glue {g:?} is not an address"))
                    })?;
                    Ok(ResourceRecord::new(
                        target.clone(),
                        ttl,
                        match ip {
                            std::net::IpAddr::V4(a) => netronym_proto::Rdata::A(a),
                            std::net::IpAddr::V6(a) => netronym_proto::Rdata::Aaaa(a),
                        },
                    ))
                })
                .collect::<ApiResult<Vec<_>>>()?,
            _ => Vec::new(),
        };
        let info = RecordInfo {
            disabled: self.disabled,
            comments: self.comments.clone(),
            expiry_ttl: self.expiry_ttl,
            glue,
            auto_ipv4_hint: self.auto_ipv4_hint,
            auto_ipv6_hint: self.auto_ipv6_hint,
            ..RecordInfo::new()
        };
        Ok((r, info))
    }
}

#[derive(Deserialize, ToSchema)]
pub struct RecordKey {
    name: String,
    #[serde(rename = "type")]
    rtype: String,
    rdata: String,
}

impl RecordKey {
    fn parse(&self, zone: &Name) -> ApiResult<ResourceRecord> {
        RecordIn {
            name: self.name.clone(),
            rtype: self.rtype.clone(),
            ttl: Some(0),
            rdata: self.rdata.clone(),
            disabled: false,
            comments: String::new(),
            expiry_ttl: 0,
            glue: Vec::new(),
            auto_ipv4_hint: false,
            auto_ipv6_hint: false,
            ptr: false,
            create_ptr_zone: false,
        }
        .parse(zone, 0)
        .map(|(r, _)| r)
    }
}

fn find_record(zones: &AuthZones, zone: &Name, r: &ResourceRecord) -> Option<RecordOut> {
    zones
        .zone_records(zone)
        .iter()
        .find(|(x, _)| x.name == r.name && x.rtype == r.rtype && x.rdata == r.rdata)
        .map(|(x, i)| record_out(x, i))
}

/// The reverse name of an A/AAAA record's address and the PTR record pointing back at it.
fn ptr_for(r: &ResourceRecord) -> Option<(Name, ResourceRecord)> {
    let ip = match &r.rdata {
        netronym_proto::Rdata::A(a) => std::net::IpAddr::V4(*a),
        netronym_proto::Rdata::Aaaa(a) => std::net::IpAddr::V6(*a),
        _ => return None,
    };
    let name = netronym_server::clients::reverse_name(ip)?;
    let record = ResourceRecord::new(
        name.clone(),
        r.ttl,
        netronym_proto::Rdata::Ptr(r.name.clone()),
    );
    Some((name, record))
}

/// The hosted primary zone for `ptr_name`, or a new one (/24, /64) when `create`.
fn reverse_zone_for(server: &Server, ptr_name: &Name, create: bool) -> ApiResult<Name> {
    let found = {
        let zones = server
            .zones
            .zones()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        zones
            .find_apex_zone(ptr_name)
            .map(|a| (a.name().clone(), a.kind))
    };
    match found {
        Some((z, ZoneKind::Primary)) if !server.zones.is_file_zone(&z) => Ok(z),
        Some((z, ZoneKind::Primary)) => Err(ApiError::conflict(format!(
            "the reverse zone {z} comes from a zone file and is not changed here"
        ))),
        Some((z, kind)) => Err(ApiError::conflict(format!(
            "the reverse zone {z} is a {kind:?} zone; PTR records need a primary zone"
        ))),
        None if create => {
            // in-addr.arpa: drop the host octet (/24); ip6.arpa: keep the /64 (16 nibbles).
            let labels = ptr_name.label_count();
            let keep = if labels == 6 { 5 } else { 18 };
            let zone = ptr_name.trim_to(keep.min(labels));
            let defaults = server.zone_defaults.clone();
            let z = zone.clone();
            server
                .zones
                .edit(|zones| {
                    zones
                        .create_primary(&z, &defaults)
                        .map_err(|e| e.to_string())?;
                    Ok(((), vec![z.clone()]))
                })
                .map_err(ApiError::bad_request)?;
            Ok(zone)
        }
        None => Err(ApiError::not_found(format!(
            "no reverse zone is hosted for {ptr_name}; create one or set create_ptr_zone"
        ))),
    }
}

/// Adds a record (an existing one with the same data gets the new TTL and settings; an APP
/// record replaces the name's APP record).
#[utoipa::path(post, path = "/zones/{zone}/records", tag = "zones",
    params(("zone" = String, Path)), request_body = RecordIn,
    responses((status = 201, body = RecordOut), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn add_record(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    ClientAddr(caller): ClientAddr,
    Path(zone): Path<String>,
    Body(req): Body<RecordIn>,
) -> ApiResult<(StatusCode, Json<RecordOut>)> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let req = req.with_request_ip(caller)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let (record, info) = req.parse(&name, server.default_record_ttl)?;
    let ptr = req.ptr.then(|| ptr_for(&record)).flatten();
    if req.ptr && ptr.is_none() {
        return Err(ApiError::bad_request("ptr is for A and AAAA records"));
    }
    let ptr_zone = match &ptr {
        Some((ptr_name, _)) => Some(reverse_zone_for(server, ptr_name, req.create_ptr_zone)?),
        None => None,
    };
    let n = name.clone();
    let zones = server.zones.clone();
    let out = blocking(move || {
        zones
            .edit(|z| {
                // A name has one APP record: adding replaces it.
                if record.rtype == Rtype::APP {
                    z.set_records(&n, vec![(record.clone(), info)])
                } else {
                    z.add_record(&n, record.clone(), info).map(|_| ())
                }
                .map_err(|e| e.to_string())?;
                let mut changed = vec![n.clone()];
                if let (Some((ptr_name, ptr_record)), Some(pz)) = (&ptr, &ptr_zone) {
                    z.add_record(pz, ptr_record.clone(), RecordInfo::new())
                        .map_err(|e| format!("PTR record {ptr_name}: {e}"))?;
                    changed.push(pz.clone());
                }
                Ok((find_record(z, &n, &record), changed))
            })
            .map_err(ApiError::bad_request)
    })
    .await?
    .ok_or_else(|| ApiError::internal("the record was not stored"))?;
    Ok((StatusCode::CREATED, Json(out)))
}

#[derive(Deserialize, ToSchema)]
pub struct RecordUpdate {
    /// The record to replace.
    old: RecordKey,
    /// Its replacement (same type).
    new: RecordIn,
}

/// Replaces a record.
#[utoipa::path(put, path = "/zones/{zone}/records", tag = "zones",
    params(("zone" = String, Path)), request_body = RecordUpdate,
    responses((status = 200, body = RecordOut), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn update_record(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    ClientAddr(caller): ClientAddr,
    Path(zone): Path<String>,
    Body(mut req): Body<RecordUpdate>,
) -> ApiResult<Json<RecordOut>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    req.new = req.new.with_request_ip(caller)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let old = req.old.parse(&name)?;
    let (new, info) = req.new.parse(&name, server.default_record_ttl)?;
    let n = name.clone();
    let zones = server.zones.clone();
    let out = blocking(move || {
        zones
            .edit(|z| {
                if find_record(z, &n, &old).is_none() {
                    return Err(format!("no such record: {old}"));
                }
                z.update_record(&n, &old, new.clone(), info)
                    .map_err(|e| e.to_string())?;
                Ok((find_record(z, &n, &new), vec![n.clone()]))
            })
            .map_err(|e| {
                if e.starts_with("no such record") {
                    ApiError::not_found(e)
                } else {
                    ApiError::bad_request(e)
                }
            })
    })
    .await?
    .ok_or_else(|| ApiError::internal("the record was not stored"))?;
    Ok(Json(out))
}

/// Deletes a record.
#[utoipa::path(delete, path = "/zones/{zone}/records", tag = "zones",
    params(("zone" = String, Path)), request_body = RecordKey,
    responses((status = 204), (status = 400, body = ErrorBody), (status = 401, body = ErrorBody),
        (status = 403, body = ErrorBody), (status = 404, body = ErrorBody),
        (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_record(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<RecordKey>,
) -> ApiResult<StatusCode> {
    auth.require_zone(&s.auth, &zone, Access::Delete)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let record = req.parse(&name)?;
    let n = name.clone();
    let zones = server.zones.clone();
    let deleted = blocking(move || {
        zones
            .edit(|z| {
                let deleted = z
                    .delete_record(&n, &record.name, record.rtype, &record.rdata)
                    .map_err(|e| e.to_string())?;
                Ok((deleted, if deleted { vec![n.clone()] } else { Vec::new() }))
            })
            .map_err(ApiError::bad_request)
    })
    .await?;
    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("no such record"))
    }
}

// ---------------------------------------------------------------------------------------------
// Zone files and refresh

/// The zone as a zone file.
#[utoipa::path(get, path = "/zones/{zone}/export", tag = "zones",
    params(("zone" = String, Path)),
    responses((status = 200, content_type = "text/plain", body = String),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn export_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Response> {
    auth.require_zone(&s.auth, &zone, Access::View)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    let text = {
        let zones = server
            .zones
            .zones()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        zoneops::export_zone_file(&zones, &name).map_err(ApiError::not_found)?
    };
    let file = format!("attachment; filename=\"{}zone\"", name);
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (header::CONTENT_DISPOSITION, file),
        ],
        text,
    )
        .into_response())
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportRequest {
    /// Zone file text; names are relative to the zone.
    zone_file: String,
    /// Replace the RRsets the file has (default: add to them).
    #[serde(default)]
    overwrite: bool,
    /// Delete every record of the zone first.
    #[serde(default)]
    replace_zone: bool,
    /// Take the file's SOA serial as it is; otherwise the zone's
    /// serial scheme is kept.
    #[serde(default)]
    keep_serial: bool,
}

/// Adds the records of a zone file to a primary zone.
#[utoipa::path(post, path = "/zones/{zone}/import", tag = "zones",
    params(("zone" = String, Path)), request_body = ImportRequest,
    responses((status = 200, body = ZoneDetails), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn import_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<ImportRequest>,
) -> ApiResult<Json<ZoneDetails>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let entries = parse_str(
        &req.zone_file,
        &ParseOptions {
            origin: Some(name.clone()),
            default_ttl: server.default_record_ttl,
        },
    )
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let changes: Vec<(ResourceRecord, RecordInfo)> = entries
        .into_iter()
        .map(|e| (e.record, RecordInfo::new()))
        .collect();
    let n = name.clone();
    let zones = server.zones.clone();
    blocking(move || {
        zones
            .edit(|z| {
                z.import_records(
                    &n,
                    changes,
                    req.overwrite,
                    req.replace_zone,
                    req.keep_serial,
                )
                .map_err(|e| e.to_string())?;
                Ok(((), vec![n.clone()]))
            })
            .map_err(ApiError::bad_request)
    })
    .await?;
    Ok(Json(details(server, &name)?))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct CloneRequest {
    /// The new zone's name.
    name: String,
}

/// Copies a primary or forwarder zone to a new name: the records with
/// their owners moved under the new name, the SOA and NS records, and the options. DNSSEC is
/// not copied (sign the new zone if wanted); record data naming the old zone stays as it is.
#[utoipa::path(post, path = "/zones/{zone}/clone", tag = "zones",
    params(("zone" = String, Path)), request_body = CloneRequest,
    responses((status = 201, body = ZoneDetails), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn clone_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<CloneRequest>,
) -> ApiResult<(StatusCode, Json<ZoneDetails>)> {
    auth.require(Section::Zones, Access::Modify)?;
    auth.require_zone(&s.auth, &zone, Access::View)?;
    let server = s.server()?;
    let from = existing(server, &zone, false)?;
    let to = zone_name(&req.name)?;
    let (kind, options, records) = {
        let zones = server
            .zones
            .zones()
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if zones.apex(&to).is_some() {
            return Err(ApiError::conflict(format!("zone {to} exists")));
        }
        let a = zones
            .apex(&from)
            .ok_or_else(|| ApiError::not_found(format!("no zone {from}")))?;
        if !matches!(a.kind, ZoneKind::Primary | ZoneKind::Forwarder) {
            return Err(ApiError::bad_request(format!(
                "only primary and forwarder zones can be cloned, not a {} zone",
                kind_name(a.kind)
            )));
        }
        let mut options = a.options.clone();
        options.catalog = None;
        let records: Vec<(ResourceRecord, RecordInfo)> = zones
            .zone_records(&from)
            .into_iter()
            .filter(|(r, _)| {
                !matches!(
                    r.rtype,
                    Rtype::RRSIG
                        | Rtype::NSEC
                        | Rtype::NSEC3
                        | Rtype::NSEC3PARAM
                        | Rtype::DNSKEY
                        | Rtype::ZONEMD
                )
            })
            .filter_map(|(mut r, i)| {
                r.name = r.name.replace_suffix(&from, &to).ok()?;
                Some((r, i))
            })
            .collect();
        (a.kind, options, records)
    };
    let defaults = server.zone_defaults.clone();
    let t = to.clone();
    let zones = server.zones.clone();
    blocking(move || {
        zones
            .edit(|z| {
                match kind {
                    ZoneKind::Forwarder => z
                        .create_forwarder(&t, &defaults.server_domain, None)
                        .map_err(|e| e.to_string())?,
                    _ => z.create_primary(&t, &defaults).map_err(|e| e.to_string())?,
                }
                z.import_records(&t, records, true, true, true)
                    .map_err(|e| e.to_string())?;
                z.set_zone_options(&t, options).map_err(|e| e.to_string())?;
                Ok(((), vec![t.clone()]))
            })
            .map_err(ApiError::bad_request)
    })
    .await?;
    tracing::info!(user = %auth.0.username, %from, %to, "zone cloned");
    Ok((StatusCode::CREATED, Json(details(server, &to)?)))
}

#[derive(Deserialize, ToSchema)]
pub struct RefreshZoneRequest {
    /// Transfer the whole zone again instead of checking the serial.
    #[serde(default)]
    resync: bool,
}

/// Refreshes a secondary, stub or secondary forwarder/catalog zone from its primary now.
#[utoipa::path(post, path = "/zones/{zone}/refresh", tag = "zones",
    params(("zone" = String, Path)), request_body = RefreshZoneRequest,
    responses((status = 202, description = "Refresh started"), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn refresh_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<RefreshZoneRequest>,
) -> ApiResult<StatusCode> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    let refreshed = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .apex(&name)
        .is_some_and(|a| a.kind.is_refreshed());
    if !refreshed {
        return Err(ApiError::bad_request(format!(
            "{name} is not transferred from a primary"
        )));
    }
    if req.resync {
        server.pipeline.refresher().resync(&name);
    } else {
        server.pipeline.refresher().trigger(&name);
    }
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ConvertZoneRequest {
    /// The new kind: `primary` or `forwarder` (from a secondary, secondary forwarder, primary
    /// or forwarder zone), or `catalog` (from a secondary catalog zone, with its members).
    kind: Kind,
}

#[derive(Serialize, ToSchema)]
pub struct ConvertedZone {
    name: String,
    kind: &'static str,
}

#[derive(Serialize, ToSchema)]
pub struct ConvertZoneResult {
    /// The converted zones with their new kinds: the zone, then the members of a converted
    /// secondary catalog.
    converted: Vec<ConvertedZone>,
    /// Zones that were signed and are unsigned now (their keys were the old primary's): sign
    /// them again.
    unsigned: Vec<String>,
}

/// Converts a zone to another kind, keeping its records. A secondary
/// zone becomes the primary after a migration; a forwarder zone starts answering from records.
#[utoipa::path(post, path = "/zones/{zone}/convert", tag = "zones",
    params(("zone" = String, Path)), request_body = ConvertZoneRequest,
    responses((status = 200, body = ConvertZoneResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn convert_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(req): Body<ConvertZoneRequest>,
) -> ApiResult<Json<ConvertZoneResult>> {
    // Converting replaces the zone, so it needs the right to delete it.
    auth.require_zone(&s.auth, &zone, Access::Delete)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    if s.cluster.is_cluster_zone(&name) {
        return Err(ApiError::conflict(
            "the cluster manages its own zones; promote a node to change them",
        ));
    }
    let kind = ZoneKind::from(req.kind);
    let defaults = server.zone_defaults.clone();
    let n = name.clone();
    let converted = server
        .zones
        .edit(|z| zoneops::convert_zone(z, &n, kind, &defaults))
        .map_err(ApiError::bad_request)?;
    for (z, _) in &converted.zones {
        server.pipeline.refresher().forget(z);
    }
    tracing::info!(user = %auth.0.username, zone = %name, kind = %kind, "zone converted");
    Ok(Json(ConvertZoneResult {
        converted: converted
            .zones
            .iter()
            .map(|(z, k)| ConvertedZone {
                name: z.to_string(),
                kind: kind_name(*k),
            })
            .collect(),
        unsigned: converted.unsigned.iter().map(ToString::to_string).collect(),
    }))
}

// ---------------------------------------------------------------------------------------------
// DNSSEC

#[derive(Serialize, ToSchema)]
pub struct DnssecResult {
    /// What happened, for people (with the DS records after signing).
    message: String,
    zone: ZoneDetails,
}

/// Runs a `zoneops::dnssec` action with `KEY=VALUE` words.
async fn dnssec(
    server: &Server,
    zone: &str,
    action: &'static str,
    words: Vec<String>,
) -> ApiResult<Json<DnssecResult>> {
    let name = existing(server, zone, true)?;
    let n = name.clone();
    let zones = server.zones.clone();
    let message = blocking(move || {
        zones
            .edit(|z| {
                let o = zoneops::dnssec(z, &n, action, &words)?;
                let changed = if o.changed {
                    vec![n.clone()]
                } else {
                    Vec::new()
                };
                Ok((o.message, changed))
            })
            .map_err(ApiError::bad_request)
    })
    .await?;
    Ok(Json(DnssecResult {
        message,
        zone: details(server, &name)?,
    }))
}

fn word(out: &mut Vec<String>, key: &str, v: Option<impl ToString>) {
    if let Some(v) = v {
        out.push(format!("{key}={}", v.to_string()));
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignRequest {
    /// `ksk+zsk` (default) or `csk`.
    #[serde(default)]
    keys: Option<String>,
    /// `ecdsa` (default), `eddsa` or `rsa`.
    #[serde(default)]
    algorithm: Option<String>,
    /// `p256` (default), `p384`, `ed25519`, `ed448`.
    #[serde(default)]
    curve: Option<String>,
    /// RSA: `sha256` (default), `sha512`, `sha1`.
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    ksk_size: Option<u32>,
    #[serde(default)]
    zsk_size: Option<u32>,
    /// `nsec` (default) or `nsec3`.
    #[serde(default)]
    nx_proof: Option<String>,
    #[serde(default)]
    iterations: Option<u16>,
    #[serde(default)]
    salt_length: Option<u8>,
    #[serde(default)]
    dnskey_ttl: Option<u32>,
    #[serde(default)]
    zsk_rollover_days: Option<u16>,
    #[serde(default)]
    ksk_rollover_days: Option<u16>,
}

/// Signs a primary zone (keys are generated, the DS records to give the parent are returned).
#[utoipa::path(post, path = "/zones/{zone}/dnssec/sign", tag = "zones",
    params(("zone" = String, Path)), request_body = SignRequest,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody), (status = 409, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn sign_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<SignRequest>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let mut w = Vec::new();
    word(&mut w, "keys", r.keys);
    word(&mut w, "algorithm", r.algorithm);
    word(&mut w, "curve", r.curve);
    word(&mut w, "hash", r.hash);
    word(&mut w, "ksk_size", r.ksk_size);
    word(&mut w, "zsk_size", r.zsk_size);
    word(&mut w, "nx_proof", r.nx_proof);
    word(&mut w, "iterations", r.iterations);
    word(&mut w, "salt_length", r.salt_length);
    word(&mut w, "dnskey_ttl", r.dnskey_ttl);
    word(&mut w, "zsk_rollover_days", r.zsk_rollover_days);
    word(&mut w, "ksk_rollover_days", r.ksk_rollover_days);
    dnssec(s.server()?, &zone, "sign", w).await
}

#[derive(Deserialize, ToSchema)]
pub struct UnsignRequest {
    /// Unsign at once. Default: publish RFC 8078 delete CDS/CDNSKEY and unsign once the parent
    /// has removed the DS.
    #[serde(default)]
    now: bool,
}

/// Unsigns a zone, safely by default.
#[utoipa::path(post, path = "/zones/{zone}/dnssec/unsign", tag = "zones",
    params(("zone" = String, Path)), request_body = UnsignRequest,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn unsign_zone(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<UnsignRequest>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let w = if r.now {
        vec!["now=yes".to_string()]
    } else {
        Vec::new()
    };
    dnssec(s.server()?, &zone, "unsign", w).await
}

/// Stops a pending unsign; the zone stays signed.
#[utoipa::path(post, path = "/zones/{zone}/dnssec/cancel-unsign", tag = "zones",
    params(("zone" = String, Path)),
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn cancel_unsign(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    dnssec(s.server()?, &zone, "cancel-unsign", Vec::new()).await
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NxProofRequest {
    /// `nsec` or `nsec3`.
    nx_proof: String,
    /// NSEC3 only (RFC 9276 recommends 0).
    #[serde(default)]
    iterations: Option<u16>,
    /// NSEC3 only (RFC 9276 recommends 0).
    #[serde(default)]
    salt_length: Option<u8>,
}

/// Switches between NSEC and NSEC3, or changes the NSEC3 parameters.
#[utoipa::path(put, path = "/zones/{zone}/dnssec/nx-proof", tag = "zones",
    params(("zone" = String, Path)), request_body = NxProofRequest,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_nx_proof(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<NxProofRequest>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let server = s.server()?;
    let name = existing(server, &zone, true)?;
    let status = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .apex(&name)
        .map(|a| a.dnssec_status);
    match r.nx_proof.to_ascii_lowercase().as_str() {
        "nsec" => {
            if r.iterations.is_some() || r.salt_length.is_some() {
                return Err(ApiError::bad_request(
                    "iterations and salt_length apply to NSEC3 only",
                ));
            }
            dnssec(server, &zone, "nsec", Vec::new()).await
        }
        "nsec3" => {
            let mut w = Vec::new();
            word(&mut w, "iterations", r.iterations);
            word(&mut w, "salt_length", r.salt_length);
            let action = if status == Some(DnssecStatus::SignedWithNsec3) {
                "nsec3-params"
            } else {
                "nsec3"
            };
            dnssec(server, &zone, action, w).await
        }
        p => Err(ApiError::bad_request(format!(
            "nx_proof must be nsec or nsec3, not {p:?}"
        ))),
    }
}

#[derive(Deserialize, ToSchema)]
pub struct TtlRequest {
    ttl: u32,
}

/// Changes the DNSKEY TTL.
#[utoipa::path(put, path = "/zones/{zone}/dnssec/dnskey-ttl", tag = "zones",
    params(("zone" = String, Path)), request_body = TtlRequest,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_dnskey_ttl(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<TtlRequest>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    dnssec(s.server()?, &zone, "dnskey-ttl", vec![r.ttl.to_string()]).await
}

#[derive(Serialize, ToSchema)]
pub struct DsRecords {
    /// DS records for the parent zone, in zone file form.
    records: Vec<String>,
}

/// The DS records to publish in the parent zone.
#[utoipa::path(get, path = "/zones/{zone}/dnssec/ds", tag = "zones",
    params(("zone" = String, Path)),
    responses((status = 200, body = DsRecords), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn ds_records(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Json<DsRecords>> {
    auth.require_zone(&s.auth, &zone, Access::View)?;
    let server = s.server()?;
    let name = existing(server, &zone, false)?;
    let zones = server
        .zones
        .zones()
        .read()
        .unwrap_or_else(|e| e.into_inner());
    if !zones.signs(&name) {
        return Err(ApiError::bad_request(format!("{name} is not signed here")));
    }
    let text = zoneops::ds_text(&zones, &name);
    Ok(Json(DsRecords {
        records: text
            .lines()
            .filter(|l| !l.is_empty())
            .map(String::from)
            .collect(),
    }))
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    /// `ksk`, `zsk` or `csk`.
    #[serde(rename = "type")]
    key_type: String,
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    /// RSA key size in bits.
    #[serde(default)]
    size: Option<u32>,
    #[serde(default)]
    rollover_days: Option<u16>,
}

/// Generates a key (state Generated; publish it next).
#[utoipa::path(post, path = "/zones/{zone}/dnssec/keys", tag = "zones",
    params(("zone" = String, Path)), request_body = NewKey,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn generate_key(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<NewKey>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let mut w = vec![r.key_type.to_ascii_lowercase()];
    word(&mut w, "algorithm", r.algorithm);
    word(&mut w, "curve", r.curve);
    word(&mut w, "hash", r.hash);
    word(&mut w, "size", r.size);
    word(&mut w, "rollover_days", r.rollover_days);
    dnssec(s.server()?, &zone, "generate", w).await
}

#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ImportKey {
    /// `ksk`, `zsk` or `csk`.
    #[serde(rename = "type")]
    key_type: String,
    /// `rsa`, `ecdsa` or `eddsa`, with `hash` (RSA) or `curve` as for generated keys.
    #[serde(default)]
    algorithm: Option<String>,
    #[serde(default)]
    curve: Option<String>,
    #[serde(default)]
    hash: Option<String>,
    #[serde(default)]
    rollover_days: Option<u16>,
    /// The private key in PEM: PKCS#8 (`PRIVATE KEY`), PKCS#1 (`RSA PRIVATE KEY`) or SEC1
    /// (`EC PRIVATE KEY`).
    pem: String,
}

/// Adds your own private key (state Generated; publish it next).
#[utoipa::path(post, path = "/zones/{zone}/dnssec/keys/import", tag = "zones",
    params(("zone" = String, Path)), request_body = ImportKey,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn import_key(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
    Body(r): Body<ImportKey>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let mut w = vec![r.key_type.to_ascii_lowercase()];
    word(&mut w, "algorithm", r.algorithm);
    word(&mut w, "curve", r.curve);
    word(&mut w, "hash", r.hash);
    word(&mut w, "rollover_days", r.rollover_days);
    w.push(format!("pem={}", r.pem));
    dnssec(s.server()?, &zone, "import", w).await
}

/// Publishes every Generated key.
#[utoipa::path(post, path = "/zones/{zone}/dnssec/keys/publish", tag = "zones",
    params(("zone" = String, Path)),
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn publish_keys(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(zone): Path<String>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    dnssec(s.server()?, &zone, "publish", Vec::new()).await
}

/// Deletes a key that is still in the Generated state.
#[utoipa::path(delete, path = "/zones/{zone}/dnssec/keys/{tag}", tag = "zones",
    params(("zone" = String, Path), ("tag" = u16, Path)),
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn delete_key(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((zone, tag)): Path<(String, u16)>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Delete)?;
    dnssec(s.server()?, &zone, "delete-key", vec![tag.to_string()]).await
}

/// `activate` (a Ready KSK, without waiting for the DS), `rollover` or `retire`.
#[utoipa::path(post, path = "/zones/{zone}/dnssec/keys/{tag}/{action}", tag = "zones",
    params(("zone" = String, Path), ("tag" = u16, Path),
        ("action" = String, Path, description = "activate, rollover or retire")),
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn key_action(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((zone, tag, action)): Path<(String, u16, String)>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    let action = match action.as_str() {
        "activate" => "activate",
        "rollover" => "rollover",
        "retire" => "retire",
        a => {
            return Err(ApiError::not_found(format!(
                "no key action {a:?} (activate, rollover or retire)"
            )));
        }
    };
    dnssec(s.server()?, &zone, action, vec![tag.to_string()]).await
}

#[derive(Deserialize, ToSchema)]
pub struct RolloverDays {
    /// 0: never.
    days: u16,
}

/// Sets a key's automatic rollover period.
#[utoipa::path(put, path = "/zones/{zone}/dnssec/keys/{tag}/rollover-days", tag = "zones",
    params(("zone" = String, Path), ("tag" = u16, Path)), request_body = RolloverDays,
    responses((status = 200, body = DnssecResult), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
async fn set_rollover_days(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path((zone, tag)): Path<(String, u16)>,
    Body(r): Body<RolloverDays>,
) -> ApiResult<Json<DnssecResult>> {
    auth.require_zone(&s.auth, &zone, Access::Modify)?;
    dnssec(
        s.server()?,
        &zone,
        "rollover-days",
        vec![tag.to_string(), r.days.to_string()],
    )
    .await
}

#[cfg(test)]
mod name_filter_tests {
    use super::name_matches;

    #[test]
    fn wildcards_and_substrings() {
        assert!(name_matches("www.example.com.", "example"));
        assert!(name_matches("www.example.com.", "*.example.com"));
        assert!(!name_matches("example.com.", "*.example.com"));
        assert!(name_matches("a.b.example.com.", "a.*.com"));
        assert!(name_matches("example.com.", "example.*"));
        assert!(name_matches("example.com.", "*"));
        assert!(!name_matches("example.org.", "*.com"));
        assert!(name_matches("Example.COM.", "*.com"));
        assert!(!name_matches("example.com.", "x*"));
    }
}
