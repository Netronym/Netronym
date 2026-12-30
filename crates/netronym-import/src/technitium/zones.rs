//! `zones/<name>.zone` (`AuthZoneManager.LoadZoneFrom` format "DZ" version 4, with
//! `AuthZoneInfo` versions 12–14, `AuthRecordInfo`, `HistoryRecordInfo` and
//! `DnssecPrivateKey`).
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs`
//! (`LoadZoneFrom`), `DnsServerCore/Dns/Zones/AuthZoneInfo.cs`,
//! `DnsServerCore/Dns/ResourceRecords/AuthRecordInfo.cs`,
//! `DnsServerCore/Dns/ResourceRecords/HistoryRecordInfo.cs` and
//! `DnsServerCore/Dns/Dnssec/DnssecPrivateKey.cs` (GPL-3.0), translated to Rust and modified.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use netronym_dnssec::{Algorithm, SigningKey};
use netronym_proto::net::AccessControl;
use netronym_proto::{Name, ResourceRecord, Rtype};
use netronym_zone::auth::signing::{KeyState, KeyType, ZoneKey};
use netronym_zone::options::{NotifyMode, QueryAccess, TransferAccess, ZoneKind, ZoneOptions};
use netronym_zone::record::{HistoryRecord, RecordInfo};

use super::binary::{AclEntry, NameServer, ReadResult, Reader, protocol_name};

/// Dynamic update policies: TSIG key → (domain, record types).
pub type UpdatePolicies = Vec<(String, Vec<(String, Vec<u16>)>)>;

/// A DNSSEC private key as stored.
#[derive(Debug, Clone)]
pub struct PrivateKey {
    pub algorithm: u8,
    /// 1 KSK, 2 ZSK.
    pub key_type: u8,
    /// `DnssecPrivateKeyState`: 1 generated … 8 revoked.
    pub state: u8,
    pub state_changed_on: i64,
    pub state_transition_by: i64,
    pub retiring: bool,
    pub rollover_days: u16,
    pub material: KeyMaterial,
}

#[derive(Debug, Clone)]
pub enum KeyMaterial {
    Rsa {
        modulus: Vec<u8>,
        exponent: Vec<u8>,
        d: Vec<u8>,
        p: Vec<u8>,
        q: Vec<u8>,
    },
    Ecdsa {
        d: Vec<u8>,
        x: Vec<u8>,
        y: Vec<u8>,
    },
    Eddsa(Vec<u8>),
}

/// A zone file.
#[derive(Debug, Clone, Default)]
pub struct Zone {
    pub info_version: u8,
    pub name: String,
    /// `AuthZoneType`: 1 primary … 7 secondary catalog.
    pub kind: u8,
    pub last_modified_ms: i64,
    pub disabled: bool,
    pub catalog: Option<String>,
    pub override_query_access: bool,
    pub override_zone_transfer: bool,
    pub override_notify: bool,
    pub override_primaries: bool,
    pub query_access: u8,
    pub query_acl: Vec<AclEntry>,
    pub zone_transfer: u8,
    pub transfer_acl: Vec<AclEntry>,
    pub transfer_tsig_keys: Vec<String>,
    pub history: Vec<(ResourceRecord, Option<i64>)>,
    pub notify: u8,
    pub notify_servers: Vec<IpAddr>,
    pub notify_catalog_servers: Vec<IpAddr>,
    pub update: u8,
    pub update_acl: Vec<AclEntry>,
    /// TSIG key → domain → record types.
    pub update_policies: UpdatePolicies,
    pub keys: Vec<PrivateKey>,
    pub primaries: Vec<NameServer>,
    pub transfer_protocol: u8,
    pub transfer_tsig_key: Option<String>,
    pub expiry_ms: Option<i64>,
    pub validate_zone: bool,
    pub validation_failed: bool,
    pub records: Vec<(ResourceRecord, RecordInfo)>,
}

fn opt_string(s: String) -> Option<String> {
    (!s.is_empty()).then_some(s)
}

fn ips(r: &mut Reader) -> ReadResult<Vec<IpAddr>> {
    let n = r.u8()?;
    (0..n).map(|_| r.ip()).collect()
}

fn tsig_names(r: &mut Reader) -> ReadResult<Vec<String>> {
    let n = r.u8()?;
    (0..n).map(|_| r.short_string()).collect()
}

fn history(r: &mut Reader) -> ReadResult<Vec<(ResourceRecord, Option<i64>)>> {
    let n = r.i32()?;
    if n < 0 {
        return r.err("negative history count");
    }
    let mut out = Vec::new();
    for _ in 0..n {
        let rr = r.record()?;
        let deleted = if r.bool()? {
            Some(history_info(r)?)
        } else {
            None
        };
        out.push((rr, deleted));
    }
    Ok(out)
}

/// `HistoryRecordInfo`: when the record was deleted (milliseconds).
fn history_info(r: &mut Reader) -> ReadResult<i64> {
    let outer = r.u8()?;
    if outer < 9 {
        // Old format: disabled, glue, comments, then deleted-on from version 4.
        let mut deleted = 0;
        r.bool()?;
        let n = r.u8()?;
        for _ in 0..n {
            r.record()?;
        }
        if outer >= 3 {
            r.short_string()?;
        }
        if outer >= 4 {
            deleted = r.date_time_ms()?;
        }
        if outer >= 5 {
            let n = r.u8()?;
            for _ in 0..n {
                r.name_server()?;
            }
        }
        if outer >= 6 {
            r.u8()?;
            r.short_string()?;
            if outer == 6 {
                r.short_string()?;
                r.short_string()?;
            }
        }
        if outer >= 8 {
            r.bool()?;
        }
        return Ok(deleted);
    }
    match r.u8()? {
        1 => r.date_time_ms(),
        v => r.err(format!("history record info version {v}")),
    }
}

fn update_policies(r: &mut Reader) -> ReadResult<UpdatePolicies> {
    let n = r.i32()?;
    if n < 0 {
        return r.err("negative policy count");
    }
    let mut out: UpdatePolicies = Vec::new();
    for _ in 0..n {
        let key = r.short_string()?.to_lowercase();
        let pc = r.u8()?;
        let mut domains = Vec::new();
        for _ in 0..pc {
            let domain = r.short_string()?.to_lowercase();
            let tc = r.u8()?;
            let mut types = Vec::new();
            for _ in 0..tc {
                types.push(r.u16()?);
            }
            domains.push((domain, types));
        }
        match out.iter_mut().find(|(k, _)| *k == key) {
            Some((_, d)) => d.extend(domains),
            None => out.push((key, domains)),
        }
    }
    Ok(out)
}

fn private_key(r: &mut Reader) -> ReadResult<PrivateKey> {
    r.magic("DK")?;
    let version = r.u8()?;
    if !(1..=2).contains(&version) {
        return r.err(format!("DNSSEC private key version {version}"));
    }
    let algorithm = r.u8()?;
    let key_type = r.u8()?;
    let state = r.u8()?;
    let state_changed_on = r.i64()?;
    let state_transition_by = if version >= 2 { r.i64()? } else { 0 };
    let retiring = r.bool()?;
    let rollover_days = r.u16()?;
    let material = match algorithm {
        1 | 5 | 7 | 8 | 10 => {
            r.i32()?;
            let d = r.buffer()?;
            let _dp = r.buffer()?;
            let _dq = r.buffer()?;
            let exponent = r.buffer()?;
            let _inverse_q = r.buffer()?;
            let modulus = r.buffer()?;
            let p = r.buffer()?;
            let q = r.buffer()?;
            KeyMaterial::Rsa {
                modulus,
                exponent,
                d,
                p,
                q,
            }
        }
        13 | 14 => KeyMaterial::Ecdsa {
            d: r.buffer()?,
            x: r.buffer()?,
            y: r.buffer()?,
        },
        15 | 16 => KeyMaterial::Eddsa(r.buffer()?),
        a => return r.err(format!("DNSSEC algorithm {a}")),
    };
    Ok(PrivateKey {
        algorithm,
        key_type,
        state,
        state_changed_on,
        state_transition_by,
        retiring,
        rollover_days,
        material,
    })
}

fn private_keys(r: &mut Reader) -> ReadResult<Vec<PrivateKey>> {
    let n = r.u8()?;
    (0..n).map(|_| private_key(r)).collect()
}

fn name_servers(r: &mut Reader) -> ReadResult<Vec<NameServer>> {
    let n = r.u8()?;
    (0..n).map(|_| r.name_server()).collect()
}

/// `AuthRecordInfo.ReadGenericRecordInfoFrom` for a record of `rtype`.
fn record_info(r: &mut Reader, rtype: Rtype) -> ReadResult<RecordInfo> {
    let mut info = RecordInfo::new();
    let outer = r.u8()?;
    if outer < 9 {
        info.disabled = r.bool()?;
        if outer == 1 {
            return Ok(info);
        }
        let soa = rtype == Rtype::SOA;
        let n = r.u8()?;
        for _ in 0..n {
            let glue = r.record()?;
            if rtype == Rtype::NS {
                info.glue.push(glue);
            }
        }
        if outer >= 3 {
            info.comments = r.short_string()?;
        }
        if outer >= 4 {
            r.date_time_ms()?;
        }
        if outer >= 5 {
            let n = r.u8()?;
            for _ in 0..n {
                r.name_server()?;
            }
        }
        if outer >= 6 {
            r.u8()?;
            r.short_string()?;
            if outer == 6 {
                r.short_string()?;
                r.short_string()?;
            }
        }
        if outer >= 8 {
            let date = r.bool()?;
            if soa {
                info.soa_serial_date_scheme = date;
            }
        }
        return Ok(info);
    }
    let inner = r.u8()?;
    match inner {
        1 | 2 => {
            info.disabled = r.bool()?;
            info.comments = r.short_string()?;
            if inner == 2 {
                info.last_modified = u64::try_from(r.date_time_ms()? / 1000).unwrap_or(0);
                info.expiry_ttl = r.u32()?;
            }
        }
        v => return r.err(format!("record info version {v}")),
    }
    let ext = r.u8()?;
    match (rtype, ext) {
        (_, 0) => {}
        (Rtype::NS, 1) => {
            let n = r.u8()?;
            for _ in 0..n {
                info.glue.push(r.record()?);
            }
        }
        (Rtype::SOA, 1) => {
            let n = r.u8()?;
            for _ in 0..n {
                r.name_server()?;
            }
            r.u8()?;
            r.short_string()?;
            info.soa_serial_date_scheme = r.bool()?;
        }
        (Rtype::SOA, 2) => info.soa_serial_date_scheme = r.bool()?,
        (Rtype::SVCB | Rtype::HTTPS, 1) => {
            info.auto_ipv4_hint = r.bool()?;
            info.auto_ipv6_hint = r.bool()?;
        }
        (t, v) => return r.err(format!("extended record info version {v} for {t}")),
    }
    Ok(info)
}

/// Parses a zone file; `Err` names what is not supported.
pub fn parse(what: &str, data: &[u8]) -> ReadResult<Zone> {
    let mut r = Reader::new(what, data);
    r.magic("DZ")?;
    match r.u8()? {
        4 => {}
        v => {
            return r.err(format!(
                "zone file version {v} (written by Technitium before 8.0): open the zone in Technitium and save it, or export it as a zone file"
            ));
        }
    }
    let info_version = r.u8()?;
    if !(12..=14).contains(&info_version) {
        return r.err(format!(
            "zone info version {info_version} (Technitium before 11.0): change any setting of the zone in Technitium to save it in the current format"
        ));
    }
    let mut z = Zone {
        info_version,
        name: r.short_string()?,
        kind: r.u8()?,
        last_modified_ms: r.date_time_ms()?,
        disabled: r.bool()?,
        ..Zone::default()
    };
    match z.kind {
        1 | 4 => {
            z.catalog = opt_string(r.short_string()?);
            z.override_query_access = r.bool()?;
            z.override_zone_transfer = r.bool()?;
            z.override_notify = r.bool()?;
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.zone_transfer = r.u8()?;
            z.transfer_acl = r.acl()?;
            z.transfer_tsig_keys = tsig_names(&mut r)?;
            z.history = history(&mut r)?;
            z.notify = r.u8()?;
            z.notify_servers = ips(&mut r)?;
            z.update = r.u8()?;
            z.update_acl = r.acl()?;
            z.update_policies = update_policies(&mut r)?;
            if z.kind == 1 {
                z.keys = private_keys(&mut r)?;
            }
        }
        2 => {
            z.catalog = opt_string(r.short_string()?);
            z.override_query_access = r.bool()?;
            z.override_zone_transfer = r.bool()?;
            z.override_primaries = r.bool()?;
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.zone_transfer = r.u8()?;
            z.transfer_acl = r.acl()?;
            z.transfer_tsig_keys = tsig_names(&mut r)?;
            z.history = history(&mut r)?;
            z.notify = r.u8()?;
            z.notify_servers = ips(&mut r)?;
            z.update = r.u8()?;
            z.update_acl = r.acl()?;
            if info_version >= 14 {
                z.keys = private_keys(&mut r)?;
            }
            z.primaries = name_servers(&mut r)?;
            z.transfer_protocol = r.u8()?;
            z.transfer_tsig_key = opt_string(r.short_string()?);
            z.expiry_ms = Some(r.date_time_ms()?);
            z.validate_zone = r.bool()?;
            z.validation_failed = r.bool()?;
        }
        3 => {
            z.catalog = opt_string(r.short_string()?);
            z.override_query_access = r.bool()?;
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.primaries = name_servers(&mut r)?;
            z.expiry_ms = Some(r.date_time_ms()?);
        }
        5 => {
            z.catalog = opt_string(r.short_string()?);
            z.override_query_access = r.bool()?;
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.update = r.u8()?;
            z.update_acl = r.acl()?;
            z.primaries = name_servers(&mut r)?;
            z.transfer_protocol = r.u8()?;
            z.transfer_tsig_key = opt_string(r.short_string()?);
            z.expiry_ms = Some(r.date_time_ms()?);
        }
        6 => {
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.zone_transfer = r.u8()?;
            z.transfer_acl = r.acl()?;
            z.transfer_tsig_keys = tsig_names(&mut r)?;
            z.history = history(&mut r)?;
            z.notify = r.u8()?;
            z.notify_servers = ips(&mut r)?;
            if info_version >= 13 {
                z.notify_catalog_servers = ips(&mut r)?;
            }
        }
        7 => {
            z.query_access = r.u8()?;
            z.query_acl = r.acl()?;
            z.zone_transfer = r.u8()?;
            z.transfer_acl = r.acl()?;
            z.transfer_tsig_keys = tsig_names(&mut r)?;
            z.primaries = name_servers(&mut r)?;
            z.transfer_protocol = r.u8()?;
            z.transfer_tsig_key = opt_string(r.short_string()?);
            z.expiry_ms = Some(r.date_time_ms()?);
        }
        k => return r.err(format!("zone type {k}")),
    }
    let n = r.i32()?;
    if n < 1 {
        return r.err("the zone has no records");
    }
    for _ in 0..n {
        let rr = r.record()?;
        let info = record_info(&mut r, rr.rtype)?;
        z.records.push((rr, info));
    }
    Ok(z)
}

fn kind_of(k: u8) -> Option<ZoneKind> {
    Some(match k {
        1 => ZoneKind::Primary,
        2 => ZoneKind::Secondary,
        3 => ZoneKind::Stub,
        4 => ZoneKind::Forwarder,
        5 => ZoneKind::SecondaryForwarder,
        6 => ZoneKind::Catalog,
        7 => ZoneKind::SecondaryCatalog,
        _ => return None,
    })
}

const QUERY_ACCESS: [QueryAccess; 6] = [
    QueryAccess::Deny,
    QueryAccess::Allow,
    QueryAccess::AllowOnlyPrivateNetworks,
    QueryAccess::AllowOnlyZoneNameServers,
    QueryAccess::UseSpecifiedNetworkAcl,
    QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl,
];
const TRANSFER: [TransferAccess; 5] = [
    TransferAccess::Deny,
    TransferAccess::Allow,
    TransferAccess::AllowOnlyZoneNameServers,
    TransferAccess::UseSpecifiedNetworkAcl,
    TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl,
];
const NOTIFY: [NotifyMode; 5] = [
    NotifyMode::None,
    NotifyMode::ZoneNameServers,
    NotifyMode::SpecifiedNameServers,
    NotifyMode::BothZoneAndSpecifiedNameServers,
    NotifyMode::SeparateNameServersForCatalogAndMemberZones,
];

fn acl(entries: &[AclEntry]) -> Result<Vec<AccessControl>, String> {
    entries
        .iter()
        .map(|e| {
            e.to_string()
                .parse()
                .map_err(|err| format!("ACL entry {e}: {err}"))
        })
        .collect()
}

fn name(s: &str) -> Result<Name, String> {
    let s = s.trim_end_matches('.');
    Name::parse(&format!("{s}.")).map_err(|e| format!("{s}: {e}"))
}

/// What a zone becomes in Netronym.
pub struct Converted {
    pub name: Name,
    pub kind: ZoneKind,
    pub disabled: bool,
    pub options: ZoneOptions,
    pub records: Vec<(ResourceRecord, RecordInfo)>,
    pub history: Vec<HistoryRecord>,
    pub last_modified: u64,
    pub expiry: Option<u64>,
    pub validation_failed: bool,
    pub keys: Vec<ZoneKey>,
}

fn zone_key(k: &PrivateKey) -> Result<ZoneKey, String> {
    let alg = Algorithm(k.algorithm);
    let key = match &k.material {
        KeyMaterial::Rsa {
            modulus,
            exponent,
            d,
            p,
            q,
        } => SigningKey::rsa_from_components(alg, modulus, exponent, d, p, q),
        KeyMaterial::Ecdsa { d, x, y } => SigningKey::ecdsa_from_components(alg, d, x, y),
        KeyMaterial::Eddsa(b) => SigningKey::from_private_bytes(alg, b),
    }
    .map_err(|e| format!("DNSSEC key (algorithm {}): {e}", k.algorithm))?;
    let key_type = match k.key_type {
        1 => KeyType::KeySigning,
        2 => KeyType::ZoneSigning,
        t => return Err(format!("DNSSEC key type {t}")),
    };
    let state = match k.state {
        1 => KeyState::Generated,
        2 => KeyState::Published,
        3 => KeyState::Ready,
        4 => KeyState::Active,
        5 => KeyState::Retired,
        6 => KeyState::Dead,
        7 => KeyState::Removed,
        8 => KeyState::Revoked,
        s => return Err(format!("DNSSEC key state {s}")),
    };
    let mut z = ZoneKey::new(key, key_type);
    z.state = state;
    z.state_changed_on = u64::try_from(k.state_changed_on).unwrap_or(0);
    z.state_transition_by = u64::try_from(k.state_transition_by).unwrap_or(0);
    z.retiring = k.retiring;
    z.rollover_days = k.rollover_days;
    Ok(z)
}

fn ms_to_secs(ms: i64) -> u64 {
    u64::try_from(ms / 1000).unwrap_or(0)
}

/// Converts a parsed zone.
pub fn convert(z: &Zone) -> Result<Converted, String> {
    let kind = kind_of(z.kind).ok_or_else(|| format!("zone type {}", z.kind))?;
    let mut o = ZoneOptions::defaults_for(kind);
    o.query_access = *QUERY_ACCESS
        .get(usize::from(z.query_access))
        .ok_or_else(|| format!("query access {}", z.query_access))?;
    o.query_access_acl = acl(&z.query_acl)?;
    if matches!(
        kind,
        ZoneKind::Primary
            | ZoneKind::Secondary
            | ZoneKind::Forwarder
            | ZoneKind::Catalog
            | ZoneKind::SecondaryCatalog
    ) {
        o.zone_transfer = *TRANSFER
            .get(usize::from(z.zone_transfer))
            .ok_or_else(|| format!("zone transfer {}", z.zone_transfer))?;
        o.zone_transfer_acl = acl(&z.transfer_acl)?;
        o.zone_transfer_tsig_key_names = z
            .transfer_tsig_keys
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
    }
    if matches!(
        kind,
        ZoneKind::Primary | ZoneKind::Secondary | ZoneKind::Forwarder | ZoneKind::Catalog
    ) {
        o.notify = *NOTIFY
            .get(usize::from(z.notify))
            .ok_or_else(|| format!("notify {}", z.notify))?;
        o.notify_name_servers = z.notify_servers.clone();
        o.notify_secondary_catalog_name_servers = z.notify_catalog_servers.clone();
    }
    if matches!(
        kind,
        ZoneKind::Primary
            | ZoneKind::Secondary
            | ZoneKind::Forwarder
            | ZoneKind::SecondaryForwarder
    ) {
        o.update = *TRANSFER
            .get(usize::from(z.update))
            .ok_or_else(|| format!("dynamic update {}", z.update))?;
        o.update_acl = acl(&z.update_acl)?;
    }
    let mut policies: BTreeMap<String, BTreeMap<String, Vec<Rtype>>> = BTreeMap::new();
    for (key, domains) in &z.update_policies {
        let m = policies.entry(key.clone()).or_default();
        for (domain, types) in domains {
            m.entry(domain.clone())
                .or_default()
                .extend(types.iter().map(|t| Rtype(*t)));
        }
    }
    o.update_policies = policies;
    o.catalog = z.catalog.as_deref().map(name).transpose()?;
    o.override_catalog_query_access = z.override_query_access;
    o.override_catalog_zone_transfer = z.override_zone_transfer;
    o.override_catalog_notify = z.override_notify;
    o.override_catalog_primary_name_servers = z.override_primaries;
    if kind.is_refreshed() {
        o.primary_name_servers = z.primaries.iter().map(|p| p.address.clone()).collect();
        o.primary_zone_transfer_protocol = match protocol_name(z.transfer_protocol) {
            "tls" => "tls",
            "quic" => "quic",
            _ => "tcp",
        }
        .to_string();
        o.primary_zone_transfer_tsig_key_name = z.transfer_tsig_key.clone();
        o.validate_zone = z.validate_zone;
    }
    let keys = z.keys.iter().map(zone_key).collect::<Result<Vec<_>, _>>()?;
    Ok(Converted {
        name: name(&z.name)?,
        kind,
        disabled: z.disabled,
        options: o,
        records: z.records.clone(),
        history: z
            .history
            .iter()
            .map(|(rr, d)| HistoryRecord {
                record: rr.clone(),
                deleted_on: d.map_or(0, ms_to_secs),
            })
            .collect(),
        last_modified: ms_to_secs(z.last_modified_ms),
        expiry: z.expiry_ms.map(ms_to_secs).filter(|e| *e > 0),
        validation_failed: z.validation_failed,
        keys,
    })
}
