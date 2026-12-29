//! Zone operations shared by `netronymd zone` (offline, on the zone store) and the web API (on
//! the running server's zones): creating zones, options with per-kind rules,
//! deleting with catalog membership, and the DNSSEC actions.
//!
//! Each works on an [`AuthZones`] and says which other zones it changed (catalogs rewritten
//! from their members), so the caller can save them and notify secondaries.

use netronym_dnssec::{Algorithm, SigningKey};
use netronym_proto::{Name, ResourceRecord};
use netronym_zone::auth::PrimaryZoneDefaults;
use netronym_zone::auth::signing::{KeyType, NxProof, ParentTimings, ZoneKey};
use netronym_zone::auth::{AuthZones, DnssecStatus};
use netronym_zone::options::{ZoneKind, ZoneOptions};

use crate::config::ZoneOptionsConfig;

/// Options for a new zone: the kind's defaults with `config` applied, checked.
pub fn new_zone_options(
    zones: &AuthZones,
    kind: ZoneKind,
    config: &ZoneOptionsConfig,
) -> Result<ZoneOptions, String> {
    let mut options = ZoneOptions::defaults_for(kind);
    config.apply(&mut options)?;
    validate_options(kind, &options)?;
    check_catalog(zones, kind, &options)?;
    if kind.is_refreshed() && options.primary_name_servers.is_empty() {
        return Err("primary_name_servers is required".into());
    }
    if kind == ZoneKind::Stub && options.primary_zone_transfer_tsig_key_name.is_some() {
        return Err("stub zones do not use TSIG".into());
    }
    Ok(options)
}

/// Creates a primary, forwarder or catalog zone (zones transferred from a primary are created
/// by the refresher or, offline, with a placeholder SOA). `forwarder` is the apex FWD record's
/// data for forwarder zones (`"udp 192.0.2.1"`). Returns the catalogs that changed.
pub fn create_local_zone(
    zones: &mut AuthZones,
    name: &Name,
    kind: ZoneKind,
    config: &ZoneOptionsConfig,
    forwarder: Option<&str>,
    defaults: &PrimaryZoneDefaults,
) -> Result<Vec<Name>, String> {
    if zones.apex(name).is_some() {
        return Err(format!("zone {name} already exists"));
    }
    if forwarder.is_some() && kind != ZoneKind::Forwarder {
        return Err("forwarder applies to forwarder zones only".into());
    }
    let options = new_zone_options(zones, kind, config)?;
    match kind {
        ZoneKind::Primary => zones
            .create_primary(name, defaults)
            .map_err(|e| e.to_string())?,
        ZoneKind::Catalog => {
            zones.create_catalog(name).map_err(|e| e.to_string())?;
        }
        ZoneKind::Forwarder => {
            let fwd = match forwarder {
                Some(text) => {
                    // `"udp 192.0.2.1"` as a whole may be quoted; an inner quoted address
                    // (`tls "dns.google (8.8.8.8)"`) keeps its quotes.
                    let text = text.trim();
                    let text = match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
                        Some(inner) if !inner.contains('"') => inner,
                        _ => text,
                    };
                    let r =
                        ResourceRecord::parse(&format!("{name} 0 FWD {text}"), &Name::root(), 0)
                            .map_err(|e| format!("invalid forwarder {text:?}: {e}"))?;
                    Some((r.rdata, netronym_zone::record::RecordInfo::new()))
                }
                None => None,
            };
            zones
                .create_forwarder(name, &defaults.server_domain, fwd)
                .map_err(|e| e.to_string())?;
        }
        k => return Err(format!("{k} zones are transferred from a primary")),
    }
    if let Err(e) = zones.set_zone_options(name, options) {
        zones.remove_zone(name);
        return Err(e.to_string());
    }
    if kind == ZoneKind::Catalog {
        zones.sync_catalog(name).map_err(|e| e.to_string())?;
    }
    Ok(zones.sync_all_catalogs())
}

/// Changes the options that `config` sets. Returns the catalogs that changed.
pub fn set_zone_options(
    zones: &mut AuthZones,
    name: &Name,
    config: &ZoneOptionsConfig,
) -> Result<Vec<Name>, String> {
    let apex = zones
        .apex(name)
        .ok_or_else(|| format!("no such zone: {name}"))?;
    let (kind, mut options) = (apex.kind, apex.options.clone());
    config.apply(&mut options)?;
    validate_options(kind, &options)?;
    check_catalog(zones, kind, &options)?;
    zones
        .set_zone_options(name, options)
        .map_err(|e| e.to_string())?;
    Ok(zones.sync_all_catalogs())
}

/// A zone as a zone file (disabled records commented out, comments kept).
pub fn export_zone_file(zones: &AuthZones, name: &Name) -> Result<String, String> {
    let apex = zones
        .apex(name)
        .ok_or_else(|| format!("no such zone: {name}"))?;
    let mut out = format!(
        "; {name} ({} zone) exported by netronymd\n$ORIGIN {name}\n",
        apex.kind
    );
    for (r, info) in zones.zone_records(name) {
        let comment = info.comments.replace(['\r', '\n'], " ");
        let line = if comment.is_empty() {
            r.to_string()
        } else {
            format!("{r} ; {comment}")
        };
        if info.disabled {
            out.push_str("; disabled: ");
        }
        out.push_str(&line);
        out.push('\n');
    }
    Ok(out)
}

/// What deleting a zone changed besides the zone itself.
#[derive(Debug, Default)]
pub struct Deleted {
    /// Members that left the deleted catalog (to be saved).
    pub released: Vec<Name>,
    /// A deleted secondary catalog's member zones, deleted with it.
    pub deleted: Vec<Name>,
    /// Catalogs rewritten without the zone.
    pub catalogs: Vec<Name>,
}

/// Deletes a zone; catalog members leave a deleted catalog, and a secondary catalog's members
/// go with it.
pub fn delete_zone(zones: &mut AuthZones, name: &Name) -> Result<Deleted, String> {
    if zones.apex(name).is_none() {
        return Err(format!("no such zone: {name}"));
    }
    let (released, deleted) = zones.release_catalog_members(name);
    zones.remove_zone(name);
    let catalogs = zones.sync_all_catalogs();
    Ok(Deleted {
        released,
        deleted,
        catalogs,
    })
}

/// Converts a zone to another kind (the rules are in
/// `netronym_zone::auth::convert`). Returns what was converted and the zones to save: the
/// converted zones and the catalogs rewritten for them.
pub fn convert_zone(
    zones: &mut AuthZones,
    name: &Name,
    kind: ZoneKind,
    defaults: &PrimaryZoneDefaults,
) -> Result<(netronym_zone::auth::convert::Converted, Vec<Name>), String> {
    let converted = zones
        .convert_zone(name, kind, defaults)
        .map_err(|e| e.to_string())?;
    for (z, k) in &converted.zones {
        if let Some(a) = zones.apex(z) {
            validate_options(*k, &a.options).map_err(|e| format!("{z}: {e}"))?;
        }
    }
    let mut changed: Vec<Name> = converted.zones.iter().map(|(z, _)| z.clone()).collect();
    changed.extend(zones.sync_all_catalogs());
    changed.sort();
    changed.dedup();
    Ok((converted, changed))
}

/// Parses a zone kind as written on the command line and in `[[zone]]` (`secondary-forwarder`)
/// or in the API (`secondary_forwarder`).
pub fn parse_kind(s: &str) -> Option<ZoneKind> {
    Some(match s.replace('_', "-").as_str() {
        "primary" => ZoneKind::Primary,
        "secondary" => ZoneKind::Secondary,
        "stub" => ZoneKind::Stub,
        "forwarder" => ZoneKind::Forwarder,
        "secondary-forwarder" => ZoneKind::SecondaryForwarder,
        "catalog" => ZoneKind::Catalog,
        "secondary-catalog" => ZoneKind::SecondaryCatalog,
        _ => return None,
    })
}

/// Primary, secondary, stub and forwarder zones may join a
/// catalog zone hosted here; catalog zones belong to no catalog.
pub fn check_catalog(zones: &AuthZones, kind: ZoneKind, o: &ZoneOptions) -> Result<(), String> {
    let Some(cat) = &o.catalog else {
        return Ok(());
    };
    if !matches!(
        kind,
        ZoneKind::Primary | ZoneKind::Secondary | ZoneKind::Stub | ZoneKind::Forwarder
    ) {
        return Err(format!("{kind} zones cannot be catalog members"));
    }
    match zones.apex(cat).map(|a| a.kind) {
        Some(ZoneKind::Catalog) => Ok(()),
        _ => Err(format!("no such catalog zone: {cat}")),
    }
}

/// Options rejected for forwarder and secondary forwarder zones, which have no name servers of
/// their own.
pub fn validate_options(kind: ZoneKind, o: &ZoneOptions) -> Result<(), String> {
    use netronym_zone::options::{NotifyMode, QueryAccess, TransferAccess};
    if matches!(kind, ZoneKind::Catalog | ZoneKind::SecondaryCatalog) && o.catalog.is_some() {
        return Err(format!("{kind} zones cannot be catalog members"));
    }
    if o.validate_zone && kind != ZoneKind::Secondary {
        return Err(format!(
            "validate_zone is only for secondary zones, not {kind} zones"
        ));
    }
    if o.publish_zonemd && kind != ZoneKind::Primary {
        return Err(format!(
            "publish_zonemd is only for primary zones, not {kind} zones"
        ));
    }
    if !kind.is_forwarder() {
        return Ok(());
    }
    let zone_ns_access = |a: TransferAccess| {
        matches!(
            a,
            TransferAccess::AllowOnlyZoneNameServers
                | TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl
        )
    };
    if matches!(
        o.query_access,
        QueryAccess::AllowOnlyZoneNameServers
            | QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl
    ) {
        return Err(format!(
            "query_access {} is invalid for {kind} zones",
            o.query_access.as_str()
        ));
    }
    if zone_ns_access(o.update) {
        return Err(format!(
            "update {} is invalid for {kind} zones",
            o.update.as_str()
        ));
    }
    if kind == ZoneKind::Forwarder {
        if zone_ns_access(o.zone_transfer) {
            return Err(format!(
                "zone_transfer {} is invalid for {kind} zones",
                o.zone_transfer.as_str()
            ));
        }
        if matches!(
            o.notify,
            NotifyMode::ZoneNameServers
                | NotifyMode::BothZoneAndSpecifiedNameServers
                | NotifyMode::SeparateNameServersForCatalogAndMemberZones
        ) {
            return Err(format!(
                "notify {} is invalid for {kind} zones",
                o.notify.as_str()
            ));
        }
    }
    Ok(())
}

/// `KEY=VALUE` words, each key allowed once and only from `allowed`.
fn key_values<'a>(
    words: &'a [String],
    allowed: &[&str],
) -> Result<std::collections::BTreeMap<&'a str, &'a str>, String> {
    let mut map = std::collections::BTreeMap::new();
    for word in words {
        let (k, v) = word
            .split_once('=')
            .ok_or_else(|| format!("expected KEY=VALUE, got {word}"))?;
        if !allowed.contains(&k) {
            return Err(format!("unknown option {k}"));
        }
        if map.insert(k, v).is_some() {
            return Err(format!("option {k} given twice"));
        }
    }
    Ok(map)
}

fn number<T: std::str::FromStr>(
    map: &std::collections::BTreeMap<&str, &str>,
    key: &str,
    default: T,
) -> Result<T, String> {
    map.get(key).map_or(Ok(default), |v| {
        v.parse().map_err(|_| format!("invalid {key}: {v}"))
    })
}

/// The algorithm chosen by `algorithm=`, `curve=` and `hash=`.
fn algorithm_of(
    o: &std::collections::BTreeMap<&str, &str>,
    nsec3: bool,
) -> Result<Algorithm, String> {
    let lower = |k: &str, d: &str| o.get(k).unwrap_or(&d).to_ascii_lowercase();
    let algorithm = lower("algorithm", "ecdsa");
    if algorithm != "rsa" && o.contains_key("hash") {
        return Err("hash applies to RSA only".into());
    }
    if algorithm == "rsa" && o.contains_key("curve") {
        return Err("curve does not apply to RSA".into());
    }
    Ok(match algorithm.as_str() {
        "rsa" => match lower("hash", "sha256").as_str() {
            // RFC 5155 section 2: the NSEC3 alias of RSASHA1.
            "sha1" if nsec3 => Algorithm::RSASHA1_NSEC3_SHA1,
            "sha1" => Algorithm::RSASHA1,
            "sha256" => Algorithm::RSASHA256,
            "sha512" => Algorithm::RSASHA512,
            h => return Err(format!("unsupported RSA hash {h} (sha1, sha256 or sha512)")),
        },
        "ecdsa" => match lower("curve", "p256").as_str() {
            "p256" => Algorithm::ECDSAP256SHA256,
            "p384" => Algorithm::ECDSAP384SHA384,
            c => return Err(format!("unsupported ECDSA curve {c} (p256 or p384)")),
        },
        "eddsa" => match lower("curve", "ed25519").as_str() {
            "ed25519" => Algorithm::ED25519,
            "ed448" => Algorithm::ED448,
            c => return Err(format!("unsupported EdDSA curve {c} (ed25519 or ed448)")),
        },
        a => return Err(format!("unsupported algorithm {a} (rsa, ecdsa or eddsa)")),
    })
}

fn is_rsa(alg: Algorithm) -> bool {
    matches!(
        alg,
        Algorithm::RSASHA1
            | Algorithm::RSASHA1_NSEC3_SHA1
            | Algorithm::RSASHA256
            | Algorithm::RSASHA512
    )
}

/// The KSK and ZSK for `zone dnssec sign`.
fn generate_keys(
    o: &std::collections::BTreeMap<&str, &str>,
    nsec3: bool,
) -> Result<(SigningKey, SigningKey), String> {
    let alg = algorithm_of(o, nsec3)?;
    let gen_key = |key: &str, default: usize| -> Result<SigningKey, String> {
        if is_rsa(alg) {
            SigningKey::generate_with_size(alg, number(o, key, default)?)
        } else if o.contains_key(key) {
            return Err("key sizes apply to RSA only".into());
        } else {
            SigningKey::generate(alg)
        }
        .map_err(|e| e.to_string())
    };
    Ok((gen_key("ksk_size", 2048)?, gen_key("zsk_size", 1024)?))
}

/// The `zone dnssec` actions.
pub const DNSSEC_ACTIONS: &[&str] = &[
    "sign",
    "unsign",
    "cancel-unsign",
    "nsec",
    "nsec3",
    "nsec3-params",
    "dnskey-ttl",
    "ds",
    "generate",
    "import",
    "publish",
    "delete-key",
    "activate",
    "rollover",
    "retire",
    "rollover-days",
];

/// What a DNSSEC action did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnssecOutcome {
    /// For people (and the CLI's output).
    pub message: String,
    /// The zone changed (`ds` only reads).
    pub changed: bool,
}

/// Runs a DNSSEC action on a primary zone (the `zone dnssec` words: `sign` with `KEY=VALUE`
/// options, `retire` with a key tag, ...). Key generation for RSA can take seconds.
pub fn dnssec(
    zones: &mut AuthZones,
    name: &Name,
    action: &str,
    rest: &[String],
) -> Result<DnssecOutcome, String> {
    let name = name.clone();
    let verb = action;
    let action = Some(action);
    if !matches!(
        action,
        Some(
            "sign"
                | "unsign"
                | "cancel-unsign"
                | "nsec"
                | "nsec3"
                | "nsec3-params"
                | "dnskey-ttl"
                | "ds"
                | "generate"
                | "import"
                | "publish"
                | "delete-key"
                | "activate"
                | "rollover"
                | "retire"
                | "rollover-days"
        )
    ) {
        return Err(format!(
            "unknown DNSSEC action (one of {})",
            DNSSEC_ACTIONS.join(", ")
        ));
    }
    let message = match action {
        Some("sign") => {
            let o = key_values(
                rest,
                &[
                    "algorithm",
                    "curve",
                    "hash",
                    "ksk_size",
                    "zsk_size",
                    "nx_proof",
                    "iterations",
                    "salt_length",
                    "dnskey_ttl",
                    "zsk_rollover_days",
                    "ksk_rollover_days",
                    "keys",
                ],
            )?;
            let csk = match o.get("keys").map(|k| k.to_ascii_lowercase()).as_deref() {
                None | Some("ksk+zsk") => false,
                Some("csk") => true,
                Some(k) => return Err(format!("unsupported keys {k} (ksk+zsk or csk)")),
            };
            if csk && (o.contains_key("zsk_size") || o.contains_key("zsk_rollover_days")) {
                return Err("zsk_size and zsk_rollover_days do not apply to keys=csk".into());
            }
            let nsec3 = match o.get("nx_proof").map(|p| p.to_ascii_lowercase()).as_deref() {
                None | Some("nsec") => false,
                Some("nsec3") => true,
                Some(p) => return Err(format!("unsupported nx_proof {p} (nsec or nsec3)")),
            };
            if !nsec3 && (o.contains_key("iterations") || o.contains_key("salt_length")) {
                return Err("iterations and salt_length apply to nx_proof=nsec3 only".into());
            }
            let proof = if nsec3 {
                NxProof::nsec3(number(&o, "iterations", 0)?, number(&o, "salt_length", 0)?)
                    .map_err(|e| e.to_string())?
            } else {
                NxProof::Nsec
            };
            let (ksk, zsk) = generate_keys(&o, nsec3)?;
            let ksk_days = number(&o, "ksk_rollover_days", 0)?;
            let keys = if csk {
                let mut k = ZoneKey::new(ksk, KeyType::Combined);
                k.rollover_days = ksk_days;
                vec![k]
            } else {
                let mut k = ZoneKey::new(ksk, KeyType::KeySigning);
                k.rollover_days = ksk_days;
                let mut z = ZoneKey::new(zsk, KeyType::ZoneSigning);
                z.rollover_days = number(&o, "zsk_rollover_days", 30)?;
                vec![k, z]
            };
            zones
                .sign_zone(&name, keys, number(&o, "dnskey_ttl", 3600)?, proof)
                .map_err(|e| e.to_string())?;
            format!(
                "signed {name}; these DS records go to the parent once the key is ready (parents \
                 that scan for CDS/CDNSKEY pick them up by themselves):\n{}{}",
                ds_text(zones, &name),
                rfc9276_note(&o)
            )
        }
        Some("unsign") => {
            let o = key_values(rest, &["now"])?;
            if matches!(
                o.get("now").map(|v| v.to_ascii_lowercase()).as_deref(),
                Some("yes" | "true")
            ) {
                zones.unsign_zone(&name).map_err(|e| e.to_string())?;
                format!("unsigned {name} at once; remove its DS records from the parent zone")
            } else {
                zones.begin_unsign(&name).map_err(|e| e.to_string())?;
                format!(
                    "{name} now publishes RFC 8078 delete CDS/CDNSKEY records; netronymd unsigns it \
                     once the parent has removed the DS (remove it by hand if the parent does not \
                     scan for CDS), or use `zone dnssec cancel-unsign {name}`"
                )
            }
        }
        Some("cancel-unsign") => {
            key_values(rest, &[])?;
            zones.cancel_unsign(&name).map_err(|e| e.to_string())?;
            format!("{name} stays signed")
        }
        Some("nsec") => {
            key_values(rest, &[])?;
            zones.convert_to_nsec(&name).map_err(|e| e.to_string())?;
            format!("{name} now uses NSEC")
        }
        Some(a @ ("nsec3" | "nsec3-params")) => {
            let o = key_values(rest, &["iterations", "salt_length"])?;
            let (iterations, salt) = (number(&o, "iterations", 0)?, number(&o, "salt_length", 0)?);
            if a == "nsec3" {
                zones.convert_to_nsec3(&name, iterations, salt)
            } else {
                zones.update_nsec3_parameters(&name, iterations, salt)
            }
            .map_err(|e| e.to_string())?;
            format!(
                "{name} now uses NSEC3 with {iterations} iterations and a {salt}-byte salt{}",
                rfc9276_note(&o)
            )
        }
        Some("dnskey-ttl") => {
            let ttl = match rest {
                [t] => t.parse().map_err(|_| format!("invalid TTL {t}"))?,
                _ => {
                    return Err(format!("wrong arguments for {}", verb));
                }
            };
            zones
                .update_dnskey_ttl(&name, ttl)
                .map_err(|e| e.to_string())?;
            format!("DNSKEY TTL of {name} is now {ttl}")
        }
        Some("generate") => {
            let (kind, opts) = rest.split_first().ok_or("generate needs ksk, zsk or csk")?;
            let key_type = match kind.as_str() {
                "ksk" => KeyType::KeySigning,
                "zsk" => KeyType::ZoneSigning,
                "csk" => KeyType::Combined,
                k => return Err(format!("expected ksk, zsk or csk, got {k}")),
            };
            let o = key_values(
                opts,
                &["algorithm", "curve", "hash", "size", "rollover_days"],
            )?;
            let nsec3 =
                zones.apex(&name).map(|a| a.dnssec_status) == Some(DnssecStatus::SignedWithNsec3);
            let alg = algorithm_of(&o, nsec3)?;
            let bits = if is_rsa(alg) {
                Some(number(&o, "size", 2048)?)
            } else if o.contains_key("size") {
                return Err("size applies to RSA only".into());
            } else {
                None
            };
            let default_days = if key_type == KeyType::ZoneSigning {
                30
            } else {
                0
            };
            let days = number(&o, "rollover_days", default_days)?;
            let tag = zones
                .generate_key(&name, key_type, alg, bits, days)
                .map_err(|e| e.to_string())?;
            format!(
                "generated {} {tag} (algorithm {}); publish it with `zone dnssec publish {name}`",
                key_type.as_str(),
                alg.0
            )
        }
        Some("import") => {
            let (kind, opts) = rest.split_first().ok_or("import needs ksk, zsk or csk")?;
            let key_type = match kind.as_str() {
                "ksk" => KeyType::KeySigning,
                "zsk" => KeyType::ZoneSigning,
                "csk" => KeyType::Combined,
                k => return Err(format!("expected ksk, zsk or csk, got {k}")),
            };
            let o = key_values(
                opts,
                &["algorithm", "curve", "hash", "rollover_days", "pem"],
            )?;
            let nsec3 =
                zones.apex(&name).map(|a| a.dnssec_status) == Some(DnssecStatus::SignedWithNsec3);
            let alg = algorithm_of(&o, nsec3)?;
            let pem = o.get("pem").ok_or("import needs the key (pem=...)")?;
            let key = SigningKey::from_pem(alg, pem).map_err(|e| format!("the key: {e}"))?;
            let default_days = if key_type == KeyType::ZoneSigning {
                30
            } else {
                0
            };
            let days = number(&o, "rollover_days", default_days)?;
            let tag = zones
                .import_key(&name, key_type, key, days)
                .map_err(|e| e.to_string())?;
            format!(
                "imported {} {tag} (algorithm {}); publish it with `zone dnssec publish {name}`",
                key_type.as_str(),
                alg.0
            )
        }
        Some("publish") => {
            key_values(rest, &[])?;
            let tags = zones
                .publish_generated_keys(&name)
                .map_err(|e| e.to_string())?;
            format!("published DNSKEYs {tags:?} in {name}")
        }
        Some(a @ ("delete-key" | "activate" | "rollover" | "retire")) => {
            let tag: u16 = match rest {
                [t] => t.parse().map_err(|_| format!("invalid key tag {t}"))?,
                _ => {
                    return Err(format!("wrong arguments for {}", verb));
                }
            };
            match a {
                "delete-key" => {
                    zones.delete_key(&name, tag).map_err(|e| e.to_string())?;
                    format!("deleted key {tag}")
                }
                "activate" => {
                    zones.activate_ksk(&name, tag).map_err(|e| e.to_string())?;
                    format!("activated KSK {tag}")
                }
                "rollover" => {
                    let new = zones.rollover_key(&name, tag).map_err(|e| e.to_string())?;
                    format!("key {tag} rolls over to the new key {new}, now published")
                }
                _ => {
                    // Offline: the parent's timings come from a parent zone hosted here, else
                    // one-day defaults.
                    let parent = ParentTimings::local(zones, &name);
                    zones
                        .retire_key(&name, tag, parent)
                        .map_err(|e| e.to_string())?;
                    format!("retired key {tag}")
                }
            }
        }
        Some("rollover-days") => {
            let (tag, days): (u16, u16) = match rest {
                [t, d] => (
                    t.parse().map_err(|_| format!("invalid key tag {t}"))?,
                    d.parse()
                        .map_err(|_| format!("invalid number of days {d}"))?,
                ),
                _ => {
                    return Err(format!("wrong arguments for {}", verb));
                }
            };
            zones
                .set_key_rollover_days(&name, tag, days)
                .map_err(|e| e.to_string())?;
            format!("key {tag} rolls over every {days} days (0: never)")
        }
        _ => {
            key_values(rest, &[])?;
            if !zones.signs(&name) {
                return Err(format!("{name} is not signed here"));
            }
            return Ok(DnssecOutcome {
                message: ds_text(zones, &name),
                changed: false,
            });
        }
    };
    Ok(DnssecOutcome {
        message,
        changed: true,
    })
}

/// RFC 9276 section 3.1: NSEC3 SHOULD use 0 extra iterations and no salt; validators may treat
/// higher iteration counts as insecure.
fn rfc9276_note(o: &std::collections::BTreeMap<&str, &str>) -> String {
    let set = |k: &str| {
        o.get(k)
            .is_some_and(|v| v.parse::<u32>().is_ok_and(|n| n > 0))
    };
    if set("iterations") || set("salt_length") {
        "\nnote: RFC 9276 recommends 0 iterations and no salt for NSEC3; validators may treat \
         higher iteration counts as insecure"
            .into()
    } else {
        String::new()
    }
}

pub fn ds_text(zones: &AuthZones, zone: &Name) -> String {
    // The DNSKEY TTL; the parent zone picks its own TTL in the end.
    let ttl = zones
        .get_rrset(zone, zone, netronym_proto::Rtype::DNSKEY)
        .and_then(|s| s.records().first())
        .map_or(3600, |r| r.ttl);
    zones
        .ds_records(zone, ttl)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}
