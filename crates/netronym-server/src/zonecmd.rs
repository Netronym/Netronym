//! `netronymd zone ...`: zone store management from the command line.
//!
//! These commands edit the zone store directly, so the ones that write need the server to be
//! stopped: they take the store lock, which a running server holds, and refuse to run otherwise
//! (a running server keeps its own copy and would overwrite the files on its next save).

use std::io::Write;
use std::path::Path;

use netronym_proto::{Name, ResourceRecord};
use netronym_zone::auth::{AuthZones, DnssecStatus};
use netronym_zone::options::ZoneKind;
use netronym_zone::record::RecordInfo;
use netronym_zone::store::{OptionsDoc, ZoneStore};
use netronym_zone::zone_file::{ParseOptions, parse_file};
use serde::Deserialize;

use crate::Config;
use crate::config::ZoneOptionsConfig;
use crate::zoneops;

pub const USAGE: &str = "zone commands (list, show and export work any time; the others need
netronymd to be stopped and refuse to run while it holds the zone store):
  netronymd [--config FILE] zone list
  netronymd [--config FILE] zone show NAME
  netronymd [--config FILE] zone import NAME FILE [--replace]
  netronymd [--config FILE] zone create NAME primary [OPTION=VALUE...]
  netronymd [--config FILE] zone create NAME secondary|stub|secondary-forwarder|secondary-catalog primary_name_servers=[...] [OPTION=VALUE...]
  netronymd [--config FILE] zone create NAME catalog [OPTION=VALUE...]   (members join with catalog=NAME)
  netronymd [--config FILE] zone create NAME forwarder [forwarder=\"PROTOCOL ADDRESS\"] [OPTION=VALUE...]
  netronymd [--config FILE] zone export NAME
  netronymd [--config FILE] zone delete NAME
  netronymd [--config FILE] zone convert NAME primary|forwarder|catalog
                (secondary → primary or forwarder, secondary forwarder → forwarder or primary,
                secondary catalog → catalog with its members, primary ↔ forwarder)
  netronymd [--config FILE] zone set NAME OPTION=VALUE...   (options as in [[zone]])
  netronymd [--config FILE] zone add NAME RECORD...          (e.g. \"www 300 A 192.0.2.1\")
  netronymd [--config FILE] zone remove NAME RECORD...
  netronymd [--config FILE] zone dnssec sign NAME [keys=ksk+zsk|csk] [algorithm=ecdsa|rsa|eddsa]
                [curve=p256|p384|ed25519|ed448] [hash=sha1|sha256|sha512] [ksk_size=BITS]
                [zsk_size=BITS] [nx_proof=nsec|nsec3] [iterations=N] [salt_length=N]
                [dnskey_ttl=SECONDS] [zsk_rollover_days=N] [ksk_rollover_days=N]
  netronymd [--config FILE] zone dnssec unsign NAME [now=yes]  (default: publish RFC 8078 delete
                CDS/CDNSKEY and unsign once the parent has removed the DS)
  netronymd [--config FILE] zone dnssec cancel-unsign NAME
  netronymd [--config FILE] zone dnssec nsec NAME
  netronymd [--config FILE] zone dnssec nsec3 NAME [iterations=N] [salt_length=N]
  netronymd [--config FILE] zone dnssec nsec3-params NAME [iterations=N] [salt_length=N]
  netronymd [--config FILE] zone dnssec dnskey-ttl NAME SECONDS
  netronymd [--config FILE] zone dnssec ds NAME              (DS records for the parent zone)
  netronymd [--config FILE] zone dnssec generate NAME ksk|zsk|csk [algorithm=... curve=... hash=...]
                [size=BITS] [rollover_days=N]                 (a key in the Generated state)
  netronymd [--config FILE] zone dnssec import NAME ksk|zsk|csk file=KEY.pem [algorithm=... curve=...
                hash=...] [rollover_days=N]                   (your own PKCS#8/PKCS#1/SEC1 key)
  netronymd [--config FILE] zone dnssec publish NAME          (publish every Generated key)
  netronymd [--config FILE] zone dnssec delete-key NAME TAG   (only Generated keys)
  netronymd [--config FILE] zone dnssec activate NAME TAG     (a Ready KSK, without the DS check)
  netronymd [--config FILE] zone dnssec rollover NAME TAG
  netronymd [--config FILE] zone dnssec retire NAME TAG
  netronymd [--config FILE] zone dnssec rollover-days NAME TAG DAYS
Key states then advance on netronymd's DNSSEC timer (every 15 minutes): a KSK becomes Active
once the parent publishes its DS (CDS/CDNSKEY announce it to parents that scan for them).";

fn w(out: &mut dyn Write, s: String) -> Result<(), String> {
    writeln!(out, "{s}").map_err(|e| e.to_string())
}

fn store(config: &Config) -> Result<ZoneStore, String> {
    ZoneStore::open(config.zones_dir()).map_err(|e| e.to_string())
}

fn load(config: &Config, store: &ZoneStore) -> Result<AuthZones, String> {
    let mut zones = config
        .load_all_zones(Some(store))
        .map(|(z, _)| z)
        .map_err(|e| e.to_string())?;
    zones.begin_capture();
    Ok(zones)
}

/// What a write command did, for the change history.
#[derive(Default)]
struct Written {
    wrote: bool,
    captured: Vec<netronym_zone::auth::Captured>,
}

thread_local! {
    static WRITTEN: std::cell::RefCell<Written> = std::cell::RefCell::new(Written::default());
}

fn note_written(captured: Vec<netronym_zone::auth::Captured>) {
    WRITTEN.with(|w| {
        let mut w = w.borrow_mut();
        w.wrote = true;
        w.captured.extend(captured);
    });
}

/// Saves `name`, remembering the record changes made so far for the change history.
fn persist(store: &ZoneStore, zones: &mut AuthZones, name: &Name) -> Result<(), String> {
    note_written(zones.take_capture());
    zones.begin_capture();
    store.save(zones, name).map_err(|e| e.to_string())
}

/// A zone in the store that may be edited here.
fn store_zone(config: &Config, args: &[String]) -> Result<(ZoneStore, AuthZones, Name), String> {
    let name = zone_arg(args, 1)?;
    if config
        .zones
        .iter()
        .any(|z| Config::zone_name(&z.name).ok().as_ref() == Some(&name))
    {
        return Err(format!(
            "{name} is a configured zone file; edit the file or its [[zone]] entry instead"
        ));
    }
    let store = store(config)?;
    let zones = load(config, &store)?;
    if zones.apex(&name).is_none() {
        return Err(format!("no such zone: {name}"));
    }
    Ok((store, zones, name))
}

/// Parses `OPTION=VALUE` words into zone options. Values are TOML (`["a", "b"]`, `true`); bare
/// words are taken as strings.
fn parse_options(words: &[String]) -> Result<ZoneOptionsConfig, String> {
    let mut table = toml::Table::new();
    for w in words {
        let (k, v) = w
            .split_once('=')
            .ok_or_else(|| format!("expected OPTION=VALUE, got {w:?}"))?;
        let (k, v) = (k.trim(), v.trim());
        let value = match toml::from_str::<toml::Table>(&format!("v = {v}")) {
            Ok(mut t) => t.remove("v").unwrap_or(toml::Value::String(v.into())),
            Err(_) => toml::Value::String(v.into()),
        };
        table.insert(k.to_string(), value);
    }
    ZoneOptionsConfig::deserialize(table).map_err(|e| e.to_string())
}

fn records(zone: &Name, words: &[String]) -> Result<Vec<ResourceRecord>, String> {
    if words.is_empty() {
        return Err("no records given".into());
    }
    words
        .iter()
        .map(|w| {
            ResourceRecord::parse(w, zone, 3600).map_err(|e| format!("invalid record {w:?}: {e}"))
        })
        .collect()
}

fn zone_arg(args: &[String], i: usize) -> Result<Name, String> {
    let s = args.get(i).ok_or("missing zone name")?;
    Config::zone_name(s).map_err(|e| e.to_string())
}

/// Runs a `zone` subcommand; `args` are the words after `zone`. Commands that write take the
/// store lock, so they fail while netronymd runs; `list`, `show` and `export` only read.
pub fn run(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    WRITTEN.with(|w| *w.borrow_mut() = Written::default());
    let result = run_command(config, args, out);
    let written = WRITTEN.with(|w| std::mem::take(&mut *w.borrow_mut()));
    if result.is_ok() && written.wrote {
        record(config, args, written);
    }
    result
}

/// The command line with key material left out.
fn command_line(args: &[String]) -> String {
    let words: Vec<String> = args
        .iter()
        .map(|a| match a.split_once('=') {
            Some((k @ ("pem" | "file"), _)) => format!("{k}=********"),
            _ => a.clone(),
        })
        .collect();
    format!("zone {}", words.join(" "))
}

/// Writes the change history entry of a write command (a history that cannot be opened is
/// only warned about).
fn record(config: &Config, args: &[String], written: Written) {
    use crate::audit::{Actor, ActorKind, AuditLog, Change, Via, os_user, records};
    let audit = match AuditLog::open(&config.data_dir, &config.audit) {
        Ok(a) => a,
        Err(e) => {
            tracing::warn!(error = %e, "the change was not recorded in the change history");
            return;
        }
    };
    let command = match args.first().map(String::as_str) {
        Some("dnssec") => {
            format!("dnssec.{}", args.get(1).map_or("", String::as_str)).replace('-', "_")
        }
        Some(c) => c.to_string(),
        None => return,
    };
    let target = args
        .get(if command.starts_with("dnssec.") { 2 } else { 1 })
        .cloned()
        .unwrap_or_default();
    let mut changes: Vec<Change> = written
        .captured
        .into_iter()
        .map(|c| {
            let (added, removed, truncated) = records(&c.added, &c.removed);
            Change::Zone {
                zone: c.zone.to_string(),
                added,
                removed,
                truncated,
            }
        })
        .collect();
    changes.push(Change::Note {
        text: command_line(args),
    });
    audit.record(
        Actor::new(ActorKind::Cli, os_user(), Via::Cli),
        &format!("zones.cli.{command}"),
        &target,
        changes,
        serde_json::Map::new(),
    );
}

fn run_command(config: &Config, args: &[String], out: &mut dyn Write) -> Result<(), String> {
    let _lock = match args.first().map(String::as_str) {
        Some("list" | "show" | "export") | None => None,
        Some(_) => Some(store(config)?.lock().map_err(|e| e.to_string())?),
    };
    match args.first().map(String::as_str) {
        Some("list") => {
            let store = store(config)?;
            let zones = load(config, &store)?;
            let file_zones: Vec<Name> = config
                .zones
                .iter()
                .filter_map(|z| Config::zone_name(&z.name).ok())
                .collect();
            for name in zones.zone_names().cloned().collect::<Vec<_>>() {
                let Some(apex) = zones.apex(&name) else {
                    continue;
                };
                let source = if file_zones.contains(&name) {
                    "file"
                } else {
                    "store"
                };
                let serial = apex.soa_data().map_or(0, |s| s.serial);
                w(
                    out,
                    format!(
                        "{name}\t{}\t{source}\tserial={serial}\trecords={}{}",
                        apex.kind,
                        zones.zone_records(&name).len(),
                        if apex.data.disabled() {
                            "\tdisabled"
                        } else {
                            ""
                        }
                    ),
                )?;
            }
            Ok(())
        }
        Some("import") => {
            let name = zone_arg(args, 1)?;
            let file = args.get(2).ok_or("missing zone file")?;
            let replace = match args.get(3).map(String::as_str) {
                None => false,
                Some("--replace") => true,
                Some(o) => return Err(format!("unknown option {o}")),
            };
            if config
                .zones
                .iter()
                .any(|z| Config::zone_name(&z.name).ok().as_ref() == Some(&name))
            {
                return Err(format!(
                    "{name} is a configured zone file; remove it from the configuration first"
                ));
            }
            let store = store(config)?;
            let mut zones = load(config, &store)?;
            if zones.apex(&name).is_some() {
                if !replace {
                    return Err(format!("zone {name} already exists (use --replace)"));
                }
                zones.remove_zone(&name);
            }
            let entries = parse_file(
                Path::new(file),
                &ParseOptions {
                    origin: Some(name.clone()),
                    default_ttl: 0,
                },
            )
            .map_err(|e| e.to_string())?;
            zones
                .load_primary(&name, entries)
                .map_err(|e| e.to_string())?;
            let lines = zones
                .zone_records(&name)
                .into_iter()
                .map(|(r, _)| r.to_string())
                .collect();
            note_written(vec![netronym_zone::auth::Captured {
                zone: name.clone(),
                added: lines,
                removed: Vec::new(),
            }]);
            persist(&store, &mut zones, &name)?;
            w(
                out,
                format!(
                    "imported {name} ({} records) into {}",
                    zones.zone_records(&name).len(),
                    store.path_for(&name).display()
                ),
            )
        }
        Some("export") => {
            let name = zone_arg(args, 1)?;
            let store = store(config)?;
            let zones = load(config, &store)?;
            write!(out, "{}", zoneops::export_zone_file(&zones, &name)?).map_err(|e| e.to_string())
        }
        Some("delete") => {
            let name = zone_arg(args, 1)?;
            let store = store(config)?;
            if !store.path_for(&name).exists() {
                return Err(format!("zone {name} is not in the zone store"));
            }
            let mut zones = load(config, &store)?;
            let d = zoneops::delete_zone(&mut zones, &name)?;
            note_written(Vec::new());
            for m in d.released.iter().chain(&d.catalogs) {
                store.save(&zones, m).map_err(|e| e.to_string())?;
            }
            for m in d.deleted.iter().chain(std::iter::once(&name)) {
                store.delete(m).map_err(|e| e.to_string())?;
            }
            w(out, format!("deleted {name}"))
        }
        Some("convert") => {
            let name = zone_arg(args, 1)?;
            let kind = args
                .get(2)
                .and_then(|k| zoneops::parse_kind(k))
                .ok_or("zone convert NAME primary|forwarder|catalog")?;
            let store = store(config)?;
            if !store.path_for(&name).exists() {
                return Err(format!("zone {name} is not in the zone store"));
            }
            let mut zones = load(config, &store)?;
            let (converted, changed) =
                zoneops::convert_zone(&mut zones, &name, kind, &config.primary_zone_defaults())?;
            note_written(zones.take_capture());
            for z in &changed {
                store.save(&zones, z).map_err(|e| e.to_string())?;
            }
            for (z, k) in &converted.zones {
                w(out, format!("converted {z} to a {k} zone"))?;
            }
            for z in &converted.unsigned {
                w(
                    out,
                    format!("{z} is unsigned now: sign it again (zone dnssec sign {z})"),
                )?;
            }
            Ok(())
        }
        Some("create") => {
            let name = zone_arg(args, 1)?;
            let kind = match args.get(2).map(String::as_str) {
                Some("primary") => ZoneKind::Primary,
                Some("secondary") => ZoneKind::Secondary,
                Some("stub") => ZoneKind::Stub,
                Some("forwarder") => ZoneKind::Forwarder,
                Some("secondary-forwarder") => ZoneKind::SecondaryForwarder,
                Some("catalog") => ZoneKind::Catalog,
                Some("secondary-catalog") => ZoneKind::SecondaryCatalog,
                _ => {
                    return Err(
                        "zone create NAME primary|secondary|stub|forwarder|secondary-forwarder|\
                                catalog|secondary-catalog ..."
                            .into(),
                    );
                }
            };
            if config
                .zones
                .iter()
                .any(|z| Config::zone_name(&z.name).ok().as_ref() == Some(&name))
            {
                return Err(format!("{name} is a configured zone file"));
            }
            let store = store(config)?;
            let mut zones = load(config, &store)?;
            if zones.apex(&name).is_some() {
                return Err(format!("zone {name} already exists"));
            }
            // forwarder="PROTOCOL ADDRESS [DNSSEC PROXY ...]" (FWD record data) for the apex.
            let (fwd, rest): (Vec<&String>, Vec<&String>) =
                args[3..].iter().partition(|a| a.starts_with("forwarder="));
            let rest: Vec<String> = rest.into_iter().cloned().collect();
            let fwd = fwd.first().map(|a| a.trim_start_matches("forwarder="));
            let opts = parse_options(&rest)?;
            let catalogs = if kind.is_refreshed() {
                if fwd.is_some() {
                    return Err("forwarder applies to forwarder zones only".into());
                }
                let options = zoneops::new_zone_options(&zones, kind, &opts)?;
                // The server probes the primary and transfers the zone when it starts.
                let soa = ResourceRecord::parse(
                    &format!("{name} 0 IN SOA {name} invalid. 0 300 60 604800 900"),
                    &Name::root(),
                    0,
                )
                .map_err(|e| e.to_string())?;
                zones
                    .create_refreshed_zone(&name, kind, soa, options)
                    .map_err(|e| e.to_string())?;
                zones.sync_all_catalogs()
            } else {
                zoneops::create_local_zone(
                    &mut zones,
                    &name,
                    kind,
                    &opts,
                    fwd,
                    &config.primary_zone_defaults(),
                )?
            };
            persist(&store, &mut zones, &name)?;
            for c in &catalogs {
                store.save(&zones, c).map_err(|e| e.to_string())?;
            }
            w(
                out,
                if kind.is_refreshed() {
                    format!("created {kind} zone {name}; it is transferred when netronymd starts")
                } else {
                    format!("created {kind} zone {name}")
                },
            )
        }
        Some("show") => {
            let name = zone_arg(args, 1)?;
            let store = store(config)?;
            let zones = load(config, &store)?;
            let apex = zones
                .apex(&name)
                .ok_or_else(|| format!("no such zone: {name}"))?;
            let doc = serde_json::to_string_pretty(&OptionsDoc::from(&apex.options))
                .map_err(|e| e.to_string())?;
            w(
                out,
                format!(
                    "zone {name} ({}){}",
                    apex.kind,
                    if apex.data.disabled() {
                        ", disabled"
                    } else {
                        ""
                    }
                ),
            )?;
            w(
                out,
                format!("serial {}", apex.soa_data().map_or(0, |s| s.serial)),
            )?;
            w(out, format!("history {} records", apex.history.len()))?;
            w(
                out,
                format!(
                    "dnssec {}",
                    match apex.dnssec_status {
                        DnssecStatus::Unsigned => "unsigned",
                        DnssecStatus::SignedWithNsec => "signed with NSEC",
                        DnssecStatus::SignedWithNsec3 => "signed with NSEC3",
                    }
                ),
            )?;
            let now = netronym_zone::record::now_secs();
            if let Some(u) = &apex.unsign {
                w(
                    out,
                    if u.ds_gone_since == 0 {
                        "  unsigning: delete CDS published, waiting for the parent to remove the DS"
                            .to_string()
                    } else {
                        format!(
                            "  unsigning: the parent removed the DS, unsigned in {}s",
                            (u.ds_gone_since + u64::from(u.ds_hold)).saturating_sub(now)
                        )
                    },
                )?;
            }
            for k in &apex.dnssec_keys {
                let mut notes = Vec::new();
                if k.retiring {
                    notes.push("retiring".to_string());
                }
                if k.state_transition_by > now {
                    notes.push(format!("next state in {}s", k.state_transition_by - now));
                }
                if k.rollover_days > 0 {
                    notes.push(format!("rollover every {} days", k.rollover_days));
                }
                w(
                    out,
                    format!(
                        "  key {} {} algorithm {} {}{}",
                        k.key_tag(),
                        k.key_type.as_str(),
                        k.algorithm().0,
                        k.state.as_str(),
                        notes.iter().map(|n| format!(", {n}")).collect::<String>()
                    ),
                )?;
            }
            if apex.kind.is_refreshed() {
                let now = netronym_zone::record::now_secs();
                let state = match apex.expiry {
                    None => "never refreshed".to_string(),
                    Some(e) if e < now => format!("expired {}s ago", now - e),
                    Some(e) => format!("expires in {}s", e - now),
                };
                w(out, format!("refresh {state}"))?;
            }
            w(out, format!("options {doc}"))
        }
        Some("set") => {
            let (store, mut zones, name) = store_zone(config, args)?;
            let opts = parse_options(&args[2..])?;
            let catalogs = zoneops::set_zone_options(&mut zones, &name, &opts)?;
            persist(&store, &mut zones, &name)?;
            for c in &catalogs {
                store.save(&zones, c).map_err(|e| e.to_string())?;
            }
            w(out, format!("updated options of {name}"))
        }
        Some("add") => {
            let (store, mut zones, name) = store_zone(config, args)?;
            let mut added = 0;
            for r in records(&name, &args[2..])? {
                if zones
                    .add_record(&name, r, RecordInfo::new())
                    .map_err(|e| e.to_string())?
                {
                    added += 1;
                }
            }
            persist(&store, &mut zones, &name)?;
            w(
                out,
                format!(
                    "added {added} record(s) to {name}, serial {}",
                    zones
                        .apex(&name)
                        .and_then(|a| a.soa_data())
                        .map_or(0, |s| s.serial)
                ),
            )
        }
        Some("remove") => {
            let (store, mut zones, name) = store_zone(config, args)?;
            let mut removed = 0;
            for r in records(&name, &args[2..])? {
                if zones
                    .delete_record(&name, &r.name, r.rtype, &r.rdata)
                    .map_err(|e| e.to_string())?
                {
                    removed += 1;
                }
            }
            persist(&store, &mut zones, &name)?;
            w(
                out,
                format!(
                    "removed {removed} record(s) from {name}, serial {}",
                    zones
                        .apex(&name)
                        .and_then(|a| a.soa_data())
                        .map_or(0, |s| s.serial)
                ),
            )
        }
        Some("dnssec") => {
            let action = args.get(1).map(String::as_str).unwrap_or_default();
            if !zoneops::DNSSEC_ACTIONS.contains(&action) {
                return Err(USAGE.to_string());
            }
            let (store, mut zones, name) = store_zone(config, &args[1..])?;
            let mut words = args[3..].to_vec();
            for w in &mut words {
                if let Some(path) = w.strip_prefix("file=") {
                    let pem = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                    *w = format!("pem={pem}");
                }
            }
            let outcome = zoneops::dnssec(&mut zones, &name, action, &words)?;
            if outcome.changed {
                persist(&store, &mut zones, &name)?;
            }
            w(out, outcome.message)
        }
        _ => Err(USAGE.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_ok(config: &Config, args: &[&str]) -> String {
        let args: Vec<String> = args.iter().map(ToString::to_string).collect();
        let mut out = Vec::new();
        run(config, &args, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn writes_refused_while_the_server_holds_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("netronym.toml");
        std::fs::write(
            dir.path().join("a.zone"),
            "$TTL 300\n@ SOA ns hostmaster 5 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\n",
        )
        .unwrap();
        let cfg = Config::from_toml("data_dir = \"data\"\n", &cfg_path).unwrap();
        let zone_file = dir.path().join("a.zone").display().to_string();
        run_ok(&cfg, &["import", "a.test", &zone_file]);
        let server = store(&cfg).unwrap().lock().unwrap();
        let args: Vec<String> = ["add", "a.test", "www 300 A 192.0.2.2"]
            .iter()
            .map(ToString::to_string)
            .collect();
        let err = run(&cfg, &args, &mut Vec::new()).unwrap_err();
        assert!(err.contains("in use by a running netronymd"), "{err}");
        // Reading still works.
        assert!(run_ok(&cfg, &["show", "a.test"]).contains("serial 5"));
        drop(server);
        run(&cfg, &args, &mut Vec::new()).unwrap();
    }

    #[test]
    fn write_commands_are_recorded_for_the_change_history() {
        use crate::audit::{ActorKind, AuditLog, Change, Query};
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("netronym.toml");
        std::fs::write(
            dir.path().join("a.zone"),
            "$TTL 300\n@ SOA ns hostmaster 5 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\n",
        )
        .unwrap();
        let cfg = Config::from_toml("data_dir = \"data\"\n", &cfg_path).unwrap();
        std::fs::create_dir_all(&cfg.data_dir).unwrap();
        let zone_file = dir.path().join("a.zone").display().to_string();
        run_ok(&cfg, &["import", "a.test", &zone_file]);
        run_ok(&cfg, &["add", "a.test", "www 300 A 192.0.2.2"]);
        run_ok(&cfg, &["show", "a.test"]);
        let log = AuditLog::open(&cfg.data_dir, &cfg.audit).unwrap();
        let e = log
            .query(&Query {
                include_sync: true,
                ..Query::default()
            })
            .unwrap()
            .entries;
        assert_eq!(
            e.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["zones.cli.add", "zones.cli.import"],
            "reading records nothing"
        );
        assert_eq!(
            (e[0].actor.kind, e[0].target.as_str()),
            (ActorKind::Cli, "a.test")
        );
        assert!(!e[0].actor.name.is_empty());
        assert!(
            matches!(&e[0].changes[0], Change::Zone { added, .. } if added == &["www.a.test. 300 IN A 192.0.2.2"])
        );
        assert!(
            matches!(&e[0].changes[1], Change::Note { text } if text == "zone add a.test www 300 A 192.0.2.2")
        );
    }

    #[test]
    fn dnssec_commands() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("netronym.toml");
        std::fs::write(
            dir.path().join("s.zone"),
            "$TTL 300\n@ SOA ns hostmaster 5 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1\n",
        )
        .unwrap();
        let cfg = Config::from_toml("data_dir = \"data\"\n", &cfg_path).unwrap();
        let zone_file = dir.path().join("s.zone").display().to_string();
        run_ok(&cfg, &["import", "s.test", &zone_file]);
        let fail = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(ToString::to_string).collect();
            run(&cfg, &args, &mut Vec::new()).unwrap_err()
        };
        assert!(fail(&["dnssec", "ds", "s.test"]).contains("not signed"));
        assert!(fail(&["dnssec", "sign", "s.test", "algorithm=dsa"]).contains("unsupported"));
        assert!(
            fail(&["dnssec", "sign", "s.test", "curve=p384", "ksk_size=2048"]).contains("RSA only")
        );
        assert!(fail(&["dnssec", "sign", "s.test", "iterations=1"]).contains("nsec3 only"));
        assert!(fail(&["dnssec", "sign", "s.test", "bogus=1"]).contains("unknown option"));

        let out = run_ok(
            &cfg,
            &[
                "dnssec",
                "sign",
                "s.test",
                "algorithm=eddsa",
                "nx_proof=nsec3",
                "salt_length=8",
                "dnskey_ttl=7200",
            ],
        );
        assert!(out.contains("s.test. 7200 IN DS "), "{out}");
        assert!(
            out.contains("RFC 9276"),
            "a salt draws the RFC 9276 note: {out}"
        );
        let shown = run_ok(&cfg, &["show", "s.test"]);
        assert!(shown.contains("dnssec signed with NSEC3"), "{shown}");
        assert!(shown.contains(" ksk algorithm 15 published"), "{shown}");
        assert!(
            shown.contains(" zsk algorithm 15 active, rollover every 30 days"),
            "{shown}"
        );
        assert_eq!(run_ok(&cfg, &["dnssec", "ds", "s.test"]).lines().count(), 2);
        assert!(fail(&["dnssec", "sign", "s.test"]).contains("already signed"));

        // Records added later are signed (the keys were persisted).
        run_ok(&cfg, &["add", "s.test", "www 300 A 192.0.2.80"]);
        let export = run_ok(&cfg, &["export", "s.test"]);
        assert!(export.contains("NSEC3PARAM"), "{export}");
        assert!(
            export
                .lines()
                .any(|l| l.starts_with("www.s.test.") && l.contains("RRSIG\tA ")
                    || l.starts_with("www.s.test.") && l.contains("RRSIG A ")),
            "{export}"
        );

        // Key management: a second ZSK generated, published, then the old ZSK rolled over.
        assert!(fail(&["dnssec", "generate", "s.test", "zsk", "size=2048"]).contains("RSA only"));
        let out = run_ok(
            &cfg,
            &["dnssec", "generate", "s.test", "zsk", "algorithm=eddsa"],
        );
        let tag = out.split_whitespace().nth(2).unwrap().to_string();
        assert!(
            run_ok(&cfg, &["show", "s.test"])
                .contains(&format!("key {tag} zsk algorithm 15 generated"))
        );
        run_ok(&cfg, &["dnssec", "delete-key", "s.test", &tag]);
        // Bring your own key, from a PEM file.
        let pem = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../netronym-dnssec/tests/throwaway-keys/p384-sec1.pem"
        );
        let file = format!("file={pem}");
        let out = run_ok(
            &cfg,
            &["dnssec", "import", "s.test", "ksk", &file, "curve=p384"],
        );
        assert!(out.starts_with("imported ksk"), "{out}");
        let tag = out.split_whitespace().nth(2).unwrap().to_string();
        assert!(
            run_ok(&cfg, &["show", "s.test"])
                .contains(&format!("key {tag} ksk algorithm 14 generated"))
        );
        assert!(fail(&["dnssec", "import", "s.test", "ksk", &file]).contains("the key"));
        assert!(
            fail(&["dnssec", "import", "s.test", "ksk", "file=/nonexistent.pem"])
                .contains("nonexistent")
        );
        run_ok(&cfg, &["dnssec", "delete-key", "s.test", &tag]);
        let out = run_ok(
            &cfg,
            &[
                "dnssec",
                "generate",
                "s.test",
                "zsk",
                "algorithm=eddsa",
                "rollover_days=0",
            ],
        );
        let tag = out.split_whitespace().nth(2).unwrap().to_string();
        assert!(run_ok(&cfg, &["dnssec", "publish", "s.test"]).contains(&tag));
        assert!(fail(&["dnssec", "delete-key", "s.test", &tag]).contains("Generated"));
        let shown = run_ok(&cfg, &["show", "s.test"]);
        assert!(
            shown.contains(&format!(
                "key {tag} zsk algorithm 15 published, next state in"
            )),
            "{shown}"
        );
        let old = shown
            .lines()
            .find(|l| l.contains(" zsk ") && l.contains(" active"))
            .and_then(|l| l.split_whitespace().nth(1))
            .unwrap()
            .to_string();
        run_ok(&cfg, &["dnssec", "rollover-days", "s.test", &old, "60"]);
        assert!(run_ok(&cfg, &["show", "s.test"]).contains("rollover every 60 days"));
        assert!(fail(&["dnssec", "retire", "s.test", &old]).contains("no successor"));
        assert!(fail(&["dnssec", "activate", "s.test", &old]).contains("KSK"));

        run_ok(&cfg, &["dnssec", "nsec3-params", "s.test", "iterations=5"]);
        run_ok(&cfg, &["dnssec", "nsec", "s.test"]);
        assert!(run_ok(&cfg, &["show", "s.test"]).contains("dnssec signed with NSEC\n"));
        // A DNSKEY TTL change is allowed only once every key is Ready or Active.
        assert!(fail(&["dnssec", "dnskey-ttl", "s.test", "600"]).contains("Ready or Active"));
        // Safe unsigning first publishes the RFC 8078 delete records.
        run_ok(&cfg, &["dnssec", "unsign", "s.test"]);
        let shown = run_ok(&cfg, &["show", "s.test"]);
        assert!(shown.contains("unsigning: delete CDS published"), "{shown}");
        assert!(
            run_ok(&cfg, &["export", "s.test"]).contains("CDS\t0 0 0 00")
                || run_ok(&cfg, &["export", "s.test"]).contains("CDS 0 0 0 00")
        );
        run_ok(&cfg, &["dnssec", "cancel-unsign", "s.test"]);
        assert!(!run_ok(&cfg, &["show", "s.test"]).contains("unsigning"));
        run_ok(&cfg, &["dnssec", "unsign", "s.test", "now=yes"]);
        assert!(run_ok(&cfg, &["show", "s.test"]).contains("dnssec unsigned"));
        assert!(!run_ok(&cfg, &["export", "s.test"]).contains("RRSIG"));

        // A zone signed with one combined signing key.
        assert!(fail(&["dnssec", "sign", "s.test", "keys=both"]).contains("unsupported keys"));
        let out = run_ok(
            &cfg,
            &[
                "dnssec",
                "sign",
                "s.test",
                "keys=csk",
                "ksk_rollover_days=365",
            ],
        );
        assert!(!out.contains("RFC 9276"));
        let shown = run_ok(&cfg, &["show", "s.test"]);
        assert!(shown.contains(" csk algorithm 13 published"), "{shown}");
        assert!(shown.contains("rollover every 365 days"), "{shown}");
        assert_eq!(shown.matches(" algorithm ").count(), 1, "one key: {shown}");
    }

    #[test]
    fn import_list_export_delete() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("netronym.toml");
        std::fs::write(dir.path().join("a.zone"), "$TTL 300\n@ SOA ns hostmaster 5 3600 600 86400 60\n@ NS ns\nns A 192.0.2.1 ; the server\n").unwrap();
        let cfg = Config::from_toml("data_dir = \"data\"\n", &cfg_path).unwrap();
        let zone_file = dir.path().join("a.zone").display().to_string();

        let out = run_ok(&cfg, &["import", "a.test", &zone_file]);
        assert!(out.contains("imported a.test. (3 records)"), "{out}");
        assert!(dir.path().join("data/zones/a.test.json").exists());
        let args: Vec<String> = ["import", "a.test", &zone_file]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            run(&cfg, &args, &mut Vec::new())
                .unwrap_err()
                .contains("already exists")
        );
        run_ok(&cfg, &["import", "a.test", &zone_file, "--replace"]);

        let list = run_ok(&cfg, &["list"]);
        assert!(
            list.starts_with("a.test.\tprimary\tstore\tserial=5\trecords=3"),
            "{list}"
        );

        let export = run_ok(&cfg, &["export", "a.test."]);
        assert!(
            export.contains("ns.a.test. 300 IN A 192.0.2.1 ; the server"),
            "{export}"
        );
        // The export imports back to the same records.
        std::fs::write(dir.path().join("b.zone"), &export).unwrap();
        run_ok(
            &cfg,
            &[
                "import",
                "a.test",
                &dir.path().join("b.zone").display().to_string(),
                "--replace",
            ],
        );
        assert_eq!(run_ok(&cfg, &["export", "a.test"]), export);

        // Options and record edits.
        run_ok(
            &cfg,
            &[
                "set",
                "a.test",
                "zone_transfer=allow",
                "notify_name_servers=[\"192.0.2.9\"]",
                "notify=specified-name-servers",
            ],
        );
        let shown = run_ok(&cfg, &["show", "a.test"]);
        assert!(shown.contains("\"zone_transfer\": \"allow\""), "{shown}");
        assert!(shown.contains("192.0.2.9"));
        let bad: Vec<String> = ["set", "a.test", "zone_transfer=sometimes"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(run(&cfg, &bad, &mut Vec::new()).is_err());
        let out = run_ok(
            &cfg,
            &[
                "add",
                "a.test",
                "www 300 A 192.0.2.80",
                "mail 300 A 192.0.2.25",
            ],
        );
        assert!(
            out.contains("added 2 record(s) to a.test., serial 7"),
            "{out}"
        );
        let out = run_ok(&cfg, &["remove", "a.test", "mail 300 A 192.0.2.25"]);
        assert!(
            out.contains(
                "removed 1 record(s) to a.test."
                    .replace(" to", " from")
                    .as_str()
            ),
            "{out}"
        );
        assert!(run_ok(&cfg, &["show", "a.test"]).contains("history 9 records"));

        // Secondary zones.
        let out = run_ok(
            &cfg,
            &[
                "create",
                "sec.test",
                "secondary",
                "primary_name_servers=[\"192.0.2.1\"]",
                "primary_zone_transfer_tsig_key_name=xfr.key",
            ],
        );
        assert!(out.contains("created secondary zone sec.test."), "{out}");
        assert!(run_ok(&cfg, &["show", "sec.test"]).contains("refresh never refreshed"));
        let missing: Vec<String> = ["create", "x.test", "secondary"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            run(&cfg, &missing, &mut Vec::new())
                .unwrap_err()
                .contains("primary_name_servers")
        );
        let bad: Vec<String> = ["add", "sec.test", "www 60 A 192.0.2.1"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            run(&cfg, &bad, &mut Vec::new()).is_err(),
            "secondary zones are read-only"
        );
        // Taken over as the primary: editable afterwards.
        let out = run_ok(&cfg, &["convert", "sec.test", "primary"]);
        assert!(
            out.contains("converted sec.test. to a primary zone"),
            "{out}"
        );
        assert!(run_ok(&cfg, &["show", "sec.test"]).contains("(primary)"));
        run_ok(&cfg, &["add", "sec.test", "www 60 A 192.0.2.1"]);
        let bad: Vec<String> = ["convert", "sec.test", "stub"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(run(&cfg, &bad, &mut Vec::new()).is_err());
        run_ok(&cfg, &["delete", "sec.test"]);

        // Conditional forwarder zones: an apex FWD record, editable records.
        let out = run_ok(
            &cfg,
            &[
                "create",
                "corp.test",
                "forwarder",
                "forwarder=Tls dns.corp.example:853",
                "zone_transfer=allow",
            ],
        );
        assert!(out.contains("created forwarder zone corp.test."), "{out}");
        run_ok(&cfg, &["add", "corp.test", "lab 0 FWD Udp 192.0.2.53"]);
        let shown = run_ok(&cfg, &["show", "corp.test"]);
        assert!(shown.contains("(forwarder)"), "{shown}");
        let bad: Vec<String> = ["create", "x2.test", "forwarder", "notify=zone-name-servers"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            run(&cfg, &bad, &mut Vec::new())
                .unwrap_err()
                .contains("invalid for forwarder zones")
        );
        let out = run_ok(
            &cfg,
            &[
                "create",
                "corp2.test",
                "secondary-forwarder",
                "primary_name_servers=[\"192.0.2.1\"]",
            ],
        );
        assert!(out.contains("created secondary-forwarder zone"), "{out}");
        run_ok(&cfg, &["delete", "corp.test"]);
        run_ok(&cfg, &["delete", "corp2.test"]);

        // A new primary zone gets the configured SOA and NS values.
        assert!(run_ok(&cfg, &["create", "new.test", "primary"]).contains("created primary zone"));
        let exported = run_ok(&cfg, &["export", "new.test"]);
        assert!(exported.contains("hostadmin.new.test."), "{exported}");
        assert!(exported.contains("NS"), "{exported}");
        run_ok(&cfg, &["delete", "new.test"]);

        // Catalog zones: members join with catalog=, the catalog follows, deletion releases.
        assert!(run_ok(&cfg, &["create", "cat.test", "catalog"]).contains("created catalog zone"));
        let bad: Vec<String> = ["set", "a.test", "catalog=nope.test"]
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            run(&cfg, &bad, &mut Vec::new())
                .unwrap_err()
                .contains("no such catalog zone")
        );
        run_ok(&cfg, &["set", "a.test", "catalog=cat.test"]);
        let exported = run_ok(&cfg, &["export", "cat.test"]);
        assert!(
            exported.contains("PTR\ta.test.") || exported.contains("PTR a.test."),
            "{exported}"
        );
        run_ok(&cfg, &["delete", "cat.test"]);
        assert!(!run_ok(&cfg, &["show", "a.test"]).contains("cat.test"));

        run_ok(&cfg, &["delete", "a.test"]);
        assert!(run_ok(&cfg, &["list"]).is_empty());
        let args: Vec<String> = ["bogus"].iter().map(ToString::to_string).collect();
        assert!(run(&cfg, &args, &mut Vec::new()).is_err());
    }
}
