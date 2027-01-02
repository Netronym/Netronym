//! Zone persistence: one JSON document per zone in a directory.
//!
//! Records are stored in presentation format with their
//! metadata, so the files stay readable and diffable; zone options and the IXFR history are kept
//! too. Writes are atomic: a temporary file is written and synced, then renamed over the old one
//! and the directory is synced.
//!
//! ```json
//! {
//!   "format": "netronym-zone", "version": 1,
//!   "name": "example.com.", "kind": "primary", "disabled": false, "last_modified": 1798027200,
//!   "options": { "query_access": "allow", ... },
//!   "records": [ { "rr": "www.example.com. 300 IN A 192.0.2.1", "comments": "web" } ],
//!   "history": [ { "rr": "example.com. 900 IN SOA ...", "deleted_on": 1798027100 } ],
//!   "dnssec_keys": [ { "algorithm": 13, "key_type": "ksk", "state": "active", ... } ]
//! }
//! ```
//!
//! Zones signed here keep their private keys in the document, so zone files are created readable
//! by the owner only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use netronym_proto::net::AccessControl;
use netronym_proto::{Name, ResourceRecord, Rtype};
use serde::{Deserialize, Serialize};

use crate::auth::signing::{KeyState, KeyType, ZoneKey};
use crate::auth::{AuthZones, ZoneError};
use crate::options::{NotifyMode, QueryAccess, TransferAccess, ZoneKind, ZoneOptions};
use crate::record::{HistoryRecord, LastUsed, RecordInfo};

const FORMAT: &str = "netronym-zone";
const VERSION: u32 = 1;
const EXTENSION: &str = "json";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0}: not a zone document: {1}")]
    Json(PathBuf, serde_json::Error),
    #[error("{0}: {1}")]
    Invalid(PathBuf, String),
    #[error("{0}: {1}")]
    Zone(PathBuf, ZoneError),
    #[error("the zone store {0} is in use by a running netronymd{1}; stop it first")]
    Locked(PathBuf, String),
}

/// Exclusive use of a zone store, released when dropped (or when the process ends).
#[derive(Debug)]
pub struct StoreLock {
    _file: File,
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One record with its metadata. Defaults are omitted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordDoc {
    pub rr: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub disabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub comments: String,
    #[serde(default)]
    pub last_modified: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expiry_ttl: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub glue: Vec<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub soa_serial_date_scheme: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_ipv4_hint: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_ipv6_hint: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryDoc {
    pub rr: String,
    pub deleted_on: u64,
}

/// [`ZoneOptions`] with enums and networks as strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields, default)]
pub struct OptionsDoc {
    pub query_access: String,
    pub query_access_acl: Vec<String>,
    pub zone_transfer: String,
    pub zone_transfer_acl: Vec<String>,
    pub zone_transfer_tsig_key_names: BTreeSet<String>,
    pub notify: String,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub notify_name_servers: Vec<IpAddr>,
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    pub notify_secondary_catalog_name_servers: Vec<IpAddr>,
    pub update: String,
    pub update_acl: Vec<String>,
    pub update_policies: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    pub catalog: Option<String>,
    pub override_catalog_query_access: bool,
    pub override_catalog_zone_transfer: bool,
    pub override_catalog_notify: bool,
    pub override_catalog_primary_name_servers: bool,
    pub primary_name_servers: Vec<String>,
    pub primary_zone_transfer_protocol: String,
    pub primary_zone_transfer_tsig_key_name: Option<String>,
    pub validate_zone: bool,
    #[serde(default)]
    pub publish_zonemd: bool,
}

impl Default for OptionsDoc {
    fn default() -> Self {
        OptionsDoc::from(&ZoneOptions::defaults_for(ZoneKind::Primary))
    }
}

fn acl_strings(acl: &[AccessControl]) -> Vec<String> {
    acl.iter().map(ToString::to_string).collect()
}

impl From<&ZoneOptions> for OptionsDoc {
    fn from(o: &ZoneOptions) -> Self {
        OptionsDoc {
            query_access: o.query_access.as_str().into(),
            query_access_acl: acl_strings(&o.query_access_acl),
            zone_transfer: o.zone_transfer.as_str().into(),
            zone_transfer_acl: acl_strings(&o.zone_transfer_acl),
            zone_transfer_tsig_key_names: o.zone_transfer_tsig_key_names.clone(),
            notify: o.notify.as_str().into(),
            notify_name_servers: o.notify_name_servers.clone(),
            notify_secondary_catalog_name_servers: o.notify_secondary_catalog_name_servers.clone(),
            update: o.update.as_str().into(),
            update_acl: acl_strings(&o.update_acl),
            update_policies: o
                .update_policies
                .iter()
                .map(|(k, v)| {
                    let v = v
                        .iter()
                        .map(|(d, types)| {
                            (d.clone(), types.iter().map(ToString::to_string).collect())
                        })
                        .collect();
                    (k.clone(), v)
                })
                .collect(),
            catalog: o.catalog.as_ref().map(ToString::to_string),
            override_catalog_query_access: o.override_catalog_query_access,
            override_catalog_zone_transfer: o.override_catalog_zone_transfer,
            override_catalog_notify: o.override_catalog_notify,
            override_catalog_primary_name_servers: o.override_catalog_primary_name_servers,
            primary_name_servers: o.primary_name_servers.clone(),
            primary_zone_transfer_protocol: o.primary_zone_transfer_protocol.clone(),
            primary_zone_transfer_tsig_key_name: o.primary_zone_transfer_tsig_key_name.clone(),
            validate_zone: o.validate_zone,
            publish_zonemd: o.publish_zonemd,
        }
    }
}

impl OptionsDoc {
    pub fn to_options(&self) -> Result<ZoneOptions, String> {
        fn named<T>(field: &str, v: &str, f: fn(&str) -> Option<T>) -> Result<T, String> {
            f(v).ok_or_else(|| format!("invalid {field} {v:?}"))
        }
        fn acl(field: &str, v: &[String]) -> Result<Vec<AccessControl>, String> {
            v.iter()
                .map(|a| {
                    a.parse()
                        .map_err(|e| format!("invalid {field} entry {a:?}: {e}"))
                })
                .collect()
        }
        let mut update_policies = BTreeMap::new();
        for (key, domains) in &self.update_policies {
            let mut m = BTreeMap::new();
            for (domain, types) in domains {
                let types = types
                    .iter()
                    .map(|t| {
                        Rtype::from_mnemonic(t)
                            .ok_or_else(|| format!("invalid record type {t:?} in update_policies"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                m.insert(domain.clone(), types);
            }
            update_policies.insert(key.clone(), m);
        }
        Ok(ZoneOptions {
            query_access: named("query_access", &self.query_access, QueryAccess::from_name)?,
            query_access_acl: acl("query_access_acl", &self.query_access_acl)?,
            zone_transfer: named(
                "zone_transfer",
                &self.zone_transfer,
                TransferAccess::from_name,
            )?,
            zone_transfer_acl: acl("zone_transfer_acl", &self.zone_transfer_acl)?,
            zone_transfer_tsig_key_names: self.zone_transfer_tsig_key_names.clone(),
            notify: named("notify", &self.notify, NotifyMode::from_name)?,
            notify_name_servers: self.notify_name_servers.clone(),
            notify_secondary_catalog_name_servers: self
                .notify_secondary_catalog_name_servers
                .clone(),
            update: named("update", &self.update, TransferAccess::from_name)?,
            update_acl: acl("update_acl", &self.update_acl)?,
            update_policies,
            catalog: self
                .catalog
                .as_deref()
                .map(|c| Name::parse(c).map_err(|e| format!("invalid catalog {c:?}: {e}")))
                .transpose()?,
            override_catalog_query_access: self.override_catalog_query_access,
            override_catalog_zone_transfer: self.override_catalog_zone_transfer,
            override_catalog_notify: self.override_catalog_notify,
            override_catalog_primary_name_servers: self.override_catalog_primary_name_servers,
            primary_name_servers: self.primary_name_servers.clone(),
            primary_zone_transfer_protocol: self.primary_zone_transfer_protocol.clone(),
            primary_zone_transfer_tsig_key_name: self.primary_zone_transfer_tsig_key_name.clone(),
            validate_zone: self.validate_zone,
            publish_zonemd: self.publish_zonemd,
        })
    }
}

/// A DNSSEC private key with its state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyDoc {
    pub algorithm: u8,
    pub key_type: String,
    pub state: String,
    pub state_changed_on: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub state_transition_by: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub retiring: bool,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub rollover_days: u16,
    /// Base64: PKCS #8 DER for RSA and ECDSA, the raw secret for Ed25519 and Ed448.
    pub private_key: String,
}

fn is_zero_u64(n: &u64) -> bool {
    *n == 0
}

fn is_zero_u16(n: &u16) -> bool {
    *n == 0
}

impl KeyDoc {
    pub fn from_key(k: &ZoneKey) -> Result<Self, String> {
        let bytes = k.key.private_bytes().map_err(|e| e.to_string())?;
        Ok(KeyDoc {
            algorithm: k.algorithm().0,
            key_type: k.key_type.as_str().into(),
            state: k.state.as_str().into(),
            state_changed_on: k.state_changed_on,
            state_transition_by: k.state_transition_by,
            retiring: k.retiring,
            rollover_days: k.rollover_days,
            private_key: data_encoding::BASE64.encode(&bytes),
        })
    }

    pub fn to_key(&self) -> Result<ZoneKey, String> {
        let bytes = data_encoding::BASE64
            .decode(self.private_key.as_bytes())
            .map_err(|e| format!("invalid private key: {e}"))?;
        let key = netronym_dnssec::SigningKey::from_private_bytes(
            netronym_dnssec::Algorithm(self.algorithm),
            &bytes,
        )
        .map_err(|e| format!("invalid private key: {e}"))?;
        Ok(ZoneKey {
            key: std::sync::Arc::new(key),
            key_type: KeyType::from_name(&self.key_type)
                .ok_or_else(|| format!("invalid key type {:?}", self.key_type))?,
            state: KeyState::from_name(&self.state)
                .ok_or_else(|| format!("invalid key state {:?}", self.state))?,
            state_changed_on: self.state_changed_on,
            state_transition_by: self.state_transition_by,
            retiring: self.retiring,
            rollover_days: self.rollover_days,
        })
    }
}

/// A whole zone as stored on disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ZoneDocument {
    pub format: String,
    pub version: u32,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub last_modified: u64,
    #[serde(default)]
    pub options: OptionsDoc,
    /// Secondary and stub zones: when the zone expires unless refreshed (Unix seconds).
    /// May lag the in-memory expiry by up to a tenth of SOA EXPIRE, never ahead of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry: Option<u64>,
    /// Secondary zones: the last transfer failed ZONEMD verification.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub validation_failed: bool,
    pub records: Vec<RecordDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<HistoryDoc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dnssec_keys: Vec<KeyDoc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec_unsign: Option<UnsignDoc>,
}

/// A safe unsigning in progress (`UnsignState`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignDoc {
    pub requested_on: u64,
    #[serde(default)]
    pub ds_gone_since: u64,
    #[serde(default)]
    pub ds_hold: u32,
}

fn parse_rr(s: &str) -> Result<ResourceRecord, String> {
    ResourceRecord::parse(s, &Name::root(), 0).map_err(|e| format!("invalid record {s:?}: {e}"))
}

impl ZoneDocument {
    /// Snapshot of a hosted zone.
    pub fn from_zone(zones: &AuthZones, zone: &Name) -> Option<Self> {
        let apex = zones.apex(zone)?;
        let records = zones
            .zone_records(zone)
            .into_iter()
            .map(|(r, i)| RecordDoc {
                rr: r.to_string(),
                disabled: i.disabled,
                comments: i.comments,
                last_modified: i.last_modified,
                expiry_ttl: i.expiry_ttl,
                glue: i.glue.iter().map(ToString::to_string).collect(),
                soa_serial_date_scheme: i.soa_serial_date_scheme,
                auto_ipv4_hint: i.auto_ipv4_hint,
                auto_ipv6_hint: i.auto_ipv6_hint,
            })
            .collect();
        Some(ZoneDocument {
            format: FORMAT.into(),
            version: VERSION,
            name: zone.to_string(),
            kind: apex.kind.as_str().into(),
            disabled: apex.data.disabled(),
            last_modified: apex.last_modified,
            options: OptionsDoc::from(&apex.options),
            expiry: apex.expiry,
            validation_failed: apex.validation_failed,
            records,
            history: apex
                .history
                .iter()
                .map(|h| HistoryDoc {
                    rr: h.record.to_string(),
                    deleted_on: h.deleted_on,
                })
                .collect(),
            dnssec_keys: apex
                .dnssec_keys
                .iter()
                .filter_map(|k| KeyDoc::from_key(k).ok())
                .collect(),
            dnssec_unsign: apex.unsign.as_ref().map(|u| UnsignDoc {
                requested_on: u.requested_on,
                ds_gone_since: u.ds_gone_since,
                ds_hold: u.ds_hold,
            }),
        })
    }

    /// Loads the document into `zones` and returns the zone name.
    pub fn load_into(&self, zones: &mut AuthZones) -> Result<Name, String> {
        if self.format != FORMAT {
            return Err(format!("unknown format {:?}", self.format));
        }
        if self.version != VERSION {
            return Err(format!("unsupported version {}", self.version));
        }
        let name = Name::parse(&self.name)
            .map_err(|e| format!("invalid zone name {:?}: {e}", self.name))?;
        let kind = ZoneKind::from_name(&self.kind)
            .ok_or_else(|| format!("invalid zone kind {:?}", self.kind))?;
        let options = self.options.to_options()?;
        let mut records = Vec::with_capacity(self.records.len());
        for d in &self.records {
            let glue = d
                .glue
                .iter()
                .map(|g| parse_rr(g))
                .collect::<Result<Vec<_>, _>>()?;
            records.push((
                parse_rr(&d.rr)?,
                RecordInfo {
                    disabled: d.disabled,
                    comments: d.comments.clone(),
                    last_modified: d.last_modified,
                    expiry_ttl: d.expiry_ttl,
                    glue,
                    soa_serial_date_scheme: d.soa_serial_date_scheme,
                    auto_ipv4_hint: d.auto_ipv4_hint,
                    auto_ipv6_hint: d.auto_ipv6_hint,
                    last_used: LastUsed::default(),
                },
            ));
        }
        let history = self
            .history
            .iter()
            .map(|h| {
                Ok(HistoryRecord {
                    record: parse_rr(&h.rr)?,
                    deleted_on: h.deleted_on,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        zones
            .load_zone(
                &name,
                kind,
                self.disabled,
                options,
                records,
                history,
                self.last_modified,
            )
            .map_err(|e| e.to_string())?;
        if self.expiry.is_some() {
            zones
                .set_zone_expiry(&name, self.expiry)
                .map_err(|e| e.to_string())?;
        }
        let keys = self
            .dnssec_keys
            .iter()
            .map(KeyDoc::to_key)
            .collect::<Result<Vec<_>, _>>();
        let keys = match keys {
            Ok(k) => k,
            Err(e) => {
                zones.remove_zone(&name);
                return Err(e);
            }
        };
        if let Some(a) = zones.apex_zone_mut(&name) {
            a.validation_failed = self.validation_failed;
            a.dnssec_keys = keys;
            a.unsign = self
                .dnssec_unsign
                .as_ref()
                .map(|u| crate::auth::signing::UnsignState {
                    requested_on: u.requested_on,
                    ds_gone_since: u.ds_gone_since,
                    ds_hold: u.ds_hold,
                });
        }
        Ok(name)
    }
}

/// File name for a zone: the lowercase labels joined by dots, with any byte other than
/// `[a-z0-9_-]` written as `%XX` (so a dot inside a label cannot collide). The root zone is `@`.
pub fn file_stem(zone: &Name) -> String {
    if zone.is_root() {
        return "@".into();
    }
    let lower = zone.to_lowercase();
    let mut out = String::new();
    for (i, label) in lower.labels().enumerate() {
        if i > 0 {
            out.push('.');
        }
        for &b in label {
            if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_' {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

/// One stored file and whether its zone loaded.
pub type LoadOutcome = (PathBuf, Result<Name, StoreError>);

/// The zone store directory.
#[derive(Debug, Clone)]
pub struct ZoneStore {
    dir: PathBuf,
}

impl ZoneStore {
    /// Opens (creating if needed) the store directory.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let dir = dir.into();
        fs::create_dir_all(&dir).map_err(io_err(&dir))?;
        Ok(ZoneStore { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Takes exclusive use of the store (an OS file lock on `.lock`, so it goes away with the
    /// process). The server holds it while running; zone commands take it to write, so they
    /// cannot edit files a running server would overwrite.
    pub fn lock(&self) -> Result<StoreLock, StoreError> {
        let path = self.dir.join(".lock");
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(io_err(&path))?;
        match file.try_lock() {
            Ok(()) => {
                use std::io::Seek;
                let _ = file.set_len(0);
                let _ = file.seek(std::io::SeekFrom::Start(0));
                let _ = writeln!(file, "{}", std::process::id());
                Ok(StoreLock { _file: file })
            }
            Err(fs::TryLockError::WouldBlock) => {
                let pid = fs::read_to_string(&path).unwrap_or_default();
                let pid = pid.trim();
                Err(StoreError::Locked(
                    self.dir.clone(),
                    if pid.is_empty() {
                        String::new()
                    } else {
                        format!(" (pid {pid})")
                    },
                ))
            }
            Err(fs::TryLockError::Error(e)) => Err(io_err(&path)(e)),
        }
    }

    pub fn path_for(&self, zone: &Name) -> PathBuf {
        self.dir.join(format!("{}.{EXTENSION}", file_stem(zone)))
    }

    /// Writes `zone` atomically; a zone that no longer exists is deleted from the store.
    pub fn save(&self, zones: &AuthZones, zone: &Name) -> Result<(), StoreError> {
        match ZoneDocument::from_zone(zones, zone) {
            Some(doc) => self.write(&doc, zone),
            None => self.delete(zone),
        }
    }

    pub fn write(&self, doc: &ZoneDocument, zone: &Name) -> Result<(), StoreError> {
        let path = self.path_for(zone);
        // Unique per writer, so concurrent writers (a CLI and a running server) cannot rename
        // each other's half-written files.
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("{EXTENSION}.{}-{seq}.tmp", std::process::id()));
        let mut json =
            serde_json::to_vec_pretty(doc).map_err(|e| StoreError::Json(path.clone(), e))?;
        json.push(b'\n');
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options.open(&tmp).map_err(io_err(&tmp))?;
        f.write_all(&json).map_err(io_err(&tmp))?;
        f.sync_all().map_err(io_err(&tmp))?;
        drop(f);
        fs::rename(&tmp, &path).map_err(io_err(&path))?;
        self.sync_dir()
    }

    fn sync_dir(&self) -> Result<(), StoreError> {
        // Directory fsync makes the rename durable; not supported everywhere, so best effort.
        if let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all();
        }
        Ok(())
    }

    pub fn delete(&self, zone: &Name) -> Result<(), StoreError> {
        let path = self.path_for(zone);
        match fs::remove_file(&path) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    pub fn read(path: &Path) -> Result<ZoneDocument, StoreError> {
        let text = fs::read(path).map_err(io_err(path))?;
        serde_json::from_slice(&text).map_err(|e| StoreError::Json(path.to_path_buf(), e))
    }

    /// Loads every stored zone. A bad file does not stop the
    /// others; each file's outcome is returned. Temporary files left over by an interrupted
    /// write (older than a minute, so not another process's write in progress) are removed.
    pub fn load_all(&self, zones: &mut AuthZones) -> Result<Vec<LoadOutcome>, StoreError> {
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(io_err(&self.dir))? {
            let path = entry.map_err(io_err(&self.dir))?.path();
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if name.ends_with(".tmp") && name.contains(&format!(".{EXTENSION}.")) {
                let stale = fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .ok()
                    .and_then(|t| t.elapsed().ok())
                    .is_some_and(|age| age > std::time::Duration::from_secs(60));
                if stale {
                    let _ = fs::remove_file(&path);
                }
            } else if path.extension().is_some_and(|e| e == EXTENSION) {
                paths.push(path);
            }
        }
        paths.sort();
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            let result = Self::read(&path).and_then(|doc| {
                let name = doc
                    .load_into(zones)
                    .map_err(|e| StoreError::Invalid(path.clone(), e))?;
                if self.path_for(&name) != path {
                    zones.remove_zone(&name);
                    return Err(StoreError::Invalid(
                        path.clone(),
                        format!("file name does not match zone {name}"),
                    ));
                }
                Ok(name)
            });
            out.push((path, result));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
