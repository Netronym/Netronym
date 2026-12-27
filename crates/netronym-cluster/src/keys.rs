//! DNSSEC private keys of the cluster's signed zones, shared with the secondaries, so a
//! promoted secondary keeps signing with the same keys: no unsigned window and no DS change at
//! the parent.
//!
//! The primary serves them to the secondaries over the pinned, token-authenticated cluster
//! channel; each secondary keeps the latest copy in `<data_dir>/cluster-dnssec-keys.json`
//! (mode 0600) and uses it only when promoted.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use netronym_proto::{Name, Rdata, Rtype};
use netronym_zone::auth::{AuthZones, ZoneKind};
use netronym_zone::store::KeyDoc;

/// Zone name (with the final dot) → its keys.
pub type SharedKeys = BTreeMap<String, Vec<KeyDoc>>;

const FILE: &str = "cluster-dnssec-keys.json";

fn path(data_dir: &Path) -> PathBuf {
    data_dir.join(FILE)
}

/// The keys of the signed primary zones in the cluster catalog `catalog`.
pub fn gather(zones: &AuthZones, catalog: &Name) -> SharedKeys {
    zones
        .zone_names()
        .filter_map(|z| {
            let a = zones.apex(z)?;
            if a.kind != ZoneKind::Primary
                || a.options.catalog.as_ref() != Some(catalog)
                || a.dnssec_keys.is_empty()
            {
                return None;
            }
            let docs: Vec<KeyDoc> = a
                .dnssec_keys
                .iter()
                .filter_map(|k| KeyDoc::from_key(k).ok())
                .collect();
            Some((z.to_string(), docs))
        })
        .collect()
}

/// SHA-256 of the keys (hex), for noticing changes.
pub fn hash(keys: &SharedKeys) -> String {
    let bytes = serde_json::to_vec(keys).unwrap_or_default();
    let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
    data_encoding::HEXLOWER.encode(d.as_ref())
}

pub fn save(data_dir: &Path, keys: &SharedKeys) -> Result<(), String> {
    let p = path(data_dir);
    let json = serde_json::to_vec(keys).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("json.tmp");
    let io = |e: std::io::Error| format!("{}: {e}", p.display());
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(io)?;
        f.write_all(&json).map_err(io)?;
        f.sync_all().map_err(io)?;
    }
    std::fs::rename(&tmp, &p).map_err(io)
}

/// The saved keys (empty when there are none).
pub fn load(data_dir: &Path) -> Result<SharedKeys, String> {
    match std::fs::read(path(data_dir)) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{FILE}: {e}")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(SharedKeys::new()),
        Err(e) => Err(format!("{FILE}: {e}")),
    }
}

pub fn delete(data_dir: &Path) -> Result<(), String> {
    match std::fs::remove_file(path(data_dir)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{FILE}: {e}")),
    }
}

/// The keys for `zone` when they cover it: every DNSKEY the zone publishes has its private key
/// here, and some keys sign the DNSKEY RRset and the data, so signing can go on.
pub fn matching(
    zones: &AuthZones,
    zone: &Name,
    keys: &SharedKeys,
) -> Option<Vec<netronym_zone::auth::signing::ZoneKey>> {
    use netronym_zone::auth::signing::KeyState;
    let docs = keys.get(&zone.to_string())?;
    let parsed: Vec<_> = docs
        .iter()
        .map(KeyDoc::to_key)
        .collect::<Result<_, _>>()
        .ok()?;
    let a = zones.apex(zone)?;
    let ours: Vec<Vec<u8>> = parsed.iter().map(|k| k.key.public_key()).collect();
    let published: Vec<Vec<u8>> = a
        .data
        .get_records(Rtype::DNSKEY)
        .iter()
        .filter_map(|r| match &r.rdata {
            Rdata::Dnskey(k) => Some(k.public_key.clone()),
            _ => None,
        })
        .collect();
    // The states in which keys sign the DNSKEY RRset and the data (as `ZoneKey::signs`).
    let signs_dnskey = parsed.iter().any(|k| {
        k.key_type.is_sep()
            && matches!(
                k.state,
                KeyState::Published | KeyState::Ready | KeyState::Active
            )
    });
    // A CSK signs the data while it waits in Published for its DS.
    let signs_data = parsed.iter().any(|k| {
        k.key_type.signs_data()
            && (matches!(k.state, KeyState::Ready | KeyState::Active)
                || (k.key_type == netronym_zone::auth::signing::KeyType::Combined
                    && k.state == KeyState::Published))
    });
    let covered = !published.is_empty() && published.iter().all(|p| ours.contains(p));
    (covered && signs_dnskey && signs_data).then_some(parsed)
}
