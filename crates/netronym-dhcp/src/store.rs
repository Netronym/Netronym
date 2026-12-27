//! The lease file (`<data_dir>/dhcp/leases.json`): leases by scope name, written atomically.

use std::collections::BTreeMap;
use std::path::Path;

use crate::scope::Lease;

pub type LeaseFile = BTreeMap<String, Vec<Lease>>;

/// Reads the lease file; a missing file is empty.
pub fn load(path: &Path) -> Result<LeaseFile, String> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(LeaseFile::new()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Writes the lease file (to a temporary file, then renamed).
pub fn save(path: &Path, leases: &LeaseFile) -> Result<(), String> {
    let io = |e: std::io::Error| format!("{}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let tmp = path.with_extension("json.tmp");
    let data = serde_json::to_vec_pretty(leases).map_err(|e| e.to_string())?;
    std::fs::write(&tmp, data).map_err(io)?;
    std::fs::rename(&tmp, path).map_err(io)
}
