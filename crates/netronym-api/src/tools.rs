//! Jobs the daemon does for the API that need crates the API cannot depend on: importing
//! another server's configuration and writing the support report.

use std::path::Path;

use serde::Serialize;
use utoipa::ToSchema;

/// One line of an import report.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct ImportNote {
    /// `mapped` (carried over), `approximated` (carried over differently) or `skipped`.
    pub level: String,
    /// Where in the source it came from (`dns.config`, `zones/example.com`, ...).
    pub area: String,
    pub message: String,
}

/// What an import carried over.
#[derive(Debug, Clone, Default, Serialize, ToSchema)]
pub struct ImportReport {
    pub mapped: usize,
    pub approximated: usize,
    pub skipped: usize,
    pub notes: Vec<ImportNote>,
}

/// Set by netronymd ([`crate::ApiState::with_tools`]).
pub trait ServerTools: Send + Sync {
    /// Imports `data` from `source` (`technitium`, `adguard` or `pihole`) into a new
    /// `config_path` and `data_dir`.
    fn import(
        &self,
        source: &str,
        data: &[u8],
        config_path: &Path,
        data_dir: &Path,
    ) -> Result<ImportReport, String>;

    /// The support report (`netronymd diagnose`); `logs` adds the end of the server log.
    fn diagnose(&self, config_path: &Path, logs: bool) -> String;
}
