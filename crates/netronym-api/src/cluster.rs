//! This node's cluster membership (`<data_dir>/cluster.json`), as the API sees it.

use std::path::Path;
use std::sync::Mutex;

use netronym_cluster::{ClusterFile, ClusterState, StateError};
use netronym_proto::Name;
use netronym_server::cluster::ClusterPeers;

/// The header nodes send the cluster token in.
pub const TOKEN_HEADER: &str = "x-netronym-cluster-token";
/// The header a secondary names the user it acts for in, with the token.
pub const USER_HEADER: &str = "x-netronym-cluster-user";
/// The node that forwarded a request (the cluster token proves it came from a node).
pub const ORIGIN_HEADER: &str = "x-netronym-cluster-origin";
/// How the user of a forwarded request reached the node that forwarded it: `web`, `api`, `mcp`
/// or `cli`.
pub const VIA_HEADER: &str = "x-netronym-cluster-via";
/// The address of the user of a forwarded request.
pub const ADDRESS_HEADER: &str = "x-netronym-cluster-address";

/// What the DNS server allows the cluster's secondaries: nothing unless this node is the
/// primary.
pub fn peers_of(state: Option<&ClusterState>) -> ClusterPeers {
    let Some(s) = state.filter(|s| s.is_primary()) else {
        return ClusterPeers::default();
    };
    let catalog = netronym_cluster::zones::domain_name(&s.domain)
        .and_then(|d| netronym_cluster::zones::catalog_zone(&d))
        .ok();
    ClusterPeers {
        key: catalog.clone(),
        catalog,
        secondaries: s.secondary_addresses(),
    }
}

pub struct Cluster {
    file: ClusterFile,
    state: Mutex<Option<ClusterState>>,
    /// Asks the sync task to sync now.
    wake: tokio::sync::Notify,
    /// The hash of the shared settings last applied from the primary (secondaries).
    applied: Mutex<Option<String>>,
    /// The hash of the DNSSEC keys saved from the primary (on a secondary).
    keys: Mutex<Option<String>>,
    data_dir: std::path::PathBuf,
    /// Serializes syncs.
    pub(crate) syncing: tokio::sync::Mutex<()>,
}

impl Cluster {
    /// Loads the saved state.
    pub fn open(data_dir: &Path) -> Result<Cluster, StateError> {
        let file = ClusterFile::new(data_dir);
        let state = file.load()?;
        Ok(Cluster {
            file,
            state: Mutex::new(state),
            wake: tokio::sync::Notify::new(),
            applied: Mutex::new(None),
            keys: Mutex::new(None),
            data_dir: data_dir.to_path_buf(),
            syncing: tokio::sync::Mutex::new(()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<ClusterState>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn state(&self) -> Option<ClusterState> {
        self.lock().clone()
    }

    /// Saves and adopts `state`.
    pub fn set(&self, state: ClusterState) -> Result<(), StateError> {
        let mut cur = self.lock();
        self.file.save(&state)?;
        *cur = Some(state);
        Ok(())
    }

    /// Leaves the cluster: the saved state is deleted.
    pub fn clear(&self) -> Result<(), StateError> {
        let mut cur = self.lock();
        self.file.delete()?;
        *cur = None;
        *self.applied.lock().unwrap_or_else(|e| e.into_inner()) = None;
        netronym_cluster::keys::delete(&self.data_dir).map_err(StateError::Io)?;
        self.set_keys_hash(None);
        Ok(())
    }

    /// Asks the sync task to sync now.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub(crate) async fn woken(&self) {
        self.wake.notified().await;
    }

    pub fn applied_hash(&self) -> Option<String> {
        self.applied
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn set_applied_hash(&self, hash: Option<String>) {
        *self.applied.lock().unwrap_or_else(|e| e.into_inner()) = hash;
    }

    pub fn keys_hash(&self) -> Option<String> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn set_keys_hash(&self, hash: Option<String>) {
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = hash;
    }

    /// Records that node `id` was heard from (kept in memory; saved with the next change).
    pub fn touch(&self, id: u32) -> bool {
        let mut cur = self.lock();
        let Some(n) = cur
            .as_mut()
            .and_then(|s| s.nodes.iter_mut().find(|n| n.id == id))
        else {
            return false;
        };
        n.last_seen = Some(netronym_cluster::state::now_secs());
        true
    }

    /// Changes the saved state with `f` (saved only when it changed apart from activity).
    pub fn update(
        &self,
        f: impl FnOnce(&mut ClusterState),
    ) -> Result<Option<ClusterState>, StateError> {
        let mut cur = self.lock();
        let Some(s) = cur.as_mut() else {
            return Ok(None);
        };
        let quiet = |s: &ClusterState| {
            let mut s = s.clone();
            for n in &mut s.nodes {
                n.last_seen = None;
            }
            s
        };
        let before = quiet(s);
        f(s);
        if quiet(s) != before {
            self.file.save(s)?;
        }
        Ok(Some(s.clone()))
    }

    /// The cluster catalog zone, which new primary and forwarder zones join, while this node
    /// is the primary.
    pub fn catalog_for_new_zones(&self) -> Option<Name> {
        let cur = self.lock();
        let s = cur.as_ref().filter(|s| s.is_primary())?;
        let domain = netronym_cluster::zones::domain_name(&s.domain).ok()?;
        netronym_cluster::zones::catalog_zone(&domain).ok()
    }

    /// Whether `zone` is one of the cluster's own zones: its catalog or its domain zone (with
    /// the node records), which the cluster manages.
    pub fn is_cluster_zone(&self, zone: &Name) -> bool {
        let cur = self.lock();
        let Some(domain) = cur
            .as_ref()
            .and_then(|s| netronym_cluster::zones::domain_name(&s.domain).ok())
        else {
            return false;
        };
        let zone = zone.to_lowercase();
        zone == domain || netronym_cluster::zones::catalog_zone(&domain).is_ok_and(|c| c == zone)
    }

    /// Whether `zone` is the cluster catalog zone (deleted only with the cluster).
    pub fn is_catalog(&self, zone: &Name) -> bool {
        let cur = self.lock();
        cur.as_ref()
            .and_then(|s| netronym_cluster::zones::domain_name(&s.domain).ok())
            .and_then(|d| netronym_cluster::zones::catalog_zone(&d).ok())
            .is_some_and(|c| c == zone.to_lowercase())
    }
}
