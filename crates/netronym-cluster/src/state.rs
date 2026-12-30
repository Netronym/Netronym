//! The cluster state in `<data_dir>/cluster.json`.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Cluster/ClusterManager.cs` and
//! `DnsServerCore/Cluster/ClusterNode.cs` (GPL-3.0), translated to Rust and modified.

use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const HEARTBEAT_INTERVAL_SECS: u32 = 30;
/// How often secondaries pull the shared settings (they are also told when they change).
pub const CONFIG_INTERVAL_SECS: u32 = 60;

#[derive(Debug, thiserror::Error)]
pub enum StateError {
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Invalid(String),
}

/// A node's role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Primary,
    Secondary,
}

/// A cluster node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub id: u32,
    /// Its domain name in the cluster zone (`ns1.cluster.example`, without the final dot).
    pub name: String,
    /// Its web service (`https://ns1.cluster.example:8453/`).
    pub url: String,
    /// Addresses other nodes reach it on, for zone transfers and NOTIFY.
    pub addresses: Vec<IpAddr>,
    pub kind: NodeKind,
    /// SHA-256 of its web service certificate (hex), pinned by the other nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    /// When it was last heard from (Unix seconds).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<u64>,
}

/// The whole state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterState {
    /// The cluster domain (`cluster.example`, without the final dot).
    pub domain: String,
    /// This node's id in `nodes`.
    pub self_id: u32,
    pub nodes: Vec<Node>,
    /// The shared secret nodes authenticate to each other with (base64url).
    pub token: String,
    pub heartbeat_interval_secs: u32,
    pub config_interval_secs: u32,
    /// When the cluster was created (Unix seconds).
    pub created: u64,
}

impl ClusterState {
    /// The cluster's id: the same on every node, stable across promotion and restarts (derived
    /// from the domain and the creation time, which joining nodes copy).
    pub fn id(&self) -> String {
        let text = format!("netronym-cluster\n{}\n{}", self.domain, self.created);
        let d = ring::digest::digest(&ring::digest::SHA256, text.as_bytes());
        let mut b = [0u8; 16];
        b.copy_from_slice(&d.as_ref()[..16]);
        uuid(b, 8)
    }

    pub fn self_node(&self) -> Option<&Node> {
        self.nodes.iter().find(|n| n.id == self.self_id)
    }

    pub fn primary(&self) -> Option<&Node> {
        self.nodes.iter().find(|n| n.kind == NodeKind::Primary)
    }

    pub fn is_primary(&self) -> bool {
        self.self_node()
            .is_some_and(|n| n.kind == NodeKind::Primary)
    }

    /// `cluster-catalog.<domain>`: the catalog zone and its TSIG key.
    pub fn catalog_name(&self) -> String {
        catalog_name(&self.domain)
    }

    /// The secondaries' addresses (allowed to transfer cluster zones and sent NOTIFY).
    pub fn secondary_addresses(&self) -> Vec<IpAddr> {
        self.nodes
            .iter()
            .filter(|n| n.kind == NodeKind::Secondary)
            .flat_map(|n| n.addresses.iter().copied())
            .collect()
    }

    /// A node id not in use.
    pub fn new_node_id(&self) -> u32 {
        loop {
            let id = random_u32() & 0x7fff_ffff;
            if id != 0 && self.nodes.iter().all(|n| n.id != id) {
                return id;
            }
        }
    }

    /// Whether `token` is the cluster token (compared in constant time).
    pub fn token_matches(&self, token: &str) -> bool {
        let (a, b) = (self.token.as_bytes(), token.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

/// `cluster-catalog.<domain>`.
pub fn catalog_name(domain: &str) -> String {
    format!("cluster-catalog.{}", domain.trim_end_matches('.'))
}

/// 16 bytes as an RFC 9562 UUID string with the given version (4: random, 8: custom).
pub fn uuid(mut b: [u8; 16], version: u8) -> String {
    b[6] = (b[6] & 0x0f) | (version << 4);
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = data_encoding::HEXLOWER.encode(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn random_bytes(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        // Without secure randomness the token would be guessable.
        panic!("the operating system's random number generator failed");
    }
}

fn random_u32() -> u32 {
    let mut b = [0u8; 4];
    random_bytes(&mut b);
    u32::from_le_bytes(b)
}

/// A new cluster token: 32 random bytes, base64url.
pub fn new_token() -> String {
    let mut b = [0u8; 32];
    random_bytes(&mut b);
    data_encoding::BASE64URL_NOPAD.encode(&b)
}

/// A new node id.
pub fn new_node_id() -> u32 {
    loop {
        let id = random_u32() & 0x7fff_ffff;
        if id != 0 {
            return id;
        }
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Checks a node's web service URL: HTTPS with a host.
pub fn check_url(s: &str) -> Result<url::Url, StateError> {
    let u = url::Url::parse(s.trim())
        .map_err(|e| StateError::Invalid(format!("invalid URL {s:?}: {e}")))?;
    if u.scheme() != "https" {
        return Err(StateError::Invalid(format!(
            "{s} is not an HTTPS URL: cluster nodes talk over HTTPS"
        )));
    }
    if u.host_str().is_none_or(str::is_empty) {
        return Err(StateError::Invalid(format!("{s} has no host")));
    }
    Ok(u)
}

/// `<data_dir>/cluster.json`.
#[derive(Debug, Clone)]
pub struct ClusterFile {
    path: PathBuf,
}

impl ClusterFile {
    pub fn new(data_dir: &Path) -> Self {
        ClusterFile {
            path: data_dir.join("cluster.json"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The saved state, or `None` when this node is in no cluster.
    pub fn load(&self) -> Result<Option<ClusterState>, StateError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StateError::Io(format!("{}: {e}", self.path.display()))),
        };
        let state: ClusterState = serde_json::from_str(&text)
            .map_err(|e| StateError::Invalid(format!("{}: {e}", self.path.display())))?;
        if state.self_node().is_none() {
            return Err(StateError::Invalid(format!(
                "{}: this node ({}) is not in the node list",
                self.path.display(),
                state.self_id
            )));
        }
        Ok(Some(state))
    }

    /// Writes the state (readable by the owner only: it holds the cluster token).
    pub fn save(&self, state: &ClusterState) -> Result<(), StateError> {
        let io = |e: std::io::Error| StateError::Io(format!("{}: {e}", self.path.display()));
        let json =
            serde_json::to_vec_pretty(state).map_err(|e| StateError::Invalid(e.to_string()))?;
        let tmp = self.path.with_extension("json.tmp");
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
        std::fs::rename(&tmp, &self.path).map_err(io)
    }

    pub fn delete(&self) -> Result<(), StateError> {
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(StateError::Io(format!("{}: {e}", self.path.display()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> ClusterState {
        ClusterState {
            domain: "cluster.example".into(),
            self_id: 7,
            nodes: vec![
                Node {
                    id: 7,
                    name: "ns1.cluster.example".into(),
                    url: "https://ns1.cluster.example:8453/".into(),
                    addresses: vec!["192.0.2.1".parse().unwrap()],
                    kind: NodeKind::Primary,
                    certificate_sha256: None,
                    last_seen: None,
                },
                Node {
                    id: 9,
                    name: "ns2.cluster.example".into(),
                    url: "https://ns2.cluster.example:8453/".into(),
                    addresses: vec!["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()],
                    kind: NodeKind::Secondary,
                    certificate_sha256: Some("ab".into()),
                    last_seen: Some(5),
                },
            ],
            token: new_token(),
            heartbeat_interval_secs: HEARTBEAT_INTERVAL_SECS,
            config_interval_secs: CONFIG_INTERVAL_SECS,
            created: 1,
        }
    }

    #[test]
    fn uuid_format() {
        let u = uuid([0xff; 16], 4);
        assert_eq!(u.len(), 36);
        for i in [8, 13, 18, 23] {
            assert_eq!(&u[i..=i], "-");
        }
        assert_eq!(&u[14..15], "4");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
        assert_eq!(&uuid([0; 16], 8)[14..15], "8");
    }

    #[test]
    fn the_cluster_id_is_shared_by_every_node() {
        let a = state();
        let mut b = a.clone();
        b.self_id = 9;
        b.token = new_token();
        b.nodes.pop();
        assert_eq!(a.id(), b.id());
        assert_eq!(&a.id()[14..15], "8");
        let mut c = a.clone();
        c.created = 2;
        assert_ne!(a.id(), c.id());
        let mut d = a.clone();
        d.domain = "other.example".into();
        assert_ne!(a.id(), d.id());
    }

    #[test]
    fn round_trip_and_queries() {
        let dir = tempfile::tempdir().unwrap();
        let file = ClusterFile::new(dir.path());
        assert_eq!(file.load().unwrap(), None);
        let s = state();
        file.save(&s).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(file.path()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let loaded = file.load().unwrap().unwrap();
        assert_eq!(loaded, s);
        assert!(loaded.is_primary());
        assert_eq!(loaded.catalog_name(), "cluster-catalog.cluster.example");
        assert_eq!(loaded.secondary_addresses().len(), 2);
        assert!(loaded.token_matches(&s.token));
        assert!(!loaded.token_matches("nope"));
        let id = loaded.new_node_id();
        assert!(id != 7 && id != 9 && id != 0);
        file.delete().unwrap();
        file.delete().unwrap();
        assert_eq!(file.load().unwrap(), None);
    }

    #[test]
    fn rejects_state_without_self() {
        let dir = tempfile::tempdir().unwrap();
        let file = ClusterFile::new(dir.path());
        let mut s = state();
        s.self_id = 1;
        file.save(&s).unwrap();
        assert!(file.load().is_err());
    }

    #[test]
    fn urls_must_be_https() {
        assert!(check_url("https://ns1.example:8453/").is_ok());
        assert!(check_url("http://ns1.example:8053/").is_err());
        assert!(check_url("ns1.example").is_err());
    }
}
