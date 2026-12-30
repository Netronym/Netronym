//! Clustering: several Netronym nodes managed as one.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Cluster/*` (GPL-3.0), translated to Rust and
//! modified.
//!
//! One node is the primary; the others are secondaries. Every hosted zone the primary edits
//! locally is a member of the cluster catalog zone (`cluster-catalog.<domain>`, RFC 9432),
//! which secondaries transfer with the cluster TSIG key; the cluster zone (`<domain>`) names
//! the nodes. Settings shared by the cluster are pulled from the primary.
//!
//! This crate holds the cluster state (`<data_dir>/cluster.json`) and the zone work; the web
//! API drives it.

pub mod client;
pub mod keys;
pub mod state;
pub mod zones;

pub use state::{ClusterFile, ClusterState, Node, NodeKind, StateError};
