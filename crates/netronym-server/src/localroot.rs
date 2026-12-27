//! Local root (RFC 8806): a private copy of the root zone that the resolver uses instead of the
//! root servers.
//!
//! The copy is a secondary zone for `.` in a separate, private set of zones served only on a
//! loopback address (RFC 8806 section 2: only the resolver on the same host may query it). It is
//! transferred from ICANN's root zone transfer service and the root servers that allow AXFR
//! (RFC 8806 appendix A), refreshed on the SOA timers, and checked after every transfer: the
//! ZONEMD digest (RFC 8976) and the signatures of the ZONEMD, SOA and DNSKEY RRsets against the
//! root trust anchors. The resolver still validates every answer it gets from it, as it would a
//! root server's. The copy counts as usable only while it is transferred, verified and not
//! expired; otherwise the resolver goes back to the root servers at once (RFC 8806 section 3).

use std::net::SocketAddr;
use std::sync::{Arc, RwLock};

use netronym_client::{NameServerAddress, Protocol as NsProtocol};
use netronym_proto::Name;
use netronym_resolver::LocalRoot;
use netronym_zone::auth::{AuthZones, ParentDs};
use netronym_zone::options::{NotifyMode, TransferAccess, ZoneKind, ZoneOptions};
use netronym_zone::record::now_secs;

use crate::recursion::{RecursionMode, RecursionSettings};
use crate::refresh::RefreshSettings;
use crate::{ListenerSettings, Pipeline, PipelineSettings, Running};

/// Where the root zone is transferred from by default (RFC 8806 appendix A): ICANN's transfer
/// service, then root servers that allow AXFR.
pub const DEFAULT_SOURCES: &[&str] = &[
    "192.0.32.132",
    "192.0.47.132",
    "192.33.4.12",
    "199.7.91.13",
    "192.5.5.241",
    "192.112.36.4",
    "193.0.14.129",
    "2620:0:2d0:202::132",
    "2620:0:2830:202::132",
];

/// The running local root service.
pub struct LocalRootService {
    zones: Arc<RwLock<AuthZones>>,
    pipeline: Arc<Pipeline>,
    running: Running,
    address: SocketAddr,
}

impl std::fmt::Debug for LocalRootService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalRootService")
            .field("address", &self.address)
            .field("usable", &self.is_usable())
            .finish()
    }
}

/// The copy is transferred, verified and not expired.
fn usable(zones: &RwLock<AuthZones>) -> bool {
    let zones = zones.read().unwrap_or_else(|e| e.into_inner());
    zones.apex(&Name::root()).is_some_and(|a| {
        a.soa_data().is_some_and(|s| s.serial != 0)
            && !a.data.get_records(netronym_proto::Rtype::NS).is_empty()
            && !a.validation_failed
            && !a.is_expired(now_secs())
    })
}

impl LocalRootService {
    /// Starts the service on `listen` (a loopback address; port 0 picks one) and the first
    /// transfer from `sources` (`DEFAULT_SOURCES` when empty).
    pub async fn start(
        listen: SocketAddr,
        sources: &[String],
        refresh: RefreshSettings,
        server_domain: &Name,
    ) -> Result<Self, String> {
        if !listen.ip().is_loopback() {
            return Err(format!(
                "the local root must listen on a loopback address, not {listen} (RFC 8806)"
            ));
        }
        let zones = Arc::new(RwLock::new(AuthZones::new()));
        let pipeline = Arc::new(Pipeline::with_zones(
            zones.clone(),
            PipelineSettings {
                recursion: RecursionSettings {
                    mode: RecursionMode::Deny,
                    ..RecursionSettings::default()
                },
                refresh,
                ..PipelineSettings::default()
            },
        ));
        let weak = Arc::downgrade(&pipeline);
        pipeline
            .refresher()
            .set_parent_ds_lookup(Box::new(move |zone| {
                let weak = weak.clone();
                Box::pin(async move {
                    match weak.upgrade() {
                        // For the root zone: the root trust anchors.
                        Some(p) => p.parent_ds(&zone).await,
                        None => ParentDs::Unknown,
                    }
                })
            }));
        let running = crate::start(pipeline.clone(), &[listen], ListenerSettings::default())
            .await
            .map_err(|e| format!("local root listener on {listen}: {e}"))?;
        let address = *running
            .udp
            .first()
            .ok_or("local root listener has no UDP socket")?;
        let mut o = ZoneOptions::defaults_for(ZoneKind::Secondary);
        o.primary_name_servers = if sources.is_empty() {
            DEFAULT_SOURCES.iter().map(ToString::to_string).collect()
        } else {
            sources.to_vec()
        };
        o.validate_zone = true;
        o.zone_transfer = TransferAccess::Deny;
        o.notify = NotifyMode::None;
        pipeline
            .refresher()
            .create_zone(&Name::root(), ZoneKind::Secondary, o, true, server_domain)
            .await
            .map_err(|e| format!("local root zone: {e}"))?;
        pipeline.refresher().trigger_all();
        Ok(LocalRootService {
            zones,
            pipeline,
            running,
            address,
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn is_usable(&self) -> bool {
        usable(&self.zones)
    }

    pub fn pipeline(&self) -> &Arc<Pipeline> {
        &self.pipeline
    }

    /// The resolver setting that points the root zone cut here.
    pub fn local_root(&self) -> Result<LocalRoot, String> {
        let server =
            NameServerAddress::parse_with_protocol(&self.address.to_string(), NsProtocol::Udp)
                .map_err(|e| e.to_string())?;
        let zones = self.zones.clone();
        Ok(LocalRoot {
            server,
            usable: Arc::new(move || usable(&zones)),
        })
    }

    pub async fn shutdown(self) {
        self.running.shutdown().await;
    }
}
