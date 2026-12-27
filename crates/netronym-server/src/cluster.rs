//! The cluster's secondaries, as the primary's DNS server sees them: they may transfer the
//! cluster catalog zone and its members (signed with the cluster TSIG key) and are sent
//! NOTIFY for them, on top of each zone's own transfer and NOTIFY settings.

use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use netronym_proto::Name;
use netronym_zone::auth::AuthZones;

/// Set by the web API when the cluster changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterPeers {
    /// The cluster catalog zone; `None` when this node is no cluster's primary.
    pub catalog: Option<Name>,
    /// The secondaries' addresses.
    pub secondaries: Vec<IpAddr>,
    /// The TSIG key their transfers are signed with.
    pub key: Option<Name>,
}

impl ClusterPeers {
    /// Whether `zone` is the cluster catalog or one of its members.
    pub fn covers(&self, zones: &AuthZones, zone: &Name) -> bool {
        let Some(catalog) = &self.catalog else {
            return false;
        };
        *zone == *catalog
            || zones
                .apex(zone)
                .is_some_and(|a| a.options.catalog.as_ref() == Some(catalog))
    }

    /// Whether `remote` may transfer `zone` as a cluster secondary (with the cluster key).
    pub fn allows_transfer(
        &self,
        zones: &AuthZones,
        zone: &Name,
        remote: IpAddr,
        key: Option<&Name>,
    ) -> bool {
        let remote = remote.to_canonical();
        self.secondaries.contains(&remote)
            && self.key.as_ref().is_some_and(|k| Some(k) == key)
            && self.covers(zones, zone)
    }

    /// The secondaries to notify when `zone` changes.
    pub fn notify_targets(&self, zones: &AuthZones, zone: &Name) -> Vec<IpAddr> {
        if self.covers(zones, zone) {
            self.secondaries.clone()
        } else {
            Vec::new()
        }
    }
}

/// Shared by zone transfers and the notifier.
#[derive(Debug, Default)]
pub struct PeersCell(RwLock<Arc<ClusterPeers>>);

impl PeersCell {
    pub fn get(&self) -> Arc<ClusterPeers> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Replaces the peers; returns whether they changed.
    pub fn set(&self, peers: ClusterPeers) -> bool {
        let mut cur = self.0.write().unwrap_or_else(|e| e.into_inner());
        if **cur == peers {
            return false;
        }
        *cur = Arc::new(peers);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_zone::auth::PrimaryZoneDefaults;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn covers_catalog_and_members_only() {
        let mut z = AuthZones::new();
        let d = PrimaryZoneDefaults {
            server_domain: n("ns.example."),
            ..PrimaryZoneDefaults::default()
        };
        z.create_catalog(&n("cluster-catalog.c.example.")).unwrap();
        z.create_primary(&n("member.example."), &d).unwrap();
        z.create_primary(&n("other.example."), &d).unwrap();
        let mut o = z.apex(&n("member.example.")).unwrap().options.clone();
        o.catalog = Some(n("cluster-catalog.c.example."));
        z.set_zone_options(&n("member.example."), o).unwrap();
        let peers = ClusterPeers {
            catalog: Some(n("cluster-catalog.c.example.")),
            secondaries: vec!["192.0.2.2".parse().unwrap()],
            key: Some(n("cluster-catalog.c.example.")),
        };
        let key = n("cluster-catalog.c.example.");
        let ok = |zone: &str, ip: &str, k: Option<&Name>| {
            peers.allows_transfer(&z, &n(zone), ip.parse().unwrap(), k)
        };
        assert!(ok("member.example.", "192.0.2.2", Some(&key)));
        assert!(ok("member.example.", "::ffff:192.0.2.2", Some(&key)));
        assert!(ok("cluster-catalog.c.example.", "192.0.2.2", Some(&key)));
        assert!(!ok("other.example.", "192.0.2.2", Some(&key)));
        assert!(!ok("member.example.", "192.0.2.3", Some(&key)));
        assert!(!ok("member.example.", "192.0.2.2", None));
        assert!(!ok("member.example.", "192.0.2.2", Some(&n("other-key."))));
        assert_eq!(peers.notify_targets(&z, &n("member.example.")).len(), 1);
        assert!(peers.notify_targets(&z, &n("other.example.")).is_empty());
        assert!(!ClusterPeers::default().covers(&z, &n("member.example.")));

        let cell = PeersCell::default();
        assert!(cell.set(peers.clone()));
        assert!(!cell.set(peers));
    }
}
