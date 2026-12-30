//! Zone types and per-zone options.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/Zones/AuthZoneInfo.cs` (`AuthZoneType`,
//! option fields and their per-type defaults) and `ApexZone.cs` (`AuthZoneQueryAccess`,
//! `AuthZoneTransfer`, `AuthZoneNotify`, `AuthZoneUpdate`). The options are stored and persisted
//! here and enforced by the server (query access, zone transfer, NOTIFY, UPDATE, catalog
//! membership).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use netronym_proto::net::AccessControl;
use netronym_proto::{Name, Rtype};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ZoneKind {
    Primary,
    Secondary,
    Stub,
    Forwarder,
    SecondaryForwarder,
    Catalog,
    SecondaryCatalog,
}

impl ZoneKind {
    pub const ALL: [ZoneKind; 7] = [
        ZoneKind::Primary,
        ZoneKind::Secondary,
        ZoneKind::Stub,
        ZoneKind::Forwarder,
        ZoneKind::SecondaryForwarder,
        ZoneKind::Catalog,
        ZoneKind::SecondaryCatalog,
    ];

    /// Stable lowercase name used in configuration and the zone store.
    pub fn as_str(self) -> &'static str {
        match self {
            ZoneKind::Primary => "primary",
            ZoneKind::Secondary => "secondary",
            ZoneKind::Stub => "stub",
            ZoneKind::Forwarder => "forwarder",
            ZoneKind::SecondaryForwarder => "secondary-forwarder",
            ZoneKind::Catalog => "catalog",
            ZoneKind::SecondaryCatalog => "secondary-catalog",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Conditional forwarder zones: names without data are forwarded by their FWD records.
    pub fn is_forwarder(self) -> bool {
        matches!(self, ZoneKind::Forwarder | ZoneKind::SecondaryForwarder)
    }

    /// Zones refreshed from a primary, which expire when the primary stays unreachable.
    pub fn is_refreshed(self) -> bool {
        matches!(
            self,
            ZoneKind::Secondary
                | ZoneKind::Stub
                | ZoneKind::SecondaryForwarder
                | ZoneKind::SecondaryCatalog
        )
    }

    /// Zones whose records are edited locally (the others are copies of a primary).
    pub fn is_locally_edited(self) -> bool {
        matches!(
            self,
            ZoneKind::Primary | ZoneKind::Forwarder | ZoneKind::Catalog
        )
    }
}

impl std::fmt::Display for ZoneKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

macro_rules! named_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub fn as_str(self) -> &'static str {
                match self { $($name::$variant => $s),+ }
            }

            pub fn from_name(s: &str) -> Option<Self> {
                match s { $($s => Some($name::$variant),)+ _ => None }
            }
        }
    };
}

named_enum!(
    QueryAccess {
        Deny = "deny",
        Allow = "allow",
        AllowOnlyPrivateNetworks = "allow-only-private-networks",
        AllowOnlyZoneNameServers = "allow-only-zone-name-servers",
        UseSpecifiedNetworkAcl = "use-specified-network-acl",
        AllowZoneNameServersAndUseSpecifiedNetworkAcl = "allow-zone-name-servers-and-use-specified-network-acl",
    }
);

named_enum!(
    /// Zone transfer access (also used for dynamic update access, which has the same values).
    TransferAccess {
        Deny = "deny",
        Allow = "allow",
        AllowOnlyZoneNameServers = "allow-only-zone-name-servers",
        UseSpecifiedNetworkAcl = "use-specified-network-acl",
        AllowZoneNameServersAndUseSpecifiedNetworkAcl = "allow-zone-name-servers-and-use-specified-network-acl",
    }
);

named_enum!(
    NotifyMode {
        None = "none",
        ZoneNameServers = "zone-name-servers",
        SpecifiedNameServers = "specified-name-servers",
        BothZoneAndSpecifiedNameServers = "both-zone-and-specified-name-servers",
        SeparateNameServersForCatalogAndMemberZones = "separate-name-servers-for-catalog-and-member-zones",
    }
);

/// Dynamic update access has the same values as zone transfer access.
pub type UpdateAccess = TransferAccess;

/// Dynamic update security policy: TSIG key name → domain pattern (`example.com` or
/// `*.example.com`) → allowed record types.
pub type UpdatePolicies = BTreeMap<String, BTreeMap<String, Vec<Rtype>>>;

/// Per-zone options (DNSSEC keys live in `ApexZone::dnssec_keys`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneOptions {
    pub query_access: QueryAccess,
    pub query_access_acl: Vec<AccessControl>,
    pub zone_transfer: TransferAccess,
    pub zone_transfer_acl: Vec<AccessControl>,
    pub zone_transfer_tsig_key_names: BTreeSet<String>,
    pub notify: NotifyMode,
    pub notify_name_servers: Vec<IpAddr>,
    pub notify_secondary_catalog_name_servers: Vec<IpAddr>,
    pub update: UpdateAccess,
    pub update_acl: Vec<AccessControl>,
    pub update_policies: UpdatePolicies,
    /// Catalog zone this zone is a member of (RFC 9432), and which catalog options it overrides.
    pub catalog: Option<Name>,
    pub override_catalog_query_access: bool,
    pub override_catalog_zone_transfer: bool,
    pub override_catalog_notify: bool,
    pub override_catalog_primary_name_servers: bool,
    /// Secondary, stub and secondary forwarder/catalog zones: where to transfer from.
    pub primary_name_servers: Vec<String>,
    /// Secondary zones: "tcp" or "tls" (XFR-over-TLS, RFC 9103).
    pub primary_zone_transfer_protocol: String,
    pub primary_zone_transfer_tsig_key_name: Option<String>,
    /// Secondary zones: check the transferred zone's ZONEMD (RFC 8976).
    pub validate_zone: bool,
    /// Primary zones: publish a ZONEMD record (SIMPLE, SHA-384) kept up to date with every
    /// change (RFC 8976).
    pub publish_zonemd: bool,
}

impl ZoneOptions {
    /// Defaults for a new zone of `kind`: primary zones transfer to and
    /// notify their own name servers; everything else denies transfers and sends no NOTIFY.
    pub fn defaults_for(kind: ZoneKind) -> Self {
        let primary = kind == ZoneKind::Primary;
        ZoneOptions {
            query_access: QueryAccess::Allow,
            query_access_acl: Vec::new(),
            zone_transfer: if primary {
                TransferAccess::AllowOnlyZoneNameServers
            } else {
                TransferAccess::Deny
            },
            zone_transfer_acl: Vec::new(),
            zone_transfer_tsig_key_names: BTreeSet::new(),
            notify: if primary {
                NotifyMode::ZoneNameServers
            } else {
                NotifyMode::None
            },
            notify_name_servers: Vec::new(),
            notify_secondary_catalog_name_servers: Vec::new(),
            update: TransferAccess::Deny,
            update_acl: Vec::new(),
            update_policies: UpdatePolicies::new(),
            catalog: None,
            override_catalog_query_access: false,
            override_catalog_zone_transfer: false,
            override_catalog_notify: false,
            override_catalog_primary_name_servers: false,
            primary_name_servers: Vec::new(),
            primary_zone_transfer_protocol: "tcp".into(),
            primary_zone_transfer_tsig_key_name: None,
            validate_zone: false,
            publish_zonemd: false,
        }
    }
}
