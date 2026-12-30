//! Zone type conversion: a zone keeps its name,
//! records and history but changes kind, for example a secondary zone taken over as the primary
//! after a migration, or a forwarder zone that should answer from records instead.
//!
//! The conversions:
//! - primary → forwarder (refused while the zone is signed: its private keys would be lost);
//! - forwarder → primary (a real SOA and NS replace the placeholder SOA);
//! - secondary → primary or forwarder;
//! - secondary forwarder → forwarder or primary;
//! - secondary catalog → catalog, converting its members: secondary members listed as primary
//!   zones in the catalog become primary zones and secondary forwarder members forwarder zones.
//!
//! Secondary forwarder → catalog and secondary catalog → primary or forwarder are refused: they
//! turn a zone into an unrelated kind.
//!
//! Records the new kind doesn't have go: a secondary's DNSSEC records (the zone is unsigned
//! afterwards, as its keys stayed with the old primary), FWD records when a zone becomes
//! primary, and the apex SOA and NS when it becomes a forwarder; delegations below the apex stay.
//! Options the user changed carry over when they make sense for the new kind; the rest take the
//! new kind's defaults.
//!
//! Derived from Technitium DNS Server `DnsServerCore/Dns/ZoneManagers/AuthZoneManager.cs`
//! (`ConvertZoneTypeTo`) (GPL-3.0), translated to Rust and modified.

use std::collections::BTreeMap;

use netronym_proto::{Name, ResourceRecord, Rtype};

use super::manage::{is_dnssec_type, placeholder_soa, primary_soa_ns};
use super::{AuthZones, DnssecStatus, PrimaryZoneDefaults, ZoneError};
use crate::options::{NotifyMode, QueryAccess, TransferAccess, ZoneKind, ZoneOptions};
use crate::record::{RecordInfo, now_secs};

/// What a conversion changed.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Converted {
    /// Every converted zone with its new kind: the zone, then any catalog members.
    pub zones: Vec<(Name, ZoneKind)>,
    /// Converted zones that were signed and are unsigned now (sign them again).
    pub unsigned: Vec<Name>,
}

/// Whether `from` zones can be converted to `to`.
pub fn can_convert(from: ZoneKind, to: ZoneKind) -> bool {
    use ZoneKind::*;
    matches!(
        (from, to),
        (Primary, Forwarder)
            | (Forwarder, Primary)
            | (Secondary, Primary | Forwarder)
            | (SecondaryForwarder, Forwarder | Primary)
            | (SecondaryCatalog, Catalog)
    )
}

/// The kinds a `from` zone can become, for user interfaces.
pub fn conversions(from: ZoneKind) -> Vec<ZoneKind> {
    use ZoneKind::*;
    [Primary, Forwarder, Catalog]
        .into_iter()
        .filter(|&to| can_convert(from, to))
        .collect()
}

/// The options of a zone converted from `from` to `to`: the user's changes carry over where
/// the new kind uses them; the rest are the new kind's defaults.
fn converted_options(old: &ZoneOptions, from: ZoneKind, to: ZoneKind) -> ZoneOptions {
    let was = ZoneOptions::defaults_for(from);
    let mut o = ZoneOptions::defaults_for(to);
    let forwarder = to.is_forwarder();
    let zone_ns_query = matches!(
        old.query_access,
        QueryAccess::AllowOnlyZoneNameServers
            | QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl
    );
    if !(forwarder && zone_ns_query) {
        o.query_access = old.query_access;
        o.query_access_acl = old.query_access_acl.clone();
    }
    let zone_ns = |a: TransferAccess| {
        matches!(
            a,
            TransferAccess::AllowOnlyZoneNameServers
                | TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl
        )
    };
    if (
        old.zone_transfer,
        &old.zone_transfer_acl,
        &old.zone_transfer_tsig_key_names,
    ) != (
        was.zone_transfer,
        &was.zone_transfer_acl,
        &was.zone_transfer_tsig_key_names,
    ) && !(to == ZoneKind::Forwarder && zone_ns(old.zone_transfer))
    {
        o.zone_transfer = old.zone_transfer;
        o.zone_transfer_acl = old.zone_transfer_acl.clone();
        o.zone_transfer_tsig_key_names = old.zone_transfer_tsig_key_names.clone();
    }
    let zone_ns_notify = matches!(
        old.notify,
        NotifyMode::ZoneNameServers
            | NotifyMode::BothZoneAndSpecifiedNameServers
            | NotifyMode::SeparateNameServersForCatalogAndMemberZones
    );
    if (old.notify, &old.notify_name_servers) != (was.notify, &was.notify_name_servers)
        && !(to == ZoneKind::Forwarder && zone_ns_notify)
    {
        o.notify = old.notify;
        o.notify_name_servers = old.notify_name_servers.clone();
        o.notify_secondary_catalog_name_servers = old.notify_secondary_catalog_name_servers.clone();
    }
    if (old.update, &old.update_acl, &old.update_policies)
        != (was.update, &was.update_acl, &was.update_policies)
        && !(forwarder && zone_ns(old.update))
    {
        o.update = old.update;
        o.update_acl = old.update_acl.clone();
        o.update_policies = old.update_policies.clone();
    }
    o.override_catalog_query_access = old.override_catalog_query_access;
    o.override_catalog_zone_transfer = old.override_catalog_zone_transfer;
    o.override_catalog_notify = old.override_catalog_notify;
    if to.is_refreshed() {
        o.primary_name_servers = old.primary_name_servers.clone();
        o.primary_zone_transfer_protocol = old.primary_zone_transfer_protocol.clone();
        o.primary_zone_transfer_tsig_key_name = old.primary_zone_transfer_tsig_key_name.clone();
        o.override_catalog_primary_name_servers = old.override_catalog_primary_name_servers;
    }
    o
}

impl AuthZones {
    /// Converts `zone` to `to` (and, for a secondary catalog, its members). `defaults` give the
    /// SOA and NS of a forwarder zone becoming primary. On error nothing changes.
    pub fn convert_zone(
        &mut self,
        zone: &Name,
        to: ZoneKind,
        defaults: &PrimaryZoneDefaults,
    ) -> Result<Converted, ZoneError> {
        let apex = self
            .apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        let from = apex.kind;
        if from == to {
            return Err(ZoneError::invalid(format!("{zone} is already a {to} zone")));
        }
        if !can_convert(from, to) {
            return Err(ZoneError::invalid(format!(
                "{from} zones cannot be converted to {to} zones"
            )));
        }
        if from == ZoneKind::Primary && apex.dnssec_status != DnssecStatus::Unsigned {
            return Err(ZoneError::invalid(format!(
                "{zone} is signed: unsign it first (converting would lose its private keys)"
            )));
        }
        let mut out = Converted::default();
        // Members to convert with a secondary catalog: decided from the catalog's records
        // before anything changes.
        let members: Vec<(Name, ZoneKind)> = if to == ZoneKind::Catalog {
            self.catalog_member_conversions(zone)
        } else {
            Vec::new()
        };
        self.convert_one(zone, to, defaults, &mut out)?;
        for (member, member_to) in members {
            // A member that can't be converted keeps its kind (and stays a member); the catalog
            // conversion has happened.
            let _ = self.convert_one(&member, member_to, defaults, &mut out);
        }
        Ok(out)
    }

    /// For a secondary catalog: its secondary members listed with zone type "primary" become
    /// primary zones, its secondary forwarder members forwarder zones. Other members (stub zones,
    /// secondaries of other primaries) stay.
    fn catalog_member_conversions(&self, catalog: &Name) -> Vec<(Name, ZoneKind)> {
        let index: BTreeMap<Name, Name> = self.catalog_member_index(catalog);
        let mut out = Vec::new();
        for name in self.zone_names() {
            let Some(a) = self.apex(name) else { continue };
            if a.options.catalog.as_ref() != Some(catalog) {
                continue;
            }
            let to = match a.kind {
                ZoneKind::SecondaryForwarder => ZoneKind::Forwarder,
                ZoneKind::Secondary => {
                    let listed_primary = index
                        .get(&name.to_lowercase())
                        .map(|domain| self.member_zone_type(catalog, domain))
                        .is_some_and(|t| t == "primary");
                    if !listed_primary {
                        continue;
                    }
                    ZoneKind::Primary
                }
                _ => continue,
            };
            out.push((name.clone(), to));
        }
        out
    }

    fn convert_one(
        &mut self,
        zone: &Name,
        to: ZoneKind,
        defaults: &PrimaryZoneDefaults,
        out: &mut Converted,
    ) -> Result<(), ZoneError> {
        let apex = self
            .apex(zone)
            .ok_or_else(|| ZoneError::NoSuchZone(zone.clone()))?;
        let from = apex.kind;
        if !can_convert(from, to) {
            return Err(ZoneError::invalid(format!(
                "{from} zones cannot be converted to {to} zones"
            )));
        }
        let disabled = apex.data.disabled();
        let history = apex.history.clone();
        let old_options = apex.options.clone();
        let old_keys = apex.dnssec_keys.clone();
        let was_signed = apex.dnssec_status != DnssecStatus::Unsigned;
        let records = self.zone_records(zone);
        let snapshot = records.clone();

        let at_apex = |r: &ResourceRecord| r.name == *zone;
        let mut kept: Vec<(ResourceRecord, RecordInfo)> = records
            .into_iter()
            .filter(|(r, _)| match to {
                ZoneKind::Primary => match from {
                    ZoneKind::Secondary => !is_dnssec_type(r.rtype),
                    // The placeholder SOA is replaced below.
                    _ => r.rtype != Rtype::FWD && !(at_apex(r) && r.rtype == Rtype::SOA),
                },
                ZoneKind::Forwarder => {
                    let apex_soa_ns = at_apex(r) && matches!(r.rtype, Rtype::SOA | Rtype::NS);
                    let dnssec = from == ZoneKind::Secondary
                        && (is_dnssec_type(r.rtype) || r.rtype == Rtype::DS);
                    !apex_soa_ns && !dnssec
                }
                _ => true,
            })
            .map(|(r, i)| {
                // A transferred SOA's metadata belonged to the old primary.
                if r.rtype == Rtype::SOA && from == ZoneKind::Secondary {
                    (r, RecordInfo::with_comments(i.comments))
                } else {
                    (r, i)
                }
            })
            .collect();
        match to {
            ZoneKind::Primary if from != ZoneKind::Secondary => {
                kept.extend(primary_soa_ns(zone, defaults)?);
            }
            ZoneKind::Forwarder => {
                kept.push((
                    placeholder_soa(zone, &defaults.server_domain, 1)?,
                    RecordInfo::new(),
                ));
            }
            _ => {}
        }
        let mut options = converted_options(&old_options, from, to);
        // Still a member when its catalog is one hosted here that it can belong to.
        options.catalog = old_options.catalog.clone().filter(|c| {
            matches!(to, ZoneKind::Primary | ZoneKind::Forwarder)
                && self.apex(c).is_some_and(|a| a.kind == ZoneKind::Catalog)
        });

        self.remove_zone(zone);
        let loaded = self.load_zone(
            zone,
            to,
            disabled,
            options,
            kept,
            history.clone(),
            now_secs(),
        );
        if let Err(e) = loaded {
            // Put the zone back as it was.
            self.remove_zone(zone);
            self.load_zone(
                zone,
                from,
                disabled,
                old_options,
                snapshot,
                history,
                now_secs(),
            )?;
            if let Some(a) = self.apex_zone_mut(zone) {
                a.dnssec_keys = old_keys;
                a.update_dnssec_status();
            }
            return Err(e);
        }
        if was_signed && from != ZoneKind::Primary {
            out.unsigned.push(zone.clone());
        }
        out.zones.push((zone.clone(), to));
        if to == ZoneKind::Catalog {
            self.sync_catalog(zone)?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "convert_tests.rs"]
mod tests;
