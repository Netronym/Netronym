//! Per-zone query access and zone transfer access.
//!
//! Derived from Technitium DNS Server `ZoneManagers/AuthZoneManager.cs` `IsQueryAllowedAsync` and
//! the checks in `DnsServer.cs` `ProcessZoneTransferQueryAsync` (`IsZoneTransferAllowed`,
//! `IsTsigAuthenticated`, the server-wide `ZoneTransferAllowedNetworks`). Catalog zones pass their
//! options on to member zones. Dynamic update access and security policies come from
//! `ProcessUpdateQueryAsync` (`IsUpdatePermittedAsync`).

use std::net::IpAddr;

use netronym_proto::net::{AccessControl, Subnet, canonical_ip, is_address_allowed, is_private_ip};
use netronym_proto::{Name, ResourceRecord, Rtype};
use netronym_zone::auth::ZoneNameServer;
use netronym_zone::options::{QueryAccess, TransferAccess, UpdatePolicies, ZoneOptions};

use crate::nameservers::NsResolver;

/// Loopback and the server's own lookups (0.0.0.0) are always allowed to query.
fn is_self(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

/// Whether the zone's query access allows the query. `servers` are all of the zone's name servers.
pub async fn query_allowed(
    options: &ZoneOptions,
    servers: &[ZoneNameServer],
    ns: &NsResolver,
    remote: IpAddr,
) -> bool {
    let remote = canonical_ip(remote);
    if options.query_access == QueryAccess::Allow {
        return true;
    }
    if is_self(remote) {
        return true;
    }
    let acl = |list: &[AccessControl]| is_address_allowed(remote, list, false);
    match options.query_access {
        QueryAccess::Allow => true,
        QueryAccess::AllowOnlyPrivateNetworks => is_private_ip(remote),
        QueryAccess::AllowOnlyZoneNameServers => ns.is_name_server(servers, remote).await.is_some(),
        QueryAccess::UseSpecifiedNetworkAcl => acl(&options.query_access_acl),
        QueryAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl => {
            acl(&options.query_access_acl) || ns.is_name_server(servers, remote).await.is_some()
        }
        QueryAccess::Deny => false,
    }
}

/// Why a zone transfer was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferDenied {
    /// The client address is not allowed by the zone.
    Address,
    /// The zone requires a TSIG key the request was not signed with.
    Tsig,
}

/// Zone transfer authorization. `secondaries` are the zone's name servers other than
/// the primary; `allowed_networks` is the server-wide list that bypasses zone settings.
pub async fn transfer_allowed(
    options: &ZoneOptions,
    secondaries: &[ZoneNameServer],
    ns: &NsResolver,
    remote: IpAddr,
    tsig_key: Option<&Name>,
    allowed_networks: &[Subnet],
) -> Result<(), TransferDenied> {
    let remote = canonical_ip(remote);
    if allowed_networks.iter().any(|n| n.contains(remote)) {
        return Ok(());
    }
    let acl = || is_address_allowed(remote, &options.zone_transfer_acl, false);
    let address_ok = match options.zone_transfer {
        TransferAccess::Allow => true,
        TransferAccess::AllowOnlyZoneNameServers => {
            ns.is_name_server(secondaries, remote).await.is_some()
        }
        TransferAccess::UseSpecifiedNetworkAcl => acl(),
        TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl => {
            acl() || ns.is_name_server(secondaries, remote).await.is_some()
        }
        TransferAccess::Deny => false,
    };
    if !address_ok {
        return Err(TransferDenied::Address);
    }
    let keys = &options.zone_transfer_tsig_key_names;
    if keys.is_empty() {
        return Ok(());
    }
    match tsig_key {
        Some(k) if keys.iter().any(|s| key_name_eq(s, k)) => Ok(()),
        _ => Err(TransferDenied::Tsig),
    }
}

/// The address check for dynamic updates. `secondaries` are the zone's name servers
/// other than the primary.
pub async fn update_allowed(
    options: &ZoneOptions,
    secondaries: &[ZoneNameServer],
    ns: &NsResolver,
    remote: IpAddr,
) -> bool {
    let remote = canonical_ip(remote);
    let acl = || is_address_allowed(remote, &options.update_acl, false);
    match options.update {
        TransferAccess::Allow => true,
        TransferAccess::AllowOnlyZoneNameServers => {
            ns.is_name_server(secondaries, remote).await.is_some()
        }
        TransferAccess::UseSpecifiedNetworkAcl => acl(),
        TransferAccess::AllowZoneNameServersAndUseSpecifiedNetworkAcl => {
            acl() || ns.is_name_server(secondaries, remote).await.is_some()
        }
        TransferAccess::Deny => false,
    }
}

/// Why a dynamic update was refused by the zone's security policies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDenied {
    /// The zone has policies and the request was not signed with one of their keys.
    Tsig,
    /// The key's policy does not allow this update RR.
    Record(Name, Rtype),
}

/// Dynamic update security policies: with any policy configured, the request must be
/// signed with a key that has one, and every update RR must match one of the key's domains
/// (`name` or `*.name` for names below it) with its type or ANY.
pub fn update_policy_allows(
    policies: &UpdatePolicies,
    key: Option<&Name>,
    updates: &[ResourceRecord],
) -> Result<(), PolicyDenied> {
    if policies.is_empty() {
        return Ok(());
    }
    let Some(map) = key.and_then(|k| {
        policies
            .iter()
            .find(|(name, _)| key_name_eq(name, k))
            .map(|(_, m)| m)
    }) else {
        return Err(PolicyDenied::Tsig);
    };
    let normalize = |s: &str| s.trim_end_matches('.').to_ascii_lowercase();
    for u in updates {
        let name = normalize(&u.name.to_string());
        let permitted = map.iter().any(|(domain, types)| {
            let domain = normalize(domain);
            let matches = name == domain
                || domain
                    .strip_prefix('*')
                    .is_some_and(|suffix| suffix.starts_with('.') && name.ends_with(suffix));
            matches && types.iter().any(|t| *t == Rtype::ANY || *t == u.rtype)
        });
        if !permitted {
            return Err(PolicyDenied::Record(u.name.clone(), u.rtype));
        }
    }
    Ok(())
}

/// Compares a configured key name (any case, trailing dot optional) with a key's name.
pub fn key_name_eq(configured: &str, key: &Name) -> bool {
    let key = key.to_string();
    configured
        .trim_end_matches('.')
        .eq_ignore_ascii_case(key.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(s: &str) -> ResourceRecord {
        ResourceRecord::parse(s, &Name::root(), 300).unwrap()
    }

    #[test]
    fn update_policies() {
        let mut policies = UpdatePolicies::new();
        policies.insert(
            "Key1.".into(),
            [
                ("host.example.com".to_string(), vec![Rtype::A, Rtype::AAAA]),
                ("*.dyn.example.com".to_string(), vec![Rtype::ANY]),
            ]
            .into_iter()
            .collect(),
        );
        let key1 = Name::parse("key1.").unwrap();
        let key2 = Name::parse("key2.").unwrap();
        let a = rr("HOST.example.com. 300 A 192.0.2.1");
        let txt = rr("host.example.com. 300 TXT x");
        let below = rr("a.b.dyn.example.com. 300 TXT x");
        let at = rr("dyn.example.com. 300 A 192.0.2.1");
        assert_eq!(
            update_policy_allows(&UpdatePolicies::new(), None, std::slice::from_ref(&txt)),
            Ok(())
        );
        assert_eq!(
            update_policy_allows(&policies, None, std::slice::from_ref(&a)),
            Err(PolicyDenied::Tsig)
        );
        assert_eq!(
            update_policy_allows(&policies, Some(&key2), std::slice::from_ref(&a)),
            Err(PolicyDenied::Tsig)
        );
        assert_eq!(
            update_policy_allows(&policies, Some(&key1), &[a, below]),
            Ok(())
        );
        assert_eq!(
            update_policy_allows(&policies, Some(&key1), &[txt]),
            Err(PolicyDenied::Record(
                Name::parse("host.example.com.").unwrap(),
                Rtype::TXT
            ))
        );
        assert!(update_policy_allows(&policies, Some(&key1), &[at]).is_err());
    }
}
