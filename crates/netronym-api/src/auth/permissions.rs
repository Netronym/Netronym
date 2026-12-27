//! Sections and access levels, with Netronym's sections: the
//! allowed and blocked zones are one Filtering section (clients, groups, lists, rules).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// A part of the server a permission covers.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Section {
    Dashboard,
    Zones,
    Cache,
    Filtering,
    Apps,
    DnsClient,
    Settings,
    Dhcp,
    Administration,
    Logs,
}

impl Section {
    pub const ALL: [Section; 10] = [
        Section::Dashboard,
        Section::Zones,
        Section::Cache,
        Section::Filtering,
        Section::Apps,
        Section::DnsClient,
        Section::Settings,
        Section::Dhcp,
        Section::Administration,
        Section::Logs,
    ];
}

/// What may be done in a section. Modify and delete do not imply view in storage, but every
/// built-in role that has them also has view.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    View,
    Modify,
    Delete,
}

/// Access per section.
pub type Permissions = BTreeMap<Section, Vec<Access>>;

pub fn allows(p: &Permissions, section: Section, access: Access) -> bool {
    p.get(&section).is_some_and(|a| a.contains(&access))
}

/// Adds `other`'s access to `p`.
pub fn merge(p: &mut Permissions, other: &Permissions) {
    for (s, list) in other {
        let entry = p.entry(*s).or_default();
        for a in list {
            if !entry.contains(a) {
                entry.push(*a);
            }
        }
        entry.sort();
    }
}

pub const ADMINISTRATORS: &str = "Administrators";
pub const DNS_ADMINISTRATORS: &str = "DNS Administrators";
pub const DHCP_ADMINISTRATORS: &str = "DHCP Administrators";
pub const EVERYONE: &str = "Everyone";

const VIEW: &[Access] = &[Access::View];
const VIEW_MODIFY: &[Access] = &[Access::View, Access::Modify];
const ALL: &[Access] = &[Access::View, Access::Modify, Access::Delete];

fn build(entries: &[(Section, &[Access])]) -> Permissions {
    entries.iter().map(|(s, a)| (*s, a.to_vec())).collect()
}

/// The built-in roles and their permissions.
pub fn builtin_groups() -> Vec<(&'static str, &'static str, Permissions)> {
    use Section::*;
    vec![
        (
            ADMINISTRATORS,
            "Full access to every section, including users and roles.",
            Section::ALL.iter().map(|s| (*s, ALL.to_vec())).collect(),
        ),
        (
            DNS_ADMINISTRATORS,
            "Manages zones, the cache and filtering; may change settings and apps.",
            build(&[
                (Dashboard, VIEW),
                (Zones, ALL),
                (Cache, ALL),
                (Filtering, ALL),
                (Apps, VIEW_MODIFY),
                (DnsClient, VIEW),
                (Settings, VIEW_MODIFY),
            ]),
        ),
        (
            DHCP_ADMINISTRATORS,
            "Manages the DHCP server.",
            build(&[(Dashboard, VIEW), (Dhcp, ALL)]),
        ),
        (
            EVERYONE,
            "Every user is a member: read-only access.",
            build(&[
                (Dashboard, VIEW),
                (Zones, VIEW),
                (Cache, VIEW),
                (Filtering, VIEW),
                (Apps, VIEW),
                (DnsClient, VIEW),
                (Dhcp, VIEW),
            ]),
        ),
    ]
}
