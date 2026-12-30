//! The record kinds Netronym knows: each one is a Technitium APP class shown as a record type
//! of its own ("Failover address"). Records stay Technitium APP records (`appName`,
//! `classPath`, `data`); this catalog only names the pairs.

/// One APP class Netronym implements.
#[derive(Debug, PartialEq, Eq)]
pub struct RecordKind {
    /// Stable id, used by the API and the web UI.
    pub id: &'static str,
    /// The `appName` of records of this kind.
    pub technitium_app: &'static str,
    /// The `classPath` of records of this kind.
    pub class_path: &'static str,
}

const fn kind(id: &'static str, app: &'static str, class: &'static str) -> RecordKind {
    RecordKind {
        id,
        technitium_app: app,
        class_path: class,
    }
}

pub static RECORD_KINDS: &[RecordKind] = &[
    kind("failover_address", "Failover", "Failover.Address"),
    kind("failover_cname", "Failover", "Failover.CNAME"),
    kind("geo_country_address", "Geo Country", "GeoCountry.Address"),
    kind("geo_country_cname", "Geo Country", "GeoCountry.CNAME"),
    kind(
        "geo_continent_address",
        "Geo Continent",
        "GeoContinent.Address",
    ),
    kind("geo_continent_cname", "Geo Continent", "GeoContinent.CNAME"),
    kind(
        "geo_distance_address",
        "Geo Distance",
        "GeoDistance.Address",
    ),
    kind("geo_distance_cname", "Geo Distance", "GeoDistance.CNAME"),
    kind(
        "wrr_address",
        "Weighted Round Robin",
        "WeightedRoundRobin.Address",
    ),
    kind(
        "wrr_cname",
        "Weighted Round Robin",
        "WeightedRoundRobin.CNAME",
    ),
    kind("wild_ip", "Wild IP", "WildIp.App"),
    kind("what_is_my_ip", "What Is My Dns", "WhatIsMyDns.App"),
    kind("no_data", "NO DATA", "NoData.App"),
    kind("dnsbl", "DNS Block List (DNSBL)", "DnsBlockList.App"),
];

/// The kind of an APP record's `appName` and `classPath` (trimmed, case-insensitive).
pub fn kind_of(app: &str, class: &str) -> Option<&'static RecordKind> {
    let (app, class) = (app.trim(), class.trim());
    RECORD_KINDS.iter().find(|k| {
        k.technitium_app.eq_ignore_ascii_case(app) && k.class_path.eq_ignore_ascii_case(class)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_are_found_by_app_and_class() {
        assert_eq!(RECORD_KINDS.len(), 14);
        assert_eq!(
            kind_of(" failover ", "failover.address").map(|k| k.id),
            Some("failover_address")
        );
        assert_eq!(kind_of("Split Horizon", "SplitHorizon.SimpleAddress"), None);
        assert_eq!(kind_of("Foo", "Bar.Baz"), None);
        assert_eq!(kind_of("Failover", "Geo.Address"), None);
        let mut ids: Vec<&str> = RECORD_KINDS.iter().map(|k| k.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), RECORD_KINDS.len(), "ids are unique");
    }

    #[test]
    fn the_web_ui_lists_the_same_ids() {
        let ts = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../web/src/test/recordkind-ids.ts"),
        )
        .unwrap();
        let body = ts.split("= [").nth(1).unwrap().split("];").next().unwrap();
        let web: Vec<&str> = body.split('"').skip(1).step_by(2).collect();
        let rust: Vec<&str> = RECORD_KINDS.iter().map(|k| k.id).collect();
        assert_eq!(web, rust);
    }
}
