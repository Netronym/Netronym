//! Geo Country, Geo Continent and Geo Distance: APP records answer by where the client is, using
//! MaxMind databases placed in the app's folder: `GeoIP2-Country.mmdb` or
//! `GeoLite2-Country.mmdb` (`GeoIP2-City.mmdb` or `GeoLite2-City.mmdb` for Geo Distance), and
//! optionally `GeoIP2-ISP.mmdb` or `GeoLite2-ASN.mmdb` for ASN matching. A client subnet (ECS)
//! in the request is looked up first, and the answer carries the matched scope.
//!
//! Country and continent records map `AS<number>`, a code, a configured group, or `default` to
//! addresses (Address classes) or a domain (CNAME classes, an ANAME at the zone apex;
//! `{CountryCode}`/`{ContinentCode}` in it is replaced). Distance records list servers with
//! coordinates; the closest one answers.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};

use netronym_proto::edns::{ClientSubnet, Edns, EdnsOption};
use netronym_proto::{Message, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::Value;

use crate::util::{self, name_matches};

/// What is known about an address.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GeoInfo {
    pub asn: Option<u32>,
    /// The prefix length of the ISP/ASN network the address is in.
    pub asn_prefix: Option<u8>,
    pub country: Option<String>,
    pub continent: Option<String>,
    /// Latitude, longitude.
    pub location: Option<(f64, f64)>,
}

/// Looks addresses up.
pub trait GeoSource: Send + Sync {
    fn lookup(&self, ip: IpAddr) -> GeoInfo;
}

type DbReader = maxminddb::Reader<Vec<u8>>;

/// MaxMind databases from an app folder.
pub struct MaxMind {
    location_db: DbReader,
    asn_db: Option<DbReader>,
}

impl MaxMind {
    /// Opens the databases: the first existing of `primary` names (country
    /// or city), and the ISP or ASN database if present.
    pub fn open(dir: &Path, primary: &[&str]) -> Result<MaxMind, String> {
        let file = primary
            .iter()
            .map(|n| dir.join(n))
            .find(|p| p.exists())
            .ok_or_else(|| {
                format!(
                    "the MaxMind database is missing: put {} in {}",
                    primary.join(" or "),
                    dir.display()
                )
            })?;
        let location_db = maxminddb::Reader::open_readfile(&file)
            .map_err(|e| format!("{}: {e}", file.display()))?;
        let mut asn_db = None;
        for n in ["GeoIP2-ISP.mmdb", "GeoLite2-ASN.mmdb"] {
            let p = dir.join(n);
            if p.exists() {
                asn_db = Some(
                    maxminddb::Reader::open_readfile(&p)
                        .map_err(|e| format!("{}: {e}", p.display()))?,
                );
                break;
            }
        }
        Ok(MaxMind {
            location_db,
            asn_db,
        })
    }
}

impl GeoSource for MaxMind {
    fn lookup(&self, ip: IpAddr) -> GeoInfo {
        use maxminddb::geoip2;
        let mut info = GeoInfo::default();
        if let Some(db) = &self.asn_db
            && let Ok(r) = db.lookup(ip)
            && r.has_data()
        {
            // The ISP and ASN records both carry `autonomous_system_number`.
            if let Ok(Some(a)) = r.decode::<geoip2::Asn>() {
                info.asn = a.autonomous_system_number;
            }
            info.asn_prefix = r.network().ok().map(|n| n.prefix());
        }
        if let Ok(r) = self.location_db.lookup(ip)
            && r.has_data()
            && let Ok(Some(c)) = r.decode::<geoip2::City>()
        {
            info.country = c.country.iso_code.map(str::to_string);
            info.continent = c.continent.code.map(str::to_string);
            if let (Some(lat), Some(lon)) = (c.location.latitude, c.location.longitude) {
                info.location = Some((lat, lon));
            }
        }
        info
    }
}

fn client_subnet(request: &Message) -> Option<ClientSubnet> {
    request.edns.as_ref()?.options.iter().find_map(|o| match o {
        EdnsOption::ClientSubnet(c) => Some(c.clone()),
        _ => None,
    })
}

/// Adds the ECS option to the answer (the request's subnet with the matched scope).
fn with_ecs(
    mut r: Message,
    request: &Message,
    ecs: Option<(ClientSubnet, u8)>,
    host: &AppHost,
) -> Message {
    if let Some((c, scope)) = ecs {
        r.edns = Some(Edns {
            udp_payload_size: host.udp_payload_size(),
            options: vec![EdnsOption::ClientSubnet(ClientSubnet::new(
                c.address,
                c.source_prefix,
                scope,
            ))],
            ..Edns::default()
        });
    }
    let _ = request;
    r
}

/// Which code a country/continent app matches on.
#[derive(Clone, Copy)]
enum Area {
    Country,
    Continent,
}

impl Area {
    fn code(self, info: &GeoInfo) -> Option<&str> {
        match self {
            Area::Country => info.country.as_deref(),
            Area::Continent => info.continent.as_deref(),
        }
    }

    fn variable(self) -> &'static str {
        match self {
            Area::Country => "{CountryCode}",
            Area::Continent => "{ContinentCode}",
        }
    }
}

type Groups = Vec<(String, Vec<String>)>;

/// The record member for the address, and the value for the code variable (tried in order:
/// `AS<n>`, the code, a group holding the ASN or code, `default`). `default_if_unknown`:
/// whether `default` applies when nothing is known.
fn select(
    data: &serde_json::Map<String, Value>,
    groups: &Groups,
    area: Area,
    info: &GeoInfo,
    default_if_unknown: bool,
) -> Option<(Value, Option<String>)> {
    let asn = info.asn.map(|a| format!("AS{a}"));
    if let Some(a) = &asn
        && let Some(v) = data.get(a)
    {
        return Some((v.clone(), None));
    }
    let group = |code: Option<&str>| {
        groups.iter().find_map(|(name, entries)| {
            let v = data.get(name)?;
            let hit = entries
                .iter()
                .any(|e| asn.as_deref() == Some(e.as_str()) || code == Some(e.as_str()));
            hit.then(|| v.clone())
        })
    };
    match area.code(info) {
        Some(code) => data
            .get(code)
            .map(|v| (v.clone(), None))
            .or_else(|| group(Some(code)).map(|v| (v, None)))
            .or_else(|| {
                data.get("default")
                    .map(|v| (v.clone(), Some(code.to_ascii_lowercase())))
            }),
        None if asn.is_some() => group(None).map(|v| (v, None)).or_else(|| {
            data.get("default")
                .map(|v| (v.clone(), Some("default".into())))
        }),
        None if default_if_unknown => data
            .get("default")
            .map(|v| (v.clone(), Some("default".into()))),
        None => None,
    }
}

/// Shared state of a Geo class.
#[derive(Default)]
struct State {
    host: Option<AppHost>,
    source: Option<Arc<dyn GeoSource>>,
    groups: Groups,
}

fn parse_groups(config: Option<&str>) -> Result<Groups, String> {
    let text = match config {
        Some(c) if c.trim_start().starts_with('{') => c,
        _ => return Ok(Groups::new()),
    };
    /// `{"groups": {...}}` with the groups in document order (the first matching group wins).
    #[derive(serde::Deserialize)]
    struct Doc {
        #[serde(default)]
        groups: Option<Ordered>,
    }
    struct Ordered(Groups);
    impl<'de> serde::Deserialize<'de> for Ordered {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = Ordered;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("an object of groups")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut m: A,
                ) -> Result<Ordered, A::Error> {
                    let mut out = Groups::new();
                    while let Some((k, v)) = m.next_entry::<String, Value>()? {
                        if let Some(list) = v.as_array() {
                            let entries = list
                                .iter()
                                .filter_map(|e| e.as_str().map(str::to_string))
                                .collect();
                            if !out.iter().any(|(n, _)| *n == k) {
                                out.push((k, entries));
                            }
                        }
                    }
                    Ok(Ordered(out))
                }
            }
            d.deserialize_map(V)
        }
    }
    let doc: Doc = serde_json::from_str(&util::strip_comments(text))
        .map_err(|e| format!("invalid JSON: {e}"))?;
    Ok(doc.groups.map(|g| g.0).unwrap_or_default())
}

/// How a class answers.
#[derive(Clone, Copy)]
enum Kind {
    Address,
    Cname,
}

/// A Geo Country or Geo Continent class.
pub struct AreaApp {
    area: Area,
    kind: Kind,
    path: &'static str,
    state: RwLock<State>,
}

impl AreaApp {
    fn new(area: Area, kind: Kind, path: &'static str) -> AreaApp {
        AreaApp {
            area,
            kind,
            path,
            state: RwLock::new(State::default()),
        }
    }

    /// For tests: answers from `source` instead of MaxMind files.
    #[cfg(test)]
    fn with_source(self, source: Arc<dyn GeoSource>, host: AppHost, groups: Groups) -> AreaApp {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = State {
            host: Some(host),
            source: Some(source),
            groups,
        };
        self
    }
}

const COUNTRY_DBS: &[&str] = &["GeoIP2-Country.mmdb", "GeoLite2-Country.mmdb"];
const CITY_DBS: &[&str] = &["GeoIP2-City.mmdb", "GeoLite2-City.mmdb"];

impl AppClass for AreaApp {
    fn class_path(&self) -> &'static str {
        self.path
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let groups = parse_groups(config)?;
            let dir = host.app_dir.clone();
            let source = tokio::task::spawn_blocking(move || MaxMind::open(&dir, COUNTRY_DBS))
                .await
                .map_err(|e| e.to_string())??;
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = State {
                host: Some(host.clone()),
                source: Some(Arc::new(source)),
                groups,
            };
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for AreaApp {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            if matches!(self.kind, Kind::Address) && !matches!(q.qtype, Rtype::A | Rtype::AAAA) {
                return None;
            }
            let (source, host, groups) = {
                let s = self.state.read().unwrap_or_else(|e| e.into_inner());
                (s.source.clone()?, s.host.clone()?, s.groups.clone())
            };
            let data = util::parse_json(record.data).ok()?;
            let data = data.as_object()?;
            let ecs = client_subnet(request);
            let mut scope = None;
            let mut chosen = None;
            if let Some(c) = &ecs {
                let info = source.lookup(c.address);
                scope = Some(info.asn_prefix.unwrap_or(c.source_prefix));
                chosen = select(data, &groups, self.area, &info, false);
            }
            if chosen.is_none() {
                let info = source.lookup(netronym_proto::net::canonical_ip(ctx.remote.ip()));
                chosen = select(data, &groups, self.area, &info, true);
            }
            let (value, variable) = chosen?;
            let answers = match self.kind {
                Kind::Address => {
                    let mut a = addresses(&value, q.qtype, &q.name, record.ttl);
                    if a.is_empty() {
                        return None;
                    }
                    util::shuffle(&mut a);
                    a
                }
                Kind::Cname => {
                    let mut target = value.as_str()?.to_string();
                    if let Some(v) = variable {
                        target = replace_ci(&target, self.area.variable(), &v);
                    }
                    vec![cname_record(&q.name, record.zone, record.ttl, &target)?]
                }
            };
            let ecs = ecs.zip(scope);
            Some(with_ecs(
                util::answer(request, ra, answers),
                request,
                ecs,
                &host,
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(match (self.area, self.kind) {
            (Area::Country, Kind::Address) => COUNTRY_ADDRESS_TEMPLATE,
            (Area::Country, Kind::Cname) => COUNTRY_CNAME_TEMPLATE,
            (Area::Continent, Kind::Address) => CONTINENT_ADDRESS_TEMPLATE,
            (Area::Continent, Kind::Cname) => CONTINENT_CNAME_TEMPLATE,
        })
    }
}

fn replace_ci(s: &str, pattern: &str, with: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let p = pattern.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0;
    while let Some(pos) = lower[i..].find(&p) {
        out.push_str(&s[i..i + pos]);
        out.push_str(with);
        i += pos + p.len();
    }
    out.push_str(&s[i..]);
    out
}

fn addresses(
    list: &Value,
    qtype: Rtype,
    name: &netronym_proto::Name,
    ttl: u32,
) -> Vec<ResourceRecord> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str()?.trim().parse::<IpAddr>().ok())
        .filter_map(|ip| match (qtype, ip) {
            (Rtype::A, IpAddr::V4(a)) => Some(Rdata::A(a)),
            (Rtype::AAAA, IpAddr::V6(a)) => Some(Rdata::Aaaa(a)),
            _ => None,
        })
        .map(|rd| ResourceRecord::new(name.clone(), ttl, rd))
        .collect()
}

fn cname_record(
    name: &netronym_proto::Name,
    zone: &netronym_proto::Name,
    ttl: u32,
    target: &str,
) -> Option<ResourceRecord> {
    let target = util::domain(target)?;
    let rdata = if name == zone {
        Rdata::Aname(target)
    } else {
        Rdata::Cname(target)
    };
    Some(ResourceRecord::new(name.clone(), ttl, rdata))
}

/// Great-circle distance (metres, Earth radius 6,376.5 km).
fn distance(lat1: f64, long1: f64, lat2: f64, long2: f64) -> f64 {
    let d1 = lat1.to_radians();
    let n1 = long1.to_radians();
    let d2 = lat2.to_radians();
    let n2 = long2.to_radians() - n1;
    let d3 = ((d2 - d1) / 2.0).sin().powi(2) + d1.cos() * d2.cos() * (n2 / 2.0).sin().powi(2);
    6_376_500.0 * (2.0 * d3.sqrt().atan2((1.0 - d3).sqrt()))
}

/// The closest server in a Geo Distance record (the first one when the client's location is
/// unknown).
fn closest(servers: &[Value], location: Option<(f64, f64)>) -> Option<Value> {
    let Some((lat, lon)) = location else {
        return servers.first().cloned();
    };
    let coord = |v: &Value, k: &str| -> Option<f64> {
        let x = v.get(k)?;
        x.as_f64().or_else(|| x.as_str()?.trim().parse().ok())
    };
    servers
        .iter()
        .filter_map(|s| Some((distance(coord(s, "lat")?, coord(s, "long")?, lat, lon), s)))
        .min_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, s)| s.clone())
}

/// A Geo Distance class.
pub struct DistanceApp {
    kind: Kind,
    path: &'static str,
    state: RwLock<State>,
}

impl DistanceApp {
    #[cfg(test)]
    fn with_source(self, source: Arc<dyn GeoSource>, host: AppHost) -> DistanceApp {
        *self.state.write().unwrap_or_else(|e| e.into_inner()) = State {
            host: Some(host),
            source: Some(source),
            groups: Groups::new(),
        };
        self
    }
}

impl AppClass for DistanceApp {
    fn class_path(&self) -> &'static str {
        self.path
    }

    fn init<'a>(
        &'a self,
        host: &'a AppHost,
        _config: Option<&'a str>,
    ) -> HookFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let dir = host.app_dir.clone();
            let source = tokio::task::spawn_blocking(move || MaxMind::open(&dir, CITY_DBS))
                .await
                .map_err(|e| e.to_string())??;
            *self.state.write().unwrap_or_else(|e| e.into_inner()) = State {
                host: Some(host.clone()),
                source: Some(Arc::new(source)),
                groups: Groups::new(),
            };
            Ok(())
        })
    }

    fn hooks(self: Arc<Self>) -> ClassHooks {
        ClassHooks {
            record: Some(self),
            ..ClassHooks::default()
        }
    }
}

impl AppRecordHandler for DistanceApp {
    fn handle<'a>(
        &'a self,
        ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            if matches!(self.kind, Kind::Address) && !matches!(q.qtype, Rtype::A | Rtype::AAAA) {
                return None;
            }
            let (source, host) = {
                let s = self.state.read().unwrap_or_else(|e| e.into_inner());
                (s.source.clone()?, s.host.clone()?)
            };
            let ecs = client_subnet(request);
            let mut location = None;
            let mut scope = None;
            if let Some(c) = &ecs {
                let info = source.lookup(c.address);
                scope = Some(info.asn_prefix.unwrap_or(c.source_prefix));
                location = info.location;
            }
            if location.is_none() {
                location = source
                    .lookup(netronym_proto::net::canonical_ip(ctx.remote.ip()))
                    .location;
            }
            let data = util::parse_json(record.data).ok()?;
            let server = closest(data.as_array()?, location)?;
            let answers = match self.kind {
                Kind::Address => {
                    let mut a = addresses(server.get("addresses")?, q.qtype, &q.name, record.ttl);
                    if a.is_empty() {
                        return None;
                    }
                    util::shuffle(&mut a);
                    a
                }
                Kind::Cname => vec![cname_record(
                    &q.name,
                    record.zone,
                    record.ttl,
                    server.get("cname")?.as_str()?,
                )?],
            };
            Some(with_ecs(
                util::answer(request, ra, answers),
                request,
                ecs.zip(scope),
                &host,
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(match self.kind {
            Kind::Address => DISTANCE_ADDRESS_TEMPLATE,
            Kind::Cname => DISTANCE_CNAME_TEMPLATE,
        })
    }
}

pub const COUNTRY: AppDescriptor = AppDescriptor {
    name: "Geo Country",
    version: "10.1.1",
    description: "Allows creating APP records in primary and forwarder zones that can return A or AAAA records, or CNAME record based on the country or Autonomous System Number (ASN) the client queries from, using a MaxMind GeoIP2 or GeoLite2 Country database placed in the app's folder. Use the two-character ISO 3166-1 alpha code for the country or ASN like 'AS1234'. ASN is matched before the country code.",
    default_config: Some(
        "{\n    \"groups\": {\n        \"custom-group\": [\n            \"SG\",\n            \"FR\",\n            \"AS1234\"\n        ]\n    }\n}\n",
    ),
    retired: false,
    classes: || {
        vec![
            Arc::new(AreaApp::new(
                Area::Country,
                Kind::Address,
                "GeoCountry.Address",
            )),
            Arc::new(AreaApp::new(Area::Country, Kind::Cname, "GeoCountry.CNAME")),
        ]
    },
};

pub const CONTINENT: AppDescriptor = AppDescriptor {
    name: "Geo Continent",
    version: "10.1.1",
    description: "Allows creating APP records in primary and forwarder zones that can return A or AAAA records, or CNAME record based on the continent or Autonomous System Number (ASN) the client queries from, using a MaxMind GeoIP2 or GeoLite2 Country database placed in the app's folder. Use the two character continent code like \"NA\" (North America) or \"OC\" (Oceania) or ASN like 'AS1234'. ASN is matched before the continent code.",
    default_config: Some(
        "{\n    \"groups\": {\n        \"custom-group\": [\n            \"AS\",\n            \"AF\",\n            \"AS1234\"\n        ]\n    }\n}\n",
    ),
    retired: false,
    classes: || {
        vec![
            Arc::new(AreaApp::new(
                Area::Continent,
                Kind::Address,
                "GeoContinent.Address",
            )),
            Arc::new(AreaApp::new(
                Area::Continent,
                Kind::Cname,
                "GeoContinent.CNAME",
            )),
        ]
    },
};

pub const DISTANCE: AppDescriptor = AppDescriptor {
    name: "Geo Distance",
    version: "10.0.2",
    description: "Allows creating APP records in primary and forwarder zones that can return A or AAAA records, or CNAME record of the server located geographically closest to the client, using a MaxMind GeoIP2 or GeoLite2 City database placed in the app's folder. Use the geographic coordinates in decimal degrees for the city the server is located in.",
    default_config: None,
    retired: false,
    classes: || {
        vec![
            Arc::new(DistanceApp {
                kind: Kind::Address,
                path: "GeoDistance.Address",
                state: RwLock::new(State::default()),
            }),
            Arc::new(DistanceApp {
                kind: Kind::Cname,
                path: "GeoDistance.CNAME",
                state: RwLock::new(State::default()),
            }),
        ]
    },
};

const COUNTRY_ADDRESS_TEMPLATE: &str = r#"{
  "IN": [
    "1.1.1.1",
    "2.2.2.2"
  ],
  "AS1234": [
    "3.3.3.3"
  ],
  "custom-group": [
    "4.4.4.4"
  ],
  "default": [
    "5.5.5.5"
  ]
}"#;
const COUNTRY_CNAME_TEMPLATE: &str = r#"{
  "IN": "in.example.com",
  "AS1234": "as1234.example.com",
  "custom-group": "custom.example.com",
  "default": "{CountryCode}.example.com"
}"#;
const CONTINENT_ADDRESS_TEMPLATE: &str = r#"{
  "EU": [
    "1.1.1.1",
    "2.2.2.2"
  ],
  "AS1234": [
    "3.3.3.3"
  ],
  "custom-group": [
    "4.4.4.4"
  ],
  "default": [
    "5.5.5.5"
  ]
}"#;
const CONTINENT_CNAME_TEMPLATE: &str = r#"{
  "EU": "eu.example.com",
  "AS1234": "as1234.example.com",
  "custom-group": "custom.example.com",
  "default": "{ContinentCode}.example.com"
}"#;
const DISTANCE_ADDRESS_TEMPLATE: &str = r#"[
  {
    "name": "server1-mumbai",
    "lat": "19.07283",
    "long": "72.88261",
    "addresses": [
      "1.1.1.1"
    ]
  },
  {
    "name": "server2-london",
    "lat": "51.50853",
    "long": "-0.12574",
    "addresses": [
      "2.2.2.2"
    ]
  }
]"#;
const DISTANCE_CNAME_TEMPLATE: &str = r#"[
  {
    "name": "server1-mumbai",
    "lat": "19.07283",
    "long": "72.88261",
    "cname": "mumbai.example.com"
  },
  {
    "name": "server2-london",
    "lat": "51.50853",
    "long": "-0.12574",
    "cname": "london.example.com"
  }
]"#;

#[cfg(test)]
mod tests {
    use super::*;
    use netronym_proto::{Name, Question};
    use netronym_server::Protocol;

    struct Fake;
    impl GeoSource for Fake {
        fn lookup(&self, ip: IpAddr) -> GeoInfo {
            match ip.to_string().as_str() {
                "81.2.69.160" => GeoInfo {
                    country: Some("GB".into()),
                    continent: Some("EU".into()),
                    location: Some((51.5, -0.12)),
                    ..GeoInfo::default()
                },
                "1.0.16.1" => GeoInfo {
                    asn: Some(1234),
                    asn_prefix: Some(20),
                    country: Some("JP".into()),
                    continent: Some("AS".into()),
                    location: Some((35.7, 139.7)),
                },
                "175.16.199.1" => GeoInfo {
                    country: Some("CN".into()),
                    continent: Some("AS".into()),
                    ..GeoInfo::default()
                },
                "203.0.113.9" => GeoInfo {
                    country: Some("SG".into()),
                    continent: Some("AS".into()),
                    location: Some((1.35, 103.8)),
                    ..GeoInfo::default()
                },
                _ => GeoInfo::default(),
            }
        }
    }

    fn host() -> AppHost {
        AppHost::new(
            std::sync::Weak::new(),
            "Geo",
            std::path::PathBuf::new(),
            Name::root(),
        )
    }

    fn ctx(ip: &str) -> RequestContext {
        RequestContext {
            remote: format!("{ip}:53").parse().unwrap_or_else(|_| {
                "0.0.0.0:0"
                    .parse()
                    .unwrap_or(std::net::SocketAddr::from(([0, 0, 0, 0], 0)))
            }),
            local: std::net::SocketAddr::from(([127, 0, 0, 1], 53)),
            protocol: Protocol::Udp,
            client_id: None,
        }
    }

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap_or_else(|_| Name::root())
    }

    async fn ask(
        app: &dyn AppRecordHandler,
        name: &str,
        qtype: Rtype,
        from: &str,
        ecs: Option<&str>,
        data: &str,
    ) -> Option<Message> {
        let mut m = Message::query(1, Question::new(n(name), qtype));
        if let Some(e) = ecs {
            let ip: IpAddr = e.parse().ok()?;
            m.edns = Some(Edns {
                options: vec![EdnsOption::ClientSubnet(ClientSubnet::new(ip, 32, 0))],
                ..Edns::default()
            });
        }
        let (zone, rec) = (n("example."), n(name));
        app.handle(
            &ctx(from),
            &m,
            true,
            AppRecord {
                zone: &zone,
                name: &rec,
                ttl: 60,
                data,
            },
        )
        .await
    }

    fn rdata(m: &Option<Message>) -> Vec<String> {
        let mut v: Vec<String> = m
            .iter()
            .flat_map(|m| m.answers.iter().map(|r| r.rdata.to_string()))
            .collect();
        v.sort();
        v
    }

    #[tokio::test]
    async fn country_and_continent() {
        let groups: Groups = vec![("custom-group".into(), vec!["SG".into(), "FR".into()])];
        let a = AreaApp::new(Area::Country, Kind::Address, "GeoCountry.Address").with_source(
            Arc::new(Fake),
            host(),
            groups.clone(),
        );
        let data = r#"{"GB": ["192.0.2.1"], "AS1234": ["192.0.2.2"], "custom-group": ["192.0.2.3"], "default": ["192.0.2.4", "2001:db8::4"]}"#;
        assert_eq!(
            rdata(&ask(&a, "www.example.", Rtype::A, "81.2.69.160", None, data).await),
            ["192.0.2.1"]
        );
        assert_eq!(
            rdata(&ask(&a, "www.example.", Rtype::A, "1.0.16.1", None, data).await),
            ["192.0.2.2"],
            "ASN first"
        );
        assert_eq!(
            rdata(&ask(&a, "www.example.", Rtype::A, "203.0.113.9", None, data).await),
            ["192.0.2.3"],
            "group"
        );
        assert_eq!(
            rdata(&ask(&a, "www.example.", Rtype::A, "175.16.199.1", None, data).await),
            ["192.0.2.4"],
            "default"
        );
        assert_eq!(
            rdata(&ask(&a, "www.example.", Rtype::AAAA, "10.0.0.1", None, data).await),
            ["2001:db8::4"],
            "unknown address"
        );
        // The client subnet is looked up first; the answer carries its scope (the ASN network).
        let r = ask(
            &a,
            "www.example.",
            Rtype::A,
            "81.2.69.160",
            Some("1.0.16.1"),
            data,
        )
        .await;
        assert_eq!(rdata(&r), ["192.0.2.2"]);
        let scope = r.as_ref().and_then(|m| m.edns.as_ref()).and_then(|e| {
            e.options.iter().find_map(|o| match o {
                EdnsOption::ClientSubnet(c) => Some(c.scope_prefix),
                _ => None,
            })
        });
        assert_eq!(scope, Some(20));
        assert!(
            ask(&a, "www.example.", Rtype::MX, "81.2.69.160", None, data)
                .await
                .is_none()
        );

        let c = AreaApp::new(Area::Continent, Kind::Cname, "GeoContinent.CNAME").with_source(
            Arc::new(Fake),
            host(),
            groups,
        );
        let data = r#"{"EU": "eu.example.net", "default": "{ContinentCode}.example.net"}"#;
        assert_eq!(
            rdata(&ask(&c, "www.example.", Rtype::A, "81.2.69.160", None, data).await),
            ["eu.example.net."]
        );
        assert_eq!(
            rdata(&ask(&c, "www.example.", Rtype::A, "175.16.199.1", None, data).await),
            ["as.example.net."],
            "code variable"
        );
        assert_eq!(
            rdata(&ask(&c, "www.example.", Rtype::A, "10.0.0.1", None, data).await),
            ["default.example.net."]
        );
        let r = ask(&c, "example.", Rtype::A, "81.2.69.160", None, data).await;
        assert_eq!(r.map(|m| m.answers[0].rtype), Some(Rtype::ANAME), "apex");
    }

    #[tokio::test]
    async fn distance_and_config() {
        let d = DistanceApp {
            kind: Kind::Address,
            path: "GeoDistance.Address",
            state: RwLock::new(State::default()),
        }
        .with_source(Arc::new(Fake), host());
        assert_eq!(
            rdata(
                &ask(
                    &d,
                    "www.example.",
                    Rtype::A,
                    "81.2.69.160",
                    None,
                    DISTANCE_ADDRESS_TEMPLATE
                )
                .await
            ),
            ["2.2.2.2"],
            "London"
        );
        assert_eq!(
            rdata(
                &ask(
                    &d,
                    "www.example.",
                    Rtype::A,
                    "203.0.113.9",
                    None,
                    DISTANCE_ADDRESS_TEMPLATE
                )
                .await
            ),
            ["1.1.1.1"],
            "Singapore is closer to Mumbai"
        );
        assert_eq!(
            rdata(
                &ask(
                    &d,
                    "www.example.",
                    Rtype::A,
                    "10.0.0.1",
                    None,
                    DISTANCE_ADDRESS_TEMPLATE
                )
                .await
            ),
            ["1.1.1.1"],
            "unknown: the first"
        );
        let km = distance(51.50853, -0.12574, 19.07283, 72.88261) / 1000.0;
        assert!((7180.0..7210.0).contains(&km), "{km}");

        let g =
            parse_groups(Some(r#"{"groups": {"b": ["SG"], "a": ["AS1"]}}"#)).unwrap_or_default();
        assert_eq!(
            g.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            ["b", "a"]
        );
        assert!(
            parse_groups(Some("#This app requires no config."))
                .unwrap_or_default()
                .is_empty()
        );
        assert!(MaxMind::open(Path::new("/nonexistent"), COUNTRY_DBS).is_err());
        assert_eq!(
            replace_ci("{countrycode}.x.{CountryCode}", "{CountryCode}", "gb"),
            "gb.x.gb"
        );
    }

    /// Reads MaxMind's test databases when `NETRONYM_MMDB_DIR` points at a folder with
    /// `GeoIP2-Country-Test.mmdb`, `GeoLite2-City-Test.mmdb` and `GeoLite2-ASN-Test.mmdb`
    /// (from github.com/maxmind/MaxMind-DB); skipped otherwise.
    #[test]
    fn maxmind_test_databases() {
        let Ok(dir) = std::env::var("NETRONYM_MMDB_DIR") else {
            return;
        };
        let tmp = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        for (from, to) in [
            ("GeoIP2-Country-Test.mmdb", "GeoIP2-Country.mmdb"),
            ("GeoLite2-City-Test.mmdb", "GeoLite2-City.mmdb"),
            ("GeoLite2-ASN-Test.mmdb", "GeoLite2-ASN.mmdb"),
        ] {
            std::fs::copy(Path::new(&dir).join(from), tmp.path().join(to))
                .unwrap_or_else(|e| panic!("{from}: {e}"));
        }
        let ip = |s: &str| {
            s.parse::<IpAddr>()
                .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
        };
        let country = MaxMind::open(tmp.path(), COUNTRY_DBS).unwrap_or_else(|e| panic!("{e}"));
        let i = country.lookup(ip("81.2.69.160"));
        assert_eq!(
            (i.country.as_deref(), i.continent.as_deref()),
            (Some("GB"), Some("EU"))
        );
        let a = country.lookup(ip("1.128.0.1"));
        assert_eq!(a.asn, Some(1221));
        assert!(a.asn_prefix.is_some());
        let city = MaxMind::open(tmp.path(), CITY_DBS).unwrap_or_else(|e| panic!("{e}"));
        assert!(city.lookup(ip("81.2.69.160")).location.is_some());
        assert_eq!(country.lookup(ip("10.0.0.1")).country, None);
    }
}
