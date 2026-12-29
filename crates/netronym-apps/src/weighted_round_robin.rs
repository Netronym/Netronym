//! Weighted Round Robin: APP records answer with one
//! address (`WeightedRoundRobin.Address`) or one CNAME (`WeightedRoundRobin.CNAME`, an ANAME at
//! the zone apex) picked at random in proportion to the weights.

use std::net::IpAddr;
use std::sync::Arc;

use netronym_proto::{Message, Rdata, ResourceRecord, Rtype};
use netronym_server::apps::{AppClass, AppDescriptor};
use netronym_server::pipeline::{
    AppHost, AppRecord, AppRecordHandler, ClassHooks, HookFuture, RequestContext,
};
use serde_json::Value;

use crate::util::{self, answer, name_matches};

pub const DESCRIPTOR: AppDescriptor = AppDescriptor {
    name: "Weighted Round Robin",
    version: "5.0",
    description: "Allows creating APP records in primary and forwarder zones that can return A or AAAA records, or CNAME record using weighted round-robin load balancing.",
    default_config: None,
    retired: false,
    classes: || vec![Arc::new(Address), Arc::new(Cname)],
};

/// The enabled entries with a positive weight, as `(value, weight)`.
fn entries(list: &Value, key: &str) -> Vec<(String, u32)> {
    list.as_array()
        .map(|a| {
            a.iter()
                .filter(|e| e.get("enabled").and_then(Value::as_bool) != Some(false))
                .filter_map(|e| {
                    let v = e.get(key)?.as_str()?.to_string();
                    let w = e.get("weight")?.as_i64()?;
                    (w >= 1).then(|| (v, u32::try_from(w).unwrap_or(u32::MAX)))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Picks an entry: a number from 1 to 100 falls in each entry's share of the range (shares
/// rounded down, the last entry taking the rest).
pub(crate) fn pick<T: Clone>(items: &[(T, u32)]) -> Option<T> {
    pick_with(items, util::random_below(100) + 1)
}

fn pick_with<T: Clone>(items: &[(T, u32)], roll: u32) -> Option<T> {
    let total: u64 = items.iter().map(|(_, w)| u64::from(*w)).sum();
    if total == 0 {
        return None;
    }
    let mut to = 0u64;
    for (i, (v, w)) in items.iter().enumerate() {
        let from = to + 1;
        to = if i == items.len() - 1 {
            100
        } else {
            to + u64::from(*w) * 100 / total
        };
        if (from..=to).contains(&u64::from(roll)) {
            return Some(v.clone());
        }
    }
    None
}

macro_rules! no_config_class {
    ($t:ident, $path:literal) => {
        impl AppClass for $t {
            fn class_path(&self) -> &'static str {
                $path
            }

            fn init<'a>(
                &'a self,
                _host: &'a AppHost,
                _config: Option<&'a str>,
            ) -> HookFuture<'a, Result<(), String>> {
                Box::pin(async { Ok(()) })
            }

            fn hooks(self: Arc<Self>) -> ClassHooks {
                ClassHooks {
                    record: Some(self),
                    ..ClassHooks::default()
                }
            }
        }
    };
}
pub(crate) use no_config_class;

pub struct Address;
no_config_class!(Address, "WeightedRoundRobin.Address");

impl AppRecordHandler for Address {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            let key = match q.qtype {
                Rtype::A => "ipv4Addresses",
                Rtype::AAAA => "ipv6Addresses",
                _ => return None,
            };
            let data = util::parse_json(record.data).ok()?;
            let list: Vec<(IpAddr, u32)> = entries(data.get(key)?, "address")
                .into_iter()
                .filter_map(|(a, w)| Some((a.trim().parse::<IpAddr>().ok()?, w)))
                .collect();
            let rdata = match pick(&list)? {
                IpAddr::V4(a) if q.qtype == Rtype::A => Rdata::A(a),
                IpAddr::V6(a) if q.qtype == Rtype::AAAA => Rdata::Aaaa(a),
                _ => return None,
            };
            Some(answer(
                request,
                ra,
                vec![ResourceRecord::new(q.name.clone(), record.ttl, rdata)],
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "ipv4Addresses": [
    {
       "address": "1.1.1.1",
       "weight": 5,
       "enabled": true
    },
    {
       "address": "2.2.2.2",
       "weight": 3,
       "enabled": true
    }
  ],
  "ipv6Addresses": [
    {
       "address": "::1",
       "weight": 2,
       "enabled": true
    },
    {
       "address": "::2",
       "weight": 3,
       "enabled": true
    }
  ]
}"#,
        )
    }
}

pub struct Cname;
no_config_class!(Cname, "WeightedRoundRobin.CNAME");

impl AppRecordHandler for Cname {
    fn handle<'a>(
        &'a self,
        _ctx: &'a RequestContext,
        request: &'a Message,
        ra: bool,
        record: AppRecord<'a>,
    ) -> HookFuture<'a, Option<Message>> {
        Box::pin(async move {
            let q = request.question()?;
            if !name_matches(&q.name, &record) {
                return None;
            }
            let data = util::parse_json(record.data).ok()?;
            let target = util::domain(&pick(&entries(data.get("cnames")?, "domain"))?)?;
            let rdata = if q.name == *record.zone {
                Rdata::Aname(target)
            } else {
                Rdata::Cname(target)
            };
            Some(answer(
                request,
                ra,
                vec![ResourceRecord::new(q.name.clone(), record.ttl, rdata)],
            ))
        })
    }

    fn record_data_template(&self) -> Option<&str> {
        Some(
            r#"{
  "cnames": [
    {
      "domain": "api.example.com",
      "weight": 3,
      "enabled": true
    },
    {
      "domain": "api.example.net",
      "weight": 1,
      "enabled": true
    }
  ]
}"#,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weighted_ranges() {
        let items = [("a", 5u32), ("b", 3), ("c", 2)];
        // Shares: a 1..=50, b 51..=80, c 81..=100.
        assert_eq!(pick_with(&items, 1), Some("a"));
        assert_eq!(pick_with(&items, 50), Some("a"));
        assert_eq!(pick_with(&items, 51), Some("b"));
        assert_eq!(pick_with(&items, 80), Some("b"));
        assert_eq!(pick_with(&items, 81), Some("c"));
        assert_eq!(pick_with(&items, 100), Some("c"));
        let v = serde_json::json!([{"address": "1.1.1.1", "weight": 2}, {"address": "2.2.2.2", "weight": 0}, {"address": "3.3.3.3", "weight": 1, "enabled": false}]);
        assert_eq!(entries(&v, "address"), [("1.1.1.1".to_string(), 2)]);
    }
}
