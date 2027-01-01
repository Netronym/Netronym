//! An MCP server (Model Context Protocol, Streamable HTTP transport) at `/api/v1/mcp`, so AI
//! assistants can query and manage Netronym with an API token.
//!
//! Each tool is a call to the HTTP API made inside the server with the caller's credentials
//! and address, so the API's permission checks, validation, cluster forwarding, read-only mode
//! and access list apply exactly as they do to the web UI. Tools the user's roles cannot use are
//! not listed. The server is stateless: no session id, answers as JSON (no event stream).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use crate::ApiState;
use crate::auth::{Access, Auth, Section};

/// Protocol versions spoken, newest first.
const VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Tool output kept for the model, characters.
const MAX_TEXT: usize = 100_000;
/// The largest request body accepted.
const MAX_BODY: usize = 1 << 20;

const INSTRUCTIONS: &str = "Netronym is a DNS server with filtering (block lists, custom rules, \
blocked services, per-group and per-client policies), authoritative zones, a cache and DHCP. \
Use check_domain to see why a name is blocked or allowed for a client, search_query_log to see \
what clients asked, get_statistics for the dashboard numbers. Changes take effect at once.";

/// A call to the HTTP API.
struct ApiCall {
    method: Method,
    /// Below `/api/v1`, with the query.
    path: String,
    body: Option<Value>,
}

impl ApiCall {
    fn get(path: impl Into<String>) -> Self {
        ApiCall {
            method: Method::GET,
            path: path.into(),
            body: None,
        }
    }

    fn with(method: Method, path: impl Into<String>, body: Value) -> Self {
        ApiCall {
            method,
            path: path.into(),
            body: Some(body),
        }
    }
}

/// A tool's API calls, each named in the result when there are several.
type Plan = Vec<(&'static str, ApiCall)>;

struct Tool {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    /// Needed to see the tool listed (the API checks again on each call).
    section: Section,
    access: Access,
    read_only: bool,
    destructive: bool,
    schema: fn() -> Value,
    plan: fn(&Map<String, Value>) -> Result<Plan, String>,
}

fn query(pairs: &[(&str, Option<String>)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        if let Some(v) = v.as_deref().filter(|v| !v.is_empty()) {
            s.append_pair(k, v);
        }
    }
    let q = s.finish();
    if q.is_empty() { q } else { format!("?{q}") }
}

fn path_part(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

fn text(a: &Map<String, Value>, k: &str) -> Option<String> {
    match a.get(k)? {
        Value::String(s) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn required(a: &Map<String, Value>, k: &str) -> Result<String, String> {
    text(a, k).ok_or_else(|| format!("{k} is required"))
}

fn int(a: &Map<String, Value>, k: &str) -> Result<Option<i64>, String> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
            .map(Some)
            .ok_or_else(|| format!("{k} must be a whole number")),
    }
}

fn boolean(a: &Map<String, Value>, k: &str) -> Result<Option<bool>, String> {
    match a.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) if s == "true" || s == "false" => Ok(Some(s == "true")),
        Some(_) => Err(format!("{k} must be true or false")),
    }
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

fn node_prop() -> Value {
    json!({"type": "string", "description": "In a cluster: a node's name, or \"cluster\" for every node; default this node"})
}

static TOOLS: &[Tool] = &[
    Tool {
        name: "server_status",
        title: "Server status",
        description: "Version, uptime, listeners and resources; whether protection (filtering) is on; current alerts.",
        section: Section::Dashboard,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({}), &[]),
        plan: |_| {
            Ok(vec![
                ("system", ApiCall::get("/system")),
                ("protection", ApiCall::get("/filtering")),
                ("messages", ApiCall::get("/messages")),
            ])
        },
    },
    Tool {
        name: "get_statistics",
        title: "Statistics",
        description: "Query counts (total, blocked, cached, ...), a time series and the top lists (domains, blocked domains, clients, upstreams) for a span.",
        section: Section::Dashboard,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "span": {"type": "string", "enum": ["hour", "day", "week", "month", "year"], "description": "Default day"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Entries per top list (default 10)"},
                    "node": node_prop(),
                }),
                &[],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/stats{}",
                    query(&[
                        ("span", text(a, "span")),
                        ("limit", int(a, "limit")?.map(|n| n.to_string())),
                        ("node", text(a, "node")),
                    ])
                )),
            )])
        },
    },
    Tool {
        name: "get_upstream_health",
        title: "Upstream health",
        description: "Per-upstream latency percentiles (p50/p95/p99), error and timeout rates, circuit breaker state and share of traffic over the last 10 minutes, with DNSSEC verdicts, EDE codes and answer checks.",
        section: Section::Dashboard,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({"node": node_prop()}), &[]),
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/stats/upstreams{}",
                    query(&[("node", text(a, "node"))])
                )),
            )])
        },
    },
    Tool {
        name: "get_operations_status",
        title: "Operations status",
        description: "This node's probes of its own listeners (protocol, address, status, latency), its certificates with expiry, and the watchdog (checks, restarts, newest dump).",
        section: Section::Settings,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({}), &[]),
        plan: |_| Ok(vec![("", ApiCall::get("/system/operations"))]),
    },
    Tool {
        name: "search_query_log",
        title: "Search the query log",
        description: "Recent DNS queries, newest first, with the client, the answer, and why a query was blocked (rule, list or service).",
        section: Section::Logs,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "name": {"type": "string", "description": "Part of the queried name"},
                    "client": {"type": "string", "description": "The client's address or name, exactly"},
                    "group": {"type": "string", "description": "The group's name, or a pattern with * and ?"},
                    "kind": {"type": "string", "enum": ["blocked", "allowed", "filtered", "cached", "authoritative", "recursive", "rewritten", "refused", "dropped"]},
                    "qtype": {"type": "string", "description": "A, AAAA, HTTPS ..."},
                    "rcode": {"type": "string", "description": "NOERROR, NXDOMAIN, SERVFAIL ..."},
                    "minutes": {"type": "integer", "minimum": 1, "description": "Only the last this many minutes"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Default 25"},
                    "node": node_prop(),
                }),
                &[],
            )
        },
        plan: |a| {
            let limit = int(a, "limit")?.unwrap_or(25).clamp(1, 200);
            let since = int(a, "minutes")?
                .map(|m| (jiff::Timestamp::now().as_millisecond() - m.max(1) * 60_000).to_string());
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/querylog{}",
                    query(&[
                        ("name", text(a, "name")),
                        ("client", text(a, "client")),
                        ("group", text(a, "group")),
                        ("kind", text(a, "kind")),
                        ("qtype", text(a, "qtype")),
                        ("rcode", text(a, "rcode")),
                        ("since", since),
                        ("limit", Some(limit.to_string())),
                        ("node", text(a, "node")),
                    ])
                )),
            )])
        },
    },
    Tool {
        name: "list_anomalies",
        title: "Unusual activity",
        description: "Unusual activity per device (query rate spikes, heavy traffic to one domain, many new domains, regular phone-home, NXDOMAIN storms, random-looking names), each with its evidence: what was seen, what is usual for that device, and the names involved. Findings are per device and never change anything.",
        section: Section::Logs,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "state": {"type": "string", "enum": ["open", "acknowledged", "muted", "all"], "description": "Default all"},
                    "kind": {"type": "string", "enum": ["rate_spike", "domain_volume", "drift", "beacon", "nxdomain_storm", "dga"]},
                    "node": node_prop(),
                }),
                &[],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/anomalies{}",
                    query(&[
                        ("state", text(a, "state")),
                        ("kind", text(a, "kind")),
                        ("node", text(a, "node")),
                    ])
                )),
            )])
        },
    },
    Tool {
        name: "list_changes",
        title: "Change history",
        description: "Who changed what and when, newest first, with the difference: settings, filtering, zones and records, users and roles. Secrets are never shown, only that they changed.",
        section: Section::Administration,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "actor": {"type": "string", "description": "Who: a user or API token name, or a pattern with * and ?"},
                    "action": {"type": "string", "description": "What, comma-separated: a prefix ending in a dot (zones.), an exact action or a pattern (zones.records.*)"},
                    "target": {"type": "string", "description": "What was changed: a zone, user or client, or a pattern"},
                    "since": {"type": "string", "description": "Only changes since this time (RFC 3339 or Unix milliseconds)"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Default 25"},
                    "node": node_prop(),
                }),
                &[],
            )
        },
        plan: |a| {
            let limit = int(a, "limit")?.unwrap_or(25).clamp(1, 100);
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/audit{}",
                    query(&[
                        ("actor", text(a, "actor")),
                        ("action", text(a, "action")),
                        ("target", text(a, "target")),
                        ("since", text(a, "since")),
                        ("limit", Some(limit.to_string())),
                        ("node", text(a, "node")),
                    ])
                )),
            )])
        },
    },
    Tool {
        name: "check_domain",
        title: "Check a domain",
        description: "Whether a name is blocked or allowed for a client and why: the client, group, matching rules and their lists, blocked service, rewrite.",
        section: Section::Filtering,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "name": {"type": "string", "description": "The domain name"},
                    "client": {"type": "string", "description": "The client's address (default: as an unknown client)"},
                    "type": {"type": "string", "description": "Query type, default A"},
                }),
                &["name"],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/filtering/check{}",
                    query(&[
                        ("name", Some(required(a, "name")?)),
                        ("client", text(a, "client")),
                        ("type", text(a, "type")),
                    ])
                )),
            )])
        },
    },
    Tool {
        name: "resolve",
        title: "Resolve a name",
        description: "Asks this server (or another name server) for a name and shows the whole answer: rcode, flags, records, Extended DNS Errors.",
        section: Section::DnsClient,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "name": {"type": "string"},
                    "type": {"type": "string", "description": "Default A"},
                    "server": {"type": "string", "description": "\"this\" (default) or a name server: 1.1.1.1, tls://dns.quad9.net, https://..."},
                    "dnssec": {"type": "boolean", "description": "Ask for DNSSEC records"},
                }),
                &["name"],
            )
        },
        plan: |a| {
            let mut b = json!({
                "server": text(a, "server").unwrap_or_else(|| "this".into()),
                "name": required(a, "name")?,
            });
            if let Some(t) = text(a, "type") {
                b["type"] = json!(t);
            }
            if let Some(d) = boolean(a, "dnssec")? {
                b["dnssec"] = json!(d);
            }
            Ok(vec![(
                "",
                ApiCall::with(Method::POST, "/tools/dns-query", b),
            )])
        },
    },
    Tool {
        name: "list_zones",
        title: "List zones",
        description: "The zones this server hosts (primary, secondary, forwarder ...) with their DNSSEC state.",
        section: Section::Zones,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "filter": {"type": "string", "description": "Part of the zone name"},
                    "kind": {"type": "string", "description": "primary, secondary, stub, forwarder, catalog ..."},
                }),
                &[],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/zones{}",
                    query(&[("filter", text(a, "filter")), ("kind", text(a, "kind"))])
                )),
            )])
        },
    },
    Tool {
        name: "get_records",
        title: "Zone records",
        description: "The records of a zone, optionally of one name or type.",
        section: Section::Zones,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "zone": {"type": "string"},
                    "name": {"type": "string", "description": "Owner name (absolute, or relative to the zone)"},
                    "type": {"type": "string"},
                }),
                &["zone"],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/zones/{}/records{}",
                    path_part(&required(a, "zone")?),
                    query(&[("name", text(a, "name")), ("type", text(a, "type"))])
                )),
            )])
        },
    },
    Tool {
        name: "list_clients",
        title: "Clients",
        description: "Persistent clients (with their identifiers, group and own settings) and the devices seen on the network (address, MAC, vendor, name, the client and group their queries get). Each address also carries `device`: a guess of what it is (class, product, confidence, the reasons, and a suggested client name and group); it never changes anything.",
        section: Section::Filtering,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({}), &[]),
        plan: |_| {
            Ok(vec![
                ("persistent", ApiCall::get("/filtering/clients")),
                ("seen", ApiCall::get("/filtering/runtime-clients")),
            ])
        },
    },
    Tool {
        name: "list_groups",
        title: "Groups",
        description: "Filtering groups: their networks and settings (lists, rules, blocked services, safe search, schedule ...).",
        section: Section::Filtering,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({}), &[]),
        plan: |_| Ok(vec![("", ApiCall::get("/filtering/groups"))]),
    },
    Tool {
        name: "get_filtering",
        title: "Filtering setup",
        description: "Protection, the global custom rules, the filter lists (with rule counts and update state) and the DNS rewrites.",
        section: Section::Filtering,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({}), &[]),
        plan: |_| {
            Ok(vec![
                ("settings", ApiCall::get("/filtering")),
                ("custom_rules", ApiCall::get("/filtering/rules")),
                ("lists", ApiCall::get("/filtering/lists")),
                ("rewrites", ApiCall::get("/filtering/rewrites")),
            ])
        },
    },
    Tool {
        name: "get_cache",
        title: "Cache entries",
        description: "What the cache holds for a name and below it, and cache size advice.",
        section: Section::Cache,
        access: Access::View,
        read_only: true,
        destructive: false,
        schema: || schema(json!({"name": {"type": "string"}}), &["name"]),
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::get(format!(
                    "/cache{}",
                    query(&[("name", Some(required(a, "name")?))])
                )),
            )])
        },
    },
    Tool {
        name: "block_domain",
        title: "Block a domain",
        description: "Blocks a name and its subdomains: everywhere, for a group, or for one persistent client (removes a matching allow rule first if there is one).",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: quick_schema,
        plan: |a| quick(a, "block"),
    },
    Tool {
        name: "unblock_domain",
        title: "Unblock a domain",
        description: "Unblocks a name and its subdomains: everywhere, for a group, or for one persistent client (removes a matching block rule if there is one, else adds an allow rule).",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: quick_schema,
        plan: |a| quick(a, "unblock"),
    },
    Tool {
        name: "pause_protection",
        title: "Pause protection",
        description: "Pauses blocking for some minutes (0 resumes at once): for everyone, or only for one group or persistent client.",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "minutes": {"type": "integer", "minimum": 0, "maximum": 1440},
                    "client": {"type": "string", "description": "A persistent client's name"},
                    "group": {"type": "string", "description": "A group's name"},
                }),
                &["minutes"],
            )
        },
        plan: |a| {
            let m = int(a, "minutes")?.ok_or("minutes is required")?;
            let path = match (text(a, "client"), text(a, "group")) {
                (Some(_), Some(_)) => return Err("give a client or a group, not both".into()),
                (Some(c), None) => format!("/filtering/clients/{}/pause", path_part(&c)),
                (None, Some(g)) => format!("/filtering/groups/{}/pause", path_part(&g)),
                (None, None) => "/filtering/pause".to_string(),
            };
            Ok(vec![(
                "",
                ApiCall::with(Method::POST, path, json!({"minutes": m})),
            )])
        },
    },
    Tool {
        name: "set_protection",
        title: "Turn protection on or off",
        description: "The global protection switch (off: nothing is blocked until it is turned on).",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: || schema(json!({"enabled": {"type": "boolean"}}), &["enabled"]),
        plan: |a| {
            let on = boolean(a, "enabled")?.ok_or("enabled is required")?;
            Ok(vec![(
                "",
                ApiCall::with(Method::PATCH, "/filtering", json!({"protection": on})),
            )])
        },
    },
    Tool {
        name: "add_rewrite",
        title: "Add a DNS rewrite",
        description: "Answers a name (or *.name) with an address or another name, for everyone.",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: rewrite_schema,
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::with(Method::POST, "/filtering/rewrites", rewrite(a)?),
            )])
        },
    },
    Tool {
        name: "delete_rewrite",
        title: "Delete a DNS rewrite",
        description: "Removes a DNS rewrite (the exact domain and answer).",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: true,
        schema: rewrite_schema,
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::with(Method::DELETE, "/filtering/rewrites", rewrite(a)?),
            )])
        },
    },
    Tool {
        name: "add_record",
        title: "Add a record",
        description: "Adds a record to a primary zone (signed zones are signed again at once).",
        section: Section::Zones,
        access: Access::View,
        read_only: false,
        destructive: false,
        schema: || {
            schema(
                json!({
                    "zone": {"type": "string"},
                    "name": {"type": "string", "description": "Relative to the zone, @ for the apex, or absolute with a final dot"},
                    "type": {"type": "string", "description": "A, AAAA, CNAME, MX, TXT, SRV ..."},
                    "rdata": {"type": "string", "description": "Zone file form: 192.0.2.1, 10 mail, \"some text\""},
                    "ttl": {"type": "integer", "minimum": 0},
                    "comments": {"type": "string"},
                }),
                &["zone", "name", "type", "rdata"],
            )
        },
        plan: |a| {
            let mut b = json!({
                "name": required(a, "name")?,
                "type": required(a, "type")?,
                "rdata": required(a, "rdata")?,
            });
            if let Some(t) = int(a, "ttl")? {
                b["ttl"] = json!(t);
            }
            if let Some(c) = text(a, "comments") {
                b["comments"] = json!(c);
            }
            Ok(vec![(
                "",
                ApiCall::with(
                    Method::POST,
                    format!("/zones/{}/records", path_part(&required(a, "zone")?)),
                    b,
                ),
            )])
        },
    },
    Tool {
        name: "delete_record",
        title: "Delete a record",
        description: "Deletes one record (the exact name, type and data) from a primary zone.",
        section: Section::Zones,
        access: Access::View,
        read_only: false,
        destructive: true,
        schema: || {
            schema(
                json!({
                    "zone": {"type": "string"},
                    "name": {"type": "string"},
                    "type": {"type": "string"},
                    "rdata": {"type": "string"},
                }),
                &["zone", "name", "type", "rdata"],
            )
        },
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::with(
                    Method::DELETE,
                    format!("/zones/{}/records", path_part(&required(a, "zone")?)),
                    json!({"name": required(a, "name")?, "type": required(a, "type")?, "rdata": required(a, "rdata")?}),
                ),
            )])
        },
    },
    Tool {
        name: "flush_cache",
        title: "Flush the cache",
        description: "Removes a name and everything below it from the cache, or the whole cache when no name is given.",
        section: Section::Cache,
        access: Access::Delete,
        read_only: false,
        destructive: true,
        schema: || schema(json!({"name": {"type": "string"}}), &[]),
        plan: |a| {
            Ok(vec![(
                "",
                match text(a, "name") {
                    Some(n) => ApiCall {
                        method: Method::DELETE,
                        path: format!("/cache/{}", path_part(&n)),
                        body: None,
                    },
                    None => ApiCall {
                        method: Method::DELETE,
                        path: "/cache".into(),
                        body: None,
                    },
                },
            )])
        },
    },
    Tool {
        name: "refresh_filter_lists",
        title: "Update filter lists",
        description: "Downloads the filter lists again now (one by its id, or all enabled lists).",
        section: Section::Filtering,
        access: Access::Modify,
        read_only: false,
        destructive: false,
        schema: || schema(json!({"id": {"type": "integer"}}), &[]),
        plan: |a| {
            Ok(vec![(
                "",
                ApiCall::with(
                    Method::POST,
                    "/filtering/lists/refresh",
                    json!({"id": int(a, "id")?, "force": true}),
                ),
            )])
        },
    },
];

fn quick_schema() -> Value {
    schema(
        json!({
            "domain": {"type": "string"},
            "group": {"type": "string", "description": "Only for this group"},
            "client": {"type": "string", "description": "Only for this persistent client"},
        }),
        &["domain"],
    )
}

fn quick(a: &Map<String, Value>, action: &str) -> Result<Plan, String> {
    Ok(vec![(
        "",
        ApiCall::with(
            Method::POST,
            "/filtering/rules/quick",
            json!({"domain": required(a, "domain")?, "action": action, "group": text(a, "group"), "client": text(a, "client")}),
        ),
    )])
}

fn rewrite_schema() -> Value {
    schema(
        json!({
            "domain": {"type": "string", "description": "A name, or *.name for the names below it"},
            "answer": {"type": "string", "description": "An address (A/AAAA) or a host name (CNAME)"},
        }),
        &["domain", "answer"],
    )
}

fn rewrite(a: &Map<String, Value>) -> Result<Value, String> {
    Ok(json!({"domain": required(a, "domain")?, "answer": required(a, "answer")?}))
}

fn tool_json(t: &Tool) -> Value {
    json!({
        "name": t.name,
        "title": t.title,
        "description": t.description,
        "inputSchema": (t.schema)(),
        "annotations": {
            "title": t.title,
            "readOnlyHint": t.read_only,
            "destructiveHint": t.destructive,
            "idempotentHint": t.read_only,
            "openWorldHint": false,
        },
    })
}

/// What the request carried, for the API calls made on its behalf.
struct Caller {
    peer: SocketAddr,
    headers: Vec<(header::HeaderName, HeaderValue)>,
}

impl Caller {
    fn new(peer: SocketAddr, h: &HeaderMap, real_ip: Option<&header::HeaderName>) -> Caller {
        let mut keep = vec![header::AUTHORIZATION, header::COOKIE, header::USER_AGENT];
        keep.push(header::HeaderName::from_static("x-forwarded-proto"));
        if let Some(r) = real_ip {
            keep.push(r.clone());
        }
        let headers = keep
            .into_iter()
            .flat_map(|k| {
                h.get_all(&k)
                    .iter()
                    .map(|v| (k.clone(), v.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        Caller { peer, headers }
    }
}

/// Makes `call` through the API router; returns the status and the decoded body.
async fn api(state: &ApiState, caller: &Caller, call: &ApiCall, tool: &str) -> (StatusCode, Value) {
    let Some(router) = state.router.get().cloned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("the API is not ready"),
        );
    };
    let mut b = Request::builder()
        .method(call.method.clone())
        .uri(format!("/api/v1{}", call.path));
    for (k, v) in &caller.headers {
        b = b.header(k, v);
    }
    let body = match &call.body {
        Some(v) => {
            b = b.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let Ok(mut req) = b.body(body) else {
        return (StatusCode::BAD_REQUEST, json!("invalid request"));
    };
    req.extensions_mut().insert(ConnectInfo(caller.peer));
    req.extensions_mut()
        .insert(crate::audit::McpTool(tool.to_string()));
    let Ok(resp) = router.oneshot(req).await;
    let status = resp.status();
    let bytes = match axum::body::to_bytes(resp.into_body(), 16 << 20).await {
        Ok(b) => b,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, json!(e.to_string())),
    };
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, body)
}

fn error_message(body: &Value) -> String {
    body.pointer("/error/message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| body.to_string())
}

/// Runs a tool: its result as MCP content.
async fn call_tool(
    state: &ApiState,
    auth: &Auth,
    caller: &Caller,
    params: &Value,
) -> Result<Value, (i64, String)> {
    let name = params
        .get("name")
        .and_then(Value::as_str)
        .ok_or((-32602, "params.name is required".to_string()))?;
    let tool = TOOLS
        .iter()
        .find(|t| t.name == name)
        .ok_or_else(|| (-32602, format!("no tool named {name:?}")))?;
    let empty = Map::new();
    let args = match params.get("arguments") {
        Some(Value::Object(m)) => m,
        None | Some(Value::Null) => &empty,
        Some(_) => return Err((-32602, "params.arguments must be an object".into())),
    };
    let plan = match (tool.plan)(args) {
        Ok(p) => p,
        Err(e) => return Ok(tool_error(&e)),
    };
    tracing::info!(user = %auth.0.username, tool = name, "MCP tool call");
    let single = plan.len() == 1;
    let mut out = Map::new();
    let mut failed = None;
    for (key, call) in &plan {
        let (status, body) = api(state, caller, call, name).await;
        if status.is_success() {
            if single {
                return Ok(tool_result(if body.is_null() {
                    json!({"ok": true})
                } else {
                    body
                }));
            }
            out.insert((*key).into(), body);
        } else if single {
            failed = Some(format!("{} ({})", error_message(&body), status.as_u16()));
        } else {
            out.insert((*key).into(), json!({"error": error_message(&body)}));
        }
    }
    match failed {
        Some(e) => Ok(tool_error(&e)),
        None => Ok(tool_result(Value::Object(out))),
    }
}

fn truncated(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    if s.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("\n… (truncated; narrow the request)");
    }
    s
}

fn tool_result(v: Value) -> Value {
    let mut r = json!({"content": [{"type": "text", "text": truncated(&v)}], "isError": false});
    // Structured content is an object; arrays are wrapped.
    r["structuredContent"] = match v {
        Value::Object(_) => v,
        other => json!({"result": other}),
    };
    r
}

fn tool_error(msg: &str) -> Value {
    json!({"content": [{"type": "text", "text": msg}], "isError": true})
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// One JSON-RPC message; `None` for notifications and responses.
async fn message(state: &ApiState, auth: &Auth, caller: &Caller, m: &Value) -> Option<Value> {
    let Some(obj) = m.as_object() else {
        return Some(rpc_error(Value::Null, -32600, "invalid request"));
    };
    let id = obj.get("id").cloned();
    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        // A response to us (we send no requests), or junk without an id.
        return id.map(|id| rpc_error(id, -32600, "invalid request"));
    };
    let id = id?;
    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    let result = match method {
        "initialize" => {
            let asked = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let version = VERSIONS
                .iter()
                .find(|v| **v == asked)
                .copied()
                .unwrap_or(VERSIONS[0]);
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": false}},
                "serverInfo": {"name": "netronym", "title": "Netronym", "version": env!("CARGO_PKG_VERSION")},
                "instructions": INSTRUCTIONS,
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({
            "tools": TOOLS
                .iter()
                .filter(|t| auth.require(t.section, t.access).is_ok())
                .map(tool_json)
                .collect::<Vec<_>>(),
        })),
        "tools/call" => call_tool(state, auth, caller, &params).await,
        "resources/list" => Ok(json!({"resources": []})),
        "prompts/list" => Ok(json!({"prompts": []})),
        _ => Err((-32601, format!("method {method} is not supported"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, msg)) => rpc_error(id, code, &msg),
    })
}

/// Browsers send an Origin: only this server's own pages may call (DNS rebinding defence).
fn origin_ok(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok()) else {
        return true;
    };
    let host = headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default();
    url::Url::parse(origin).ok().is_some_and(|u| {
        let o = match u.port() {
            Some(p) => format!("{}:{p}", u.host_str().unwrap_or_default()),
            None => u.host_str().unwrap_or_default().to_string(),
        };
        !host.is_empty() && o.eq_ignore_ascii_case(host)
    })
}

/// `POST /api/v1/mcp`: one JSON-RPC message (or a batch).
pub async fn post(
    State(state): State<Arc<ApiState>>,
    auth: Auth,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_ok(&headers) {
        return (
            StatusCode::FORBIDDEN,
            "cross-origin MCP requests are refused\n",
        )
            .into_response();
    }
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        && !VERSIONS.contains(&v)
    {
        return (
            StatusCode::BAD_REQUEST,
            format!("unsupported MCP-Protocol-Version {v}\n"),
        )
            .into_response();
    }
    if body.len() > MAX_BODY {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let caller = Caller::new(peer, &headers, state.real_ip_header.as_ref());
    let parsed: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return axum::Json(rpc_error(Value::Null, -32700, &format!("parse error: {e}")))
                .into_response();
        }
    };
    let reply = match &parsed {
        Value::Array(list) => {
            let mut out = Vec::new();
            for m in list {
                if let Some(r) = message(&state, &auth, &caller, m).await {
                    out.push(r);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        m => message(&state, &auth, &caller, m).await,
    };
    match reply {
        Some(r) => axum::Json(r).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

/// `GET`/`DELETE /api/v1/mcp`: no event stream and no sessions here.
pub async fn other() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "this MCP server answers POST requests only\n",
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_definitions_are_sound() {
        let mut names = std::collections::HashSet::new();
        for t in TOOLS {
            assert!(names.insert(t.name), "duplicate {}", t.name);
            let s = (t.schema)();
            assert_eq!(s["type"], "object", "{}", t.name);
            for r in s["required"].as_array().unwrap_or(&Vec::new()) {
                let r = r.as_str().unwrap_or_default();
                assert!(s["properties"].get(r).is_some(), "{}: {r}", t.name);
            }
            assert!(!(t.read_only && t.destructive), "{}", t.name);
        }
    }

    #[test]
    fn plans() {
        let args = |v: Value| v.as_object().cloned().unwrap_or_default();
        let p = (TOOLS
            .iter()
            .find(|t| t.name == "get_records")
            .map(|t| t.plan)
            .unwrap_or(|_| Err(String::new())))(&args(
            json!({"zone": "a b.test", "type": "A"}),
        ))
        .unwrap_or_default();
        assert_eq!(p[0].1.path, "/zones/a%20b.test/records?type=A");
        let log = TOOLS
            .iter()
            .find(|t| t.name == "search_query_log")
            .map(|t| t.plan)
            .unwrap_or(|_| Err(String::new()));
        assert!(
            log(&args(json!({"group": "kids"}))).unwrap_or_default()[0]
                .1
                .path
                .contains("group=kids")
        );
        let check = TOOLS
            .iter()
            .find(|t| t.name == "check_domain")
            .map(|t| t.plan)
            .unwrap_or(|_| Err(String::new()));
        assert!(check(&args(json!({}))).is_err());
        assert_eq!(query(&[("a", Some("x&y".into())), ("b", None)]), "?a=x%26y");
    }

    #[test]
    fn origins() {
        let h = |o: Option<&str>, host: &str| {
            let mut m = HeaderMap::new();
            if let Some(o) = o {
                m.insert(
                    header::ORIGIN,
                    HeaderValue::from_str(o).unwrap_or(HeaderValue::from_static("x")),
                );
            }
            m.insert(
                header::HOST,
                HeaderValue::from_str(host).unwrap_or(HeaderValue::from_static("x")),
            );
            m
        };
        assert!(origin_ok(&h(None, "dns:8053")));
        assert!(origin_ok(&h(Some("https://dns:8053"), "dns:8053")));
        assert!(!origin_ok(&h(Some("https://evil.example"), "dns:8053")));
        assert!(!origin_ok(&h(Some("null"), "dns:8053")));
    }
}
