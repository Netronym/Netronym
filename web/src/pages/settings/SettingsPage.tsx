// Settings are netronym.toml's own keys (GET/PATCH /settings). Each field names a path in the
// configuration; an empty field removes the key so its default applies.
import { Alert, Badge, Button, Card, Code, Group, JsonInput, NumberInput, ScrollArea, SegmentedControl, Select, SimpleGrid, Stack, Tabs, Text, TextInput, Title } from "@mantine/core";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { api, unwrap } from "../../api/client";
import { useAuth } from "../../auth";
import { PageHeader } from "../../components/PageHeader";
import { apiFetch, saveBlob } from "../../components/download";
import { showError, showSaved } from "../../components/util";
import { cleanList, ListInput } from "../../components/ListInput";
import { ForwarderQuickSelect } from "../../components/ForwarderQuickSelect";
import { TlsStatus } from "../../components/TlsStatus";
import { NotificationSettings } from "./NotificationSettings";
import { ClientSourceSettings } from "./ClientSourceSettings";
import { GeoIpSettings } from "./GeoIpSettings";
import { HealthCheckSettings } from "./HealthCheckSettings";
import { visibleTab } from "./tabs";
import { useSearchParams } from "react-router";

type Json = Record<string, unknown>;

interface Field {
  path: string[];
  label: string;
  kind: "text" | "number" | "bool" | "list" | "select" | "json";
  /** Lists: keep the entries A-Z (where the order means nothing). */
  sort?: boolean;
  /** Lists of servers: offer the public resolver quick select. */
  presets?: boolean;
  options?: string[];
  placeholder?: string;
  description?: string;
}

const SECTIONS: { id: string; title: string; fields: Field[] }[] = [
  {
    id: "server",
    title: "Server",
    fields: [
      { path: ["server_domain"], label: "Server name", kind: "text", placeholder: "the host name", description: "Used in SOA records and as the TLS server name" },
      { path: ["listen"], label: "DNS listen addresses", kind: "list", placeholder: "0.0.0.0:53, [::]:53", description: "iface:eth0:53 listens on the interface's addresses (taken at start)" },
      { path: ["udp_payload_size"], label: "EDNS UDP payload size", kind: "number", placeholder: "1232" },
      { path: ["dnssec_validation"], label: "Validate DNSSEC", kind: "bool" },
      { path: ["cookies"], label: "DNS Cookies (RFC 7873)", kind: "select", options: ["on", "off", "required"] },
      { path: ["locally_served_zones"], label: "Answer special-use zones locally", kind: "bool", description: "localhost, private reverse zones, home.arpa, .test, ..." },
      { path: ["trusted_proxies"], label: "Trusted proxies", kind: "list", sort: true, description: "Load balancers and reverse proxies whose client address is believed" },
      { path: ["update_check", "enabled"], label: "Check for updates daily", kind: "bool", description: "Asks GitHub for the latest release and shows it on the dashboard; nothing is installed" },
      { path: ["update_check", "url"], label: "Update check URL", kind: "text", placeholder: "https://api.github.com/repos/Netronym/Netronym/releases/latest" },
      { path: ["catalog", "enabled"], label: "Download list and service catalogs", kind: "bool", description: "Daily from Netronym/Catalog on GitHub, through the forwarders and proxy; the built-in copy is used otherwise" },
      { path: ["catalog", "lists_url"], label: "List catalog URL", kind: "text", placeholder: "https://raw.githubusercontent.com/Netronym/Catalog/main/lists.json" },
      { path: ["catalog", "services_url"], label: "Service catalog URL", kind: "text", placeholder: "https://raw.githubusercontent.com/Netronym/Catalog/main/services.json" },
      { path: ["catalog", "update_interval_hours"], label: "Catalog refresh (hours)", kind: "number", placeholder: "24" },
    ],
  },
  {
    id: "operations",
    title: "Watchdog and probes",
    fields: [
      { path: ["watchdog", "enabled"], label: "Watchdog", kind: "bool", description: "Restarts a server that stops answering and keeps a dump (restart needed)" },
      { path: ["watchdog", "stall_secs"], label: "Stall limit (seconds)", kind: "number", placeholder: "60", description: "Seconds without an answer before the server counts as stuck (restart needed)" },
      { path: ["watchdog", "action"], label: "Watchdog action", kind: "select", options: ["restart", "log"], description: "restart: dump, then exit with status 70 for the supervisor; log: dump only (restart needed)" },
      { path: ["watchdog", "max_restarts_per_hour"], label: "Watchdog restarts per hour", kind: "number", placeholder: "3", description: "0 never restarts (restart needed)" },
      { path: ["probes", "enabled"], label: "Probe the listeners", kind: "bool", description: "The server asks each of its own listeners a question now and then" },
      { path: ["probes", "interval_secs"], label: "Probe interval (seconds)", kind: "number", placeholder: "60" },
      { path: ["probes", "timeout_ms"], label: "Probe timeout (milliseconds)", kind: "number", placeholder: "2000" },
      { path: ["probes", "cert_warn_days"], label: "Warn before a certificate expires (days)", kind: "number", placeholder: "14" },
    ],
  },
  {
    id: "web",
    title: "Web service",
    fields: [
      { path: ["http", "listen"], label: "HTTP listen addresses", kind: "list", placeholder: "0.0.0.0:8053, [::]:8053", description: "Empty turns plain HTTP off" },
      { path: ["http", "base_path"], label: "Base path", kind: "text", placeholder: "/netronym", description: "Serve the UI and API under this path, behind a reverse proxy (restart needed)" },
      { path: ["http", "https_listen"], label: "HTTPS listen addresses", kind: "list", placeholder: "0.0.0.0:8453, [::]:8453" },
      { path: ["http", "redirect_to_https"], label: "Redirect HTTP to HTTPS", kind: "bool" },
      { path: ["http", "certificate"], label: "HTTPS certificate (PEM file)", kind: "text", description: "Empty: the Encrypted DNS certificate, else a generated self-signed one" },
      { path: ["http", "private_key"], label: "HTTPS private key (PEM file)", kind: "text" },
      { path: ["http", "trusted_proxies"], label: "Trusted reverse proxies", kind: "list", sort: true, placeholder: "127.0.0.1", description: "Their header names the client; X-Forwarded-Proto: https marks secure requests" },
      { path: ["http", "real_ip_header"], label: "Client address header", kind: "text", placeholder: "X-Forwarded-For" },
      { path: ["http", "metrics_networks"], label: "Metrics without login", kind: "list", sort: true, placeholder: "10.0.0.5", description: "Networks that may read /api/v1/metrics (Prometheus) without a token" },
      { path: ["http", "acl"], label: "Allowed networks", kind: "list", placeholder: "192.168.0.0/16", description: "Only these may reach the web UI and API; empty: everyone. Careful: you can lock yourself out" },
      { path: ["http", "frame_ancestors"], label: "Pages that may embed the UI", kind: "list", sort: true, placeholder: "https://homeassistant.lan:8123" },
      { path: ["http", "login_attempts"], label: "Failed logins before a block", kind: "number", placeholder: "5" },
      { path: ["http", "login_block_secs"], label: "Block time (s)", kind: "number", placeholder: "300" },
      { path: ["http", "mdns_advertise"], label: "Advertise over mDNS", kind: "bool", description: "Lets Home Assistant and other tools find this server (_netronym._tcp); on by default, restart needed" },
      { path: ["http", "headers"], label: "Extra response headers", kind: "json", placeholder: '{ "Strict-Transport-Security": "max-age=31536000" }' },
    ],
  },
  {
    id: "sso",
    title: "Single sign-on",
    fields: [
      { path: ["http", "oidc", "enabled"], label: "Single sign-on (OpenID Connect)", kind: "bool", description: "Restart needed" },
      { path: ["http", "oidc", "issuer"], label: "Issuer URL", kind: "text", placeholder: "https://id.example.com/realms/lab" },
      { path: ["http", "oidc", "client_id"], label: "Client ID", kind: "text" },
      { path: ["http", "oidc", "client_secret"], label: "Client secret", kind: "text" },
      { path: ["http", "oidc", "scopes"], label: "Scopes", kind: "list", sort: true, placeholder: "openid, profile, email, groups" },
      { path: ["http", "oidc", "username_claim"], label: "Username claim", kind: "text", placeholder: "preferred_username" },
      { path: ["http", "oidc", "groups_claim"], label: "Groups claim", kind: "text", placeholder: "groups" },
      { path: ["http", "oidc", "public_url"], label: "This server's address", kind: "text", placeholder: "https://dns.example.com", description: "For the redirect URI <address>/api/v1/session/oidc/callback; empty: from each request" },
      { path: ["http", "oidc", "ca_file"], label: "CA certificates (PEM file)", kind: "text", description: "For a provider with a private CA" },
      { path: ["http", "oidc", "allow_signup"], label: "Create users at their first sign-in", kind: "bool" },
      { path: ["http", "oidc", "signup_only_mapped"], label: "Only users in a mapped group", kind: "bool" },
      { path: ["http", "oidc", "group_map"], label: "Group to role map", kind: "json", placeholder: '{ "dns-admins": "Administrators" }' },
      { path: ["http", "ldap", "enabled"], label: "LDAP logins", kind: "bool", description: "Restart needed" },
      { path: ["http", "ldap", "server"], label: "LDAP server", kind: "text", placeholder: "ldap.example.com" },
      { path: ["http", "ldap", "tls"], label: "Connection security", kind: "select", options: ["ldaps", "starttls", "none"] },
      { path: ["http", "ldap", "port"], label: "Port", kind: "number", placeholder: "636 (ldaps) or 389" },
      { path: ["http", "ldap", "ca_file"], label: "CA certificates (PEM file)", kind: "text" },
      { path: ["http", "ldap", "bind_dn"], label: "Search account DN", kind: "text", placeholder: "cn=netronym,ou=services,dc=example,dc=com", description: "Empty: an anonymous search" },
      { path: ["http", "ldap", "bind_password"], label: "Search account password", kind: "text" },
      { path: ["http", "ldap", "search_base"], label: "Search base", kind: "text", placeholder: "dc=example,dc=com" },
      { path: ["http", "ldap", "user_filter"], label: "User filter", kind: "text", placeholder: "(uid={username})" },
      { path: ["http", "ldap", "group_attribute"], label: "Group attribute", kind: "text", placeholder: "memberOf" },
      { path: ["http", "ldap", "allow_signup"], label: "Create users at their first login", kind: "bool" },
      { path: ["http", "ldap", "signup_only_mapped"], label: "Only users in a mapped group", kind: "bool" },
      { path: ["http", "ldap", "group_map"], label: "Group to role map", kind: "json", placeholder: '{ "dns-admins": "Administrators" }', description: "Keys are group names (CN) or DNs" },
    ],
  },
  {
    id: "proxy",
    title: "Outgoing proxy",
    fields: [
      { path: ["proxy", "type"], label: "Proxy type", kind: "select", options: ["socks5", "http"], description: "For resolution, forwarders and filter list downloads; HTTP proxies carry TCP only" },
      { path: ["proxy", "address"], label: "Proxy address", kind: "text", placeholder: "127.0.0.1:9050" },
      { path: ["proxy", "username"], label: "Username", kind: "text" },
      { path: ["proxy", "password"], label: "Password", kind: "text" },
      { path: ["proxy", "bypass"], label: "Bypass", kind: "list", sort: true, placeholder: "192.168.0.0/16, lan", description: "Reached directly. Default: loopback, link-local and localhost" },
    ],
  },
  {
    id: "resolution",
    title: "Resolution",
    fields: [
      { path: ["recursion", "mode"], label: "Recursion", kind: "select", options: ["allow-only-for-private-networks", "allow", "deny", "use-specified-network-acl"] },
      { path: ["recursion", "acl"], label: "Recursion networks", kind: "list", description: "For use-specified-network-acl; ! denies" },
      { path: ["recursion", "qname_minimization"], label: "QNAME minimisation", kind: "bool" },
      { path: ["recursion", "ipv6"], label: "IPv6 for resolution", kind: "select", options: ["disabled", "enabled", "preferred"] },
      { path: ["recursion", "source_ipv4"], label: "Source IPv4 address", kind: "text", placeholder: "the OS's choice", description: "Queries to name servers and forwarders are sent from this address of the host" },
      { path: ["recursion", "source_ipv6"], label: "Source IPv6 address", kind: "text", placeholder: "the OS's choice" },
      { path: ["forwarding", "forwarders"], label: "Forwarders", kind: "list", presets: true, placeholder: "1.1.1.1, tls://dns.quad9.net", description: "Empty: resolve recursively from the root. Add ;weight=3 or ;backup after an address (backups are used only while the others are down)" },
      { path: ["forwarding", "strategy"], label: "Forwarding strategy", kind: "select", options: ["parallel", "sequential", "fastest", "weighted", "round_robin"], description: "parallel: race several (Parallel queries); sequential: in order; fastest: lowest recent latency; weighted / round_robin: spread the load. Unhealthy servers are skipped" },
      { path: ["forwarding", "concurrency"], label: "Parallel queries", kind: "number", placeholder: "2", description: "Servers raced at once by the parallel strategy" },
      { path: ["forwarding", "fallback"], label: "Fallback servers", kind: "list", presets: true, placeholder: "9.9.9.9", description: "Asked when the forwarders (or resolution from the root) fail" },
      { path: ["forwarding", "private_ptr_upstreams"], label: "Private reverse DNS servers", kind: "list", placeholder: "192.168.1.1", description: "Reverse lookups of private addresses go here (usually the router); they also name clients" },
      { path: ["forwarding", "forward_single_label"], label: "Forward names without a dot", kind: "bool", description: "Off: such names get NXDOMAIN instead of leaking upstream" },
      { path: ["forwarding", "bogus_nxdomain"], label: "Bogus NXDOMAIN addresses", kind: "list", sort: true, description: "Answers with these addresses or networks become NXDOMAIN" },
      { path: ["forwarding", "local_domains"], label: "Local domains", kind: "list", sort: true, placeholder: "lan, home.arpa", description: "Never forwarded: names under them that zones, rewrites and hosts files here do not answer get NXDOMAIN" },
      { path: ["upstream_check", "enabled"], label: "Check upstream answers", kind: "bool", description: "Ask another upstream a sample of forwarded questions again and compare the answers (dashboard Upstream health; restart needed)" },
      { path: ["upstream_check", "sample_every"], label: "Check one question in", kind: "number", placeholder: "100" },
      { path: ["upstream_check", "reference"], label: "Reference upstream", kind: "text", placeholder: "tls://dns.quad9.net", description: "Empty: another forwarder" },
      { path: ["ecs", "enabled"], label: "EDNS Client Subnet", kind: "bool" },
    ],
  },
  {
    id: "cache",
    title: "Cache",
    fields: [
      { path: ["cache", "maximum_entries"], label: "Maximum entries", kind: "number", placeholder: "10000" },
      { path: ["cache", "minimum_ttl"], label: "Minimum TTL (s)", kind: "number", placeholder: "10" },
      { path: ["cache", "maximum_ttl"], label: "Maximum TTL (s)", kind: "number", placeholder: "604800" },
      { path: ["cache", "serve_stale"], label: "Serve stale answers", kind: "bool" },
      { path: ["cache", "prefetch"], label: "Prefetch popular names", kind: "bool" },
      { path: ["cache", "aggressive_nsec"], label: "Aggressive NSEC (RFC 8198)", kind: "bool" },
      { path: ["cache", "sizing_advice"], label: "Cache size advice", kind: "bool", description: "Estimate whether a larger or smaller cache would help (Cache page)" },
      { path: ["cache", "save"], label: "Keep the cache across restarts", kind: "bool" },
    ],
  },
  {
    id: "encryption",
    title: "Encrypted DNS",
    fields: [
      { path: ["tls", "certificate"], label: "Certificate (PEM file)", kind: "text", placeholder: "tls/fullchain.pem" },
      { path: ["tls", "private_key"], label: "Private key (PEM file)", kind: "text", placeholder: "tls/privkey.pem" },
      { path: ["tls", "server_name"], label: "TLS server name", kind: "text", description: "ClientIDs are <id>.<server name>" },
      { path: ["dot_listen"], label: "DNS-over-TLS", kind: "list", placeholder: "0.0.0.0:853" },
      { path: ["doh_listen"], label: "DNS-over-HTTPS", kind: "list", placeholder: "0.0.0.0:443" },
      { path: ["doq_listen"], label: "DNS-over-QUIC", kind: "list", placeholder: "0.0.0.0:853" },
      { path: ["doh3_listen"], label: "DNS-over-HTTPS/3", kind: "list", placeholder: "0.0.0.0:443" },
      { path: ["doh_plain_listen"], label: "DoH over plain HTTP (behind a proxy)", kind: "list" },
      { path: ["proxy_listen"], label: "PROXY protocol listeners", kind: "list" },
    ],
  },
  {
    id: "access",
    title: "Access",
    fields: [
      { path: ["access", "allowed_clients"], label: "Allowed clients", kind: "list", sort: true, placeholder: "192.168.0.0/16", description: "When set, requests from any other client are dropped. Addresses, networks or ClientIDs" },
      { path: ["access", "disallowed_clients"], label: "Disallowed clients", kind: "list", sort: true, description: "Requests from these clients are dropped" },
      { path: ["access", "exempt_clients"], label: "Exempt clients", kind: "list", sort: true, description: "Never dropped by disallowed clients or blocked questions" },
      { path: ["access", "drop_malformed"], label: "Drop malformed requests", kind: "bool", description: "Requests that do not parse or do not ask one question" },
      {
        path: ["access", "blocked_questions"],
        label: "Blocked questions",
        kind: "json",
        placeholder: '[{ "type": "ANY" }, { "name": "example.com", "subdomains": true }]',
        description: "Requests for these are dropped: name (optional), subdomains, type (optional)",
      },
    ],
  },
  {
    id: "logging",
    title: "Logging",
    fields: [
      { path: ["query_log", "enabled"], label: "Query log", kind: "bool" },
      { path: ["query_log", "retention_days"], label: "Keep queries (days)", kind: "number", placeholder: "30", description: "0: until the entry limit" },
      { path: ["query_log", "max_entries"], label: "Keep at most (queries)", kind: "number" },
      { path: ["query_log", "ignored"], label: "Names not logged or counted", kind: "list", sort: true, description: "With their subdomains" },
      { path: ["statistics", "enabled"], label: "Statistics", kind: "bool" },
      { path: ["statistics", "retention_days"], label: "Keep statistics (days)", kind: "number", placeholder: "90" },
      { path: ["log", "dir"], label: "Server log folder", kind: "text", placeholder: "/var/log/netronym", description: "Empty: standard error only (the journal under systemd). Applies after a restart" },
      { path: ["log", "max_files"], label: "Server log files kept (days)", kind: "number", placeholder: "30" },
      { path: ["log", "level"], label: "Server log level", kind: "select", options: ["error", "warn", "info", "debug", "trace"] },
      { path: ["log_export", "file", "path"], label: "Export queries to a file", kind: "text", placeholder: "/var/log/netronym/queries.jsonl", description: "JSON Lines, rotated at 100 MB" },
      { path: ["log_export", "http", "url"], label: "Export queries to HTTP", kind: "text", placeholder: "https://collector.example/dns", description: "POSTs JSON arrays" },
      { path: ["log_export", "http", "headers"], label: "HTTP export headers", kind: "json", placeholder: '{ "Authorization": "Bearer ..." }' },
      { path: ["log_export", "syslog", "address"], label: "Export queries to syslog", kind: "text", placeholder: "127.0.0.1:514", description: "RFC 5424; for tls host:port (6514)" },
      { path: ["log_export", "syslog", "protocol"], label: "Syslog transport", kind: "select", options: ["udp", "tcp", "tls", "local"] },
      { path: ["log_export", "syslog", "ca_file"], label: "Syslog CA certificates (PEM file)", kind: "text", description: "For tls: trusted besides the system's" },
      { path: ["dnstap", "socket"], label: "dnstap Unix socket", kind: "text", placeholder: "/run/netronym/dnstap.sock", description: "A dnstap reader listening here gets DNS messages (Frame Streams). Privacy settings do not apply" },
      { path: ["dnstap", "address"], label: "dnstap TCP address", kind: "text", placeholder: "127.0.0.1:6000", description: "Instead of a socket" },
      { path: ["dnstap", "client"], label: "dnstap client messages", kind: "bool", description: "Queries from clients and the responses (default on)" },
      { path: ["dnstap", "upstream"], label: "dnstap upstream messages", kind: "bool", description: "Queries to forwarders and authoritative servers and their answers" },
      { path: ["dnstap", "sample_every"], label: "dnstap sampling", kind: "number", placeholder: "1", description: "1 in N exchanges" },
      { path: ["otlp", "endpoint"], label: "OpenTelemetry collector", kind: "text", placeholder: "http://collector:4318", description: "OTLP/HTTP; metrics are sent to /v1/metrics" },
      { path: ["otlp", "headers"], label: "OpenTelemetry headers", kind: "json", placeholder: '{ "Authorization": "Bearer ..." }' },
      { path: ["otlp", "interval_secs"], label: "OpenTelemetry interval (seconds)", kind: "number", placeholder: "60" },
      { path: ["otlp", "logs"], label: "OpenTelemetry query logs", kind: "bool", description: "Queries the log export would send, as OTLP logs" },
      { path: ["otlp", "resource_attributes"], label: "OpenTelemetry resource attributes", kind: "json", placeholder: '{ "deployment.environment": "home" }' },
      { path: ["otlp", "ca_file"], label: "OpenTelemetry CA certificates (PEM file)", kind: "text" },
    ],
  },
  {
    id: "block_page",
    title: "Block page",
    fields: [
      { path: ["block_page", "enabled"], label: "Block page web server", kind: "bool", description: "Shows browsers a page for blocked names; point a blocking mode (custom address) at this server" },
      { path: ["block_page", "show_reason"], label: "Say why", kind: "bool", description: "Shows the blocking reason when the client's policy has the blocking report on" },
      { path: ["block_page", "listen"], label: "HTTP listen addresses", kind: "list", placeholder: "0.0.0.0:80, [::]:80" },
      { path: ["block_page", "https_listen"], label: "HTTPS listen addresses", kind: "list", placeholder: "0.0.0.0:443, [::]:443" },
      { path: ["block_page", "title"], label: "Page title", kind: "text", placeholder: "Website Blocked" },
      { path: ["block_page", "heading"], label: "Heading", kind: "text", placeholder: "Website Blocked" },
      { path: ["block_page", "message"], label: "Message", kind: "text", placeholder: "This website has been blocked by your network administrator." },
      { path: ["block_page", "page"], label: "Own HTML page (file)", kind: "text", description: "{TITLE}, {HEADING}, {MESSAGE} and {REASON} are filled in" },
      { path: ["block_page", "certificate"], label: "HTTPS certificate (PEM file)", kind: "text", description: "Empty: a local CA signs a certificate for each name" },
      { path: ["block_page", "private_key"], label: "HTTPS private key (PEM file)", kind: "text" },
    ],
  },
  {
    id: "zones",
    title: "Zones",
    fields: [
      { path: ["authoritative", "default_record_ttl"], label: "Default record TTL (s)", kind: "number", placeholder: "3600" },
      { path: ["authoritative", "default_soa_record_ttl"], label: "New zones' SOA TTL (s)", kind: "number", placeholder: "900" },
      { path: ["authoritative", "default_ns_record_ttl"], label: "New zones' NS TTL (s)", kind: "number", placeholder: "14400" },
      { path: ["authoritative", "responsible_person"], label: "Responsible person", kind: "text", placeholder: "hostmaster@example.com" },
      { path: ["authoritative", "soa_serial_date_scheme"], label: "Date-based SOA serials", kind: "bool" },
      { path: ["authoritative", "zone_transfer_allowed_networks"], label: "Networks allowed to transfer any zone", kind: "list" },
      {
        path: ["default_records"],
        label: "Default records",
        kind: "json",
        placeholder: '[{ "zones": ["*"], "records": ["@ MX 10 mail.example.com."], "ttl": 3600 }]',
        description: "Records hosted zones answer when they have none of the type: zones are names, *.parent or *; records are zone file lines relative to the zone",
      },
    ],
  },
];

function get(obj: Json, path: string[]): unknown {
  return path.reduce<unknown>((o, k) => (o && typeof o === "object" ? (o as Json)[k] : undefined), obj);
}

/** The merge patch setting `path` to `value` (null removes it). */
function patchFor(path: string[], value: unknown): Json {
  return path.reduceRight<unknown>((v, k) => ({ [k]: v }), value) as Json;
}

function merge(a: Json, b: Json): Json {
  const out: Json = { ...a };
  for (const [k, v] of Object.entries(b)) {
    out[k] = v && typeof v === "object" && !Array.isArray(v) && out[k] && typeof out[k] === "object" ? merge(out[k] as Json, v as Json) : v;
  }
  return out;
}

/** A JSON value edited as text; the value changes only while the text is valid JSON. */
function JsonField({ common, placeholder, value, onChange }: { common: { label: string; description?: string; disabled: boolean }; placeholder?: string; value: unknown; onChange: (v: unknown) => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState(value == null ? "" : JSON.stringify(value, null, 2));
  return (
    <JsonInput
      {...common}
      placeholder={placeholder}
      autosize
      minRows={3}
      validationError={t("Invalid JSON")}
      value={text}
      onChange={(v) => {
        setText(v);
        if (!v.trim()) onChange(null);
        else {
          try {
            onChange(JSON.parse(v));
          } catch {
            // Not valid yet.
          }
        }
      }}
    />
  );
}

function FieldInput({ f, value, onChange, disabled }: { f: Field; value: unknown; onChange: (v: unknown) => void; disabled: boolean }) {
  const { t } = useTranslation();
  const common = { label: t(f.label), description: f.description && t(f.description), disabled };
  switch (f.kind) {
    case "text":
      return <TextInput {...common} placeholder={f.placeholder} value={(value as string) ?? ""} onChange={(e) => onChange(e.currentTarget.value || null)} />;
    case "number":
      return <NumberInput {...common} placeholder={f.placeholder ? `${t("Default")}: ${f.placeholder}` : t("Default")} value={(value as number) ?? ""} onChange={(v) => onChange(v === "" ? null : Number(v))} />;
    case "list": {
      const list = <ListInput {...common} sort={f.sort} placeholder={f.placeholder} value={(value as string[]) ?? []} onChange={(v) => onChange(v.length ? v : null)} clearable />;
      if (!f.presets) return list;
      return (
        <Stack gap={6}>
          {list}
          <ForwarderQuickSelect disabled={disabled} onPick={(p) => onChange(cleanList([...((value as string[]) ?? []), ...p.addresses], false))} />
        </Stack>
      );
    }
    case "select":
      return <Select {...common} placeholder={t("Default")} data={f.options ?? []} value={(value as string) ?? null} onChange={(v) => onChange(v)} clearable />;
    case "json":
      return <JsonField common={common} placeholder={f.placeholder} value={value} onChange={onChange} />;
    case "bool":
      return (
        <Stack gap={4}>
          <Text size="sm" fw={500}>
            {t(f.label)}
          </Text>
          {f.description && (
            <Text size="xs" c="dimmed">
              {t(f.description)}
            </Text>
          )}
          <SegmentedControl
            size="xs"
            disabled={disabled}
            value={value == null ? "default" : value ? "on" : "off"}
            onChange={(v) => onChange(v === "default" ? null : v === "on")}
            data={[
              { value: "default", label: t("Default") },
              { value: "on", label: t("On") },
              { value: "off", label: t("Off") },
            ]}
          />
        </Stack>
      );
  }
}

/** Asks each upstream server for example.com and shows how it went. */
function UpstreamTest({ servers }: { servers: string[] }) {
  const { t } = useTranslation();
  const test = useMutation({
    mutationFn: () => unwrap(api.POST("/tools/test-upstreams", { body: { servers, name: null } })),
    onError: showError,
  });
  if (servers.length === 0) return null;
  return (
    <Stack mt="lg" gap="xs">
      <Group>
        <Button variant="light" size="xs" loading={test.isPending} onClick={() => test.mutate()}>
          {t("Test the upstream servers")}
        </Button>
      </Group>
      {test.data?.map((r) => (
        <Group key={r.server} gap="xs" wrap="nowrap">
          <Badge color={r.ok ? "green" : "red"} variant="light">
            {r.ok ? t("OK") : t("Failed")}
          </Badge>
          <Text size="sm" ff="monospace">
            {r.server}
          </Text>
          <Text size="sm" c="dimmed">
            {r.time_ms != null ? `${r.time_ms.toFixed(0)} ms · ` : ""}
            {r.detail}
          </Text>
        </Group>
      ))}
    </Stack>
  );
}

export function SettingsPage() {
  const { t } = useTranslation();
  const { can } = useAuth();
  const qc = useQueryClient();
  const settingsAccess = can("settings");
  const settings = useQuery({ queryKey: ["settings"], queryFn: () => unwrap(api.GET("/settings")) as Promise<Json>, enabled: settingsAccess });
  const [draft, setDraft] = useState<Json>({});
  const [json, setJson] = useState("");
  const [result, setResult] = useState<{ applied: string[]; restart_needed: string[] } | null>(null);
  useEffect(() => {
    if (settings.data) setJson(JSON.stringify(settings.data, null, 2));
  }, [settings.data]);
  const current = useMemo(() => merge(settings.data ?? {}, draft), [settings.data, draft]);
  const save = useMutation({
    mutationFn: (patch: Json) => unwrap(api.PATCH("/settings", { body: patch as never })),
    onSuccess: (r) => {
      qc.setQueryData(["settings"], r.settings);
      setDraft({});
      setResult(r);
      showSaved(r.applied.length || r.restart_needed.length ? t("Settings saved") : t("Nothing changed"));
    },
    onError: showError,
  });
  const restart = useMutation({
    mutationFn: () => unwrap(api.POST("/server/restart")),
    onSuccess: () => {
      setResult(null);
      showSaved(t("Restarting; the page reconnects in a few seconds"));
      setTimeout(() => void qc.invalidateQueries(), 4000);
    },
    onError: showError,
  });
  const modify = can("settings", "modify");
  const [params] = useSearchParams();
  const [picked, setTab] = useState(params.get("tab"));
  const sections = settingsAccess ? SECTIONS : [];
  // A `?tab=` (or a tab left behind) the user cannot see falls back to the first one they can.
  const tab = visibleTab(
    [...sections.map((s) => s.id), ...(settingsAccess ? ["devices", "notifications", "health-checks", "geoip", "advanced"] : [])],
    picked,
  );
  return (
    <>
      <PageHeader title={t("Settings")} description={t("Saved into netronym.toml, keeping its comments. Empty fields use the default.")} />
      {result && result.restart_needed.length > 0 && (
        <Alert color="orange" mb="md" title={t("Restart needed")}>
          <Group justify="space-between">
            <Text size="sm">{t("These settings apply after a restart: {{list}}", { list: result.restart_needed.join(", ") })}</Text>
            {can("administration", "modify") && (
              <Button size="xs" color="orange" loading={restart.isPending} onClick={() => restart.mutate()}>
                {t("Restart now")}
              </Button>
            )}
          </Group>
        </Alert>
      )}
      <Tabs value={tab} onChange={(v) => v && setTab(v)} keepMounted={false} styles={{ tab: { flexShrink: 0, whiteSpace: "nowrap" } }}>
        <ScrollArea type="auto" scrollbars="x" mb="md">
        <Tabs.List style={{ flexWrap: "nowrap" }}>
          {sections.map((s) => (
            <Tabs.Tab key={s.id} value={s.id}>
              {t(s.title)}
            </Tabs.Tab>
          ))}
          {settingsAccess && <Tabs.Tab value="devices">{t("Device names")}</Tabs.Tab>}
          {settingsAccess && <Tabs.Tab value="notifications">{t("Notifications")}</Tabs.Tab>}
          {settingsAccess && <Tabs.Tab value="health-checks">{t("Health checks")}</Tabs.Tab>}
          {settingsAccess && <Tabs.Tab value="geoip">{t("GeoIP")}</Tabs.Tab>}
          {settingsAccess && <Tabs.Tab value="advanced">{t("Advanced")}</Tabs.Tab>}
        </Tabs.List>
        </ScrollArea>
        {sections.map((s) => (
          <Tabs.Panel key={s.id} value={s.id}>
            <Card withBorder maw={900}>
              <SimpleGrid cols={{ base: 1, md: 2 }} spacing="lg">
                {s.fields.map((f) => (
                  <FieldInput key={f.path.join(".")} f={f} value={get(current, f.path)} disabled={!modify} onChange={(v) => setDraft(merge(draft, patchFor(f.path, v)))} />
                ))}
              </SimpleGrid>
              {s.id === "encryption" && <TlsStatus />}
              {s.id === "resolution" && <UpstreamTest servers={[...((get(current, ["forwarding", "forwarders"]) as string[] | undefined) ?? []), ...((get(current, ["forwarding", "fallback"]) as string[] | undefined) ?? [])]} />}
              {s.id === "block_page" && (
                <Group mt="lg" gap="xs">
                  <Button
                    variant="light"
                    size="xs"
                    onClick={() =>
                      apiFetch("/settings/block-page-ca")
                        .then((r) => r.blob())
                        .then((b) => saveBlob(b, "netronym-block-page-ca.pem"))
                        .catch(showError)
                    }
                  >
                    {t("Download the block page CA")}
                  </Button>
                  <Text size="xs" c="dimmed">
                    {t("Trust it on devices so the block page opens over HTTPS without a warning.")}
                  </Text>
                </Group>
              )}
              {modify && (
                <Group justify="flex-end" mt="lg">
                  <Button variant="default" disabled={Object.keys(draft).length === 0} onClick={() => setDraft({})}>
                    {t("Discard")}
                  </Button>
                  <Button disabled={Object.keys(draft).length === 0} loading={save.isPending} onClick={() => save.mutate(draft)}>
                    {t("Save")}
                  </Button>
                </Group>
              )}
            </Card>
          </Tabs.Panel>
        ))}
        <Tabs.Panel value="devices">{settings.data && <ClientSourceSettings settings={settings.data} modify={modify} onSave={(patch) => save.mutateAsync(patch)} />}</Tabs.Panel>
        <Tabs.Panel value="notifications">{settings.data && <NotificationSettings settings={settings.data} modify={modify} onSave={(patch) => save.mutateAsync(patch)} />}</Tabs.Panel>
        <Tabs.Panel value="health-checks">{settings.data && <HealthCheckSettings settings={settings.data} modify={modify} onSave={(patch) => save.mutateAsync(patch)} />}</Tabs.Panel>
        <Tabs.Panel value="geoip">{settings.data && <GeoIpSettings settings={settings.data} modify={modify} onSave={(patch) => save.mutateAsync(patch)} />}</Tabs.Panel>
        <Tabs.Panel value="advanced">
          <Card withBorder maw={900}>
            <Title order={5}>{t("All settings as JSON")}</Title>
            <Text size="sm" c="dimmed" mb="sm">
              {t("Every key of netronym.toml except [filtering]. Secrets show as ******** and stay as they are unless replaced.")}
            </Text>
            <JsonInput autosize minRows={12} maxRows={40} value={json} onChange={setJson} validationError={t("Invalid JSON")} formatOnBlur disabled={!modify} />
            {modify && (
              <Group justify="flex-end" mt="md">
                <Button
                  loading={save.isPending}
                  onClick={() => {
                    try {
                      const next = JSON.parse(json) as Json;
                      // Keys removed from the editor are sent as null so they are removed.
                      const patch: Json = { ...next };
                      for (const k of Object.keys(settings.data ?? {})) if (!(k in next)) patch[k] = null;
                      save.mutate(patch);
                    } catch (e) {
                      showError(e);
                    }
                  }}
                >
                  {t("Save")}
                </Button>
              </Group>
            )}
            <Text size="xs" c="dimmed" mt="sm">
              {t("Reference:")} <Code>netronym-server/src/config.rs</Code>
            </Text>
          </Card>
        </Tabs.Panel>
      </Tabs>
    </>
  );
}
