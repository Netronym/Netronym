// Helpers of the change history pages: action names, kinds of change, who and what, and values.
import { type Schemas } from "../api/client";

export type AuditEntry = Schemas["Entry"];
export type AuditActor = Schemas["Actor"];

/** English phrases for the actions the server writes (wrap in `t()` where shown). */
export const ACTION_LABELS: Record<string, string> = {
  "settings.update": "Changed settings",
  "settings.import": "Imported settings",
  "settings.reload": "Settings file reloaded",
  "settings.changed_outside": "Settings file changed outside the server",
  "users.changed_outside": "Users file changed outside the server",
  "backup.download": "Downloaded a backup",
  "backup.restore_staged": "Staged a restore",
  "backup.applied": "Applied a staged restore",
  "backup.restored": "Restored from a backup",
  "geoip.file.upload": "Uploaded a GeoIP database",
  "geoip.file.delete": "Deleted a GeoIP database",
  "dnsbl.file.upload": "Uploaded a DNSBL file",
  "dnsbl.file.delete": "Deleted a DNSBL file",
  "dnsbl.update": "Changed the DNSBL lists",
  "zone_aliases.update": "Changed the zone aliases",
  "filtering.update": "Changed filtering",
  "filtering.global.save": "Replaced the global filtering settings",
  "filtering.global.update": "Changed the global filtering settings",
  "filtering.clients.create": "Added a client",
  "filtering.clients.save": "Replaced a client",
  "filtering.clients.update": "Changed a client",
  "filtering.clients.delete": "Deleted a client",
  "filtering.clients.pause": "Paused a client",
  "filtering.groups.create": "Added a group",
  "filtering.groups.save": "Replaced a group",
  "filtering.groups.update": "Changed a group",
  "filtering.groups.delete": "Deleted a group",
  "filtering.groups.pause": "Paused a group",
  "filtering.pause": "Paused protection",
  "filtering.lists.create": "Added a filter list",
  "filtering.lists.save": "Changed a filter list",
  "filtering.lists.delete": "Deleted a filter list",
  "filtering.lists.merge_duplicates": "Merged duplicate filter lists",
  "filtering.lists.refresh": "Refreshed filter lists",
  "filtering.services.save": "Saved a blocked service of your own",
  "filtering.services.delete": "Deleted a blocked service of your own",
  "filtering.rewrites.add": "Added a DNS rewrite",
  "filtering.rewrites.replace": "Replaced the DNS rewrites",
  "filtering.rewrites.delete": "Deleted a DNS rewrite",
  "filtering.rules.save": "Saved the custom rules",
  "filtering.rules.quick": "Added a custom rule",
  "filtering.suspects.clear": "Cleared the over-blocking suspects",
  "filtering.identify": "Identified a device",
  "zones.create": "Created a zone",
  "zones.update": "Changed a zone",
  "zones.delete": "Deleted a zone",
  "zones.access": "Changed who may use a zone",
  "zones.clone": "Cloned a zone",
  "zones.convert": "Converted a zone",
  "zones.import": "Imported records into a zone",
  "zones.refresh": "Refreshed a zone",
  "zones.records.add": "Added a record",
  "zones.records.update": "Changed a record",
  "zones.records.delete": "Deleted a record",
  "zones.dnssec.sign": "Signed a zone",
  "zones.dnssec.unsign": "Unsigned a zone",
  "zones.dnssec.cancel_unsign": "Cancelled unsigning a zone",
  "zones.dnssec.nx_proof": "Changed the denial of existence",
  "zones.dnssec.dnskey_ttl": "Changed the DNSKEY TTL",
  "zones.dnssec.key.generate": "Generated a DNSSEC key",
  "zones.dnssec.key.import": "Imported a DNSSEC key",
  "zones.dnssec.key.publish": "Published DNSSEC keys",
  "zones.dnssec.key.delete": "Deleted a DNSSEC key",
  "zones.dnssec.key.action": "Changed a DNSSEC key's state",
  "zones.dnssec.key.rollover_days": "Changed a DNSSEC key's rollover",
  "zones.dns_update": "Dynamic update (RFC 2136)",
  "users.create": "Added a user",
  "users.update": "Changed a user",
  "users.delete": "Deleted a user",
  "users.token.create": "Created an API token for a user",
  "users.changed": "Changed users",
  "roles.create": "Added a role",
  "roles.update": "Changed a role",
  "roles.delete": "Deleted a role",
  "sessions.delete": "Ended a session or deleted a token",
  "session.login": "Signed in",
  "account.password": "Changed their password",
  "account.update": "Changed their profile",
  "account.token.create": "Created an API token",
  "account.token.delete": "Deleted an API token",
  "account.totp.begin": "Started setting up two-factor login",
  "account.totp.enable": "Turned on two-factor login",
  "account.totp.disable": "Turned off two-factor login",
  setup: "Created the administrator",
  "anomalies.acknowledge": "Acknowledged unusual activity",
  "anomalies.relearn": "Made a device learn again",
  "anomalies.mute.add": "Muted unusual activity",
  "anomalies.mute.delete": "Removed a mute",
  "dhcp.update": "Changed the DHCP settings",
  "dhcp.scopes.save": "Saved a DHCP scope",
  "dhcp.scopes.delete": "Deleted a DHCP scope",
  "dhcp.leases.delete": "Deleted a DHCP lease",
  "dhcp.leases.reserve": "Reserved a DHCP address",
  "cache.flush": "Flushed the cache",
  "cache.delete": "Removed a name from the cache",
  "querylog.clear": "Cleared the query log",
  "stats.clear": "Cleared the statistics",
  "logs.delete_all": "Deleted the server logs",
  "logs.delete": "Deleted a server log",
  "server.restart": "Restarted the server",
  "cluster.create": "Created a cluster",
  "cluster.update": "Changed the cluster",
  "cluster.delete": "Deleted the cluster",
  "cluster.join": "Joined a cluster",
  "cluster.leave": "Left the cluster",
  "cluster.promote": "Promoted this node to primary",
  "cluster.sync": "Applied the primary's changes",
  "cluster.nodes.remove": "Removed a node",
  "cluster.node.join": "A node joined the cluster",
  "cluster.node.leave": "A node left the cluster",
  "cluster.node.removed": "Removed from the cluster",
  "cluster.node.primary": "A new primary was named",
  "cluster.node.retire": "A primary was retired",
};

/** The phrase for an action; the action itself when it has none (a command line zone change
 * reads "zones.cli.add"). */
export function actionLabel(action: string): string {
  if (ACTION_LABELS[action]) return ACTION_LABELS[action];
  if (action.startsWith("zones.cli.")) return `Command line: zone ${action.slice("zones.cli.".length).replace(/_/g, " ").replace(/\./g, " ")}`;
  if (action.startsWith("import.")) return `Imported from ${action.slice("import.".length)}`;
  return action;
}

/** The kinds the filter offers: the action prefixes (comma separated, as the API takes them). */
export const CATEGORIES: { value: string; label: string; actions: string }[] = [
  { value: "settings", label: "Settings", actions: "settings.,geoip.,dnsbl.,zone_aliases.,backup.,server." },
  { value: "filtering", label: "Filtering", actions: "filtering." },
  { value: "zones", label: "Zones", actions: "zones." },
  { value: "users", label: "Users and roles", actions: "users.,roles.,sessions.,account.,setup,session." },
  { value: "dhcp", label: "DHCP", actions: "dhcp." },
  { value: "anomalies", label: "Unusual activity", actions: "anomalies." },
  { value: "cache", label: "Cache and logs", actions: "cache.,querylog.,stats.,logs." },
  { value: "cluster", label: "Cluster", actions: "cluster." },
  { value: "imports", label: "Imports", actions: "import.,settings.import" },
];

/** The `action` parameter of a category ("" for none or unknown). */
export function categoryActions(category: string | null | undefined): string {
  return CATEGORIES.find((c) => c.value === category)?.actions ?? "";
}

/** The category an `action` filter belongs to, when it is exactly one of the categories'. */
export function categoryOf(actions: string | null | undefined): string {
  return CATEGORIES.find((c) => c.actions === actions)?.value ?? "";
}

/** Where to look at what an entry changed, when there is a page for it. */
export function targetLink(entry: Pick<AuditEntry, "action" | "target">): string | null {
  const a = entry.action;
  const zone = entry.target.replace(/\.$/, "");
  if (a.startsWith("zones.") && a !== "zones.create" && zone) return `/zones/${encodeURIComponent(zone)}`;
  if (a === "zones.create" && zone) return `/zones/${encodeURIComponent(zone)}`;
  const filtering = /^filtering\.(clients|groups|lists|rules|rewrites)\./.exec(a);
  if (filtering) return `/filtering/${filtering[1]}`;
  if (a === "filtering.update" || a.startsWith("filtering.global.")) return "/filtering/settings";
  if (a.startsWith("settings.") || a.startsWith("geoip.") || a.startsWith("dnsbl.") || a.startsWith("zone_aliases.")) return "/settings";
  if (a.startsWith("users.")) return "/admin/users";
  if (a.startsWith("roles.")) return "/admin/roles";
  if (a.startsWith("dhcp.")) return "/dhcp";
  if (a.startsWith("cluster.")) return "/admin/cluster";
  if (a.startsWith("anomalies.")) return "/anomalies";
  return null;
}

/** Who made a change, in words. */
export function actorText(actor: AuditActor): string {
  const via = actor.token ? ` (token ${actor.token})` : "";
  switch (actor.kind) {
    case "user":
      return `${actor.name}${via}`;
    case "cli":
      return `${actor.name} (command line)`;
    case "cluster":
      return `node ${actor.name} (cluster)`;
    case "dns_update":
      return actor.name === "unsigned" ? "DNS UPDATE, unsigned" : `DNS UPDATE key ${actor.name.replace(/\.$/, "")}`;
    case "file":
      return `${actor.name} edited outside the server`;
    default:
      return "the server";
  }
}

/** A value for the before and after columns: strings plain, everything else compact JSON;
 * `********` is a secret. */
export function formatValue(v: unknown): string {
  if (v === undefined) return "";
  if (v === "********") return "secret";
  if (typeof v === "string") return v;
  return JSON.stringify(v);
}

/** The `since` of a period choice: milliseconds ago, as Unix milliseconds ("" for all time). */
export function sinceOf(period: string, now: number): string {
  const hours = { "24h": 24, "7d": 24 * 7, "30d": 24 * 30 }[period];
  return hours ? String(now - hours * 3_600_000) : "";
}

/** Empty pages in a row an automatic search for matches may scan before asking the user. */
export const MAX_EMPTY_PAGES = 10;

/** How many pages at the end of the list came back empty. */
export function trailingEmptyPages(pages: { entries: unknown[] }[]): number {
  let n = 0;
  for (let i = pages.length - 1; i >= 0 && pages[i].entries.length === 0; i--) n++;
  return n;
}

/**
 * Where a sparse search stands. A page may be empty and still have more after it (the server
 * gives up scanning after a while), so empty pages are followed up to `MAX_EMPTY_PAGES` in a row
 * (more for each time the user chose to keep searching), then it waits for the user.
 */
export function searchState(pages: { entries: unknown[] }[], hasNext: boolean, continued = 0): "done" | "searching" | "stalled" | "more" {
  if (!hasNext) return "done";
  const empty = trailingEmptyPages(pages);
  if (empty === 0) return "more";
  return empty < MAX_EMPTY_PAGES * (1 + continued) ? "searching" : "stalled";
}
