// App configurations (`dnsApp.config`): parsed JSON <-> form models. Everything a form does not
// edit stays as it was: each model keeps the parsed object (`root`) and each list entry its own
// (`raw`), and the writers put the edited keys on top of them.
import { parseJsonc } from "../../../components/jsonc";

export type Obj = Record<string, unknown>;

/** The object `text` holds; `{}` for none, null when it is not a JSON object. */
export function configObject(text: string): Obj | null {
  const v = parseJsonc(text);
  return typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null;
}

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown, d = "") => (typeof v === "string" ? v : d);
const bool = (v: unknown, d: boolean) => (typeof v === "boolean" ? v : d);
/** A non-negative whole number, as the apps read them; anything else is the default. */
const uint = (v: unknown, d: number) => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : d);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const objs = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : []);

/** `o` with `key` set to `value`, or removed when `value` is empty (`null` and `""` are kept when the entry had them). */
function put(o: Obj, key: string, value: unknown, empty: boolean): void {
  if (!empty) o[key] = value;
  else if (o[key] === null || o[key] === "") return;
  else delete o[key];
}

/** `o.key = value` when the entry had the key or the value is not the app's default: an entry keeps the keys it had. */
function putUnlessDefault(o: Obj, key: string, value: unknown, dflt: unknown): void {
  if (key in o || value !== dflt) o[key] = value;
}

/** The entry's name, not invented (`"default"` is what an entry without one is called) when it had none. */
function putName(o: Obj, name: string): void {
  if ("name" in o || name !== "default") o.name = name;
}

export interface Raw {
  raw: Obj;
}

// ---- Failover

export type CheckType = "ping" | "tcp" | "http" | "https";
export interface HealthCheck extends Raw {
  name: string;
  type: CheckType;
  interval: number;
  retries: number;
  timeout: number;
  port: number;
  url: string;
  emailAlert: string;
  webHook: string;
}
export interface EmailAlert extends Raw {
  name: string;
  enabled: boolean;
  alertTo: string[];
  smtpServer: string;
  smtpPort: number;
  startTls: boolean;
  smtpOverTls: boolean;
  username: string;
  password: string;
  mailFrom: string;
  mailFromName: string;
}
export interface WebHook extends Raw {
  name: string;
  enabled: boolean;
  urls: string[];
}
export interface Maintenance extends Raw {
  network: string;
  enabled: boolean;
  /** The key the entry has its switch under (the app reads `enabled`, else the older `enable`). */
  enabledKey: "enabled" | "enable";
}
export interface FailoverForm {
  root: Obj;
  checks: HealthCheck[];
  emails: EmailAlert[];
  hooks: WebHook[];
  maintenance: Maintenance[];
}

const CHECK_TYPES = ["ping", "tcp", "http", "https"];
const checkType = (c: Obj) => str(c.type, "tcp").toLowerCase();

/** Why the form cannot show this configuration (the app takes it, the form would change it). */
export function failoverUnsupported(root: Obj): string | null {
  const bad = objs(root.healthChecks).find((c) => !CHECK_TYPES.includes(checkType(c)));
  return bad ? `Health check ${str(bad.name, "default")} has the type ${JSON.stringify(bad.type)}` : null;
}

export function failoverFromJson(root: Obj): FailoverForm {
  // Defaults are the app's: a name is "default", a check is "tcp", an alert is off, a web hook
  // is off, maintenance is on.
  return {
    root,
    checks: objs(root.healthChecks).map((c) => ({
      raw: c,
      name: str(c.name, "default"),
      type: (CHECK_TYPES.includes(checkType(c)) ? checkType(c) : "tcp") as CheckType,
      interval: uint(c.interval, 60),
      retries: uint(c.retries, 3),
      timeout: uint(c.timeout, 10),
      port: uint(c.port, 80),
      url: str(c.url),
      emailAlert: str(c.emailAlert),
      webHook: str(c.webHook),
    })),
    emails: objs(root.emailAlerts).map((e) => ({
      raw: e,
      name: str(e.name, "default"),
      enabled: bool(e.enabled, false),
      alertTo: strs(e.alertTo),
      smtpServer: str(e.smtpServer),
      smtpPort: uint(e.smtpPort, 25),
      startTls: bool(e.startTls, false),
      smtpOverTls: bool(e.smtpOverTls, false),
      username: str(e.username),
      password: str(e.password),
      mailFrom: str(e.mailFrom),
      mailFromName: str(e.mailFromName),
    })),
    hooks: objs(root.webHooks).map((h) => ({ raw: h, name: str(h.name, "default"), enabled: bool(h.enabled, false), urls: strs(h.urls) })),
    maintenance: objs(root.underMaintenance).map((m) => {
      const enabledKey = "enabled" in m || !("enable" in m) ? "enabled" : "enable";
      return { raw: m, network: str(m.network), enabled: bool(m[enabledKey], true), enabledKey };
    }),
  };
}

export function failoverToJson(f: FailoverForm): Obj {
  const out: Obj = { ...f.root };
  out.healthChecks = f.checks.map((c) => {
    const o: Obj = { ...c.raw, type: c.type, interval: c.interval, retries: c.retries, timeout: c.timeout };
    putName(o, c.name);
    if (c.type === "tcp") o.port = c.port;
    if (c.type === "http" || c.type === "https") o.url = c.url.trim() === "" ? null : c.url.trim();
    put(o, "emailAlert", c.emailAlert, c.emailAlert === "");
    put(o, "webHook", c.webHook, c.webHook === "");
    return o;
  });
  out.emailAlerts = f.emails.map((e) => {
    const o: Obj = { ...e.raw, enabled: e.enabled, alertTo: e.alertTo };
    putName(o, e.name);
    putUnlessDefault(o, "smtpPort", e.smtpPort, 25);
    putUnlessDefault(o, "startTls", e.startTls, false);
    putUnlessDefault(o, "smtpOverTls", e.smtpOverTls, false);
    put(o, "smtpServer", e.smtpServer, e.smtpServer === "");
    put(o, "username", e.username, e.username === "");
    put(o, "password", e.password, e.password === "");
    put(o, "mailFrom", e.mailFrom, e.mailFrom === "");
    put(o, "mailFromName", e.mailFromName, e.mailFromName === "");
    return o;
  });
  out.webHooks = f.hooks.map((h) => {
    const o: Obj = { ...h.raw, enabled: h.enabled, urls: h.urls };
    putName(o, h.name);
    return o;
  });
  if (f.maintenance.length > 0 || "underMaintenance" in f.root) out.underMaintenance = f.maintenance.map((m) => ({ ...m.raw, network: m.network, [m.enabledKey]: m.enabled }));
  return out;
}

// ---- DNS Block List

export interface BlockList extends Raw {
  name: string;
  type: "ip" | "domain";
  enabled: boolean;
  responseA: string;
  responseTXT: string;
  blockListFile: string;
}
export interface DnsblForm {
  root: Obj;
  lists: BlockList[];
}

const dnsblType = (l: Obj) => str(l.type, "ip").toLowerCase();

/** Why the form cannot show this configuration. */
export function dnsblUnsupported(root: Obj): string | null {
  const bad = objs(root.dnsBlockLists).find((l) => dnsblType(l) !== "ip" && dnsblType(l) !== "domain");
  return bad ? `Block list ${str(bad.name)} has the type ${JSON.stringify(bad.type)}` : null;
}

export function dnsblFromJson(root: Obj): DnsblForm {
  return {
    root,
    lists: objs(root.dnsBlockLists).map((l) => ({
      raw: l,
      name: str(l.name),
      type: dnsblType(l) === "domain" ? "domain" : "ip",
      enabled: bool(l.enabled, true),
      responseA: str(l.responseA, "127.0.0.2"),
      responseTXT: str(l.responseTXT),
      blockListFile: str(l.blockListFile),
    })),
  };
}

export function dnsblToJson(f: DnsblForm): Obj {
  return {
    ...f.root,
    dnsBlockLists: f.lists.map((l) => {
      const o: Obj = { ...l.raw, name: l.name, type: l.type, enabled: l.enabled, responseA: l.responseA };
      put(o, "responseTXT", l.responseTXT, l.responseTXT === "");
      put(o, "blockListFile", l.blockListFile, l.blockListFile === "");
      return o;
    }),
  };
}

// ---- Geo groups (Country and Continent)

export interface GeoGroup {
  name: string;
  members: string[];
}
export interface GeoGroupsForm {
  root: Obj;
  groups: GeoGroup[];
}

export function geoGroupsFromJson(root: Obj): GeoGroupsForm {
  const g = isObj(root.groups) ? root.groups : {};
  return { root, groups: Object.entries(g).map(([name, m]) => ({ name, members: strs(m) })) };
}

/** Members are compared as written (codes and `AS<n>` in capitals): new ones are capitalized, the ones the configuration had are kept. */
export function geoGroupsToJson(f: GeoGroupsForm): Obj {
  const before = isObj(f.root.groups) ? f.root.groups : {};
  const member = (group: string, m: string) => (strs(before[group]).includes(m) ? m : m.trim().toUpperCase());
  return {
    ...f.root,
    groups: Object.fromEntries(f.groups.filter((g) => g.name.trim()).map((g) => [g.name.trim(), g.members.map((m) => member(g.name.trim(), m)).filter((m) => m.trim())])),
  };
}

// ---- Zone Alias

export interface ZoneAliasRow {
  zone: string;
  aliases: string[];
}
export interface ZoneAliasForm {
  root: Obj;
  enabled: boolean;
  rows: ZoneAliasRow[];
}

export function zoneAliasFromJson(root: Obj): ZoneAliasForm {
  const z = isObj(root.zoneAliases) ? root.zoneAliases : {};
  return { root, enabled: bool(root.enableAliasing, true), rows: Object.entries(z).map(([zone, a]) => ({ zone, aliases: strs(a) })) };
}

export function zoneAliasToJson(f: ZoneAliasForm): Obj {
  return {
    ...f.root,
    enableAliasing: f.enabled,
    zoneAliases: Object.fromEntries(f.rows.filter((r) => r.zone.trim()).map((r) => [r.zone.trim(), r.aliases])),
  };
}

/** What the app would refuse: an alias listed twice, a zone without a name or without aliases. */
export function zoneAliasErrors(f: ZoneAliasForm): string[] {
  const errors: string[] = [];
  const seen = new Set<string>();
  const zones = new Set<string>();
  for (const r of f.rows) {
    const zone = r.zone.trim().toLowerCase().replace(/\.$/, "");
    if (!zone) {
      errors.push("A zone has no name");
      continue;
    }
    if (zones.has(zone)) errors.push(`The zone ${zone} is listed twice`);
    zones.add(zone);
    for (const a of r.aliases) {
      const alias = a.trim().toLowerCase().replace(/\.$/, "");
      if (seen.has(alias)) errors.push(`The alias ${a} is listed twice`);
      seen.add(alias);
    }
  }
  return errors;
}

// ---- Split Horizon (networks and the translation switch only)

export interface NetworkRow {
  name: string;
  networks: string[];
}
export interface SplitHorizonForm {
  root: Obj;
  networks: NetworkRow[];
  enableAddressTranslation: boolean;
}

export function splitHorizonFromJson(root: Obj): SplitHorizonForm {
  const n = isObj(root.networks) ? root.networks : {};
  return {
    root,
    networks: Object.entries(n).map(([name, v]) => ({ name, networks: strs(v) })),
    enableAddressTranslation: bool(root.enableAddressTranslation, false),
  };
}

export function splitHorizonToJson(f: SplitHorizonForm): Obj {
  return {
    ...f.root,
    networks: Object.fromEntries(f.networks.filter((n) => n.name.trim()).map((n) => [n.name.trim(), n.networks])),
    enableAddressTranslation: f.enableAddressTranslation,
  };
}
