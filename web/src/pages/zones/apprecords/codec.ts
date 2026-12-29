// Record data of the APP classes: JSON text <-> form values. Each `parse` returns null when the
// data has a shape the form cannot show (the dialog then offers the raw JSON). Keys the form does
// not know are kept (`extra`) and written back.
import { parseJsonc } from "../../../components/jsonc";
import type { FormId } from "./registry";

export type Extra = Record<string, unknown>;
type Obj = Record<string, unknown>;

export interface Row<V> {
  key: string;
  value: V;
}
export interface Weighted {
  /** The address, or the domain of a CNAME entry. */
  target: string;
  weight: number;
  enabled: boolean;
  extra: Extra;
}
export interface WrrAddress {
  ipv4: Weighted[];
  ipv6: Weighted[];
  extra: Extra;
}
export interface WrrCname {
  cnames: Weighted[];
  extra: Extra;
}
export interface FailoverAddress {
  primary: string[];
  secondary: string[];
  serverDown: string[];
  healthCheck: string;
  healthCheckUrl: string;
  allowTxtStatus: boolean;
  extra: Extra;
}
export interface FailoverCname {
  primary: string;
  secondary: string[];
  serverDown: string;
  healthCheck: string;
  healthCheckUrl: string;
  allowTxtStatus: boolean;
  extra: Extra;
}
export interface GeoAddress {
  rows: Row<string[]>[];
}
export interface GeoCname {
  rows: Row<string>[];
}
export interface Site {
  name: string;
  lat: string;
  long: string;
  /** Addresses, or the one CNAME target. */
  addresses: string[];
  cname: string;
  extra: Extra;
}
export interface GeoDistance {
  sites: Site[];
}
export interface WildIp {
  allowedNetworks: string[];
  /** The data had an empty list, which answers nothing (no list: any address); kept while the list stays empty. */
  emptyList: boolean;
  extra: Extra;
}
export interface NoData {
  blockedTypes: string[];
  extra: Extra;
}
export interface Dnsbl {
  lists: string[];
  extra: Extra;
}
export interface AutoPtr {
  prefix: string;
  suffix: string;
  ipSeparator: string;
  extra: Extra;
}
export type Wimd = Record<string, never>;

export interface FormValues {
  wimd: Wimd;
  "wrr-address": WrrAddress;
  "wrr-cname": WrrCname;
  "failover-address": FailoverAddress;
  "failover-cname": FailoverCname;
  "geo-address": GeoAddress;
  "geo-cname": GeoCname;
  "geo-distance-address": GeoDistance;
  "geo-distance-cname": GeoDistance;
  wildip: WildIp;
  nodata: NoData;
  dnsbl: Dnsbl;
  "sh-address": GeoAddress;
  "sh-cname": GeoCname;
  autoptr: AutoPtr;
}

export interface Codec<T> {
  parse(data: string): T | null;
  serialize(v: T): string;
  empty(): T;
}

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const pretty = (v: unknown) => JSON.stringify(v, null, 2);

/** The object the data holds (`{}` for none); null for anything else. */
function object(data: string): Obj | null {
  const v = parseJsonc(data);
  return isObj(v) ? v : null;
}

function rest(o: Obj, known: string[]): Extra {
  return Object.fromEntries(Object.entries(o).filter(([k]) => !known.includes(k)));
}

/** A string list at `key` (missing: empty); undefined when the value is not one. */
function strings(v: unknown): string[] | undefined {
  if (v === undefined || v === null) return [];
  return Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]) : undefined;
}

function optString(v: unknown): string | undefined {
  return v === undefined || v === null ? "" : typeof v === "string" ? v : undefined;
}

function optBool(v: unknown, d: boolean): boolean | undefined {
  return v === undefined || v === null ? d : typeof v === "boolean" ? v : undefined;
}

function weighted(v: unknown, targetKey: string): Weighted | null {
  if (!isObj(v)) return null;
  const target = optString(v[targetKey]);
  const weight = v.weight === undefined ? 0 : v.weight;
  const enabled = optBool(v.enabled, true);
  if (target === undefined || typeof weight !== "number" || enabled === undefined) return null;
  return { target, weight, enabled, extra: rest(v, [targetKey, "weight", "enabled"]) };
}

function weightedList(v: unknown, targetKey: string): Weighted[] | null {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) return null;
  const out = v.map((x) => weighted(x, targetKey));
  return out.every((x) => x !== null) ? (out as Weighted[]) : null;
}

const weightedJson = (w: Weighted, targetKey: string) => ({ ...w.extra, [targetKey]: w.target, weight: w.weight, enabled: w.enabled });

const wrrAddress: Codec<WrrAddress> = {
  empty: () => ({ ipv4: [], ipv6: [], extra: {} }),
  parse(data) {
    const o = object(data);
    if (!o) return null;
    const ipv4 = weightedList(o.ipv4Addresses, "address");
    const ipv6 = weightedList(o.ipv6Addresses, "address");
    return ipv4 && ipv6 ? { ipv4, ipv6, extra: rest(o, ["ipv4Addresses", "ipv6Addresses"]) } : null;
  },
  serialize: (v) =>
    pretty({
      ...v.extra,
      ...(v.ipv4.length ? { ipv4Addresses: v.ipv4.map((w) => weightedJson(w, "address")) } : {}),
      ...(v.ipv6.length ? { ipv6Addresses: v.ipv6.map((w) => weightedJson(w, "address")) } : {}),
    }),
};

const wrrCname: Codec<WrrCname> = {
  empty: () => ({ cnames: [], extra: {} }),
  parse(data) {
    const o = object(data);
    const cnames = o && weightedList(o.cnames, "domain");
    return o && cnames ? { cnames, extra: rest(o, ["cnames"]) } : null;
  },
  serialize: (v) => pretty({ ...v.extra, cnames: v.cnames.map((w) => weightedJson(w, "domain")) }),
};

const FAILOVER_KNOWN = ["primary", "secondary", "serverDown", "healthCheck", "healthCheckUrl", "allowTxtStatus"];

function failoverCommon(o: Obj) {
  const healthCheck = optString(o.healthCheck);
  const healthCheckUrl = optString(o.healthCheckUrl);
  const allowTxtStatus = optBool(o.allowTxtStatus, false);
  return healthCheck === undefined || healthCheckUrl === undefined || allowTxtStatus === undefined ? null : { healthCheck, healthCheckUrl, allowTxtStatus };
}

const failoverCommonJson = (v: { healthCheck: string; healthCheckUrl: string; allowTxtStatus: boolean }) => ({
  healthCheck: v.healthCheck,
  ...(v.healthCheckUrl.trim() ? { healthCheckUrl: v.healthCheckUrl.trim() } : {}),
  allowTxtStatus: v.allowTxtStatus,
});

const failoverAddress: Codec<FailoverAddress> = {
  empty: () => ({ primary: [], secondary: [], serverDown: [], healthCheck: "", healthCheckUrl: "", allowTxtStatus: false, extra: {} }),
  parse(data) {
    const o = object(data);
    if (!o) return null;
    const [primary, secondary, serverDown] = [strings(o.primary), strings(o.secondary), strings(o.serverDown)];
    const common = failoverCommon(o);
    return primary && secondary && serverDown && common ? { primary, secondary, serverDown, ...common, extra: rest(o, FAILOVER_KNOWN) } : null;
  },
  serialize: (v) =>
    pretty({
      ...v.extra,
      primary: v.primary,
      secondary: v.secondary,
      ...(v.serverDown.length ? { serverDown: v.serverDown } : {}),
      ...failoverCommonJson(v),
    }),
};

const failoverCname: Codec<FailoverCname> = {
  empty: () => ({ primary: "", secondary: [], serverDown: "", healthCheck: "", healthCheckUrl: "", allowTxtStatus: false, extra: {} }),
  parse(data) {
    const o = object(data);
    if (!o) return null;
    const [primary, serverDown, secondary] = [optString(o.primary), optString(o.serverDown), strings(o.secondary)];
    const common = failoverCommon(o);
    return primary !== undefined && serverDown !== undefined && secondary && common ? { primary, secondary, serverDown, ...common, extra: rest(o, FAILOVER_KNOWN) } : null;
  },
  serialize: (v) =>
    pretty({
      ...v.extra,
      ...(v.primary.trim() ? { primary: v.primary.trim() } : {}),
      secondary: v.secondary,
      ...(v.serverDown.trim() ? { serverDown: v.serverDown.trim() } : {}),
      ...failoverCommonJson(v),
    }),
};

/** An object as ordered rows; null when a value is not of the wanted shape. */
function rows<V>(data: string, value: (v: unknown) => V | undefined): Row<V>[] | null {
  const o = object(data);
  if (!o) return null;
  const out: Row<V>[] = [];
  for (const [key, v] of Object.entries(o)) {
    const x = value(v);
    if (x === undefined) return null;
    out.push({ key, value: x });
  }
  return out;
}

const rowsJson = <V>(r: Row<V>[]) => pretty(Object.fromEntries(r.filter((x) => x.key.trim()).map((x) => [x.key.trim(), x.value])));

const geoAddress: Codec<GeoAddress> = {
  empty: () => ({ rows: [] }),
  parse(data) {
    const r = rows(data, (v) => (Array.isArray(v) && v.every((x) => typeof x === "string") ? (v as string[]) : undefined));
    return r && { rows: r };
  },
  serialize: (v) => rowsJson(v.rows),
};

const geoCname: Codec<GeoCname> = {
  empty: () => ({ rows: [] }),
  parse(data) {
    const r = rows(data, (v) => (typeof v === "string" ? v : undefined));
    return r && { rows: r };
  },
  serialize: (v) => rowsJson(v.rows),
};

const coordinate = (v: unknown) => (typeof v === "number" ? String(v) : typeof v === "string" ? v : undefined);

function distance(cname: boolean): Codec<GeoDistance> {
  const known = ["name", "lat", "long", cname ? "cname" : "addresses"];
  return {
    empty: () => ({ sites: [] }),
    parse(data) {
      const v = parseJsonc(data);
      // An empty record is an empty list.
      const list = isObj(v) && Object.keys(v).length === 0 ? [] : v;
      if (!Array.isArray(list)) return null;
      const sites: Site[] = [];
      for (const s of list) {
        if (!isObj(s)) return null;
        const [name, lat, long] = [optString(s.name), coordinate(s.lat ?? ""), coordinate(s.long ?? "")];
        const addresses = cname ? [] : strings(s.addresses);
        const target = cname ? optString(s.cname) : "";
        if (name === undefined || lat === undefined || long === undefined || !addresses || target === undefined) return null;
        sites.push({ name, lat, long, addresses, cname: target, extra: rest(s, known) });
      }
      return { sites };
    },
    serialize: (v) =>
      pretty(
        v.sites.map((s) => ({
          ...s.extra,
          name: s.name,
          lat: s.lat.trim(),
          long: s.long.trim(),
          ...(cname ? { cname: s.cname.trim() } : { addresses: s.addresses }),
        })),
      ),
  };
}

const wildIp: Codec<WildIp> = {
  empty: () => ({ allowedNetworks: [], emptyList: false, extra: {} }),
  parse(data) {
    const o = object(data);
    const nets = o && strings(o.allowedNetworks);
    return o && nets ? { allowedNetworks: nets, emptyList: Array.isArray(o.allowedNetworks) && nets.length === 0, extra: rest(o, ["allowedNetworks"]) } : null;
  },
  serialize(v) {
    const list = v.allowedNetworks.length > 0 || v.emptyList;
    const o = { ...v.extra, ...(list ? { allowedNetworks: v.allowedNetworks } : {}) };
    return Object.keys(o).length ? pretty(o) : "";
  },
};

const noData: Codec<NoData> = {
  empty: () => ({ blockedTypes: [], extra: {} }),
  parse(data) {
    const o = object(data);
    const types = o && strings(o.blockedTypes);
    return o && types ? { blockedTypes: types, extra: rest(o, ["blockedTypes"]) } : null;
  },
  serialize: (v) => pretty({ ...v.extra, blockedTypes: v.blockedTypes.map((t) => t.trim().toUpperCase()).filter(Boolean) }),
};

const dnsbl: Codec<Dnsbl> = {
  empty: () => ({ lists: [], extra: {} }),
  parse(data) {
    const o = object(data);
    const lists = o && strings(o.dnsBlockLists);
    return o && lists ? { lists, extra: rest(o, ["dnsBlockLists"]) } : null;
  },
  serialize: (v) => pretty({ ...v.extra, dnsBlockLists: v.lists }),
};

const autoPtr: Codec<AutoPtr> = {
  empty: () => ({ prefix: "", suffix: ".example.com", ipSeparator: "-", extra: {} }),
  parse(data) {
    const o = object(data);
    if (!o) return null;
    const [prefix, suffix, ipSeparator] = [optString(o.prefix), optString(o.suffix), optString(o.ipSeparator)];
    return prefix === undefined || suffix === undefined || ipSeparator === undefined ? null : { prefix, suffix, ipSeparator, extra: rest(o, ["prefix", "suffix", "ipSeparator"]) };
  },
  serialize: (v) => pretty({ ...v.extra, prefix: v.prefix, suffix: v.suffix, ipSeparator: v.ipSeparator }),
};

const whatIsMyDns: Codec<Wimd> = {
  empty: () => ({}),
  parse: () => ({}),
  serialize: () => "",
};

export const CODECS: { [K in FormId]: Codec<FormValues[K]> } = {
  wimd: whatIsMyDns,
  "wrr-address": wrrAddress,
  "wrr-cname": wrrCname,
  "failover-address": failoverAddress,
  "failover-cname": failoverCname,
  "geo-address": geoAddress,
  "geo-cname": geoCname,
  "geo-distance-address": distance(false),
  "geo-distance-cname": distance(true),
  wildip: wildIp,
  nodata: noData,
  dnsbl,
  "sh-address": geoAddress,
  "sh-cname": geoCname,
  autoptr: autoPtr,
};

/** The form values of `data` for a form, null when they cannot be shown. */
export function parseForm<K extends FormId>(form: K, data: string): FormValues[K] | null {
  return CODECS[form].parse(data);
}

/** The record data of form values. */
export function serializeForm<K extends FormId>(form: K, value: FormValues[K]): string {
  return CODECS[form].serialize(value);
}
