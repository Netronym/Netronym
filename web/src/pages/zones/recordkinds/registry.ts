// The built-in record kinds the record dialog has a form for. Pure data, no React.

export type FormId =
  | "wimd"
  | "wrr-address"
  | "wrr-cname"
  | "failover-address"
  | "failover-cname"
  | "geo-address"
  | "geo-cname"
  | "geo-distance-address"
  | "geo-distance-cname"
  | "wildip"
  | "nodata"
  | "dnsbl";

export interface RecordKind {
  /** Stable id, as the API names the kind (`GET /record-kinds`). */
  id: string;
  /** The Technitium app name, exactly as written in the record (`appName`). */
  app: string;
  classPath: string;
  /** What the record dialog and table call the kind. */
  label: string;
  form: FormId;
}

export const RECORD_KINDS: RecordKind[] = [
  { id: "failover_address", app: "Failover", classPath: "Failover.Address", label: "Failover address", form: "failover-address" },
  { id: "failover_cname", app: "Failover", classPath: "Failover.CNAME", label: "Failover CNAME", form: "failover-cname" },
  { id: "geo_country_address", app: "Geo Country", classPath: "GeoCountry.Address", label: "Geo country address", form: "geo-address" },
  { id: "geo_country_cname", app: "Geo Country", classPath: "GeoCountry.CNAME", label: "Geo country CNAME", form: "geo-cname" },
  { id: "geo_continent_address", app: "Geo Continent", classPath: "GeoContinent.Address", label: "Geo continent address", form: "geo-address" },
  { id: "geo_continent_cname", app: "Geo Continent", classPath: "GeoContinent.CNAME", label: "Geo continent CNAME", form: "geo-cname" },
  { id: "geo_distance_address", app: "Geo Distance", classPath: "GeoDistance.Address", label: "Geo distance address", form: "geo-distance-address" },
  { id: "geo_distance_cname", app: "Geo Distance", classPath: "GeoDistance.CNAME", label: "Geo distance CNAME", form: "geo-distance-cname" },
  { id: "wrr_address", app: "Weighted Round Robin", classPath: "WeightedRoundRobin.Address", label: "Weighted round robin address", form: "wrr-address" },
  { id: "wrr_cname", app: "Weighted Round Robin", classPath: "WeightedRoundRobin.CNAME", label: "Weighted round robin CNAME", form: "wrr-cname" },
  { id: "wild_ip", app: "Wild IP", classPath: "WildIp.App", label: "Wild IP", form: "wildip" },
  { id: "what_is_my_ip", app: "What Is My Dns", classPath: "WhatIsMyDns.App", label: "What is my IP", form: "wimd" },
  { id: "no_data", app: "NO DATA", classPath: "NoData.App", label: "No data", form: "nodata" },
  { id: "dnsbl", app: "DNS Block List (DNSBL)", classPath: "DnsBlockList.App", label: "DNSBL", form: "dnsbl" },
];

/** What an APP record of a class this build lacks is called. */
export const UNKNOWN_LABEL = "Technitium APP record (unknown)";

/** The kind of a class path (any case). */
export function kindOf(classPath: string | null | undefined): RecordKind | undefined {
  const c = (classPath ?? "").trim().toLowerCase();
  return RECORD_KINDS.find((k) => k.classPath.toLowerCase() === c);
}

/** The kind of an app name and class path (trimmed, any case), as the server tells them. */
export function kindOfRecord(app: string | null | undefined, classPath: string | null | undefined): RecordKind | undefined {
  const k = kindOf(classPath);
  return k && k.app.toLowerCase() === (app ?? "").trim().toLowerCase() ? k : undefined;
}

export const kindById = (id: string | null | undefined): RecordKind | undefined => RECORD_KINDS.find((k) => k.id === id);

export const kindByLabel = (label: string | null | undefined): RecordKind | undefined => {
  const l = (label ?? "").trim().toLowerCase();
  return RECORD_KINDS.find((k) => k.label.toLowerCase() === l);
};

/** How a record's type is shown: its kind's label, "Technitium APP record (unknown)" for an
 * APP record without a kind, else the type itself. `t` translates. */
export function recordTypeLabel(r: { type: string; kind?: string | null }, t: (s: string) => string = (s) => s): string {
  if (r.type !== "APP") return r.type;
  const k = kindById(r.kind);
  return t(k ? k.label : UNKNOWN_LABEL);
}
