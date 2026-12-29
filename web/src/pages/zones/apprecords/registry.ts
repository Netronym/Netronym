// The APP record classes the record dialog has a form for. Pure data, no React.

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
  | "dnsbl"
  | "sh-address"
  | "sh-cname"
  | "autoptr";

export interface RecordKind {
  /** The app's exact name, as written in the record. */
  app: string;
  classPath: string;
  label: string;
  form: FormId;
  /** Not offered for new records. */
  retired?: boolean;
}

export const RECORD_KINDS: RecordKind[] = [
  { app: "What Is My Dns", classPath: "WhatIsMyDns.App", label: "What is my DNS", form: "wimd" },
  { app: "Weighted Round Robin", classPath: "WeightedRoundRobin.Address", label: "Weighted round robin: addresses", form: "wrr-address" },
  { app: "Weighted Round Robin", classPath: "WeightedRoundRobin.CNAME", label: "Weighted round robin: alias (CNAME)", form: "wrr-cname" },
  { app: "Failover", classPath: "Failover.Address", label: "Failover: addresses", form: "failover-address" },
  { app: "Failover", classPath: "Failover.CNAME", label: "Failover: alias (CNAME)", form: "failover-cname" },
  { app: "Geo Country", classPath: "GeoCountry.Address", label: "Geo country: addresses", form: "geo-address" },
  { app: "Geo Country", classPath: "GeoCountry.CNAME", label: "Geo country: alias (CNAME)", form: "geo-cname" },
  { app: "Geo Continent", classPath: "GeoContinent.Address", label: "Geo continent: addresses", form: "geo-address" },
  { app: "Geo Continent", classPath: "GeoContinent.CNAME", label: "Geo continent: alias (CNAME)", form: "geo-cname" },
  { app: "Geo Distance", classPath: "GeoDistance.Address", label: "Geo distance: addresses", form: "geo-distance-address" },
  { app: "Geo Distance", classPath: "GeoDistance.CNAME", label: "Geo distance: alias (CNAME)", form: "geo-distance-cname" },
  { app: "Wild IP", classPath: "WildIp.App", label: "Wild IP (address in the name)", form: "wildip" },
  { app: "NO DATA", classPath: "NoData.App", label: "No data for types", form: "nodata" },
  { app: "DNS Block List (DNSBL)", classPath: "DnsBlockList.App", label: "DNS block list (DNSBL)", form: "dnsbl" },
  { app: "Split Horizon", classPath: "SplitHorizon.SimpleAddress", label: "Split horizon: addresses (retired)", form: "sh-address", retired: true },
  { app: "Split Horizon", classPath: "SplitHorizon.SimpleCNAME", label: "Split horizon: alias (retired)", form: "sh-cname", retired: true },
  { app: "Auto PTR", classPath: "AutoPtr.App", label: "Auto PTR (retired)", form: "autoptr", retired: true },
];

/** The kind of a class path (any case). */
export function kindOf(classPath: string | null | undefined): RecordKind | undefined {
  const c = (classPath ?? "").trim().toLowerCase();
  return RECORD_KINDS.find((k) => k.classPath.toLowerCase() === c);
}
