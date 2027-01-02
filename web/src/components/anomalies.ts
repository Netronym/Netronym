// Helpers of the unusual activity pages: kind names, what a mute covers, when it ends.
import { useQuery } from "@tanstack/react-query";
import { api, unwrap, type Schemas } from "../api/client";

export type AnomalyFinding = Schemas["AnomalyFinding"];
export type AnomalyKind = Schemas["AnomalyKind"];
export type AnomalyMute = Schemas["AnomalyMute"];
export type AnomalyMuteInfo = Schemas["AnomalyMuteInfo"];

/** English titles of the kinds (the server's `AnomalyKind::title`); wrap in `t()` where shown. */
export const KIND_TITLE: Record<AnomalyKind, string> = {
  rate_spike: "Query rate spike",
  domain_volume: "Many queries to one domain",
  drift: "Many new domains",
  beacon: "Regular phone-home (beaconing)",
  nxdomain_storm: "Many failed lookups (NXDOMAIN storm)",
  dga: "Random-looking domain names",
};

export const KINDS = Object.keys(KIND_TITLE) as AnomalyKind[];

/** The kinds judged against the device's own baseline: their evidence reads "seen X, usually Y". */
export const BASELINE_KINDS: AnomalyKind[] = ["rate_spike", "domain_volume", "drift"];

/** The address of a device (a network such as `192.168.1.0/24` gives its address part). */
export function addressOf(device: string): string {
  return device.split("/")[0];
}

/** The /24 (IPv4) or /48 (IPv6) network of an address; a network as given stays. */
export function networkOf(device: string): string {
  if (device.includes("/")) return device;
  if (!device.includes(":")) {
    const p = device.split(".");
    return p.length === 4 ? `${p[0]}.${p[1]}.${p[2]}.0/24` : device;
  }
  const [head, tail = ""] = device.split("::");
  const front = head ? head.split(":") : [];
  const back = tail ? tail.split(":") : [];
  const groups = device.includes("::") ? [...front, ...Array<string>(Math.max(0, 8 - front.length - back.length)).fill("0"), ...back] : front;
  const first = groups.slice(0, 3).map((g) => (parseInt(g || "0", 16) || 0).toString(16));
  return `${first.join(":")}::/48`;
}

export type MuteScope = "device" | "group" | "network";

/** What a mute of this finding covers, by the scope chosen: its device, its group, or a network. */
export function muteScope(
  f: Pick<AnomalyFinding, "client" | "group" | "device">,
  scope: MuteScope,
  network = networkOf(f.device),
): { clients: string[]; networks: string[]; groups: string[] } {
  switch (scope) {
    case "device":
      return f.client ? { clients: [f.client], networks: [], groups: [] } : { clients: [], networks: [f.device], groups: [] };
    case "group":
      return { clients: [], networks: [], groups: f.group ? [f.group] : [] };
    case "network":
      return { clients: [], networks: [network.trim()], groups: [] };
  }
}

export type UntilChoice = "never" | "1d" | "7d" | "30d" | "date";

const DAY_MS = 86_400_000;

/** When a mute ends (RFC 3339), from the choice; undefined: never (or no date picked). */
export function untilFrom(choice: UntilChoice, now: Date, date?: string | null): string | undefined {
  switch (choice) {
    case "never":
      return undefined;
    case "date": {
      if (!date) return undefined;
      const d = new Date(date);
      return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
    }
    default:
      return new Date(now.getTime() + { "1d": 1, "7d": 7, "30d": 30 }[choice] * DAY_MS).toISOString();
  }
}

/** A mute's scope as text: "Living room TV, 192.168.1.0/24, group IoT". */
export function scopeText(m: { clients?: string[]; networks?: string[]; groups?: string[] }, group: (g: string) => string = (g) => `group ${g}`): string {
  return [...(m.clients ?? []), ...(m.networks ?? []), ...(m.groups ?? []).map(group)].join(", ");
}

/** How long ago, in the browser's language ("5 minutes ago"). */
export function ago(iso: string, now = new Date()): string {
  const diff = new Date(iso).getTime() - now.getTime();
  if (Number.isNaN(diff)) return "";
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });
  const abs = Math.abs(diff);
  const [unit, size]: [Intl.RelativeTimeFormatUnit, number] =
    abs < 60_000 ? ["second", 1000] : abs < 3_600_000 ? ["minute", 60_000] : abs < DAY_MS ? ["hour", 3_600_000] : ["day", DAY_MS];
  return rtf.format(Math.round(diff / size), unit);
}

/** A window length: 60 → "1 minute", 3600 → "1 hour", 86400 → "1 day". */
export function windowText(secs: number): string {
  const [n, unit] = secs % 86_400 === 0 ? [secs / 86_400, "day"] : secs % 3600 === 0 ? [secs / 3600, "hour"] : secs % 60 === 0 ? [secs / 60, "minute"] : [secs, "second"];
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

/** A number for evidence: whole when it is, else one decimal. */
export function num(x: number): string {
  return Number.isInteger(x) ? String(x) : x.toFixed(1);
}

/** The number of findings neither acknowledged nor muted on this node (for the menu's badge). */
export function useOpenAnomalies(enabled: boolean) {
  return useQuery({
    queryKey: ["anomalies", "badge"],
    queryFn: () => unwrap(api.GET("/anomalies", { params: { query: { limit: 1 } } })),
    enabled,
    refetchInterval: 60_000,
    select: (d) => d.open,
  });
}

/** The finding's detail without its ", e.g. name, name" tail when that only repeats `samples`, which are listed (as links) beside it. */
export function detailWithoutNames(detail: string, samples: string[]): string {
  const tail = `, e.g. ${samples.join(", ")}`;
  return samples.length > 0 && detail.endsWith(tail) ? detail.slice(0, -tail.length) : detail;
}
