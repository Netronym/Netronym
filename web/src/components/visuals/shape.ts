// Pure data shaping for the visuals: the API's reports as the chart components want them.
import type { MatrixChartCell, TreemapData } from "@mantine/charts";
import type { Schemas } from "../../api/client";

export type Heatmap = Schemas["Heatmap"];
export type FlowReport = Schemas["FlowReport"];
export type TrafficReport = Schemas["TrafficReport"];
export type Timeline = Schemas["Timeline"];

/** A moment in the viewer's time zone. */
export interface LocalParts {
  /** `YYYY-MM-DD`. */
  day: string;
  hour: number;
  minute: number;
}

const pad = (n: number) => String(n).padStart(2, "0");

/** `ms` in the browser's time zone. */
export function localParts(ms: number): LocalParts {
  const d = new Date(ms);
  return { day: `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`, hour: d.getHours(), minute: d.getMinutes() };
}

/** The weekday (0 = Sunday) of a `YYYY-MM-DD` date. */
export function weekdayOf(day: string): number {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).getUTCDay();
}

// The grids are keyed by ISO days and two-digit hours; what the chart shows is formatted for the
// viewer's locale (`locale` undefined: the browser's).

/** A day (`YYYY-MM-DD`) as "Mon, Jan 5". */
export function dayLabel(day: string, locale?: string): string {
  const [y, m, d] = day.split("-").map(Number);
  return new Date(Date.UTC(y, m - 1, d)).toLocaleDateString(locale, { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" });
}

/** The short weekday name (0 = Sunday). */
export function weekdayName(weekday: number, locale?: string): string {
  return new Date(Date.UTC(2023, 0, 1 + weekday)).toLocaleDateString(locale, { weekday: "short", timeZone: "UTC" });
}

/** A time of day, with minutes when `minute` is given ("11:45 PM", "23:45"). */
export function clockLabel(hour: number, minute?: number, locale?: string): string {
  return new Date(Date.UTC(2023, 0, 1, hour, minute ?? 0)).toLocaleTimeString(locale, minute === undefined ? { hour: "numeric", timeZone: "UTC" } : { hour: "numeric", minute: "2-digit", timeZone: "UTC" });
}

const HOUR_MS = 3_600_000;

export interface Grid {
  rows: string[];
  cols: string[];
  cells: MatrixChartCell[];
}

export type Metric = "queries" | "blocked";

export const HOURS = Array.from({ length: 24 }, (_, i) => pad(i));

/** The heatmap as local days (rows, oldest first) by hours of the day; null for no data. A repeated hour (DST) keeps the later value. */
export function heatGrid(h: Heatmap, metric: Metric, local: (ms: number) => LocalParts = localParts, locale?: string): Grid {
  const values = h[metric];
  const rows: string[] = [];
  const byKey = new Map<string, number | null>();
  values.forEach((v, i) => {
    const p = local(h.start_ms + i * HOUR_MS);
    if (!rows.includes(p.day)) rows.push(p.day);
    const key = `${p.day} ${pad(p.hour)}`;
    if (v !== null || !byKey.has(key)) byKey.set(key, v);
  });
  const cells = rows.flatMap((y) => HOURS.map((x) => ({ x, y: dayLabel(y, locale), value: byKey.get(`${y} ${x}`) ?? null })));
  return { rows: rows.map((y) => dayLabel(y, locale)), cols: HOURS, cells };
}

/** The mean of each weekday and hour over the window (rows Mon to Sun); null where nothing was recorded. */
export function typicalWeek(h: Heatmap, metric: Metric, local: (ms: number) => LocalParts = localParts, locale?: string): Grid {
  const sums = new Map<string, { sum: number; n: number }>();
  h[metric].forEach((v, i) => {
    if (v === null) return;
    const p = local(h.start_ms + i * HOUR_MS);
    const key = `${weekdayOf(p.day)} ${pad(p.hour)}`;
    const s = sums.get(key) ?? { sum: 0, n: 0 };
    s.sum += v;
    s.n += 1;
    sums.set(key, s);
  });
  const order = [1, 2, 3, 4, 5, 6, 0];
  const rows = order.map((d) => weekdayName(d, locale));
  const cells = order.flatMap((d) =>
    HOURS.map((x) => {
      const s = sums.get(`${d} ${x}`);
      return { x, y: weekdayName(d, locale), value: s ? Math.round(s.sum / s.n) : null };
    }),
  );
  return { rows, cols: HOURS, cells };
}

/** The colour scale's range: 0 to the 95th percentile (at least 1), so one spike does not wash out the grid. */
export function heatDomain(values: (number | null)[]): [number, number] {
  const v = values.filter((x): x is number => x !== null).sort((a, b) => a - b);
  if (v.length === 0) return [0, 1];
  return [0, Math.max(1, v[Math.ceil(0.95 * v.length) - 1])];
}

export type FlowStage = "group" | "kind" | "upstream" | "rcode";

export interface FlowNode {
  name: string;
  color: string;
  stage: FlowStage;
  key: string;
}

export interface FlowLink {
  source: number;
  target: number;
  value: number;
}

const KIND_COLORS: Record<string, string> = {
  blocked: "red.6",
  cached: "teal.6",
  recursive: "blue.6",
  authoritative: "green.6",
  rewritten: "violet.6",
  refused: "orange.6",
  dropped: "gray.6",
};

const RCODE_COLORS: Record<string, string> = {
  NOERROR: "green.6",
  NXDOMAIN: "orange.6",
  SERVFAIL: "red.7",
  REFUSED: "orange.8",
};

/** The upstream the server reports for those it cut from its flow list. */
const OTHER_UPSTREAM = "*";
const STAGES: FlowStage[] = ["group", "kind", "upstream", "rcode"];
const STAGE_PREFIX: Record<FlowStage, string> = { group: "g", kind: "k", upstream: "u", rcode: "r" };

/**
 * The flow as a Sankey graph: group → how it was answered → upstream (recursive answers) →
 * response code. The busiest upstreams stay, the rest fold into "Other upstreams"; queries
 * without an upstream go from the kind straight to the response code; dropped queries end at the
 * kind.
 */
export function flowGraph(r: FlowReport, opts: { maxUpstreams?: number; noGroup?: string; otherUpstreams?: string } = {}): { nodes: FlowNode[]; links: FlowLink[] } {
  const maxUpstreams = opts.maxUpstreams ?? 8;
  const noGroup = opts.noGroup ?? "No group";
  const otherName = opts.otherUpstreams ?? "Other upstreams";
  const perUpstream = new Map<string, number>();
  for (const f of r.flows) if (f.upstream && f.upstream !== OTHER_UPSTREAM) perUpstream.set(f.upstream, (perUpstream.get(f.upstream) ?? 0) + f.count);
  const kept = new Set(
    [...perUpstream.entries()]
      .sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1))
      .slice(0, maxUpstreams)
      .map(([u]) => u),
  );

  const info = new Map<string, { node: Omit<FlowNode, "key">; value: number }>();
  const touch = (stage: FlowStage, id: string, name: string, color: string, value: number): string => {
    const key = `${STAGE_PREFIX[stage]}:${id}`;
    const n = info.get(key);
    if (n) n.value += value;
    else info.set(key, { node: { name, color, stage }, value });
    return key;
  };
  const pairs = new Map<string, number>();
  const link = (a: string, b: string, v: number) => pairs.set(`${a}\u0000${b}`, (pairs.get(`${a}\u0000${b}`) ?? 0) + v);

  for (const f of r.flows) {
    const g = touch("group", f.group ?? "", f.group ?? noGroup, "cyan.6", f.count);
    const k = touch("kind", f.kind, f.kind, KIND_COLORS[f.kind] ?? "gray.6", f.count);
    link(g, k, f.count);
    const rc = f.rcode ? touch("rcode", f.rcode, f.rcode, RCODE_COLORS[f.rcode] ?? "gray.6", f.count) : null;
    if (f.upstream) {
      const id = kept.has(f.upstream) ? f.upstream : "other";
      const u = touch("upstream", id, id === "other" ? otherName : id, "indigo.5", f.count);
      link(k, u, f.count);
      if (rc) link(u, rc, f.count);
    } else if (rc) {
      link(k, rc, f.count);
    }
  }

  const keys = [...info.keys()].sort((a, b) => {
    const [na, nb] = [info.get(a)!, info.get(b)!];
    return STAGES.indexOf(na.node.stage) - STAGES.indexOf(nb.node.stage) || nb.value - na.value || (a < b ? -1 : 1);
  });
  const index = new Map(keys.map((k, i) => [k, i]));
  return {
    nodes: keys.map((key) => ({ ...info.get(key)!.node, key })),
    links: [...pairs.entries()].map(([k, value]) => {
      const [a, b] = k.split("\u0000");
      return { source: index.get(a)!, target: index.get(b)!, value };
    }),
  };
}

export interface TrafficTileData extends TreemapData {
  blocked: number;
  key: string;
}

/** Tile colour by the share of blocked queries. */
export function blockedColor(queries: number, blocked: number): string {
  const share = queries > 0 ? blocked / queries : 0;
  return share < 0.05 ? "blue.6" : share < 0.5 ? "orange.6" : "red.6";
}

/** The traffic map's tiles for the treemap; tiles without queries are dropped. */
export function trafficData(r: TrafficReport): TrafficTileData[] {
  return r.tiles
    .filter((t) => t.queries > 0)
    .map((t) => ({ name: t.label, value: t.queries, color: blockedColor(t.queries, t.blocked), blocked: t.blocked, key: t.key }));
}

export type TimelineMetric = "queries" | "blocked" | "slow";

/** The timeline as lanes (rows) by bins (columns, labelled in the viewer's time). */
export function timelineGrid(t: Timeline, metric: TimelineMetric, local: (ms: number) => LocalParts = localParts, otherLabel = "Other", locale?: string): Grid {
  const cols = Array.from({ length: t.bins }, (_, i) => {
    const p = local(t.start_ms + i * t.bin_ms);
    return t.bin_ms < HOUR_MS ? clockLabel(p.hour, p.minute, locale) : `${weekdayName(weekdayOf(p.day), locale)} ${clockLabel(p.hour, undefined, locale)}`;
  });
  const lanes = [...t.lanes.map((l) => ({ label: l.domain, values: l[metric] })), ...(t.other ? [{ label: otherLabel, values: t.other[metric] }] : [])];
  const cells = lanes.flatMap((l) => cols.map((x, i) => ({ x, y: l.label, value: l.values[i] ?? null })));
  return { rows: lanes.map((l) => l.label), cols, cells };
}
