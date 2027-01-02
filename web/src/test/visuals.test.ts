import { blockedColor, flowGraph, heatDomain, heatGrid, timelineGrid, trafficData, typicalWeek, type FlowReport, type Heatmap, type LocalParts, type Timeline, type TrafficReport } from "../components/visuals/shape";
import { chooseLayout, nextIndex, parseEvery, parsePanels, pushTicker } from "../components/visuals/wall";

const utc = (ms: number): LocalParts => {
  const d = new Date(ms);
  return { day: d.toISOString().slice(0, 10), hour: d.getUTCHours(), minute: d.getUTCMinutes() };
};
const HOUR = 3_600_000;
// Monday 2027-01-04 00:00 UTC.
const MONDAY = Date.UTC(2027, 0, 4);

const heat = (start: number, queries: (number | null)[]): Heatmap => ({
  scope: "network",
  anonymized: false,
  enabled: true,
  start_ms: start,
  hours: queries.length,
  queries,
  blocked: queries.map((q) => (q === null ? null : Math.floor(q / 2))),
});

describe("heatGrid", () => {
  it("places hours in days by hours of the day and keeps the gaps", () => {
    const q = Array.from({ length: 48 }, (_, i) => (i === 5 ? null : i));
    const g = heatGrid(heat(MONDAY + 20 * HOUR, q), "queries", utc, "en-US");
    expect(g.rows).toEqual(["Mon, Jan 4", "Tue, Jan 5", "Wed, Jan 6"]);
    expect(g.cols).toHaveLength(24);
    expect(g.cells).toHaveLength(3 * 24);
    const at = (y: string, x: string) => g.cells.find((c) => c.y === y && c.x === x)?.value;
    expect(at("Mon, Jan 4", "20")).toBe(0);
    expect(at("Tue, Jan 5", "00")).toBe(4);
    expect(at("Tue, Jan 5", "01")).toBeNull();
    expect(at("Mon, Jan 4", "19")).toBeNull();
    expect(at("Wed, Jan 6", "19")).toBe(47);
    expect(heatGrid(heat(MONDAY, [10, 11]), "blocked", utc, "en-US").cells.find((c) => c.x === "01")?.value).toBe(5);
  });

  it("keeps the later value of a repeated hour", () => {
    const repeat = (): LocalParts => ({ day: "2027-01-04", hour: 1, minute: 0 });
    const g = heatGrid(heat(MONDAY, [7, 9]), "queries", repeat);
    expect(g.cells.find((c) => c.x === "01")?.value).toBe(9);
    expect(heatGrid(heat(MONDAY, [7, null]), "queries", repeat).cells.find((c) => c.x === "01")?.value).toBe(7);
  });
});

describe("typicalWeek", () => {
  it("averages a weekday and hour over the weeks and leaves empty ones null", () => {
    const week = 7 * 24;
    const q: (number | null)[] = Array.from({ length: 2 * week }, () => null);
    q[9] = 10; // Monday 09:00
    q[week + 9] = 21; // the next Monday
    q[24 + 3] = 4; // Tuesday 03:00
    const g = typicalWeek(heat(MONDAY, q), "queries", utc, "en-US");
    expect(g.rows).toEqual(["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]);
    const at = (y: string, x: string) => g.cells.find((c) => c.y === y && c.x === x)?.value;
    expect(at("Mon", "09")).toBe(16);
    expect(at("Tue", "03")).toBe(4);
    expect(at("Wed", "09")).toBeNull();
  });
});

describe("heatDomain", () => {
  it("stops at the 95th percentile, at least 1", () => {
    const v = Array.from({ length: 100 }, (_, i) => i + 1);
    v[99] = 100_000;
    expect(heatDomain(v)).toEqual([0, 95]);
    expect(heatDomain([null, null])).toEqual([0, 1]);
    expect(heatDomain([0, 0])).toEqual([0, 1]);
  });
});

const flow = (flows: FlowReport["flows"]): FlowReport => ({ span: "day", enabled: true, total: flows.reduce((a, f) => a + f.count, 0), flows, other: 0 });

describe("flowGraph", () => {
  const names = (g: ReturnType<typeof flowGraph>, stage: string) => g.nodes.filter((n) => n.stage === stage).map((n) => n.name);
  const link = (g: ReturnType<typeof flowGraph>, a: string, b: string) => g.links.find((l) => g.nodes[l.source].key === a && g.nodes[l.target].key === b)?.value;

  it("links group, kind, upstream and response code", () => {
    const g = flowGraph(
      flow([
        { group: null, kind: "recursive", upstream: "1.1.1.1:53", rcode: "NOERROR", count: 5 },
        { group: null, kind: "recursive", upstream: "1.1.1.1:53", rcode: "NXDOMAIN", count: 2 },
        { group: "kids", kind: "recursive", upstream: "1.1.1.1:53", rcode: "NOERROR", count: 1 },
        { group: null, kind: "cached", upstream: null, rcode: "NOERROR", count: 4 },
        { group: null, kind: "dropped", upstream: null, rcode: null, count: 3 },
      ]),
    );
    expect(names(g, "group")).toEqual(["No group", "kids"]);
    expect(link(g, "g:", "k:recursive")).toBe(7);
    expect(link(g, "k:recursive", "u:1.1.1.1:53")).toBe(8);
    expect(link(g, "u:1.1.1.1:53", "r:NOERROR")).toBe(6);
    expect(link(g, "k:cached", "r:NOERROR")).toBe(4);
    expect(link(g, "k:recursive", "r:NOERROR")).toBeUndefined();
    expect(g.links.filter((l) => g.nodes[l.source].key === "k:dropped")).toEqual([]);
    expect(link(g, "g:", "k:dropped")).toBe(3);
    expect(g.nodes.find((n) => n.key === "r:NXDOMAIN")?.color).toBe("orange.6");
    expect(g.nodes.find((n) => n.key === "k:blocked")).toBeUndefined();
  });

  it("puts the upstreams the server cut into Other upstreams", () => {
    const g = flowGraph(
      flow([
        { group: null, kind: "recursive", upstream: "1.1.1.1:53", rcode: "NOERROR", count: 5 },
        { group: null, kind: "recursive", upstream: "*", rcode: "NOERROR", count: 2 },
      ]),
    );
    expect(names(g, "upstream")).toEqual(["1.1.1.1:53", "Other upstreams"]);
    expect(link(g, "k:recursive", "u:other")).toBe(2);
  });

  it("folds the rarest upstreams into Other upstreams", () => {
    const flows = Array.from({ length: 10 }, (_, i) => ({ group: null, kind: "recursive" as const, upstream: `10.0.0.${i}`, rcode: "NOERROR", count: 100 - i }));
    const g = flowGraph(flow(flows));
    expect(names(g, "upstream")).toHaveLength(9);
    expect(names(g, "upstream")).toContain("Other upstreams");
    expect(link(g, "k:recursive", "u:other")).toBe(91 + 92);
    expect(link(g, "u:other", "r:NOERROR")).toBe(91 + 92);
    expect(names(g, "upstream")).not.toContain("10.0.0.9");
  });
});

describe("trafficData", () => {
  const report = (tiles: TrafficReport["tiles"]): TrafficReport => ({ span: "hour", by: "name", enabled: true, total: 0, blocked: 0, tiles, other: { queries: 0, blocked: 0 } });
  it("colours tiles by the blocked share and drops empty ones", () => {
    const d = trafficData(
      report([
        { key: "a", label: "a.test", queries: 100, blocked: 4 },
        { key: "b", label: "b.test", queries: 100, blocked: 5 },
        { key: "c", label: "c.test", queries: 10, blocked: 5 },
        { key: "d", label: "d.test", queries: 0, blocked: 0 },
      ]),
    );
    expect(d.map((t) => [t.name, t.value, t.color, t.blocked])).toEqual([
      ["a.test", 100, "blue.6", 4],
      ["b.test", 100, "orange.6", 5],
      ["c.test", 10, "red.6", 5],
    ]);
    expect(blockedColor(0, 0)).toBe("blue.6");
  });
});

describe("timelineGrid", () => {
  const lane = (domain: string, queries: number[]) => ({ domain, total: queries.reduce((a, b) => a + b, 0), queries, blocked: queries.map(() => 1), slow: queries.map(() => 0) });
  it("labels 15-minute bins by time and hourly bins by weekday and hour", () => {
    const t: Timeline = {
      client: "192.0.2.1",
      anonymized: false,
      log_enabled: true,
      start_ms: MONDAY + 23 * HOUR + 45 * 60_000,
      bin_ms: 900_000,
      bins: 3,
      lanes: [lane("a.test", [1, 2, 3])],
      other: lane("", [0, 0, 5]),
      totals: lane("", [1, 2, 8]),
      slow_ms: 500,
      truncated: false,
    };
    const flat = (cols: string[]) => cols.map((c) => c.replace(/\s/g, " "));
    const g = timelineGrid(t, "queries", utc, "Other", "en-US");
    expect(flat(g.cols)).toEqual(["11:45 PM", "12:00 AM", "12:15 AM"]);
    expect(g.rows).toEqual(["a.test", "Other"]);
    expect(g.cells.find((c) => c.y === "Other" && c.x === g.cols[2])?.value).toBe(5);
    expect(timelineGrid(t, "blocked", utc, "Other", "en-US").cells[0].value).toBe(1);
    const hourly = timelineGrid({ ...t, bin_ms: HOUR, start_ms: MONDAY + 23 * HOUR, other: null }, "queries", utc, "Other", "en-US");
    expect(flat(hourly.cols)).toEqual(["Mon 11 PM", "Tue 12 AM", "Tue 1 AM"]);
    expect(hourly.rows).toEqual(["a.test"]);
  });
});

describe("wall helpers", () => {
  it("parses the panels: known, once each, in order; all when none", () => {
    expect(parsePanels("flow, kpi,flow,bogus")).toEqual(["flow", "kpi"]);
    expect(parsePanels("")).toEqual(["map", "flow", "rhythm", "kpi"]);
    expect(parsePanels(null)).toEqual(["map", "flow", "rhythm", "kpi"]);
    expect(parsePanels("nope")).toEqual(["map", "flow", "rhythm", "kpi"]);
  });

  it("parses the time per panel", () => {
    expect(parseEvery(undefined)).toBe(20);
    expect(parseEvery("abc")).toBe(20);
    expect(parseEvery("1")).toBe(5);
    expect(parseEvery("9999")).toBe(300);
    expect(parseEvery("45")).toBe(45);
  });

  it("moves around the panels", () => {
    expect(nextIndex(3, 4, 1)).toBe(0);
    expect(nextIndex(0, 4, -1)).toBe(3);
    expect(nextIndex(1, 4, 1)).toBe(2);
    expect(nextIndex(0, 0, 1)).toBe(0);
  });

  it("shows all panels on a big screen or when asked", () => {
    expect(chooseLayout(1920, 1080, "auto")).toBe("grid");
    expect(chooseLayout(1920, 1080, null)).toBe("grid");
    expect(chooseLayout(1920, 900, null)).toBe("single");
    expect(chooseLayout(1024, 768, "grid")).toBe("grid");
    expect(chooseLayout(3840, 2160, "single")).toBe("single");
  });

  it("keeps the newest 50 rows of the ticker", () => {
    const row = (id: number) => ({ id }) as never;
    const incoming = Array.from({ length: 10_000 }, (_, i) => row(i + 1));
    const out = pushTicker([], incoming) as unknown as { id: number }[];
    expect(out).toHaveLength(50);
    expect(out[0].id).toBe(10_000);
    const more = pushTicker(out as never, [row(10_000), row(10_001)]) as unknown as { id: number }[];
    expect(more.map((r) => r.id).slice(0, 2)).toEqual([10_001, 10_000]);
    expect(more).toHaveLength(50);
  });
});
