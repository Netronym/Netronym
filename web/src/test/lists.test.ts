import type { Schemas } from "../api/client";
import { healthBadges, listUpdateBody, mirrorsBody, removalSuggested } from "../components/lists";

const base = { id: 2, url: "https://example.test/l.txt", rule_lines: 3 } as Schemas["ListInfo"];

describe("listUpdateBody", () => {
  it("keeps the trial mode when another field changes", () => {
    const l = { ...base, name: "T", mode: "trial", enabled: true, kind: "block", comment: "note" } as Schemas["ListInfo"];
    expect(listUpdateBody(l, { enabled: false })).toEqual({ name: "T", url: l.url, kind: "block", enabled: false, comment: "note", mode: "trial", stale_after_days: null, mirrors: null });
  });
  it("fills in what the server leaves out", () => {
    expect(listUpdateBody(base)).toEqual({ name: null, url: base.url, kind: "block", enabled: true, comment: null, mode: "enforce", stale_after_days: null, mirrors: null });
  });
  it("lets a change override", () => {
    const l = { ...base, mode: "trial" } as Schemas["ListInfo"];
    expect(listUpdateBody(l, { mode: "enforce" }).mode).toBe("enforce");
  });
});

describe("mirrors", () => {
  it("are kept when another field changes, including an empty list", () => {
    const l = { ...base, mirrors: ["https://m.test/l.txt"] } as Schemas["ListInfo"];
    expect(listUpdateBody(l, { enabled: false }).mirrors).toEqual(["https://m.test/l.txt"]);
    expect(listUpdateBody({ ...base, mirrors: [] } as Schemas["ListInfo"]).mirrors).toEqual([]);
  });
  it("come from the entries, else from the catalog checkbox", () => {
    expect(mirrorsBody(["https://m.test/"], false)).toEqual(["https://m.test/"]);
    expect(mirrorsBody([], true)).toBeNull();
    expect(mirrorsBody([], false)).toEqual([]);
  });
});

describe("listUpdateBody stale_after_days", () => {
  it("keeps the override and lets a change clear it", () => {
    const l = { ...base, stale_after_days: 0 } as Schemas["ListInfo"];
    expect(listUpdateBody(l).stale_after_days).toBe(0);
    expect(listUpdateBody(l, { stale_after_days: null }).stale_after_days).toBeNull();
    expect(listUpdateBody(base).stale_after_days).toBeNull();
  });
});

const health = (h: Partial<Schemas["ListHealth"]>) =>
  ({ list_id: 2, loaded: true, rules: 10, unique_rules: 3, overlaps: [], hits: 5, sole_hits: 1, idle: false, stale_after_days: 30, ...h }) as Schemas["ListHealth"];
const name = (id: number) => `List ${id}`;

describe("healthBadges", () => {
  it("has none for a healthy list or before the health is known", () => {
    expect(healthBadges(health({}), 7, name)).toEqual([]);
    expect(healthBadges(undefined, 7, name)).toEqual([]);
  });
  it("says when a list matched nothing in the window", () => {
    const b = healthBadges(health({ idle: true, hits: 0 }), 7, name);
    expect(b.map((x) => [x.key, x.color, x.label])).toEqual([["idle", "orange", "No matches in 7 days"]]);
    expect(healthBadges(health({ idle: true }), 1, name)[0].label).toBe("No matches in 24 h");
  });
  it("says when the content is stale", () => {
    const b = healthBadges(health({ stale_since: "2026-01-02T00:00:00Z" }), 7, name);
    expect(b[0]).toMatchObject({ key: "stale", color: "yellow" });
    expect(b[0].label).toMatch(/^Unchanged since /);
  });
  it("names the list that covers it, and says 'no unique rules' only when nothing covers it", () => {
    const covered = healthBadges(health({ unique_rules: 0, covered_by: { list_id: 7, percent: 95 } }), 7, name);
    expect(covered.map((x) => [x.key, x.label])).toEqual([["covered", "95% also in List 7"]]);
    const spread = healthBadges(health({ unique_rules: 0 }), 7, name);
    expect(spread.map((x) => x.key)).toEqual(["no-unique"]);
    expect(healthBadges(health({ unique_rules: 0, loaded: false }), 7, name)).toEqual([]);
    expect(healthBadges(health({ unique_rules: 0, rules: 0 }), 7, name)).toEqual([]);
  });
});

describe("removalSuggested", () => {
  const covered = { covered_by: { list_id: 1, percent: 100 } };
  it("needs a covering list and no sole hits", () => {
    expect(removalSuggested(health({ ...covered, sole_hits: 0 }))).toBe(true);
    expect(removalSuggested(health({ ...covered, sole_hits: 1 }))).toBe(false);
    expect(removalSuggested(health({ sole_hits: 0 }))).toBe(false);
    expect(removalSuggested(health({ ...covered, sole_hits: 0, loaded: false }))).toBe(false);
  });
});
