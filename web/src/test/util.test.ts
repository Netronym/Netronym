import { cleanPolicy } from "../components/PolicyEditor";
import { additive, groupByAddress, inherited } from "../components/inherit";
import { duplicateCount } from "../pages/filtering/ListsPage";
import { cleanList } from "../components/ListInput";
import { matchUrls, sortLists } from "../components/FilterListPicker";
import { groupServices, sanitizeSvg, toggle } from "../components/ServicePicker";

describe("cleanPolicy", () => {
  it("keeps only what was set", () => {
    expect(cleanPolicy({ filtering: null, rules: [], rewrites: [], lists: null, blocked_response_ttl: 30 })).toEqual({ blocked_response_ttl: 30 });
    expect(cleanPolicy({ filtering: false, rules: ["||x^"], upstreams: [] })).toEqual({ filtering: false, rules: ["||x^"], upstreams: [] });
  });
});

describe("sanitizeSvg", () => {
  it("passes plain SVG and sizes it", () => {
    expect(sanitizeSvg('<svg viewBox="0 0 1 1"><path d="M0"/></svg>')).toBe('<svg width="20" height="20" viewBox="0 0 1 1"><path d="M0"/></svg>');
  });
  it("refuses scripts and event handlers", () => {
    expect(sanitizeSvg("<svg><script>alert(1)</script></svg>")).toBe("");
    expect(sanitizeSvg('<svg onload="alert(1)"></svg>')).toBe("");
    expect(sanitizeSvg('<svg><a href="javascript:alert(1)"/></svg>')).toBe("");
    expect(sanitizeSvg("<img src=x>")).toBe("");
  });
});

describe("service picker", () => {
  const svc = (id: string, group: string) => ({ id, name: id.toUpperCase(), group, icon_svg: "", rules: 0 });
  const list = [svc("tiktok", "social_network"), svc("steam", "gaming"), svc("facebook", "social_network")];
  it("groups by category and searches names and categories", () => {
    expect(groupServices(list, "").map(([g, l]) => [g, l.length])).toEqual([["gaming", 1], ["social_network", 2]]);
    expect(groupServices(list, "social").map(([g]) => g)).toEqual(["social_network"]);
    expect(groupServices(list, "STEAM").flatMap(([, l]) => l.map((s) => s.id))).toEqual(["steam"]);
  });
  it("blocks and unblocks a whole set", () => {
    expect(toggle(["steam"], ["tiktok", "facebook"], true)).toEqual(["facebook", "steam", "tiktok"]);
    expect(toggle(["steam", "tiktok"], ["tiktok", "facebook"], false)).toEqual(["steam"]);
  });
});

describe("list fields", () => {
  it("trims, drops blanks and repeats, and sorts A-Z when asked", () => {
    expect(cleanList([" b.example", "", "A.example", "b.example", "c10", "c9"], true)).toEqual(["A.example", "b.example", "c9", "c10"]);
    expect(cleanList(["9.9.9.9", "1.1.1.1", "9.9.9.9"], false)).toEqual(["9.9.9.9", "1.1.1.1"]);
  });
});

describe("filter list picker", () => {
  const list = (id: number, url: string, name?: string) => ({ id, url, name: name ?? null, rule_lines: 0 }) as Parameters<typeof sortLists>[0][number];
  const lists = [list(1, "https://b.example/list.txt", "Zeta"), list(2, "https://a.example/hosts"), list(3, "https://c.example/x.txt", "alpha")];
  it("sorts by name, then URL", () => {
    expect(sortLists(lists).map((l) => l.id)).toEqual([3, 2, 1]);
  });
  it("maps pasted URLs to lists and keeps the unknown ones", () => {
    expect(matchUrls(" https://a.example/hosts\n\n# comment\nhttps://new.example/l.txt\nhttps://b.example/list.txt\nhttps://new.example/l.txt", lists)).toEqual({
      ids: [1, 2],
      unknown: ["https://new.example/l.txt"],
    });
  });
});

describe("duplicate filter lists", () => {
  it("counts the same URL and kind, ignoring the host's case and spaces", () => {
    expect(
      duplicateCount([
        { url: "https://Lists.Example/a.txt" },
        { url: " https://lists.example/a.txt" },
        { url: "https://lists.example/a.txt", kind: "allow" },
        { url: "https://lists.example/A.txt" },
      ]),
    ).toBe(1);
  });
});

describe("inherited settings", () => {
  const global = { source: "global", policy: { filtering: true, lists: [1, 2], rules: ["||a^", "||b^"], blocked_response_ttl: 30 } };
  const group = { source: "group kids", policy: { lists: [3], rules: ["||c^"], blocking_report: false } };
  it("takes each setting from the most specific level that sets it", () => {
    expect(inherited([group, global], "lists")).toEqual({ value: [3], source: "group kids" });
    expect(inherited([group, global], "blocked_response_ttl")).toEqual({ value: 30, source: "global" });
    expect(inherited([group, global], "blocking_mode")).toBeNull();
    expect(inherited([], "filtering")).toBeNull();
  });
  it("adds up custom rules from every level", () => {
    expect(additive([group, global], "rules")).toEqual([
      { source: "group kids", count: 1 },
      { source: "global", count: 2 },
    ]);
    expect(additive([group, global], "rewrites")).toEqual([]);
  });
  it("finds a client's group by address, the longest network first", () => {
    const groups = [
      { name: "everyone", networks: ["0.0.0.0/0"] },
      { name: "kids", networks: ["10.35.70.0/24"] },
      { name: "off", networks: ["10.35.70.5/32"], enabled: false },
    ];
    expect(groupByAddress(["laptop", "10.35.70.5"], groups)?.name).toBe("kids");
    expect(groupByAddress(["192.0.2.1"], groups)?.name).toBe("everyone");
    expect(groupByAddress(["aa:bb:cc:dd:ee:ff"], groups)).toBeNull();
  });
});
