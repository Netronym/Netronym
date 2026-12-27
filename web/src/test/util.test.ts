import { cleanPolicy } from "../components/PolicyEditor";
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
