import type { Schemas } from "../api/client";
import { listUpdateBody } from "../components/lists";

const base = { id: 2, url: "https://example.test/l.txt", rule_lines: 3 } as Schemas["ListInfo"];

describe("listUpdateBody", () => {
  it("keeps the trial mode when another field changes", () => {
    const l = { ...base, name: "T", mode: "trial", enabled: true, kind: "block", comment: "note" } as Schemas["ListInfo"];
    expect(listUpdateBody(l, { enabled: false })).toEqual({ name: "T", url: l.url, kind: "block", enabled: false, comment: "note", mode: "trial" });
  });
  it("fills in what the server leaves out", () => {
    expect(listUpdateBody(base)).toEqual({ name: null, url: base.url, kind: "block", enabled: true, comment: null, mode: "enforce" });
  });
  it("lets a change override", () => {
    const l = { ...base, mode: "trial" } as Schemas["ListInfo"];
    expect(listUpdateBody(l, { mode: "enforce" }).mode).toBe("enforce");
  });
});
