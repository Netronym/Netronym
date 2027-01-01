import { formatStep, sizingColor } from "../components/cacheSizing";

describe("cache size helpers", () => {
  it("colors the verdicts", () => {
    expect(sizingColor("grow")).toBe("orange");
    expect(sizingColor("ok")).toBe("green");
    expect(sizingColor("shrink")).toBe("blue");
    expect(sizingColor("learning")).toBe("gray");
    expect(sizingColor("unlimited")).toBe("gray");
  });

  it("formats a step", () => {
    expect(formatStep({ size_percent: 125, entries: 12500, extra_hits: 1234, extra_hit_percent: 0.42 })).toEqual({
      size: "+25%",
      entries: "12,500",
      extra: "+0.4% (1,234)",
    });
  });
});
