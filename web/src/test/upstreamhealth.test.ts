import { breakerBadge, formatPercentiles, formatRate } from "../components/upstreamHealth";

describe("upstream health helpers", () => {
  it("shows the breaker state", () => {
    expect(breakerBadge("closed")).toEqual({ color: "green", label: "OK" });
    expect(breakerBadge("half_open")).toEqual({ color: "yellow", label: "Probing" });
    expect(breakerBadge("open")).toEqual({ color: "red", label: "Down" });
    expect(breakerBadge("what").color).toBe("gray");
  });

  it("formats percentiles", () => {
    expect(formatPercentiles(12.2, 40.4, 95.01)).toBe("12 / 40 / 95 ms");
    expect(formatPercentiles(1.25, 3, 120)).toBe("1.3 / 3.0 / 120 ms");
    expect(formatPercentiles(null, undefined, null)).toBe("—");
    expect(formatPercentiles(5, null, null)).toBe("5.0 / — / — ms");
  });

  it("formats rates", () => {
    expect(formatRate(0)).toBe("0%");
    expect(formatRate(0.025)).toBe("2.5%");
    expect(formatRate(0.5)).toBe("50%");
    expect(formatRate(1)).toBe("100%");
  });
});
