import { breakerBadge, checkSummary, formatDnssec, formatPercentiles, formatRate, resultLabel } from "../components/upstreamHealth";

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

  it("formats DNSSEC verdicts", () => {
    const zero = { secure: 0, insecure: 0, bogus: 0, indeterminate: 0 };
    expect(formatDnssec(zero)).toBe("—");
    expect(formatDnssec({ ...zero, secure: 1234 })).toBe("1,234 secure");
    expect(formatDnssec({ secure: 1234, insecure: 5, bogus: 2, indeterminate: 1 })).toBe("1,234 secure · 2 bogus · 5 insecure · 1 indeterminate");
  });

  const none = { same: 0, different_addresses: 0, different_rcode: 0, filtered: 0, reference_filtered: 0, unanswered: 0, recent: 0, recent_significant: 0 };

  it("summarizes the checks", () => {
    expect(checkSummary(none)).toBeNull();
    expect(checkSummary({ ...none, same: 97, different_addresses: 3, unanswered: 50 })).toEqual({ text: "97% same", color: "green" });
    expect(checkSummary({ ...none, unanswered: 4 })).toEqual({ text: "0% same", color: "green" });
    // Some significant results, but not enough of the recent ones to call it a disagreement.
    expect(checkSummary({ ...none, same: 90, filtered: 2, recent: 64, recent_significant: 2 })?.color).toBe("yellow");
    expect(checkSummary({ ...none, same: 90, different_rcode: 3, recent: 19, recent_significant: 19 })?.color).toBe("yellow");
    expect(checkSummary({ ...none, same: 15, filtered: 5, recent: 20, recent_significant: 5 })?.color).toBe("red");
    expect(checkSummary({ ...none, same: 16, filtered: 4, recent: 20, recent_significant: 4 })?.color).toBe("yellow");
  });

  it("labels check results", () => {
    expect(resultLabel("same")).toBe("Same");
    expect(resultLabel("different_addresses")).toBe("Different addresses");
    expect(resultLabel("different_rcode")).toBe("Different response code");
    expect(resultLabel("filtered")).toBe("Filtered by this upstream");
    expect(resultLabel("reference_filtered")).toBe("Filtered by the other upstream");
    expect(resultLabel("unanswered")).toBe("Unanswered");
    expect(resultLabel("x")).toBe("x");
  });
});
