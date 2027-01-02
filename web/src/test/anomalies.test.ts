import { addressOf, ago, detailWithoutNames, KIND_TITLE, KINDS, muteScope, networkOf, scopeText, untilFrom, windowText } from "../components/anomalies";

describe("unusual activity helpers", () => {
  it("names every kind", () => {
    expect(KINDS).toHaveLength(6);
    expect(KIND_TITLE.nxdomain_storm).toBe("Many failed lookups (NXDOMAIN storm)");
  });

  it("finds the network of an address", () => {
    expect(networkOf("192.168.1.77")).toBe("192.168.1.0/24");
    expect(networkOf("192.168.1.0/24")).toBe("192.168.1.0/24");
    expect(networkOf("2001:db8:abcd:12::5")).toBe("2001:db8:abcd::/48");
    expect(networkOf("fe80::1")).toBe("fe80:0:0::/48");
    expect(networkOf("2001:db8:1:2:3:4:5:6")).toBe("2001:db8:1::/48");
    expect(addressOf("192.168.1.0/24")).toBe("192.168.1.0");
    expect(addressOf("192.168.1.9")).toBe("192.168.1.9");
  });

  it("scopes a mute to the device, its group or a network", () => {
    const named = { client: "Living room TV", group: "IoT", device: "192.168.1.20" };
    expect(muteScope(named, "device")).toEqual({ clients: ["Living room TV"], networks: [], groups: [] });
    expect(muteScope({ ...named, client: null }, "device")).toEqual({ clients: [], networks: ["192.168.1.20"], groups: [] });
    expect(muteScope(named, "group")).toEqual({ clients: [], networks: [], groups: ["IoT"] });
    expect(muteScope(named, "network")).toEqual({ clients: [], networks: ["192.168.1.0/24"], groups: [] });
    expect(muteScope(named, "network", " 10.0.0.0/8 ")).toEqual({ clients: [], networks: ["10.0.0.0/8"], groups: [] });
    expect(scopeText({ clients: ["a"], networks: ["10.0.0.0/8"], groups: ["g"] })).toBe("a, 10.0.0.0/8, group g");
  });

  it("works out when a mute ends", () => {
    const now = new Date("2026-03-01T12:00:00Z");
    expect(untilFrom("never", now)).toBeUndefined();
    expect(untilFrom("1d", now)).toBe("2026-03-02T12:00:00.000Z");
    expect(untilFrom("7d", now)).toBe("2026-03-08T12:00:00.000Z");
    expect(untilFrom("30d", now)).toBe("2026-03-31T12:00:00.000Z");
    expect(untilFrom("date", now, "2026-04-01")).toBe("2026-04-01T00:00:00.000Z");
    expect(untilFrom("date", now, "")).toBeUndefined();
    expect(untilFrom("date", now, "not a date")).toBeUndefined();
  });

  it("writes windows and ages", () => {
    expect(windowText(60)).toBe("1 minute");
    expect(windowText(3600)).toBe("1 hour");
    expect(windowText(4 * 3600)).toBe("4 hours");
    expect(windowText(86400)).toBe("1 day");
    expect(windowText(90)).toBe("90 seconds");
    const now = new Date("2026-03-01T12:00:00Z");
    expect(ago("2026-03-01T11:55:00Z", now)).toMatch(/5 minutes ago/);
    expect(ago("2026-02-26T12:00:00Z", now)).toMatch(/3 days ago/);
    expect(ago("garbage", now)).toBe("");
  });
});

describe("detailWithoutNames", () => {
  it("drops a tail that only repeats the samples", () => {
    expect(detailWithoutNames("45 NXDOMAIN answers in a minute (98% of 46 queries), e.g. a.test, b.test", ["a.test", "b.test"])).toBe("45 NXDOMAIN answers in a minute (98% of 46 queries)");
  });

  it("keeps a detail that says more about the names", () => {
    const d = "3 new domains look machine-generated, e.g. a.test (0.91), b.test (0.88)";
    expect(detailWithoutNames(d, ["a.test", "b.test"])).toBe(d);
    expect(detailWithoutNames("nothing listed", [])).toBe("nothing listed");
  });
});
