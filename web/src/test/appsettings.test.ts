import {
  configObject,
  dnsblFromJson,
  dnsblToJson,
  dnsblUnsupported,
  failoverFromJson,
  failoverToJson,
  failoverUnsupported,
  geoGroupsFromJson,
  geoGroupsToJson,
  splitHorizonFromJson,
  splitHorizonToJson,
  zoneAliasErrors,
  zoneAliasFromJson,
  zoneAliasToJson,
} from "../pages/settings/appsettings/codec";
import { visibleTab } from "../pages/settings/tabs";

// The default configurations of the Rust apps (Technitium's examples).
const FAILOVER = {
  healthChecks: [
    { name: "ping", type: "ping", interval: 60, retries: 3, timeout: 10, emailAlert: "default", webHook: "default" },
    { name: "tcp80", type: "tcp", interval: 60, retries: 3, timeout: 10, port: 80, emailAlert: "default", webHook: "default" },
    { name: "http", type: "http", interval: 60, retries: 3, timeout: 10, url: null, emailAlert: "default", webHook: "default" },
    { name: "www.example.com", type: "https", interval: 60, retries: 3, timeout: 10, url: "https://www.example.com", emailAlert: "default", webHook: "default" },
  ],
  emailAlerts: [
    {
      name: "default",
      enabled: false,
      alertTo: ["admin@example.com"],
      smtpServer: "smtp.example.com",
      smtpPort: 465,
      startTls: false,
      smtpOverTls: true,
      username: "alerts@example.com",
      password: "********",
      mailFrom: "alerts@example.com",
      mailFromName: "DNS Server Alert",
    },
  ],
  webHooks: [{ name: "default", enabled: false, urls: ["https://webhooks.example.com/default"] }],
  underMaintenance: [
    { network: "192.168.10.2/32", enabled: false },
    { network: "10.1.1.0/24", enabled: false },
  ],
};
const DNSBL = {
  dnsBlockLists: [
    { name: "ipblocklist1", type: "ip", enabled: true, responseA: "127.0.0.2", responseTXT: "https://example.com/dnsbl?ip={ip}", blockListFile: "ip-blocklist.txt" },
    { name: "domainblocklist1", type: "domain", enabled: true, responseA: "127.0.0.2", responseTXT: "https://example.com/dnsbl?domain={domain}", blockListFile: "domain-blocklist.txt" },
  ],
};
const SPLIT_HORIZON = {
  appPreference: 40,
  networks: { "custom-networks": ["172.16.1.0/24", "172.16.10.0/24", "172.16.2.1"] },
  enableAddressTranslation: false,
  domainGroupMap: { "example.com": "local1" },
  networkGroupMap: { "10.0.0.0/8": "local1", "172.16.0.0/12": "local2" },
  groups: [{ name: "local1", enabled: true, translateReverseLookups: true, externalToInternalTranslation: { "1.2.3.0/24": "10.0.0.0/24" } }],
};

const same = (a: unknown) => JSON.parse(JSON.stringify(a)) as unknown;

describe("app configuration forms", () => {
  it("leave the default configurations as they are", () => {
    expect(same(failoverToJson(failoverFromJson(FAILOVER)))).toEqual(FAILOVER);
    expect(same(dnsblToJson(dnsblFromJson(DNSBL)))).toEqual(DNSBL);
    expect(same(splitHorizonToJson(splitHorizonFromJson(SPLIT_HORIZON)))).toEqual(SPLIT_HORIZON);
  });

  it("write the three lists Failover needs, and keep unknown keys", () => {
    const empty = same(failoverToJson(failoverFromJson({}))) as Record<string, unknown>;
    expect(empty).toEqual({ healthChecks: [], emailAlerts: [], webHooks: [] });
    const f = failoverFromJson({ future: 1, healthChecks: [{ name: "x", type: "ping", extra: true }], emailAlerts: [], webHooks: [] });
    f.checks[0].interval = 30;
    const out = same(failoverToJson(f)) as { future: number; healthChecks: Record<string, unknown>[] };
    expect(out.future).toBe(1);
    expect(out.healthChecks[0]).toEqual({ name: "x", type: "ping", extra: true, interval: 30, retries: 3, timeout: 10 });
  });

  it("write back entries with the keys they had (a kept password must not look like a moved one)", () => {
    const sparse = {
      healthChecks: [],
      emailAlerts: [
        { name: "a", enabled: true, smtpServer: "smtp.example.com", password: "********" },
        { enabled: false, username: "", smtpServer: "x.example", password: "********" },
        { name: "c", enabled: true, smtpPort: 25, startTls: false, password: "********" },
      ],
      webHooks: [{ enabled: true, urls: ["********"] }],
    };
    expect(same(failoverToJson(failoverFromJson(sparse)))).toEqual({ ...sparse, emailAlerts: [{ ...sparse.emailAlerts[0], alertTo: [] }, { ...sparse.emailAlerts[1], alertTo: [] }, { ...sparse.emailAlerts[2], alertTo: [] }] });
    // A value the user changes from the default is written; an entry never invents a name.
    const f = failoverFromJson(sparse);
    f.emails[0].smtpPort = 587;
    f.emails[0].startTls = true;
    f.emails[1].username = "u";
    const out = same(failoverToJson(f)) as { emailAlerts: Record<string, unknown>[]; webHooks: Record<string, unknown>[] };
    expect(out.emailAlerts[0]).toMatchObject({ smtpPort: 587, startTls: true });
    expect(out.emailAlerts[0]).not.toHaveProperty("smtpOverTls");
    expect(out.emailAlerts[1].username).toBe("u");
    expect(out.emailAlerts[1]).not.toHaveProperty("name");
    expect(out.webHooks[0]).not.toHaveProperty("name");
    // An empty username is dropped when the entry had none, kept (as "") when it had one.
    f.emails[1].username = "";
    f.emails[0].username = "";
    const again = same(failoverToJson(f)) as { emailAlerts: Record<string, unknown>[] };
    expect(again.emailAlerts[1].username).toBe("");
    expect(again.emailAlerts[0]).not.toHaveProperty("username");
  });

  it("empty an HTTP check's URL to null and drop the port of other types", () => {
    const f = failoverFromJson(FAILOVER);
    f.checks[3].url = " ";
    f.checks[1].type = "ping";
    const out = same(failoverToJson(f)) as { healthChecks: Record<string, unknown>[] };
    expect(out.healthChecks[3].url).toBeNull();
    expect(out.healthChecks[1].type).toBe("ping");
  });

  it("read Failover the way the app does, and write back what they read", () => {
    const f = failoverFromJson({
      healthChecks: [{ type: "HTTP", url: "https://x.example/" }, { name: "t" }, { name: "p", type: "Ping", interval: -5 }],
      emailAlerts: [{ smtpServer: "m.example" }],
      webHooks: [{ urls: [] }],
      underMaintenance: [{ network: "10.0.0.0/8" }, { network: "10.1.0.0/16", enable: false }, { network: "10.2.0.0/16", enabled: false, enable: true }],
    });
    expect(f.checks.map((c) => [c.name, c.type])).toEqual([["default", "http"], ["t", "tcp"], ["p", "ping"]]);
    expect(f.checks[2].interval).toBe(60);
    expect(f.emails[0].name).toBe("default");
    expect(f.hooks[0].name).toBe("default");
    // Maintenance is on unless switched off, under `enabled` or the older `enable`.
    expect(f.maintenance.map((m) => m.enabled)).toEqual([true, false, false]);
    const out = same(failoverToJson(f)) as { underMaintenance: Record<string, unknown>[] };
    expect(out.underMaintenance).toEqual([
      { network: "10.0.0.0/8", enabled: true },
      { network: "10.1.0.0/16", enable: false },
      { network: "10.2.0.0/16", enabled: false, enable: true },
    ]);
    f.maintenance[1].enabled = true;
    expect((same(failoverToJson(f)) as { underMaintenance: Record<string, unknown>[] }).underMaintenance[1]).toEqual({ network: "10.1.0.0/16", enable: true });
    // A type the app refuses is edited as raw JSON.
    expect(failoverUnsupported({ healthChecks: [{ name: "x", type: "icmp" }] })).toContain("icmp");
    expect(failoverUnsupported({ healthChecks: [{ type: "HTTPS" }, {}] })).toBeNull();
  });

  it("read the DNS block list type in any case", () => {
    const f = dnsblFromJson({ dnsBlockLists: [{ name: "a", type: "Domain" }, { name: "b" }] });
    expect(f.lists.map((l) => l.type)).toEqual(["domain", "ip"]);
    expect(dnsblUnsupported({ dnsBlockLists: [{ name: "a", type: "url" }] })).toContain("url");
    expect(dnsblUnsupported({ dnsBlockLists: [{ name: "a", type: "IP" }] })).toBeNull();
  });

  it("show a tab the user cannot see as the first one they can", () => {
    expect(visibleTab(["server", "web"], "web")).toBe("web");
    expect(visibleTab(["record-types"], "server")).toBe("record-types");
    expect(visibleTab(["record-types"], null)).toBe("record-types");
    expect(visibleTab([], "server")).toBe("");
  });

  it("keep the order of Geo groups and write their members in capitals", () => {
    const f = geoGroupsFromJson({ groups: { zeta: ["sg", "FR"], alpha: ["AS1234"] } });
    expect(f.groups.map((g) => g.name)).toEqual(["zeta", "alpha"]);
    f.groups[0].members.push("fr ", "de");
    f.groups[1].members = ["as99"];
    const out = same(geoGroupsToJson(f)) as { groups: Record<string, string[]> };
    expect(Object.keys(out.groups)).toEqual(["zeta", "alpha"]);
    // The app compares members as written: the ones the file had stay as they were.
    expect(out.groups).toEqual({ zeta: ["sg", "FR", "FR", "DE"], alpha: ["AS99"] });
    expect(same(geoGroupsToJson(geoGroupsFromJson({})))).toEqual({ groups: {} });
  });

  it("report what Zone Alias would refuse", () => {
    const f = zoneAliasFromJson({ enableAliasing: true, zoneAliases: { "example.com": ["a.test", "b.test"], "example.org": ["B.test."] } });
    expect(zoneAliasErrors(f)).toEqual(["The alias B.test. is listed twice"]);
    f.rows[1].aliases = ["c.test"];
    expect(zoneAliasErrors(f)).toEqual([]);
    f.rows.push({ zone: " ", aliases: [] });
    expect(zoneAliasErrors(f)).toEqual(["A zone has no name"]);
    f.rows.pop();
    f.enabled = false;
    expect(same(zoneAliasToJson(f))).toEqual({ enableAliasing: false, zoneAliases: { "example.com": ["a.test", "b.test"], "example.org": ["c.test"] } });
  });

  it("edit Split Horizon networks without touching the translation maps", () => {
    const f = splitHorizonFromJson(SPLIT_HORIZON);
    f.networks.push({ name: "lab", networks: ["192.0.2.0/24"] });
    f.enableAddressTranslation = true;
    const out = same(splitHorizonToJson(f)) as Record<string, unknown>;
    expect(out.networks).toEqual({ ...SPLIT_HORIZON.networks, lab: ["192.0.2.0/24"] });
    expect(out.enableAddressTranslation).toBe(true);
    expect(out.groups).toEqual(SPLIT_HORIZON.groups);
    expect(out.networkGroupMap).toEqual(SPLIT_HORIZON.networkGroupMap);
  });

  it("read configurations with comments", () => {
    expect(configObject('{ // c\n "a": 1 }')).toEqual({ a: 1 });
    expect(configObject("")).toEqual({});
    expect(configObject("[1]")).toBeNull();
    expect(configObject("{ oops")).toBeNull();
  });
});
