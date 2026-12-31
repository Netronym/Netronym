import { actionLabel, actorText, categoryActions, categoryOf, CATEGORIES, formatValue, MAX_EMPTY_PAGES, searchState, sinceOf, targetLink } from "../components/audit";

describe("change history helpers", () => {
  it("names actions, and shows the rest as they are", () => {
    expect(actionLabel("zones.records.add")).toBe("Added a record");
    expect(actionLabel("something.new")).toBe("something.new");
    expect(actionLabel("zones.cli.dnssec.sign")).toBe("Command line: zone dnssec sign");
    expect(actionLabel("import.pihole")).toBe("Imported from pihole");
  });

  it("turns a kind into the action filter and back", () => {
    expect(categoryActions("zones")).toBe("zones.");
    expect(categoryActions("users")).toBe("users.,roles.,sessions.,account.,setup,session.");
    expect(categoryActions("nope")).toBe("");
    expect(categoryActions(null)).toBe("");
    for (const c of CATEGORIES) expect(categoryOf(c.actions)).toBe(c.value);
    expect(categoryOf("zones.records.")).toBe("");
  });

  it("links to what changed", () => {
    expect(targetLink({ action: "zones.records.add", target: "example.com" })).toBe("/zones/example.com");
    expect(targetLink({ action: "zones.delete", target: "example.com." })).toBe("/zones/example.com");
    expect(targetLink({ action: "filtering.clients.create", target: "client" })).toBe("/filtering/clients");
    expect(targetLink({ action: "filtering.rules.save", target: "rules" })).toBe("/filtering/rules");
    expect(targetLink({ action: "filtering.global.update", target: "" })).toBe("/filtering/settings");
    expect(targetLink({ action: "settings.update", target: "cache" })).toBe("/settings");
    expect(targetLink({ action: "users.create", target: "bob" })).toBe("/admin/users");
    expect(targetLink({ action: "roles.update", target: "Auditors" })).toBe("/admin/roles");
    expect(targetLink({ action: "dhcp.scopes.save", target: "lan" })).toBe("/dhcp");
    expect(targetLink({ action: "cluster.create", target: "" })).toBe("/admin/cluster");
    expect(targetLink({ action: "anomalies.mute.add", target: "" })).toBe("/anomalies");
    expect(targetLink({ action: "cache.flush", target: "" })).toBeNull();
  });

  it("says who in words", () => {
    const base = { name: "alice", via: "web" as const };
    expect(actorText({ ...base, kind: "user", token: "ha" })).toBe("alice (token ha)");
    expect(actorText({ ...base, kind: "user" })).toBe("alice");
    expect(actorText({ name: "lshirley", via: "cli", kind: "cli" })).toBe("lshirley (command line)");
    expect(actorText({ name: "ns2", via: "cluster", kind: "cluster" })).toBe("node ns2 (cluster)");
    expect(actorText({ name: "k1.", via: "dns", kind: "dns_update" })).toBe("DNS UPDATE key k1");
    expect(actorText({ name: "unsigned", via: "dns", kind: "dns_update" })).toBe("DNS UPDATE, unsigned");
    expect(actorText({ name: "netronym.toml", via: "file", kind: "file" })).toBe("netronym.toml edited outside the server");
    expect(actorText({ name: "", via: "startup", kind: "system" })).toBe("the server");
  });

  it("formats values, hiding secrets", () => {
    expect(formatValue("plain")).toBe("plain");
    expect(formatValue("********")).toBe("secret");
    expect(formatValue(5)).toBe("5");
    expect(formatValue({ a: [1, 2] })).toBe('{"a":[1,2]}');
    expect(formatValue(undefined)).toBe("");
  });

  it("works out where a period starts", () => {
    expect(sinceOf("24h", 10_000_000)).toBe(String(10_000_000 - 86_400_000));
    expect(sinceOf("7d", 1_000_000_000)).toBe(String(1_000_000_000 - 7 * 86_400_000));
    expect(sinceOf("all", 5)).toBe("");
  });
});

describe("searching a sparse history", () => {
  const empty = { entries: [] };
  const full = { entries: [{}] };
  const gaps = (n: number) => Array.from({ length: n }, () => empty);

  it("is done only when there is no next page", () => {
    expect(searchState([empty], false)).toBe("done");
    expect(searchState([full, empty], false)).toBe("done");
  });

  it("offers more after a page with entries", () => {
    expect(searchState([full], true)).toBe("more");
    expect(searchState([empty, full], true)).toBe("more");
  });

  it("follows empty pages that have a next one, up to the limit", () => {
    expect(searchState(gaps(1), true)).toBe("searching");
    expect(searchState([full, ...gaps(MAX_EMPTY_PAGES - 1)], true)).toBe("searching");
    expect(searchState(gaps(MAX_EMPTY_PAGES), true)).toBe("stalled");
  });

  it("searches on when the user chooses to keep going", () => {
    expect(searchState(gaps(MAX_EMPTY_PAGES), true, 1)).toBe("searching");
    expect(searchState(gaps(2 * MAX_EMPTY_PAGES), true, 1)).toBe("stalled");
  });
});
