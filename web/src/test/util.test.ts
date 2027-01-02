import { cleanPolicy } from "../components/PolicyEditor";
import { formatMac, prefixLength, sortReservations } from "../pages/DhcpPage";
import { reverseAddress, sortReverseRecords } from "../pages/zones/ZonePage";
import { compareBy, ipKey, matchesQuery } from "../components/tablesort";
import { additive, groupByAddress, inherited } from "../components/inherit";
import { duplicateCount } from "../pages/filtering/ListsPage";
import { cleanList } from "../components/ListInput";
import { matchUrls, nameFromUrl, sortLists } from "../components/FilterListPicker";
import { groupLabel, groupServices, iconSrc, sanitizeSvg, toggle, visibleServices } from "../components/ServicePicker";
import { policySummary } from "../pages/filtering/GroupsPage";
import { blockingModeName } from "../components/util";
import i18n from "../i18n";
import { checkLink, queryLogLink } from "../components/querylinks";
import { fwdData, presetLabel, PRESETS } from "../components/forwarders";

describe("cleanPolicy", () => {
  it("keeps only what was set", () => {
    expect(cleanPolicy({ filtering: null, rules: [], rewrites: [], lists: null, blocked_response_ttl: 30 })).toEqual({ blocked_response_ttl: 30 });
    expect(cleanPolicy({ filtering: false, rules: ["||x^"], upstreams: [] })).toEqual({ filtering: false, rules: ["||x^"], upstreams: [] });
  });
});

describe("iconSrc", () => {
  it("makes a data URL with a namespace and the colour for currentColor", () => {
    const src = iconSrc('<svg viewBox="0 0 1 1"><path fill="currentColor" d="M0"/></svg>', "#fff");
    expect(src.startsWith("data:image/svg+xml;charset=utf-8,")).toBe(true);
    const svg = decodeURIComponent(src.slice(src.indexOf(",") + 1));
    expect(svg).toContain('xmlns="http://www.w3.org/2000/svg"');
    expect(svg).toContain('fill="#fff"');
    expect(svg).not.toContain("currentColor");
  });
  it("does not repeat the size of an icon that has one, so the XML stays well-formed", () => {
    const src = iconSrc('<svg width="24" height="24" viewBox="0 0 24 24"><path d="M0"/></svg>', "#000");
    const svg = decodeURIComponent(src.slice(src.indexOf(",") + 1));
    expect(svg.match(/width=/g)).toHaveLength(1);
    expect(svg.match(/height=/g)).toHaveLength(1);
    expect(new DOMParser().parseFromString(svg, "image/svg+xml").querySelector("parsererror")).toBeNull();
  });
  it("keeps an existing namespace once, and shows nothing for unsafe icons", () => {
    const svg = decodeURIComponent(iconSrc('<svg xmlns="http://www.w3.org/2000/svg"><path d="M0"/></svg>', "#000").split(",")[1]);
    expect(svg.match(/xmlns=/g)).toHaveLength(1);
    expect(iconSrc('<svg onload="alert(1)"></svg>', "#000")).toBe("");
    expect(iconSrc("", "#000")).toBe("");
  });
});

describe("sanitizeSvg", () => {
  it("passes plain SVG and sizes it", () => {
    expect(sanitizeSvg('<svg viewBox="0 0 1 1"><path d="M0"/></svg>')).toBe('<svg viewBox="0 0 1 1"><path d="M0"/></svg>');
  });
  it("refuses scripts and event handlers", () => {
    expect(sanitizeSvg("<svg><script>alert(1)</script></svg>")).toBe("");
    expect(sanitizeSvg('<svg onload="alert(1)"></svg>')).toBe("");
    expect(sanitizeSvg('<svg><a href="javascript:alert(1)"/></svg>')).toBe("");
    expect(sanitizeSvg("<img src=x>")).toBe("");
  });
  it("refuses styles, links, references and embedded content", () => {
    expect(sanitizeSvg("<svg><style>*{fill:red}</style></svg>")).toBe("");
    expect(sanitizeSvg('<svg><path href="https://example.org"/></svg>')).toBe("");
    expect(sanitizeSvg('<svg><use xlink:href="#a"/></svg>')).toBe("");
    expect(sanitizeSvg("<svg><image/></svg>")).toBe("");
    expect(sanitizeSvg('<svg><path fill="data:text/plain,x"/></svg>')).toBe("");
  });
});

describe("service picker", () => {
  const svc = (id: string, group: string, deprecated = false) => ({ id, name: id.toUpperCase(), group, icon_svg: "", rules: 0, deprecated, source: "adguard" });
  const list = [svc("tiktok", "social_network"), svc("steam", "gaming"), svc("facebook", "social_network")];
  it("groups by category and searches names and categories", () => {
    expect(groupServices(list, "").map(([g, l]) => [g, l.length])).toEqual([["gaming", 1], ["social_network", 2]]);
    expect(groupServices(list, "social").map(([g]) => g)).toEqual(["social_network"]);
    expect(groupServices(list, "STEAM").flatMap(([, l]) => l.map((s) => s.id))).toEqual(["steam"]);
  });
  it("hides deprecated services unless they are selected", () => {
    const all = [svc("a", "x"), svc("old", "x", true), svc("older", "x", true)];
    expect(visibleServices(all, []).map((s) => s.id)).toEqual(["a"]);
    expect(visibleServices(all, ["older"]).map((s) => s.id)).toEqual(["a", "older"]);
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
  it("sorts by name (unnamed lists by the name their URL gives), then URL", () => {
    expect(sortLists(lists).map((l) => l.id)).toEqual([2, 3, 1]);
  });
  it("maps pasted URLs to lists and keeps the unknown ones", () => {
    expect(matchUrls(" https://a.example/hosts\n\n# comment\nhttps://new.example/l.txt\nhttps://b.example/list.txt\nhttps://new.example/l.txt", lists)).toEqual({
      ids: [1, 2],
      unknown: ["https://new.example/l.txt"],
    });
  });
});

describe("duplicate filter lists", () => {
  it("counts the same URL, kind and mode, ignoring the host's case and spaces", () => {
    expect(
      duplicateCount([
        { url: "https://Lists.Example/a.txt" },
        { url: " https://lists.example/a.txt" },
        { url: "https://lists.example/a.txt", kind: "allow" },
        { url: "https://lists.example/A.txt" },
        { url: "https://lists.example/a.txt", mode: "trial" },
        { url: "https://lists.example/a.txt", mode: "enforce" },
        { url: "https://lists.example/a.txt", mode: "trial" },
      ]),
    ).toBe(3);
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
      { name: "kids", networks: ["192.168.70.0/24"] },
      { name: "off", networks: ["192.168.70.5/32"], enabled: false },
    ];
    expect(groupByAddress(["laptop", "192.168.70.5"], groups)?.name).toBe("kids");
    expect(groupByAddress(["192.0.2.1"], groups)?.name).toBe("everyone");
    expect(groupByAddress(["aa:bb:cc:dd:ee:ff"], groups)).toBeNull();
  });
});

describe("list names from URLs", () => {
  it("uses the host and the path's ends", () => {
    expect(nameFromUrl("https://raw.githubusercontent.com/ABPindo/indonesianadblockrules/master/subscriptions/abpindo.txt")).toBe(
      "raw.githubusercontent.com › ABPindo/indonesianadblockrules/…/abpindo.txt",
    );
    expect(nameFromUrl("https://www.example.org/hosts.txt")).toBe("example.org › hosts.txt");
    expect(nameFromUrl("https://dbl.oisd.nl/")).toBe("dbl.oisd.nl");
    expect(nameFromUrl("https://x.test/a%20b/list.txt")).toBe("x.test › a b/list.txt");
    expect(nameFromUrl("/etc/netronym/lists/local.txt")).toBe("local.txt");
  });
});

describe("table sorting and filtering", () => {
  it("orders addresses numerically, IPv4 first", () => {
    const ips = ["192.168.2.105", "192.168.20.38", "fd00::1", "192.168.2.9", "::1"];
    expect([...ips].sort((a, b) => ipKey(a).localeCompare(ipKey(b)))).toEqual(["192.168.2.9", "192.168.2.105", "192.168.20.38", "::1", "fd00::1"]);
  });
  it("matches substrings, or whole fields with wildcards", () => {
    expect(matchesQuery(["192.0.2.203", null, "Intel Corporate"], "intel")).toBe(true);
    expect(matchesQuery(["192.0.2.203"], "192.0.2.*")).toBe(true);
    expect(matchesQuery(["192.0.20.1"], "192.0.2.*")).toBe(false);
    expect(matchesQuery(["nest-thermostat-upstairs.lennysh.net"], "nest-*")).toBe(true);
    expect(matchesQuery(["a.b"], "a?b")).toBe(true);
    expect(matchesQuery(["anything"], "  ")).toBe(true);
  });
  it("sorts both ways with empty values last", () => {
    const rows = [{ n: "b" }, { n: null }, { n: "a" }];
    expect([...rows].sort((x, y) => compareBy(x, y, (r) => r.n, "asc")).map((r) => r.n)).toEqual(["a", "b", null]);
    expect([...rows].sort((x, y) => compareBy(x, y, (r) => r.n, "desc")).map((r) => r.n)).toEqual(["b", "a", null]);
  });
});

describe("address order", () => {
  it("sorts DHCP reservations numerically, invalid addresses last", () => {
    const r = sortReservations([{ address: "192.168.70.32" }, { address: "" }, { address: "192.168.70.9" }, { address: "192.168.70.100" }, { address: "192.168.70.20" }]);
    expect(r.map((x) => x.address)).toEqual(["192.168.70.9", "192.168.70.20", "192.168.70.32", "192.168.70.100", ""]);
  });
  it("sorts reverse-zone records by the address they stand for", () => {
    expect(reverseAddress("20.70.168.192.in-addr.arpa.")).toBe("192.168.70.20");
    expect(reverseAddress("70.168.192.in-addr.arpa.")).toBeNull();
    const zone = "70.168.192.in-addr.arpa.";
    const names = ["100.70.168.192.in-addr.arpa.", "70.168.192.in-addr.arpa.", "11.70.168.192.in-addr.arpa.", "9.70.168.192.in-addr.arpa."];
    expect(sortReverseRecords(zone, names.map((name) => ({ name }))).map((r) => r.name)).toEqual([
      "70.168.192.in-addr.arpa.",
      "9.70.168.192.in-addr.arpa.",
      "11.70.168.192.in-addr.arpa.",
      "100.70.168.192.in-addr.arpa.",
    ]);
    const fwd = [{ name: "b.example." }, { name: "a.example." }];
    expect(sortReverseRecords("example.", fwd)).toEqual(fwd);
  });
});

describe("forwarder presets", () => {
  it("writes each protocol's address form", () => {
    const get = (id: string) => PRESETS.find((p) => p.id === id)!;
    expect(get("Cloudflare|udp|4").addresses).toEqual(["1.1.1.1", "1.0.0.1"]);
    expect(get("Cloudflare|tcp|6").addresses[0]).toBe("tcp://[2606:4700:4700::1111]");
    expect(get("Google|tls|4").addresses[0]).toBe("tls://dns.google (8.8.8.8)");
    expect(get("Quad9|https|6").addresses[0]).toBe("https://dns.quad9.net/dns-query ([2620:fe::fe])");
    expect(get("AdGuard|quic|4").addresses[0]).toBe("quic://dns.adguard-dns.com (94.140.14.14)");
    expect(presetLabel(get("Google|https|6"))).toBe("Google (HTTPS IPv6)");
  });
  it("offers only what a provider serves", () => {
    expect(PRESETS.some((p) => p.provider === "Mullvad" && p.proto === "udp")).toBe(false);
    expect(PRESETS.some((p) => p.provider === "Cloudflare" && p.proto === "quic")).toBe(false);
    expect(new Set(PRESETS.map((p) => p.id)).size).toBe(PRESETS.length);
  });
  it("quotes FWD addresses with spaces", () => {
    expect(fwdData("udp", "1.1.1.1")).toBe("udp 1.1.1.1");
    expect(fwdData("tls", "tls://dns.google (8.8.8.8)")).toBe('tls "tls://dns.google (8.8.8.8)"');
  });
});

describe("query links", () => {
  it("filters the query log by client or group", () => {
    expect(queryLogLink({ client: "e2e Loopback" })).toBe("/querylog?client=e2e+Loopback");
    expect(queryLogLink({ group: "lab-*" })).toBe("/querylog?group=lab-*");
  });
  it("presets the checker to an address or a ClientID", () => {
    expect(checkLink({ name: "A", ids: ["aa:bb:cc:dd:ee:ff", "192.168.1.20"] })).toBe("/filtering/check?client=192.168.1.20");
    expect(checkLink({ name: "A", ids: ["fd00::5"] })).toBe("/filtering/check?client=fd00%3A%3A5");
    expect(checkLink({ name: "X", ids: ["aa:bb:cc:dd:ee:ff"] }, [{ ip: "10.0.0.9", client: "X" }])).toBe("/filtering/check?client=10.0.0.9");
    expect(checkLink({ name: "A", ids: ["192.168.50.0/24"] })).toBe("/filtering/check?client=192.168.50.0");
    expect(checkLink({ name: "A", ids: ["kids-tablet"] })).toBe("/filtering/check?client_id=kids-tablet");
    expect(checkLink({ name: "A", ids: ["aa:bb:cc:dd:ee:ff", "host:pc.lan"] })).toBeNull();
  });
});

describe("labels", () => {
  const t = i18n.t.bind(i18n);
  it("names service categories", () => {
    expect([groupLabel("ai", t), groupLabel("cdn", t), groupLabel("social_network", t), groupLabel("my_own_group", t)]).toEqual(["AI", "CDN", "Social networks", "My own group"]);
  });

  it("names blocking modes", () => {
    expect([blockingModeName("null_ip", t), blockingModeName("nxdomain", t), blockingModeName(undefined, t)]).toEqual(["Null address", "NXDOMAIN", "Default"]);
  });

  it("uses the singular for one list, rule or service", () => {
    expect(policySummary({ lists: [1], rules: ["||x^"], blocked_services: { ids: ["steam"] } }, t)).toEqual(["1 list", "1 rule", "1 service blocked"]);
    expect(policySummary({ lists: [1, 2], rules: ["||x^", "||y^"], blocked_services: { ids: ["a", "b"] } }, t)).toEqual(["2 lists", "2 rules", "2 services blocked"]);
  });
});

describe("DHCP display", () => {
  it("writes hardware addresses in lowercase with colons", () => {
    expect(formatMac("00-0C-29-12-34-56")).toBe("00:0c:29:12:34:56");
    expect(formatMac("aa:bb:cc:00:10:70")).toBe("aa:bb:cc:00:10:70");
    expect(formatMac("not a mac")).toBe("not a mac");
  });

  it("shows a subnet mask as a prefix length", () => {
    expect(prefixLength("255.255.255.0")).toBe("/24");
    expect(prefixLength("255.255.0.0")).toBe("/16");
    expect(prefixLength("255.255.255.255")).toBe("/32");
    expect(prefixLength("255.0.255.0")).toBe("255.0.255.0");
  });
});
