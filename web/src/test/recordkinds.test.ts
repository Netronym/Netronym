import { hasComments, parseJsonc, stripJsonComments } from "../components/jsonc";
import { CODECS, parseForm, serializeForm } from "../pages/zones/recordkinds/codec";
import { kindByLabel, kindOf, kindOfRecord, RECORD_KINDS, recordTypeLabel, UNKNOWN_LABEL } from "../pages/zones/recordkinds/registry";
import { RECORD_KIND_IDS } from "./recordkind-ids";
import { TEMPLATES } from "./recordkind-templates";

const json = (s: string) => JSON.parse(s) as unknown;

describe("the record kinds", () => {
  it("has a form for the 14 classes, each with a template from the Rust record kinds", () => {
    expect(RECORD_KINDS).toHaveLength(14);
    for (const k of RECORD_KINDS) expect(TEMPLATES[k.classPath], k.classPath).toBeDefined();
  });

  it("finds a kind by class path in any case, and knows nothing of Split Horizon or Auto PTR", () => {
    expect(kindOf("failover.address")?.form).toBe("failover-address");
    expect(kindOf("splithorizon.simpleaddress")).toBeUndefined();
    expect(kindOf("AutoPtr.App")).toBeUndefined();
    expect(kindOf("Nope.App")).toBeUndefined();
    expect(kindOfRecord(" failover ", "Failover.Address")?.id).toBe("failover_address");
    expect(kindOfRecord("Other", "Failover.Address")).toBeUndefined();
  });

  it("has the ids the server has, each once", () => {
    expect(RECORD_KINDS.map((k) => k.id)).toEqual(RECORD_KIND_IDS);
    expect(new Set(RECORD_KIND_IDS).size).toBe(RECORD_KIND_IDS.length);
  });

  it("names each kind as its own record type", () => {
    expect(kindByLabel("failover address")?.id).toBe("failover_address");
    expect(kindByLabel(" WILD IP ")?.id).toBe("wild_ip");
    expect(kindByLabel("APP")).toBeUndefined();
    expect(recordTypeLabel({ type: "APP", kind: "wrr_address" })).toBe("Weighted round robin address");
    expect(recordTypeLabel({ type: "APP" })).toBe(UNKNOWN_LABEL);
    expect(recordTypeLabel({ type: "APP", kind: "nope" })).toBe(UNKNOWN_LABEL);
    expect(recordTypeLabel({ type: "MX", kind: null })).toBe("MX");
  });
});

describe("record data forms", () => {
  it("shows every template and writes it back unchanged", () => {
    for (const k of RECORD_KINDS) {
      const template = TEMPLATES[k.classPath];
      const form = parseForm(k.form, template);
      expect(form, k.classPath).not.toBeNull();
      const back = serializeForm(k.form, form as never);
      if (template === "") expect(back).toBe("");
      else expect(json(back), k.classPath).toEqual(json(template));
      // And once more: the written data shows the same form.
      expect(parseForm(k.form, back), k.classPath).toEqual(form);
    }
  });

  it("round-trips edited values", () => {
    const wrr = CODECS["wrr-address"].parse(TEMPLATES["WeightedRoundRobin.Address"])!;
    wrr.ipv4.push({ target: "3.3.3.3", weight: 7, enabled: false, extra: {} });
    expect(CODECS["wrr-address"].parse(CODECS["wrr-address"].serialize(wrr))).toEqual(wrr);
  });

  it("keeps keys the form does not know", () => {
    const data = '{"ipv4Addresses": [{"address": "1.1.1.1", "weight": 1, "enabled": true, "note": "x"}], "future": {"a": 1}}';
    const f = parseForm("wrr-address", data)!;
    expect(json(serializeForm("wrr-address", f))).toEqual({
      ipv4Addresses: [{ address: "1.1.1.1", weight: 1, enabled: true, note: "x" }],
      future: { a: 1 },
    });
    const sites = parseForm("geo-distance-address", '[{"name": "a", "lat": 1.5, "long": "2", "addresses": ["1.1.1.1"], "tag": 1}]')!;
    expect(sites.sites[0].lat).toBe("1.5");
    expect(json(serializeForm("geo-distance-address", sites))).toEqual([{ name: "a", lat: "1.5", long: "2", addresses: ["1.1.1.1"], tag: 1 }]);
  });

  it("keeps the order of Geo entries", () => {
    const geo = parseForm("geo-address", TEMPLATES["GeoCountry.Address"])!;
    expect(geo.rows.map((r) => r.key)).toEqual(["IN", "AS1234", "custom-group", "default"]);
    expect(Object.keys(json(serializeForm("geo-address", geo)) as object)).toEqual(["IN", "AS1234", "custom-group", "default"]);
    geo.rows.reverse();
    expect(Object.keys(json(serializeForm("geo-address", geo)) as object)).toEqual(["default", "custom-group", "AS1234", "IN"]);
  });

  it("writes the Failover CNAME strings and leaves out what is empty", () => {
    const f = parseForm("failover-cname", TEMPLATE_FAILOVER_CNAME)!;
    expect(f.primary).toBe("in.example.org");
    f.serverDown = "";
    f.healthCheckUrl = "";
    const out = json(serializeForm("failover-cname", f)) as Record<string, unknown>;
    expect(out.primary).toBe("in.example.org");
    expect("serverDown" in out).toBe(false);
    expect("healthCheckUrl" in out).toBe(false);
    const a = CODECS["failover-address"].empty();
    a.healthCheck = "ping";
    a.primary = ["192.0.2.1"];
    expect(json(serializeForm("failover-address", a))).toEqual({ primary: ["192.0.2.1"], secondary: [], healthCheck: "ping", allowTxtStatus: false });
  });

  it("writes empty Wild IP data as nothing, and NO DATA types in capitals", () => {
    expect(serializeForm("wildip", parseForm("wildip", "")!)).toBe("");
    // An empty list answers nothing (no list: any address), so an edit keeps it; a list
    // emptied in the form is no list.
    const none = parseForm("wildip", '{"allowedNetworks": []}')!;
    expect(json(serializeForm("wildip", none))).toEqual({ allowedNetworks: [] });
    expect(json(serializeForm("wildip", parseForm("wildip", '{"allowedNetworks": [], "x": 1}')!))).toEqual({ allowedNetworks: [], x: 1 });
    expect(serializeForm("wildip", parseForm("wildip", '{"allowedNetworks": null}')!)).toBe("");
    const some = parseForm("wildip", '{"allowedNetworks": ["192.0.2.0/24"]}')!;
    some.allowedNetworks = [];
    expect(serializeForm("wildip", some)).toBe("");
    expect(parseForm("wildip", '{"allowedNetworks": ["192.0.2.0/24"]}')!.allowedNetworks).toEqual(["192.0.2.0/24"]);
    const n = CODECS.nodata.empty();
    n.blockedTypes = ["aaaa", " Any "];
    expect(json(serializeForm("nodata", n))).toEqual({ blockedTypes: ["AAAA", "ANY"] });
    expect(serializeForm("wimd", parseForm("wimd", "")!)).toBe("");
  });

  it("refuses data it cannot show", () => {
    expect(parseForm("wrr-address", '{"ipv4Addresses": [{"address": "1.1.1.1", "weight": "x"}]}')).toBeNull();
    expect(parseForm("wrr-address", "[1]")).toBeNull();
    expect(parseForm("wrr-address", "{ oops")).toBeNull();
    expect(parseForm("geo-address", '{"IN": "1.1.1.1"}')).toBeNull();
    expect(parseForm("geo-cname", '{"IN": ["a"]}')).toBeNull();
    expect(parseForm("failover-address", '{"primary": "1.1.1.1"}')).toBeNull();
    expect(parseForm("geo-distance-address", '{"name": "x"}')).toBeNull();
  });

  it("reads data with comments, which writing drops", () => {
    const data = '{\n  // two addresses\n  "dnsBlockLists": ["a", /* b */ "c"]\n}';
    expect(parseForm("dnsbl", data)!.lists).toEqual(["a", "c"]);
    expect(hasComments(data)).toBe(true);
    expect(hasComments('{"url": "http://x//y"}')).toBe(false);
    expect(stripJsonComments(serializeForm("dnsbl", parseForm("dnsbl", data)!))).toBe(serializeForm("dnsbl", parseForm("dnsbl", data)!));
    expect(parseJsonc("  ")).toEqual({});
    expect(parseJsonc("{ oops")).toBeUndefined();
  });
});

const TEMPLATE_FAILOVER_CNAME = TEMPLATES["Failover.CNAME"];
