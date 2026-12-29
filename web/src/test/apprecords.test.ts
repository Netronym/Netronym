import { hasComments, parseJsonc, stripJsonComments } from "../components/jsonc";
import { CODECS, parseForm, serializeForm } from "../pages/zones/apprecords/codec";
import { kindOf, RECORD_KINDS } from "../pages/zones/apprecords/registry";
import { TEMPLATES } from "./apprecord-templates";

const json = (s: string) => JSON.parse(s) as unknown;

describe("the record kinds", () => {
  it("has a form for the 17 classes, each with a template from the Rust apps", () => {
    expect(RECORD_KINDS).toHaveLength(17);
    for (const k of RECORD_KINDS) expect(TEMPLATES[k.classPath], k.classPath).toBeDefined();
  });

  it("finds a kind by class path in any case, and knows the retired ones", () => {
    expect(kindOf("splithorizon.simpleaddress")?.retired).toBe(true);
    expect(kindOf("AutoPtr.App")?.retired).toBe(true);
    expect(kindOf("failover.address")?.form).toBe("failover-address");
    expect(kindOf("Failover.Address")?.retired).toBeUndefined();
    expect(kindOf("Nope.App")).toBeUndefined();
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

  it("keeps the order of Geo and Split Horizon entries", () => {
    const geo = parseForm("geo-address", TEMPLATES["GeoCountry.Address"])!;
    expect(geo.rows.map((r) => r.key)).toEqual(["IN", "AS1234", "custom-group", "default"]);
    expect(Object.keys(json(serializeForm("geo-address", geo)) as object)).toEqual(["IN", "AS1234", "custom-group", "default"]);
    const sh = parseForm("sh-cname", TEMPLATES["SplitHorizon.SimpleCNAME"])!;
    sh.rows.reverse();
    expect(Object.keys(json(serializeForm("sh-cname", sh)) as object)).toEqual(["10.0.0.0/8", "custom-networks", "private", "public"]);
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
