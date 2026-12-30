import spec from "../../../crates/netronym-api/openapi.json";
import { CLASSES, CLASS_ICON, CLASS_LABEL, reasonText } from "../components/device";

// What the server can say, from its API description (the generated type is a union of the same).
const SERVER_CLASSES: string[] = (spec.components.schemas as unknown as Record<string, { enum: string[] }>).DeviceClass.enum;

// Echoes the English text with the values filled in, as i18next does without a translation.
const t = ((key: string, vars?: Record<string, unknown>) => key.replace(/\{\{(\w+)\}\}/g, (_, k: string) => String(vars?.[k]))) as never;

describe("device classes", () => {
  it("have an icon and a label for every class the server knows", () => {
    expect(SERVER_CLASSES.length).toBeGreaterThan(20);
    for (const c of SERVER_CLASSES) {
      expect(CLASS_ICON, c).toHaveProperty(c);
      expect(CLASS_LABEL, c).toHaveProperty(c);
    }
    expect(Object.keys(CLASS_ICON).sort()).toEqual([...SERVER_CLASSES].sort());
    expect(Object.keys(CLASS_LABEL).sort()).toEqual([...SERVER_CLASSES].sort());
  });
  it("offer everything but unknown to choose from", () => {
    expect(CLASSES).not.toContain("unknown");
    expect(CLASSES.length).toBe(SERVER_CLASSES.length - 1);
  });
});

describe("reasonText", () => {
  it("writes each kind of reason as a sentence with its points", () => {
    expect(reasonText({ kind: "domain", value: "roku.com", points: 0.32, queries: 132 }, t)).toBe("Asks for roku.com (132 queries) · +0.32");
    expect(reasonText({ kind: "vendor", value: "Roku, Inc (08:05:81)", points: 0.25 }, t)).toBe("MAC vendor Roku, Inc (08:05:81) · +0.25");
    expect(reasonText({ kind: "name", value: "Roku-Ultra", points: 0.15 }, t)).toBe("Announces the name Roku-Ultra · +0.15");
    expect(reasonText({ kind: "vendor_mismatch", value: "Samsung Electronics", points: 0 }, t)).toBe("Its MAC vendor is Samsung Electronics, not this product's maker: score halved");
  });
});
