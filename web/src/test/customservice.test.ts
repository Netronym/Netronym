import { ruleError, ruleLines, rulesProblem, validServiceId } from "../components/customservice";

describe("ruleError", () => {
  it("accepts domains in both forms", () => {
    for (const ok of ["example.com", "||example.com^", " Sub.Example.COM. ", "xn--bcher-kva.de", "a_b.example"]) expect(ruleError(ok)).toBeNull();
  });

  it("refuses everything that is not a plain domain", () => {
    for (const bad of ["@@x.com", "x.com$important", "*.x.com", "1.2.3.4", "com", "0.0.0.0 x.com", "/x.com/", "||x.com", "bücher.de", "", "a..b"]) {
      expect(ruleError(bad), bad).not.toBeNull();
    }
  });
});

describe("rulesProblem", () => {
  it("names the first bad line and skips blank ones", () => {
    expect(rulesProblem("a.test\n\nb.test")).toBeNull();
    expect(rulesProblem("a.test\n\n*.b.test")?.[0]).toBe(3);
    expect(ruleLines(" a.test \n\nb.test\n")).toEqual(["a.test", "b.test"]);
  });
});

describe("validServiceId", () => {
  it("is lowercase letters, digits and underscores", () => {
    expect(validServiceId("my_site2")).toBe(true);
    for (const bad of ["YouTube", "", "a-b", "a b"]) expect(validServiceId(bad)).toBe(false);
  });
});
