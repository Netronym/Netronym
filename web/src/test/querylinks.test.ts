import { queryLogLink } from "../components/querylinks";

describe("queryLogLink", () => {
  it("filters by client, group and name", () => {
    expect(queryLogLink({ name: "a.test", client: "192.0.2.1" })).toBe("/querylog?client=192.0.2.1&name=a.test");
    expect(queryLogLink({ group: "kids" })).toBe("/querylog?group=kids");
  });

  it("filters by kind, upstream and response code", () => {
    expect(queryLogLink({ kind: "blocked" })).toBe("/querylog?kind=blocked");
    expect(queryLogLink({ kind: "recursive", upstream: "1.1.1.1:53", rcode: "NXDOMAIN" })).toBe("/querylog?kind=recursive&upstream=1.1.1.1%3A53&rcode=NXDOMAIN");
  });
});
