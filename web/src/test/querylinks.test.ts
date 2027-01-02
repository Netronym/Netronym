import { deviceLink, queryLogLink, suspectQueriesLink } from "../components/querylinks";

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

describe("suspect links", () => {
  it("filters the blocked queries of a name, of one device when given", () => {
    expect(suspectQueriesLink("x.test")).toBe("/querylog?name=x.test&kind=blocked");
    expect(suspectQueriesLink("x.test", "192.0.2.0")).toBe("/querylog?client=192.0.2.0&name=x.test&kind=blocked");
  });

  it("links a device by its address, encoded", () => {
    expect(deviceLink("192.0.2.7")).toBe("/devices/192.0.2.7");
    expect(deviceLink("2001:db8::1a")).toBe("/devices/2001%3Adb8%3A%3A1a");
  });
});
