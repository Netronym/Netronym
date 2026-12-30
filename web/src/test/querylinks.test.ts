import { queryLogLink } from "../components/querylinks";

describe("queryLogLink", () => {
  it("filters by client, group and name", () => {
    expect(queryLogLink({ name: "a.test", client: "192.0.2.1" })).toBe("/querylog?client=192.0.2.1&name=a.test");
    expect(queryLogLink({ group: "kids" })).toBe("/querylog?group=kids");
  });
});
