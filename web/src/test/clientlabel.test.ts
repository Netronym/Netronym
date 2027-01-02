import { clientLabel, clientSecondary } from "../components/clientlabel";

const base = { client: "192.0.2.1" };

describe("clientLabel", () => {
  it("prefers a persistent client's name to everything", () => {
    const r = { ...base, client_name: "Kid phone", persistent: true, dns_client_id: "kid" };
    expect(clientLabel(r)).toBe("Kid phone");
    expect(clientSecondary(r)).toEqual(["192.0.2.1", "ClientID kid"]);
  });

  it("then the ClientID, then a name learned at run time, then the address", () => {
    expect(clientLabel({ ...base, client_name: "host", persistent: false, dns_client_id: "kid" })).toBe("kid");
    expect(clientLabel({ ...base, client_name: "host", persistent: false })).toBe("host");
    expect(clientLabel({ ...base, persistent: false })).toBe("192.0.2.1");
  });

  it("lists the address only when the label is not the address", () => {
    expect(clientSecondary({ ...base, persistent: false })).toEqual([]);
    expect(clientSecondary({ ...base, client_name: "host", persistent: false })).toEqual(["192.0.2.1"]);
    expect(clientSecondary({ ...base, persistent: false, dns_client_id: "kid" })).toEqual(["192.0.2.1"]);
  });
});
