import { noUsableListener } from "../components/setupguide";

describe("noUsableListener", () => {
  it("is true when every listener is loopback or off port 53", () => {
    expect(noUsableListener(["127.0.0.1:5399"])).toBe(true);
    expect(noUsableListener(["127.0.0.1:53", "[::1]:53"])).toBe(true);
    expect(noUsableListener(["192.0.2.1:5353", "127.0.0.1:53"])).toBe(true);
  });

  it("is false when one listener is a non-loopback address on port 53", () => {
    expect(noUsableListener(["0.0.0.0:53"])).toBe(false);
    expect(noUsableListener(["[::]:53", "127.0.0.1:5399"])).toBe(false);
    expect(noUsableListener(["192.0.2.1:53"])).toBe(false);
  });

  it("has nothing to warn about without listeners", () => {
    expect(noUsableListener([])).toBe(false);
  });
});
