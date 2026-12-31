import { agoText, dispositionName, latencyText, probeState, supportPackageUrl } from "../components/operations";

describe("operations helpers", () => {
  it("tells what a probe result is", () => {
    expect(probeState({ ok: true })).toBe("ok");
    expect(probeState({ ok: false })).toBe("failing");
    expect(probeState({ ok: null })).toBe("pending");
    expect(probeState({})).toBe("pending");
    expect(probeState({ skipped: "needs a PROXY protocol header", ok: null })).toBe("skipped");
    expect(probeState({ skipped: "x", ok: true })).toBe("skipped");
  });

  it("formats latency", () => {
    expect(latencyText(null)).toBe("—");
    expect(latencyText(3.24)).toBe("3.2 ms");
    expect(latencyText(120.4)).toBe("120 ms");
  });

  it("formats how long ago", () => {
    expect(agoText(null, 1000)).toBe("never");
    expect(agoText(990, 1000)).toBe("10 s ago");
    expect(agoText(1000 - 300, 1000)).toBe("5 min ago");
    expect(agoText(1000 - 7200, 1000)).toBe("2 h ago");
    expect(agoText(1000 - 3 * 86400, 1000)).toBe("3 d ago");
    expect(agoText(2000, 1000)).toBe("0 s ago");
  });

  it("builds the support package URL", () => {
    expect(supportPackageUrl(true, false)).toBe("/system/support-package?logs=true&addresses=pseudonymize");
    expect(supportPackageUrl(false, true)).toBe("/system/support-package?logs=false&addresses=keep");
  });

  it("reads the file name from the download header", () => {
    expect(dispositionName('attachment; filename="netronym-support-20260101-000000Z.tar.gz"')).toBe("netronym-support-20260101-000000Z.tar.gz");
    expect(dispositionName(null)).toBe("netronym-support.tar.gz");
    expect(dispositionName('attachment; filename="../x"')).toBe("netronym-support.tar.gz");
  });
});
