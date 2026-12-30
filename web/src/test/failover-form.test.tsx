import { MantineProvider } from "@mantine/core";
import { render, screen } from "@testing-library/react";
import "../i18n";
import type { FailoverAddress } from "../pages/zones/recordkinds/codec";
import { FailoverAddressForm, type Suggestions } from "../pages/zones/recordkinds/forms";
import { kindOf } from "../pages/zones/recordkinds/registry";

const kind = kindOf("Failover.Address")!;
const record = (healthCheck: string): FailoverAddress => ({ primary: [], secondary: [], serverDown: [], healthCheck, healthCheckUrl: "", allowTxtStatus: false, extra: {} });
const suggestions = (loaded: boolean): Suggestions => ({ loaded, healthChecks: [{ name: "tcp80", type: "tcp" }], blockLists: [], countryGroups: [], continentGroups: [] });

function show(healthCheck: string, loaded = true) {
  render(
    <MantineProvider>
      <FailoverAddressForm value={record(healthCheck)} onChange={() => {}} kind={kind} suggestions={suggestions(loaded)} />
    </MantineProvider>,
  );
}

describe("the Failover form", () => {
  it("flags a health check that the settings do not define", () => {
    show("tcp8006");
    expect(screen.getByText(/No health check of this name is defined/)).toBeInTheDocument();
  });

  it("accepts a defined health check, an empty one, and any name before the settings are fetched", () => {
    show("tcp80");
    expect(screen.queryByText(/No health check of this name is defined/)).toBeNull();
    show("");
    show("tcp8006", false);
    expect(screen.queryByText(/No health check of this name is defined/)).toBeNull();
  });
});
