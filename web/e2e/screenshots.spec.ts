import { expect, test } from "@playwright/test";
import { login } from "./helpers";

// Not a check: captures the main pages for review when SCREENSHOTS=1.
test.skip(!process.env.SCREENSHOTS, "set SCREENSHOTS=1 to capture");

test("capture pages", async ({ page }) => {
  await login(page);
  for (const scheme of ["light", "dark"]) {
    await page.evaluate((s) => localStorage.setItem("mantine-color-scheme-value", s), scheme);
    for (const [name, path] of [
      ["dashboard", "/"],
      ["querylog", "/querylog"],
      ["lists", "/filtering/lists"],
      ["groups", "/filtering/groups"],
      ["services", "/filtering/services"],
      ["filter-settings", "/filtering/settings"],
      ["zones", "/zones"],
      ["settings", "/settings"],
      ["backup", "/settings/backup"],
      ["dns-client", "/tools/dns-client"],
      ["health-checks", "/settings?tab=health-checks"],
      ["geoip", "/settings?tab=geoip"],
      ["zone-aliases", "/zones?tab=aliases"],
      ["users", "/admin/users"],
      ["roles", "/admin/roles"],
      ["account", "/account"],
    ]) {
      await page.goto(path);
      await page.waitForLoadState("networkidle");
      await page.screenshot({ path: `test-results/shots/${name}-${scheme}.png`, fullPage: false });
    }
  }
  await page.goto("/filtering/groups");
  await page.waitForLoadState("networkidle");
  // Only when an earlier spec created a group.
  if ((await page.getByRole("button", { name: "Edit" }).count()) > 0) {
    await page.getByRole("button", { name: "Edit" }).first().click();
    await page.waitForTimeout(400);
    await page.screenshot({ path: "test-results/shots/group-editor-dark.png" });
  }
});
