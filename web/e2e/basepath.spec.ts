import { expect, test } from "@playwright/test";
import { PASSWORD } from "./helpers";

// A second server (scripts/ui-e2e.sh) serves the UI under [http] base_path = "/netronym", as
// behind a reverse proxy that passes the path on.
const BASE = process.env.NETRONYM_BASEPATH_URL;

test("the UI works under a base path", async ({ page }) => {
  test.skip(!BASE, "NETRONYM_BASEPATH_URL is not set");
  const outside: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.origin === new URL(BASE!).origin && !u.pathname.startsWith("/netronym/")) outside.push(u.pathname);
  });
  await page.goto(`${BASE}/netronym/`);
  await expect(page).toHaveURL(/\/netronym\/setup$/);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Repeat the password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create the administrator" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  // The live query log (an EventSource) also stays under the base path.
  await page.getByRole("link", { name: "Query log" }).click();
  await page.getByRole("switch", { name: "Live" }).check({ force: true });
  const asked = await page.request.post(`${BASE}/netronym/api/v1/tools/dns-query`, { data: { server: "this", name: "live.bp.test" } });
  expect(asked.status()).toBe(200);
  await expect(page.getByTestId("querylog-row").filter({ hasText: "live.bp.test" })).toHaveCount(1, { timeout: 5000 });
  await page.getByRole("link", { name: "Zones" }).click();
  await expect(page).toHaveURL(/\/netronym\/zones$/);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Zones" })).toBeVisible();
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/netronym\/login$/);
  expect(outside).toEqual([]);
});
