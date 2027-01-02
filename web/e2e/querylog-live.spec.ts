import { expect, test } from "@playwright/test";
import { login } from "./helpers";

// The query log's Live switch follows the server over a server-sent event stream, and the
// dashboard hears about protection changes at once.

test("the query log follows new queries live, and pauses", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Query log" }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: "Query log" })).toBeVisible();
  // Playwright's hit test finds the switch's track over its hidden input; a click on it toggles the switch.
  await main.getByRole("switch", { name: "Live" }).check({ force: true });

  const query = (name: string) => page.request.post("/api/v1/tools/dns-query", { data: { server: "this", name } });
  expect((await query("live1.e2e.test")).status()).toBe(200);
  await expect(main.getByTestId("querylog-row").filter({ hasText: "live1.e2e.test" })).toHaveCount(1, { timeout: 5000 });

  await main.getByRole("button", { name: "Pause live view" }).click();
  expect((await query("live2.e2e.test")).status()).toBe(200);
  await page.waitForTimeout(2000);
  await expect(main.getByTestId("querylog-row").filter({ hasText: "live2.e2e.test" })).toHaveCount(0);
  await main.getByRole("button", { name: "Resume live view" }).click();
  await expect(main.getByTestId("querylog-row").filter({ hasText: "live2.e2e.test" })).toHaveCount(1, { timeout: 5000 });
  // Clearing the log empties the live view, and new queries (whose ids start over from the old ones) still show.
  await main.getByRole("button", { name: "Clear", exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByTestId("querylog-row")).toHaveCount(0, { timeout: 5000 });
  expect((await query("live3.e2e.test")).status()).toBe(200);
  await expect(main.getByTestId("querylog-row").filter({ hasText: "live3.e2e.test" })).toHaveCount(1, { timeout: 5000 });
  // Later specs look for their own names in the dashboard's top lists, which hold ten: leave none of ours.
  expect((await page.request.delete("/api/v1/stats")).status()).toBe(204);
});

test("a persistent client's rows show its name", async ({ page }) => {
  await login(page);
  const made = await page.request.post("/api/v1/filtering/clients", { data: { name: "e2e-named", ids: ["127.0.0.1"] } });
  expect(made.status()).toBe(201);
  try {
    expect((await page.request.post("/api/v1/tools/dns-query", { data: { server: "this", name: "named.e2e.test" } })).status()).toBe(200);
    await page.getByRole("link", { name: "Query log" }).click();
    const main = page.getByRole("main");
    const row = main.getByTestId("querylog-row").filter({ hasText: "named.e2e.test" });
    await expect(row).toHaveCount(1, { timeout: 5000 });
    await expect(row.getByRole("button", { name: "e2e-named" })).toBeVisible();
    await expect(row).toContainText("127.0.0.1");
  } finally {
    await page.request.delete("/api/v1/filtering/clients/e2e-named");
    await page.request.delete("/api/v1/stats");
  }
});

test("the dashboard shows a protection change without a reload", async ({ page }) => {
  await login(page);
  const card = page.locator("div.mantine-Card-root", { has: page.getByRole("heading", { name: "Protection" }) });
  await expect(card.getByText("Active", { exact: true })).toBeVisible();
  try {
    expect((await page.request.patch("/api/v1/filtering", { data: { protection: false } })).status()).toBe(200);
    await expect(card.getByText("Off", { exact: true })).toBeVisible({ timeout: 3000 });
  } finally {
    expect((await page.request.patch("/api/v1/filtering", { data: { protection: true } })).status()).toBe(200);
  }
  await expect(card.getByText("Active", { exact: true })).toBeVisible({ timeout: 3000 });
});
