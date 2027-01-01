import { expect, test } from "@playwright/test";
import { askDns, login } from "./helpers";

// Names sort after "www" and are asked once, so the dashboard specs' top lists keep their entries.
const NAMES = Array.from({ length: 5 }, (_, i) => `zz-host-${i}.e2e-visuals.invalid`);
const DOMAIN = "e2e-visuals.invalid";
let asked = false;
async function seed() {
  if (asked) return;
  asked = true;
  await askDns(NAMES);
}

test("visuals render with data", async ({ page }) => {
  await seed();
  await login(page);
  const flow = (await (await page.request.get("/api/v1/stats/flow?span=hour")).json()) as { flows: { kind: string }[] };
  const kind = flow.flows[0].kind;

  await page.getByRole("navigation").getByRole("link", { name: "Visuals" }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: "Visuals" })).toBeVisible();

  // Rhythm: the grid has cells, and its table shows this hour's queries.
  await expect(main.locator("svg rect").first()).toBeVisible();
  expect(await main.locator("svg rect[aria-label]").count()).toBeGreaterThan(100);
  await main.getByLabel("Show as table").check({ force: true });
  const table = main.getByRole("table", { name: "Rhythm" });
  // The queries may be counted in the hour before when the hour turned while the test ran.
  await expect(async () => {
    const hour = new Date().getHours();
    const rows = table.locator("tbody tr");
    const count = async (row: number, col: number) => Number((await rows.nth(row).locator("td").nth(col).innerText()).replace(/,/g, "")) || 0;
    const last = (await rows.count()) - 1;
    const recent = (await count(last, hour)) + (hour > 0 ? await count(last, hour - 1) : last > 0 ? await count(last - 1, 23) : 0);
    expect(recent).toBeGreaterThanOrEqual(5);
  }).toPass({ timeout: 10_000 });

  // Flow: a Sankey with the kind, and its table of links.
  await main.getByRole("tab", { name: "Flow" }).click();
  const sankey = main.getByLabel("Query flow");
  await expect(sankey.getByText(kind, { exact: true }).first()).toBeVisible();
  await main.getByText("Hour", { exact: true }).click();
  await main.getByLabel("Show as table").check({ force: true });
  await expect(main.getByRole("table", { name: "Query flow" })).toContainText(kind);
  await expect(main.getByRole("table", { name: "Query flow" }).getByRole("row").nth(1)).toContainText(/\d/);

  // Traffic map: tiles, and the table names the queried domain.
  await main.getByRole("tab", { name: "Traffic map" }).click();
  await expect(main.locator('[aria-label="Traffic map"]')).toBeVisible();
  await main.getByLabel("Show as table").check({ force: true });
  await expect(main.getByRole("table", { name: "Traffic map" }).getByRole("row").filter({ hasText: DOMAIN }).first()).toBeVisible();
});

test("empty states", async ({ page }) => {
  await login(page);
  await page.goto("/visuals");
  const main = page.getByRole("main");
  await main.getByText("Name", { exact: true }).click();
  await main.getByRole("textbox", { name: "Name" }).fill("never-asked.invalid");
  await expect(main.getByText("Nothing recorded for this period.")).toBeVisible();

  await page.goto("/devices/192.0.2.123");
  await expect(main.getByRole("heading", { name: /Activity of/ })).toBeVisible();
  await expect(main.getByText("Nothing recorded for this period.")).toBeVisible();
  await expect(main.getByText("No queries from this device in this period.")).toBeVisible();
});

test("device page timeline", async ({ page }) => {
  await seed();
  await login(page);
  await page.goto("/devices/127.0.0.1");
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: /Activity of/ })).toBeVisible();
  await expect(main.getByRole("link", { name: DOMAIN })).toBeVisible();
  await main.getByLabel("Show as table").last().check({ force: true });
  const table = main.getByRole("table", { name: "Activity by domain" });
  await expect(table.getByRole("row").filter({ hasText: DOMAIN })).toBeVisible();
});

test("wall display rotates", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  await page.goto("/wall?panels=kpi,map&every=5");
  await expect(page.getByTestId("wall")).toBeVisible();
  await expect(page.getByRole("link", { name: "Dashboard" })).toHaveCount(0);
  const panel = page.locator("[data-panel]");
  await expect(panel).toHaveAttribute("data-panel", "kpi");
  await expect(panel).toHaveAttribute("data-panel", "map", { timeout: 8_000 });

  await page.keyboard.press("Space");
  await expect(page.getByTestId("wall").getByText("Paused", { exact: true })).toBeVisible();
  await page.waitForTimeout(7_000);
  await expect(panel).toHaveAttribute("data-panel", "map");
  await page.keyboard.press("ArrowRight");
  await expect(panel).toHaveAttribute("data-panel", "kpi");

  await page.keyboard.press("Escape");
  await expect(page).toHaveURL(/\/$/);
});
