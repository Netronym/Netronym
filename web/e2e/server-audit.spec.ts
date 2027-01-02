import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

test("change history: a setting and a record are recorded with their difference", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  const main = page.getByRole("main");

  // A setting through the UI.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Cache" }).click();
  await main.getByLabel("Maximum entries").fill("4242");
  await main.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Settings saved")).toBeVisible();

  // A zone record.
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("audit.test");
  await page.getByRole("dialog").getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "audit.test." })).toBeVisible();
  await page.getByRole("button", { name: "Add a record" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("www");
  await dialog.getByRole("textbox", { name: "TTL" }).fill("300");
  await dialog.getByRole("textbox", { name: "Data" }).fill("192.0.2.77");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("192.0.2.77")).toBeVisible();
  await dismissNotifications(page);

  // The zone page's History button lists the zone's changes.
  await page.getByRole("link", { name: "History", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Change history" })).toBeVisible();
  const rows = main.getByTestId("audit-row");
  await expect(rows.filter({ hasText: "Added a record" })).toHaveCount(1);
  await expect(rows.filter({ hasText: "Changed settings" })).toHaveCount(0);

  // The whole history shows both, and the record's difference expands.
  await page.getByRole("link", { name: "Change history", exact: true }).click();
  await expect(rows.filter({ hasText: "Changed settings" }).first()).toBeVisible();
  const record = rows.filter({ hasText: "Added a record" }).first();
  await expect(record).toContainText("admin");
  await record.click();
  const detail = main.getByTestId("audit-detail").first();
  await expect(detail.getByTestId("record-line").first()).toContainText("+ www.audit.test. 300 IN A 192.0.2.77");
  await record.click();
  const setting = rows.filter({ hasText: "Changed settings" }).first();
  await setting.click();
  await expect(main.getByTestId("audit-detail").first()).toContainText("4242");
  await setting.click();

  // Filtering by kind.
  await main.getByRole("combobox", { name: "Kind of change" }).click();
  await page.getByRole("option", { name: "Zones" }).click();
  await expect(rows.filter({ hasText: "Changed settings" })).toHaveCount(0);
  await expect(rows.filter({ hasText: "Added a record" })).toHaveCount(1);

  // Export.
  const exported = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export" }).click();
  await page.getByRole("menuitem", { name: "CSV" }).click();
  const download = await exported;
  expect(download.suggestedFilename()).toBe("netronym-changes.csv");
});
