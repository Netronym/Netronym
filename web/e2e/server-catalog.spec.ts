import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

// Runs after filtering.spec.ts (first-run setup) because of its name. The server's [catalog]
// points at web/e2e/fixtures/catalog; the first refresh runs right after start.
test("catalogs: browse and add a list, a catalog service in the picker", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  await page.getByRole("link", { name: "Filter lists" }).click();
  // The empty state offers it too.
  await page.getByRole("button", { name: "Browse lists" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Browse lists" });
  const rows = dialog.getByTestId("catalog-row");

  // The downloaded fixture layers over the built-in lists.
  await expect(async () => {
    await dialog.getByRole("button", { name: "Refresh" }).click();
    await expect(rows.filter({ hasText: "E2E Ads List" })).toHaveCount(1, { timeout: 3000 });
  }).toPass({ timeout: 30_000 });
  await expect(rows.filter({ hasText: "AdGuard DNS filter" }).first()).toBeVisible();

  await dialog.getByPlaceholder("Search lists").fill("E2E");
  await expect(rows).toHaveCount(2);
  await expect(dialog.getByText("E2E Old List")).toHaveCount(0);
  await dialog.getByRole("switch", { name: "Show deprecated" }).click();
  await expect(rows).toHaveCount(3);
  const old = rows.filter({ hasText: "E2E Old List" });
  await expect(old.getByText("Deprecated", { exact: true })).toBeVisible();
  await expect(old.getByTestId("catalog-own-location")).toContainText("https://lists.e2e.test/e2e-old-origin.txt");
  await dialog.getByRole("switch", { name: "Show deprecated" }).click();
  await dialog.getByLabel("Language").selectOption({ label: "German" });
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("E2E German List");
  await dialog.getByLabel("Language").selectOption({ label: "All languages" });
  await expect(rows).toHaveCount(2);

  const ads = rows.filter({ hasText: "E2E Ads List" });
  await expect(ads.getByRole("link", { name: "Homepage" })).toHaveAttribute("href", "https://example.org/e2e");

  await dialog.getByRole("button", { name: "Add E2E Ads List" }).click();
  await expect(page.getByText(/^Saved/).first()).toBeVisible();
  await expect(ads.getByText("Added")).toBeVisible();
  // A deprecated entry is added from the list's own location, not the (mirror) download URL.
  await dialog.getByRole("switch", { name: "Show deprecated" }).click();
  await dialog.getByRole("button", { name: "Add E2E Old List" }).click();
  await expect(old.getByText("Added")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);
  const table = page.getByRole("row").filter({ hasText: "E2E Ads List" });
  await expect(table).toContainText("https://lists.e2e.test/e2e-ads.txt");
  const oldTable = page.getByRole("row").filter({ hasText: "E2E Old List" });
  await expect(oldTable).toContainText("https://lists.e2e.test/e2e-old-origin.txt");
  // The (mirror) download URL is only the list's catalog mirror, never its address.
  await expect(oldTable.locator("details")).toContainText("https://lists.e2e.test/e2e-old-mirror.txt · catalog");
  const added = await (await page.request.get("/api/v1/filtering/lists")).json();
  expect(added.find((l: { url: string }) => l.url.includes("e2e-old")).url).toBe("https://lists.e2e.test/e2e-old-origin.txt");

  // The service catalog: our service, with its icon.
  await dismissNotifications(page);
  await page.getByRole("link", { name: "Blocked services" }).click();
  await page.getByPlaceholder("Search services").fill("E2E");
  const card = page.locator(".mantine-Card-root").filter({ hasText: "E2E Service" });
  await expect(card.getByRole("checkbox", { name: "E2E Service" })).toBeVisible();
  const icon = card.locator(`img[width="20"][height="20"]`);
  await expect(icon).toHaveCount(1);
  await expect(icon).toHaveAttribute("src", /^data:image\/svg\+xml;charset=utf-8,/);
  await expect(card.locator(`svg[width="20"][height="20"]`)).toHaveCount(0);

  // Clean up: other specs count lists.
  await page.getByRole("link", { name: "Filter lists" }).click();
  // While both exist, both rows match "E2E Ads List": delete the old one first.
  await oldTable.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(oldTable).toHaveCount(0);
  await table.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("row").filter({ hasText: "E2E Ads List" })).toHaveCount(0);
});
