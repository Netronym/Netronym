import { expect, test } from "@playwright/test";
import { askDns, login } from "./helpers";

test("unusual activity: a storm is found, explained, acknowledged, muted and relearned", async ({ page }) => {
  test.setTimeout(90_000);
  // The storm counts one calendar minute: start early in it.
  const second = new Date().getSeconds();
  if (second > 40) await page.waitForTimeout((62 - second) * 1000);
  // One name asked 40 times: the storm counts answers, and the dashboard's top list stays as
  // other tests expect it.
  await askDns(Array.from({ length: 40 }, () => "e2e-storm.invalid"));

  await login(page);
  const nav = page.getByRole("link", { name: /Unusual activity/ });
  await expect(async () => {
    await page.reload();
    await expect(page.getByTestId("anomalies-badge")).toBeVisible({ timeout: 2000 });
  }).toPass({ timeout: 40_000 });

  // The dashboard shows it too.
  await expect(page.getByTestId("anomalies-card")).toContainText("Many failed lookups");
  await nav.click();
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: "Unusual activity" })).toBeVisible();
  const table = main.getByRole("table", { name: "Unusual activity" });
  const row = table.getByRole("row").filter({ hasText: "127.0.0.1" });
  await expect(row).toContainText("Many failed lookups");

  await row.getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("anomaly-why");
  await expect(why).toContainText("NXDOMAIN");
  await expect(why.getByRole("link", { name: "e2e-storm.invalid" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Acknowledge: it leaves Open and shows under Acknowledged.
  await row.getByRole("button", { name: "Acknowledge" }).click();
  await expect(main.getByText("Nothing unusual.")).toBeVisible();
  await main.getByText("Acknowledged", { exact: true }).click();
  const acked = table.getByRole("row").filter({ hasText: "127.0.0.1" });
  await expect(acked).toContainText("acknowledged by admin");
  await expect(page.getByTestId("anomalies-badge")).toHaveCount(0);

  // Mute: kinds prefilled with this finding's.
  await acked.getByRole("button", { name: "Mute…" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Name" }).fill("e2e mute");
  await expect(dialog.getByText("Many failed lookups (NXDOMAIN storm)")).toBeVisible();
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  // The page's own alerts stay: only the toasts are waited for.
  await expect(page.locator(".mantine-Notifications-root").getByRole("alert")).toHaveCount(0, { timeout: 15_000 });
  const mutes = main.getByTestId("anomaly-mutes");
  await expect(mutes).toContainText("e2e mute");
  await expect(mutes).toContainText("127.0.0.1");
  await mutes.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(mutes).toContainText("No mutes.");

  // Relearn: confirm, and the result shows.
  await acked.getByRole("button", { name: "Relearn" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Relearn" }).click();
  await expect(page.getByTestId("relearn-result")).toContainText("baselines");
  await page.getByRole("dialog").getByRole("button", { name: "Close" }).click();
});
