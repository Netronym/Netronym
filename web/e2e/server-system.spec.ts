import { expect, test } from "@playwright/test";
import { readFileSync } from "node:fs";
import { login } from "./helpers";

test("system page: probes, the watchdog and the support package", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  const main = page.getByRole("main");
  const link = page.getByRole("link", { name: "System", exact: true });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page.getByRole("heading", { name: "System", exact: true })).toBeVisible();

  // Probe now: the UDP and TCP listeners answer their own probe.
  await main.getByRole("button", { name: "Probe now" }).click();
  const table = main.getByTestId("probe-table");
  const udp = table.getByTestId("probe-row").filter({ hasText: "UDP" }).filter({ hasText: "127.0.0.1:5399" });
  const tcp = table.getByTestId("probe-row").filter({ hasText: "TCP" }).filter({ hasText: "127.0.0.1:5399" });
  await expect(udp).toContainText("OK");
  await expect(tcp).toContainText("OK");

  const dog = main.getByTestId("watchdog-card");
  await expect(dog).toContainText("restart");
  await expect(dog).toContainText("Restarts in the last hour");

  // The support package: a gzip archive, with and without the log.
  for (const withLogs of [true, false]) {
    await main.getByRole("button", { name: "Support package" }).click();
    const dialog = page.getByRole("dialog");
    const logs = dialog.getByLabel("Include recent server log lines");
    if (!withLogs) await logs.uncheck();
    else await expect(logs).toBeChecked();
    const download = page.waitForEvent("download");
    await dialog.getByRole("button", { name: "Download" }).click();
    const file = await download;
    expect(file.suggestedFilename()).toMatch(/^netronym-support-.*\.tar\.gz$/);
    const path = await file.path();
    const bytes = readFileSync(path);
    expect(bytes[0]).toBe(0x1f);
    expect(bytes[1]).toBe(0x8b);
    await expect(dialog).toBeHidden();
  }
});
