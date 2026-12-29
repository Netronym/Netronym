import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

// The server runs in the same container as the browser tests (scripts/ui-e2e.sh), so it can
// read the fixture where the tests see it.
const LEASES = join(process.cwd(), "e2e", "fixtures", "dhcp.leases");

test("device names: a lease file source, its test, status and names", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Device names" }).click();
  await expect(main.getByRole("switch", { name: "Use the names devices announce over mDNS" })).toBeChecked();
  await expect(main.getByText("No sources yet.")).toBeVisible();

  await main.getByRole("button", { name: "Add a source" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("fixture");
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "Lease file" }).click();
  await dialog.getByRole("textbox", { name: /^File/ }).fill(LEASES);
  await dialog.getByRole("button", { name: "Test" }).click();
  const result = dialog.getByTestId("source-test-result");
  await expect(result).toContainText("3 devices found");
  await expect(result).toContainText("e2e-printer");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await dismissNotifications(page);

  const row = main.getByTestId("client-source").filter({ hasText: "fixture" });
  await expect(row).toContainText("Lease file");
  await expect(row.getByTestId("client-source-status")).toContainText("3 devices, read", { timeout: 15_000 });

  // The names show on the Clients page, with the source that gave them.
  await page.getByRole("link", { name: "Clients" }).click();
  const table = page.getByRole("table", { name: "Seen on the network" });
  const printer = table.getByRole("row").filter({ hasText: "192.168.77.10" });
  await expect(printer).toContainText("e2e-printer");
  await expect(printer).toContainText("02:00:5e:10:00:01");
  await expect(printer.getByTestId("name-source")).toHaveText("Lease file (fixture)");

  // Clean up for the other tests.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Device names" }).click();
  await row.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No sources yet.")).toBeVisible();
});

test("device names: renaming a source with a saved secret keeps the secret", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Device names" }).click();
  await expect(main.getByText("No sources yet.")).toBeVisible();

  // Switched off, so nothing is read from the made-up address.
  await main.getByRole("button", { name: "Add a source" }).click();
  let dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("dns-one");
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "Technitium DNS Server" }).click();
  await dialog.getByRole("switch", { name: "Enabled" }).uncheck();
  await dialog.getByRole("textbox", { name: /^Address/ }).fill("http://192.0.2.2:5380");
  await dialog.getByLabel("API token").fill("e2e-secret-token");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await dismissNotifications(page);
  await expect(main.getByTestId("client-source").filter({ hasText: "dns-one" })).toBeVisible();

  // Rename it, leaving the token as shown (********).
  await main.getByTestId("client-source").filter({ hasText: "dns-one" }).getByRole("button", { name: "Edit" }).click();
  dialog = page.getByRole("dialog");
  await expect(dialog.getByText("Saved; ******** keeps it")).toBeVisible();
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("dns-two");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await dismissNotifications(page);
  await expect(main.getByTestId("client-source").filter({ hasText: "dns-two" })).toBeVisible();
  await expect(main.getByTestId("client-source").filter({ hasText: "dns-one" })).toHaveCount(0);

  // The token went along: the edit dialog still shows a saved secret.
  await main.getByTestId("client-source").filter({ hasText: "dns-two" }).getByRole("button", { name: "Edit" }).click();
  await expect(page.getByRole("dialog").getByText("Saved; ******** keeps it")).toBeVisible();
  await page.getByRole("dialog").getByRole("button", { name: "Cancel" }).click();

  await main.getByTestId("client-source").filter({ hasText: "dns-two" }).getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No sources yet.")).toBeVisible();
});
