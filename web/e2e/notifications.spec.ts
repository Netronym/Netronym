import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

test("notifications: a channel, its test message and a scope's notifications", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Notifications" }).click();
  await expect(main.getByText("No channels yet.")).toBeVisible();

  // A webhook nobody listens at: the test message fails and says why.
  await main.getByRole("button", { name: "Add a channel" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("Hook");
  await expect(dialog.getByRole("combobox", { name: "Type" })).toHaveValue("Webhook");
  await dialog.getByRole("textbox", { name: /^URL/ }).fill("http://127.0.0.1:9/hook");
  await dialog.getByRole("textbox", { name: "Headers" }).fill("Authorization: Bearer e2e-secret");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const row = main.getByTestId("notification-channel").filter({ hasText: "Hook" });
  await expect(row).toBeVisible();
  await dismissNotifications(page);
  await row.getByRole("button", { name: "Send test" }).click();
  await expect(page.getByText("Test failed")).toBeVisible();
  await dismissNotifications(page);

  // The saved secret shows hidden in the editor.
  await row.getByRole("button", { name: "Edit" }).click();
  await expect(dialog.getByRole("textbox", { name: "Headers" })).toHaveValue("Authorization: ********");
  await dialog.getByRole("button", { name: "Cancel" }).click();

  // A server message turned on for the channel.
  await main.getByRole("switch", { name: "Low disk space" }).check();
  await main.getByRole("combobox", { name: "Channels for low_disk" }).click();
  await page.getByRole("option", { name: "Hook" }).click();
  await main.getByRole("button", { name: "Save" }).first().click();
  await expect(page.getByText("Settings saved")).toBeVisible();
  await dismissNotifications(page);

  // A DHCP scope that notifies about new devices.
  await page.getByRole("link", { name: "DHCP" }).click();
  await page.getByRole("button", { name: "Add a scope" }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByRole("textbox", { name: /^Name/ }).fill("notify");
  await drawer.getByRole("textbox", { name: /^First address/ }).fill("192.168.88.100");
  await drawer.getByRole("textbox", { name: /^Last address/ }).fill("192.168.88.199");
  await drawer.getByRole("combobox", { name: "Notify about leases" }).click();
  await page.getByRole("option", { name: "New devices only" }).click();
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await main.getByRole("row", { name: /notify/ }).getByRole("button", { name: "Edit" }).click();
  await expect(drawer.getByRole("combobox", { name: "Notify about leases" })).toHaveValue("New devices only");
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await dismissNotifications(page);

  // Clean up for the other tests.
  await main.getByRole("row", { name: /notify/ }).getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No scopes yet.")).toBeVisible();
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Notifications" }).click();
  await main.getByRole("switch", { name: "Low disk space" }).uncheck();
  await main.getByRole("button", { name: "Save" }).first().click();
  await expect(page.getByText("Settings saved")).toBeVisible();
  await row.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No channels yet.")).toBeVisible();
});
