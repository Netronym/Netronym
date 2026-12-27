import { expect, test } from "@playwright/test";
import { login } from "./helpers";

test("apps: install, APP record, configure, uninstall", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  const dialog = page.getByRole("dialog");

  await page.getByRole("link", { name: "Apps" }).click();
  const card = main.getByTestId("app-What Is My Dns");
  await expect(card).toContainText("APP records");
  await card.getByRole("button", { name: "Install" }).click();
  await expect(card).toContainText("installed");

  // An APP record answered by the app.
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("apps.test");
  await page.getByRole("button", { name: "Add zone" }).click();
  await expect(page.getByRole("heading", { name: "apps.test." })).toBeVisible();
  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("whoami");
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "APP", exact: true }).click();
  await dialog.getByRole("combobox", { name: "App" }).click();
  await page.getByRole("option", { name: "What Is My Dns" }).click();
  await expect(dialog.getByRole("combobox", { name: "Class" })).toHaveValue("WhatIsMyDns.App");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("WhatIsMyDns.App")).toBeVisible();

  await page.getByRole("link", { name: "DNS client" }).click();
  await expect(page.getByRole("heading", { name: "DNS client" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("whoami.apps.test");
  await page.getByRole("button", { name: "Query" }).click();
  await expect(main.getByText("NOERROR")).toBeVisible();
  await expect(main.getByText("127.0.0.1").first()).toBeVisible();

  // Configuration editor.
  await page.getByRole("link", { name: "Apps" }).click();
  await card.getByRole("button", { name: "Configure" }).click();
  await dialog.getByRole("textbox", { name: "Configuration" }).fill("{ oops");
  await expect(dialog.getByText(/Not valid JSON/)).toBeVisible();
  await dialog.getByRole("textbox", { name: "Configuration" }).fill("{}");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Configuration saved")).toBeVisible();

  // An app that needs a file: Geo Country without a MaxMind database is not running.
  const geo = main.getByTestId("app-Geo Country");
  await geo.getByRole("button", { name: "Install" }).click();
  await expect(geo).toContainText("not running");
  await expect(geo).toContainText("GeoLite2-Country.mmdb");
  await geo.getByRole("button", { name: "Configure" }).click();
  await dialog.locator('input[type="file"]').setInputFiles({ name: "GeoLite2-ASN.mmdb", mimeType: "application/octet-stream", buffer: Buffer.from("x") });
  await expect(dialog.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" })).toBeVisible();
  await dialog.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" }).click();
  await page.getByRole("dialog", { name: "Delete GeoLite2-ASN.mmdb?" }).getByRole("button", { name: "Delete" }).click();
  await expect(dialog.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" })).toHaveCount(0);
  await dialog.getByRole("button", { name: "Close" }).click();

  await card.getByRole("button", { name: "Uninstall" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(card.getByRole("button", { name: "Install" })).toBeVisible();
});
