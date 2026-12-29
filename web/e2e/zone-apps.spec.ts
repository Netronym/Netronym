import { expect, test, type Page } from "@playwright/test";
import { login } from "./helpers";

/** Adds an APP record of `kind` to the open zone page and returns the open dialog. */
async function addAppRecord(page: Page, name: string, kind: string) {
  const dialog = page.getByRole("dialog");
  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill(name);
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "APP", exact: true }).click();
  await dialog.getByRole("combobox", { name: "Kind" }).click();
  await page.getByRole("option", { name: kind, exact: true }).click();
  return dialog;
}

async function query(page: Page, name: string) {
  await page.getByRole("link", { name: "DNS client" }).click();
  await expect(page.getByRole("heading", { name: "DNS client" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill(name);
  await page.getByRole("button", { name: "Query" }).click();
}

test("record types: APP record forms, settings, files", async ({ page }) => {
  test.setTimeout(90_000);
  await login(page);
  const main = page.getByRole("main");
  const dialog = page.getByRole("dialog");

  // The old Apps page is the Record types tab of the settings.
  await page.goto("/apps");
  await expect(page).toHaveURL(/tab=record-types/);
  await expect(page.getByRole("link", { name: "Apps", exact: true })).toHaveCount(0);

  // What is my DNS needs no setup.
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("apps.test");
  await page.getByRole("button", { name: "Add zone" }).click();
  await expect(page.getByRole("heading", { name: "apps.test." })).toBeVisible();
  await addAppRecord(page, "whoami", "What is my DNS");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("WhatIsMyDns.App")).toBeVisible();
  await query(page, "whoami.apps.test");
  await expect(main.getByText("NOERROR")).toBeVisible();
  await expect(main.getByText("127.0.0.1").first()).toBeVisible();

  // A form: weighted round robin.
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("link", { name: "apps.test" }).click();
  await addAppRecord(page, "wrr", "Weighted round robin: addresses");
  await dialog.getByRole("button", { name: "Add an IPv4 address" }).click();
  await dialog.getByRole("textbox", { name: "IPv4 address" }).fill("192.0.2.10");
  await dialog.getByRole("textbox", { name: "Weight" }).fill("1");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("WeightedRoundRobin.Address")).toBeVisible();
  await query(page, "wrr.apps.test");
  await expect(main.getByText("192.0.2.10").first()).toBeVisible();

  // Retired kinds are not offered for new records, and the hint says what to use.
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("link", { name: "apps.test" }).click();
  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "APP", exact: true }).click();
  await dialog.getByRole("combobox", { name: "Kind" }).click();
  await expect(page.getByRole("option", { name: "Failover: addresses" })).toBeVisible();
  await expect(page.getByRole("option", { name: /Split horizon/i })).toHaveCount(0);
  await expect(page.getByRole("option", { name: /Auto PTR/i })).toHaveCount(0);
  await expect(dialog.getByText(/Looking for Split Horizon or Auto PTR/)).toBeVisible();
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  // An existing Split Horizon record keeps working and opens in its form with a notice.
  const created = await page.evaluate(async () => {
    const data = btoa(JSON.stringify({ public: ["192.0.2.1"] }));
    const r = await fetch("/api/v1/zones/apps.test/records", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "sh", type: "APP", rdata: `"Split Horizon" "SplitHorizon.SimpleAddress" ${data}` }),
    });
    return r.status;
  });
  expect(created).toBe(201);
  await page.reload();
  await main.getByRole("row", { name: /SplitHorizon\.SimpleAddress/ }).getByRole("button", { name: "Edit" }).click();
  await expect(dialog.getByText("Split Horizon is retired")).toBeVisible();
  await expect(dialog.getByRole("combobox", { name: "Kind" })).toHaveValue(/Split horizon: addresses/);

  // The raw JSON is the escape hatch.
  await dialog.getByText("Raw JSON", { exact: true }).click();
  await expect(dialog.getByRole("textbox", { name: "Record data" })).toHaveValue(/"public"/);
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  // Settings → Record types.
  await page.goto("/settings?tab=record-types");
  const alias = main.getByTestId("app-Zone Alias");
  await expect(alias.getByText("defaults", { exact: true })).toBeVisible();
  await alias.getByRole("button", { name: "Add a zone" }).click();
  await alias.getByRole("textbox", { name: "Zone" }).fill("apps.test");
  await alias.getByRole("combobox", { name: "Aliases" }).fill("alias.test");
  await alias.getByRole("combobox", { name: "Aliases" }).press("Enter");
  await alias.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved; the app restarted with it")).toBeVisible();
  await expect(alias.getByText("custom settings", { exact: true })).toBeVisible();
  await query(page, "whoami.alias.test");
  await expect(main.getByText("NOERROR")).toBeVisible();

  await page.goto("/settings?tab=record-types");
  await alias.getByRole("button", { name: "Reset to defaults" }).click();
  await dialog.getByRole("button", { name: "Reset to defaults" }).click();
  await expect(alias.getByText("defaults", { exact: true })).toBeVisible();
  await expect(alias.getByText("custom settings", { exact: true })).toHaveCount(0);
  await expect(alias.getByRole("button", { name: "Reset to defaults" })).toHaveCount(0);

  // The raw JSON editor says when the text is not JSON; Discard drops it.
  const failover = main.getByTestId("app-Failover");
  await failover.getByText("Raw JSON", { exact: true }).click();
  await failover.getByRole("textbox", { name: "Configuration" }).fill("{ oops");
  await expect(failover.getByText(/Not valid JSON/)).toBeVisible();
  await failover.getByRole("button", { name: "Discard" }).click();
  await expect(failover.getByRole("textbox", { name: "Configuration" })).not.toHaveValue("{ oops");

  // A kept secret is not sent elsewhere: the API's refusal is shown on the card.
  const cfg = (server: string, password: string) =>
    JSON.stringify({ healthChecks: [], webHooks: [], emailAlerts: [{ name: "ops", enabled: false, smtpServer: server, password }] });
  await failover.getByText("Raw JSON", { exact: true }).click();
  await failover.getByRole("textbox", { name: "Configuration" }).fill(cfg("mail.example.com", "hunter2"));
  await failover.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved; the app restarted with it")).toBeVisible();
  // An unrelated edit in the form keeps the stored entry's shape, so the password is kept.
  await page.goto("/settings?tab=record-types");
  await failover.getByLabel("From address").fill("alerts@example.com");
  await failover.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved; the app restarted with it")).toBeVisible();
  await expect(failover.getByTestId("app-save-error")).toHaveCount(0);
  await page.goto("/settings?tab=record-types");
  await failover.getByText("Raw JSON", { exact: true }).click();
  const box = failover.getByRole("textbox", { name: "Configuration" });
  await expect(box).toHaveValue(/"password":\s*"\*{8}"/);
  await expect(box).toHaveValue(/"mailFrom":\s*"alerts@example.com"/);
  await expect(box).not.toHaveValue(/smtpPort|startTls|smtpOverTls/);
  await box.fill((await box.inputValue()).replace("mail.example.com", "evil.example.net"));
  await failover.getByRole("button", { name: "Save" }).click();
  await expect(failover.getByTestId("app-save-error")).toContainText("smtpServer changed: enter the password again");
  await failover.getByRole("button", { name: "Discard" }).click();
  await failover.getByRole("button", { name: "Reset to defaults" }).click();
  await dialog.getByRole("button", { name: "Reset to defaults" }).click();
  await expect(failover.getByText("defaults", { exact: true })).toBeVisible();

  // An app that needs a file: Geo Country without a MaxMind database is not running.
  const geo = main.getByTestId("app-Geo Country");
  await expect(geo).toContainText("not running");
  await expect(geo.getByRole("alert")).toContainText("GeoLite2-Country.mmdb");
  await geo.locator('input[type="file"]').setInputFiles({ name: "GeoLite2-ASN.mmdb", mimeType: "application/octet-stream", buffer: Buffer.from("x") });
  await expect(geo.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" })).toBeVisible();
  await expect(geo.getByRole("button", { name: "Download GeoLite2-ASN.mmdb" })).toBeVisible();
  await geo.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" }).click();
  await page.getByRole("dialog", { name: "Delete GeoLite2-ASN.mmdb?" }).getByRole("button", { name: "Delete" }).click();
  await expect(geo.getByRole("button", { name: "Delete GeoLite2-ASN.mmdb" })).toHaveCount(0);
});
