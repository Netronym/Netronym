import { readFileSync } from "node:fs";
import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

test.describe.configure({ mode: "serial" });

test("zones: create, records, DNS client, DNSSEC, import, delete", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("e2e.test");
  await page.getByRole("dialog").getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "e2e.test." })).toBeVisible();
  const main = page.getByRole("main");
  await expect(main.getByText("SOA", { exact: true })).toBeVisible();

  // Add and edit a record.
  await page.getByRole("button", { name: "Add a record" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("www");
  await dialog.getByRole("textbox", { name: "TTL" }).fill("300");
  await dialog.getByRole("textbox", { name: "Data" }).fill("192.0.2.10");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("192.0.2.10")).toBeVisible();
  await main.getByRole("row", { name: /192\.0\.2\.10/ }).getByRole("button", { name: "Edit" }).click();
  await dialog.getByRole("textbox", { name: "Data" }).fill("192.0.2.11");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("192.0.2.11")).toBeVisible();

  // The server answers it.
  await page.getByRole("link", { name: "DNS client" }).click();
  await expect(page.getByRole("heading", { name: "DNS client" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("www.e2e.test");
  await page.getByRole("button", { name: "Query" }).click();
  await expect(main.getByText("NOERROR")).toBeVisible();
  await expect(main.getByText("aa", { exact: true })).toBeVisible();
  await expect(main.getByText("192.0.2.11")).toBeVisible();

  // The query is in the log and the statistics.
  await page.getByRole("link", { name: "Query log" }).click();
  await expect(page.getByRole("heading", { name: "Query log" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name" }).fill("www.e2e");
  // The filter is applied after a short delay; the row actions below need the list it gives.
  await expect(main.getByTestId("querylog-row")).toHaveCount(1);
  const row = main.getByTestId("querylog-row").first();
  await expect(row).toContainText("www.e2e.test");
  await expect(row).toContainText("authoritative");
  await expect(row).toContainText("A 192.0.2.11");
  await expect(row).toContainText("127.0.0.1");
  // Block it from the row, then unblock it again; export the log.
  await row.getByRole("button", { name: "Actions for www.e2e.test" }).click();
  await page.getByRole("menuitem", { name: "Block www.e2e.test" }).click();
  await expect(page.getByText("Added ||www.e2e.test^")).toBeVisible();
  await row.getByRole("button", { name: "Actions for www.e2e.test" }).click();
  await page.getByRole("menuitem", { name: "Block www.e2e.test" }).click();
  await expect(page.getByText("No change needed")).toBeVisible();
  await dismissNotifications(page);
  await page.getByRole("button", { name: "Export" }).click();
  const exported = page.waitForEvent("download");
  await page.getByRole("menuitem", { name: "CSV" }).click();
  expect((await exported).suggestedFilename()).toBe("netronym-querylog.csv");
  await page.getByRole("link", { name: "Custom rules" }).click();
  await expect(page.getByRole("textbox", { name: "Custom rules" })).toHaveValue(/\|\|www\.e2e\.test\^/);
  await page.getByRole("link", { name: "Query log" }).click();
  await page.getByRole("link", { name: "Dashboard" }).click();
  await main.getByText("Hour", { exact: true }).click();
  await expect(main.getByRole("link", { name: "www.e2e.test" })).toBeVisible();
  await expect(main.getByRole("heading", { name: "Upstream servers" })).toBeVisible();
  // The e2e server has a forwarder (nothing listens there), so its health is listed.
  await expect(main.getByRole("heading", { name: "Upstream health" })).toBeVisible();
  await expect(main.getByRole("columnheader", { name: "DNSSEC" })).toBeVisible();
  await expect(main.getByRole("heading", { name: "System" })).toBeVisible();
  await expect(main.getByTestId("version-line")).toContainText("Netronym ");
  await expect(main.getByRole("button", { name: "Check for updates" })).toBeVisible();

  // Sign it.
  await page.getByRole("link", { name: "Zones" }).click();
  await main.getByRole("link", { name: "e2e.test." }).click();
  await page.getByRole("tab", { name: "DNSSEC" }).click();
  await page.getByRole("button", { name: "Sign" }).click();
  await expect(main.getByRole("cell", { name: "KSK" })).toBeVisible();
  await expect(main.getByRole("cell", { name: "ZSK" })).toBeVisible();
  await expect(main.locator("pre").filter({ hasText: /IN\s+DS\s+\d+ 13 2/ })).toBeVisible();

  // Import records from a zone file.
  await page.getByRole("tab", { name: "Zone file" }).click();
  await main.getByRole("textbox").fill('api 300 TXT "hello"');
  await page.getByRole("button", { name: "Import" }).click();
  await expect(page.getByText("Records imported")).toBeVisible();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download the zone file" }).click();
  expect((await download).suggestedFilename()).toBe("e2e.test.zone");
  await page.getByRole("tab", { name: "Records" }).click();
  await expect(main.getByText('"hello"')).toBeVisible();

  // Options: disable, then delete.
  await page.getByRole("tab", { name: "Options" }).click();
  await page.getByRole("button", { name: "Disable" }).click();
  await expect(main.getByText("The zone is disabled")).toBeVisible();
  await page.getByRole("button", { name: "Delete zone" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("heading", { name: "Zones" })).toBeVisible();
  await expect(main.getByText("e2e.test.")).toHaveCount(0);
});

test("zones: convert a conditional forwarder to a primary zone", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Zone name").fill("convert.test");
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "Conditional forwarder" }).click();
  await dialog.getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "convert.test." })).toBeVisible();
  const main = page.getByRole("main");
  await expect(main.getByText("Conditional forwarder", { exact: false }).first()).toBeVisible();

  await page.getByRole("button", { name: "Convert" }).click();
  const convert = page.getByRole("dialog", { name: /Convert convert\.test/ });
  await expect(convert.getByRole("combobox", { name: "New kind" })).toHaveValue("Primary");
  await expect(convert.getByText("answers as the primary")).toBeVisible();
  await convert.getByRole("button", { name: "Convert" }).click();
  await expect(page.getByText("Converted to a primary zone")).toBeVisible();
  // A primary now: a real SOA and NS, and records can be added.
  await expect(main.getByText(/^Primary · serial/)).toBeVisible();
  await expect(main.getByText("NS", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add a record" })).toBeVisible();

  await page.getByRole("button", { name: "Delete zone" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("heading", { name: "Zones" })).toBeVisible();
});

test("settings: forwarder quick select adds a public resolver", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Resolution" }).click();
  const forwarders = page.getByRole("combobox", { name: /^Forwarders/ });
  const quick = page.getByRole("combobox", { name: "Quick select" }).first();
  await quick.click();
  await quick.fill("Quad9 (TLS)");
  await page.getByRole("option", { name: "Quad9 (TLS)", exact: true }).click();
  // Added after what was there, both addresses, and the picker is empty again.
  const field = page.locator(".mantine-TagsInput-root").filter({ has: forwarders });
  await expect(field.getByText("tls://dns.quad9.net (9.9.9.9)")).toBeVisible();
  await expect(field.getByText("tls://dns.quad9.net (149.112.112.112)")).toBeVisible();
  await expect(quick).toHaveValue("");
  const pills = await field.locator(".mantine-Pill-label").allInnerTexts();
  expect(pills.slice(-2)).toEqual(["tls://dns.quad9.net (9.9.9.9)", "tls://dns.quad9.net (149.112.112.112)"]);
});

test("settings, advanced JSON, backup", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Cache" }).click();
  await page.getByRole("textbox", { name: "Maximum entries" }).fill("5000");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Restart needed")).toBeVisible();
  await expect(page.getByText(/apply after a restart: cache/)).toBeVisible();
  await page.getByRole("tab", { name: "Advanced" }).click();
  await expect(page.getByRole("textbox")).toHaveValue(/"maximum_entries": 5000/);

  // Test the forwarders (nothing listens at 127.0.0.1:9).
  await page.getByRole("tab", { name: "Resolution" }).click();
  await page.getByRole("button", { name: "Test the upstream servers" }).click();
  await expect(page.getByText("Failed", { exact: true })).toBeVisible({ timeout: 15_000 });

  // Back to the default.
  await page.getByRole("tab", { name: "Cache" }).click();
  await page.getByRole("textbox", { name: "Maximum entries" }).fill("");
  await page.getByRole("button", { name: "Save" }).click();
  await page.getByRole("tab", { name: "Advanced" }).click();
  await expect(page.getByRole("textbox")).not.toHaveValue(/maximum_entries/);

  // Access settings apply without a restart.
  await page.getByRole("tab", { name: "Access" }).click();
  const disallowed = page.getByRole("combobox", { name: "Disallowed clients" });
  await disallowed.fill("203.0.113.0/24");
  await disallowed.press("Enter");
  await page.getByRole("textbox", { name: "Blocked questions" }).fill('[{ "type": "ANY" }]');
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Settings saved").last()).toBeVisible();
  await page.getByRole("tab", { name: "Advanced" }).click();
  await expect(page.getByRole("textbox")).toHaveValue(/"disallowed_clients": \[\s*"203.0.113.0\/24"/);

  // Block page: needs a restart; the CA downloads.
  await dismissNotifications(page);
  await page.getByRole("tab", { name: "Block page" }).click();
  await page.getByRole("textbox", { name: "Heading" }).fill("Not here");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(/apply after a restart: block_page/)).toBeVisible();
  const ca = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download the block page CA" }).click();
  expect((await ca).suggestedFilename()).toBe("netronym-block-page-ca.pem");

  // The server log.
  await page.getByRole("link", { name: "Server log" }).click();
  await expect(page.getByTestId("server-log")).toContainText("web service started");

  // Logging settings apply at once.
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Logging" }).click();
  await page.getByRole("textbox", { name: "Keep queries (days)" }).fill("7");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Settings saved").last()).toBeVisible();

  await page.getByRole("link", { name: "Backup and import" }).click();
  const exportCard = page.locator(".mantine-Card-root").filter({ hasText: "Export a backup" });
  await exportCard.getByRole("checkbox", { name: "Include the query log, not only the statistics (can be large)" }).check();
  const download = page.waitForEvent("download");
  await exportCard.getByRole("button", { name: "Download" }).click();
  const file = await download;
  expect(file.suggestedFilename()).toMatch(/^netronym-backup-\d{8}-\d{6}\.tar\.gz$/);
  // Restore only the zones and the history; staged for the next start.
  const path = await file.path();
  const restoreCard = page.locator(".mantine-Card-root").filter({ hasText: "Restore a backup" });
  const chooser = page.waitForEvent("filechooser");
  await page.getByLabel("Backup file").click();
  await (await chooser).setFiles({ name: file.suggestedFilename(), mimeType: "application/gzip", buffer: readFileSync(path) });
  await expect(restoreCard.getByRole("checkbox", { name: "History", exact: true })).toBeChecked();
  await restoreCard.getByRole("button", { name: "None", exact: true }).click();
  await restoreCard.getByRole("checkbox", { name: "History", exact: true }).check();
  await restoreCard.getByRole("checkbox", { name: "Zones", exact: true }).check();
  await restoreCard.getByRole("button", { name: "Restore", exact: true }).click();
  await expect(page.getByText(/is staged \((zones, )?history\)/)).toBeVisible();
});

test("import from AdGuard Home: preview, then only some sections", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Backup and import" }).click();
  await page.getByRole("tab", { name: "Import from another server" }).click();
  await page.getByRole("combobox", { name: "From" }).click();
  await page.getByRole("option", { name: "AdGuard Home" }).click();
  const yaml = [
    "schema_version: 29",
    "dns:",
    "  bind_hosts: [0.0.0.0]",
    "  port: 53",
    "  upstream_dns: [9.9.9.9]",
    "user_rules:",
    "  - '||imported.e2e.test^'",
    "filtering:",
    "  protection_enabled: true",
  ].join("\n");
  const chooser = page.waitForEvent("filechooser");
  await page.getByLabel("File").click();
  await (await chooser).setFiles({ name: "AdGuardHome.yaml", mimeType: "application/yaml", buffer: Buffer.from(yaml) });
  await page.getByRole("button", { name: "Preview" }).click();
  await expect(page.getByText(/^mapped: [1-9]/)).toBeVisible();
  // Users are left out by default; sections the file has nothing for are greyed out.
  await expect(page.getByRole("checkbox", { name: "Users", exact: true })).not.toBeChecked();
  await expect(page.getByRole("checkbox", { name: "Zones", exact: true })).toBeDisabled();
  await expect(page.getByRole("checkbox", { name: "Keep this server's listening addresses and ports" })).toBeChecked();
  await page.getByRole("button", { name: "None", exact: true }).click();
  await page.getByRole("checkbox", { name: "Filtering", exact: true }).check();
  await page.getByRole("checkbox", { name: "Restart now to apply it" }).uncheck();
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(page.getByText(/import from AdGuard Home is staged \(filtering\)/)).toBeVisible();
});

test("cache: browse and flush", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Cache" }).click();
  await expect(page.getByRole("heading", { name: "Cache", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Cache size" })).toBeVisible();
  await expect(page.getByText("Not enough lookups yet")).toBeVisible();
  await page.getByRole("textbox", { name: "Go to a name" }).fill("example.com");
  await page.getByRole("button", { name: "Show" }).click();
  await expect(page).toHaveURL(/name=example\.com\./);
  await expect(page.getByRole("button", { name: "Remove example.com." })).toBeVisible();
  await page.getByRole("button", { name: "Flush the cache" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText(/Cache flushed: \d+ entries removed/)).toBeVisible();
  await expect(page).toHaveURL(/\/cache$/);
});

test("zones: PTR records, clone, bulk delete", async ({ page }) => {
  test.setTimeout(60_000);
  await login(page);
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Zone name").fill("ptr.test");
  await dialog.getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "ptr.test." })).toBeVisible();

  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill("printer");
  await dialog.getByRole("textbox", { name: "Data" }).fill("192.0.2.123");
  await dialog.getByLabel("Add the reverse (PTR) record").check();
  await dialog.getByLabel("Create the reverse zone if needed").check();
  await dialog.getByRole("button", { name: "Save" }).click();
  const main = page.getByRole("main");
  await expect(main.getByText("192.0.2.123")).toBeVisible();

  await page.getByRole("button", { name: "Clone" }).click();
  await page.getByRole("dialog").getByLabel("New zone name").fill("ptr-copy.test");
  await page.getByRole("dialog").getByRole("button", { name: "Clone" }).click();
  await expect(page.getByRole("heading", { name: "ptr-copy.test." })).toBeVisible();
  await expect(main.getByText("192.0.2.123")).toBeVisible();

  await page.getByRole("link", { name: "Zones" }).click();
  await expect(main.getByRole("link", { name: "2.0.192.in-addr.arpa." })).toBeVisible();
  for (const z of ["ptr.test.", "ptr-copy.test.", "2.0.192.in-addr.arpa."]) {
    await main.getByLabel(`Select ${z}`).check();
  }
  await page.getByRole("button", { name: "Delete 3 selected" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(page.getByText("3 zones deleted")).toBeVisible();
  await expect(main.getByRole("link", { name: "ptr.test." })).toHaveCount(0);
});

test("setup guide", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Setup guide" }).click();
  await expect(page.getByRole("heading", { name: "Plain DNS" })).toBeVisible();
  await expect(page.getByText("127.0.0.1:5399")).toBeVisible();
  await expect(page.getByText("Add a certificate under Settings")).toBeVisible();
});
