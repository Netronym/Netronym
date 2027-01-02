import { expect, test, type Page } from "@playwright/test";
import { login } from "./helpers";

/** Opens the record dialog on the open zone page and picks a record type by its name. */
async function addRecord(page: Page, name: string, type: string) {
  const dialog = page.getByRole("dialog");
  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByRole("textbox", { name: "Name", exact: true }).fill(name);
  await dialog.getByLabel("Type", { exact: true }).fill(type);
  await page.getByRole("option", { name: type, exact: true }).click();
  return dialog;
}

async function query(page: Page, name: string, type = "A") {
  await page.getByRole("link", { name: "DNS client" }).click();
  await expect(page.getByRole("heading", { name: "DNS client" })).toBeVisible();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill(name);
  if (type !== "A") await page.getByRole("textbox", { name: "Type" }).fill(type);
  await page.getByRole("button", { name: "Query" }).click();
}

async function openZone(page: Page, zone: string) {
  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("link", { name: zone }).click();
}

test("record types: each kind by name, aliases, DNSBL, health checks, GeoIP", async ({ page }) => {
  test.setTimeout(150_000);
  await login(page);
  const main = page.getByRole("main");
  const dialog = page.getByRole("dialog");

  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("kinds.test");
  await page.getByRole("dialog").getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "kinds.test." })).toBeVisible();

  // What is my IP needs no setup.
  await addRecord(page, "whoami", "What is my IP");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("What is my IP", { exact: true })).toBeVisible();
  await query(page, "whoami.kinds.test");
  await expect(main.getByText("NOERROR")).toBeVisible();
  await expect(main.getByText("127.0.0.1").first()).toBeVisible();

  // A form: weighted round robin address. The table names the kind, not APP.
  await openZone(page, "kinds.test");
  await addRecord(page, "wrr", "Weighted round robin address");
  await dialog.getByRole("button", { name: "Add an IPv4 address" }).click();
  await dialog.getByRole("textbox", { name: "IPv4 address" }).fill("192.0.2.10");
  await dialog.getByRole("textbox", { name: "Weight" }).fill("1");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("Weighted round robin address", { exact: true })).toBeVisible();
  await query(page, "wrr.kinds.test");
  await expect(main.getByText("192.0.2.10").first()).toBeVisible();

  // Zones → Aliases.
  await page.goto("/zones?tab=aliases");
  await main.getByRole("button", { name: "Add an alias" }).click();
  await main.getByRole("textbox", { name: "Alias", exact: true }).fill("alias.test");
  await main.getByRole("textbox", { name: "Answered from zone" }).fill("kinds.test");
  await main.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Aliases saved")).toBeVisible();
  await query(page, "whoami.alias.test");
  await expect(main.getByText("NOERROR")).toBeVisible();

  // Zones → DNSBL: a file, a list that reads it, and a DNSBL record that names the list.
  await page.goto("/zones?tab=dnsbl");
  await main.getByRole("button", { name: "New file" }).click();
  await dialog.getByRole("textbox", { name: "File name" }).fill("ip.txt");
  await dialog.getByRole("textbox", { name: "Entries" }).fill("192.0.2.66\n");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("button", { name: "Edit ip.txt" })).toBeVisible();
  await main.getByRole("button", { name: "Add a list" }).click();
  await main.getByRole("textbox", { name: "Name", exact: true }).fill("bl1");
  await main.getByRole("combobox", { name: "File" }).fill("ip.txt");
  await main.getByRole("button", { name: "Save the lists" }).click();
  await expect(page.getByText("Lists saved")).toBeVisible();
  await openZone(page, "kinds.test");
  await addRecord(page, "dnsbl", "DNSBL");
  await dialog.getByLabel("Blocklists").fill("bl1");
  await dialog.getByLabel("Blocklists").press("Enter");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("DNSBL", { exact: true })).toBeVisible();
  await query(page, "66.2.0.192.dnsbl.kinds.test");
  await expect(main.getByText("127.0.0.2").first()).toBeVisible();

  // Settings → Health checks: a new check is offered by the Failover form.
  await page.goto("/settings?tab=health-checks");
  await expect(main.getByTestId("health-checks-built-in")).toBeVisible();
  await main.getByRole("button", { name: "Add a health check" }).click();
  await main.getByRole("textbox", { name: "Name", exact: true }).last().fill("tcp8443");
  await main.getByLabel("Port", { exact: true }).last().fill("8443");
  await main.getByRole("button", { name: "Save", exact: true }).click();
  await expect(main.getByTestId("health-checks-built-in")).toHaveCount(0);
  await openZone(page, "kinds.test");
  await addRecord(page, "fo", "Failover address");
  await dialog.getByLabel("Health check").fill("tcp84");
  await expect(page.getByRole("option", { name: "tcp8443" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Settings → GeoIP: no database yet.
  await page.goto("/settings?tab=geoip");
  await expect(main.getByTestId("geoip-country")).toContainText("missing");
  await expect(main.getByTestId("geoip-city")).toContainText("missing");

  // Settings → Notifications has the two health check events.
  await page.goto("/settings?tab=notifications");
  await expect(main.getByText("A health check failed")).toBeVisible();
  await expect(main.getByText("A health check passed again")).toBeVisible();
});

test("record types: unknown APP records are kept and shown as such", async ({ page }) => {
  test.setTimeout(90_000);
  await login(page);
  const main = page.getByRole("main");
  const dialog = page.getByRole("dialog");

  await page.getByRole("link", { name: "Zones" }).click();
  await page.getByRole("button", { name: "Add a zone" }).click();
  await page.getByLabel("Zone name").fill("unknown.test");
  await page.getByRole("dialog").getByRole("button", { name: "Add a zone" }).click();
  await expect(page.getByRole("heading", { name: "unknown.test." })).toBeVisible();

  // The type list has no Split Horizon and no Auto PTR entry.
  await page.getByRole("button", { name: "Add a record" }).click();
  await dialog.getByLabel("Type", { exact: true }).fill("S");
  await expect(page.getByRole("option", { name: /Split horizon/i })).toHaveCount(0);
  await dialog.getByLabel("Type", { exact: true }).fill("Auto");
  await expect(page.getByRole("option", { name: /Auto PTR/i })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.keyboard.press("Escape");
  await expect(dialog).toHaveCount(0);

  const rdata = (app: string, cls: string, data: string) => `"${app}" "${cls}" ${data}`;
  const created = await page.evaluate(
    async ({ sh, foo }) => {
      const post = async (name: string, rdata: string) =>
        (
          await fetch("/api/v1/zones/unknown.test/records", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ name, type: "APP", rdata }),
          })
        ).status;
      return [await post("sh", sh), await post("foo", foo)];
    },
    {
      sh: rdata("Split Horizon", "SplitHorizon.SimpleAddress", btoa(JSON.stringify({ public: ["192.0.2.1"] }))),
      foo: rdata("Foo", "Bar.Baz", "-"),
    },
  );
  expect(created).toEqual([201, 201]);
  await page.reload();
  await expect(main.getByText("Technitium APP record (unknown)")).toHaveCount(2);

  // Saving a record unchanged keeps its data; the raw editor is all there is.
  await main.getByRole("row", { name: /SplitHorizon\.SimpleAddress|Split Horizon/ }).getByRole("button", { name: "Edit" }).click();
  await expect(dialog.getByRole("textbox", { name: "Technitium app name" })).toHaveValue("Split Horizon");
  await expect(dialog.getByRole("textbox", { name: "Record data" })).toHaveValue(/"public"/);
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(dialog).toHaveCount(0);
  const after = await page.evaluate(async () => {
    const r = await fetch("/api/v1/zones/unknown.test/records");
    return ((await r.json()) as { type: string; rdata: string; kind?: string }[]).filter((x) => x.type === "APP");
  });
  expect(after).toHaveLength(2);
  expect(after.every((x) => x.kind === undefined)).toBe(true);
  expect(after.some((x) => x.rdata.includes("SplitHorizon.SimpleAddress"))).toBe(true);
});
