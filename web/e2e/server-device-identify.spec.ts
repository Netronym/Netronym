import { join } from "node:path";
import { expect, test } from "@playwright/test";
import { dismissNotifications, login } from "./helpers";

// 08:05:81 is a Roku OUI; the lease names the device Roku-Ultra. Without a query log that is
// the vendor and the name: "possibly" a Roku player.
const LEASES = join(process.cwd(), "e2e", "fixtures", "identify.leases");
const API = "/api/v1/filtering";

test("device identification: a guess with its reasons, suggestions that never save, a kind override", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Device names" }).click();
  await expect(main.getByText("No sources yet.")).toBeVisible();
  await expect(main.getByRole("switch", { name: "Identify devices" })).toBeChecked();

  await main.getByRole("button", { name: "Add a source" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("identify");
  await dialog.getByRole("combobox", { name: "Type" }).click();
  await page.getByRole("option", { name: "Lease file" }).click();
  await dialog.getByRole("textbox", { name: /^File/ }).fill(LEASES);
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await dismissNotifications(page);
  const source = main.getByTestId("client-source").filter({ hasText: "identify" });
  await expect(source.getByTestId("client-source-status")).toContainText(/1 devices?, read/, { timeout: 15_000 });

  // Identify now, and read why.
  await page.getByRole("link", { name: "Clients" }).click();
  await main.getByRole("button", { name: "Identify devices now" }).click();
  await expect(main.getByTestId("identify-result")).toContainText("recognised");
  const table = page.getByRole("table", { name: "Seen on the network" });
  const row = table.getByRole("row").filter({ hasText: "192.168.78.20" });
  await expect(row).toContainText("Roku player");
  await expect(row).toContainText("possibly");
  await row.getByRole("button", { name: "Why?" }).click();
  const why = page.getByTestId("device-why");
  await expect(why).toContainText("Roku, Inc");
  await expect(why).toContainText("Roku-Ultra");
  await expect(why).toContainText("nothing changes until you save");
  await page.keyboard.press("Escape");

  // A group that claims streaming players makes "Add as client" suggest it; Cancel saves nothing.
  await page.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("button", { name: "Add a group" }).click();
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("e2e-iot");
  await dialog.getByRole("combobox", { name: "Suggest for device types" }).click();
  await page.getByRole("option", { name: "Streaming player" }).click();
  await page.keyboard.press("Escape");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("e2e-iot", { exact: true })).toBeVisible();
  await dismissNotifications(page);

  await page.getByRole("link", { name: "Clients" }).click();
  await row.getByRole("button", { name: "Add as client" }).click();
  await expect(dialog.getByTestId("guess-hint")).toBeVisible();
  await expect(dialog.getByRole("textbox", { name: /^Name/ })).toHaveValue("Roku-Ultra");
  await expect(dialog.getByRole("combobox", { name: "Group" })).toHaveValue("e2e-iot");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  const clients = await (await page.request.get(`${API}/clients`)).json();
  expect(clients.filter((c: { ids: string[] }) => c.ids.includes("192.168.78.20"))).toHaveLength(0);

  // A client for it: "Suggest group" opens the editor with the group set, unsaved.
  expect((await page.request.post(`${API}/clients`, { data: { name: "e2e-roku", ids: ["192.168.78.20"] } })).status()).toBe(201);
  await page.reload();
  await row.getByRole("button", { name: "Suggest group: e2e-iot" }).click();
  await expect(dialog.getByRole("combobox", { name: "Group" })).toHaveValue("e2e-iot");
  await expect(dialog.getByTestId("looks-like")).toContainText("Roku player");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  expect((await (await page.request.get(`${API}/clients/e2e-roku`)).json()).group ?? null).toBeNull();

  // Device type: set it by hand, and the guess says so.
  await main.getByRole("row").filter({ hasText: "e2e-roku" }).first().getByRole("button", { name: "Edit" }).click();
  await dialog.getByRole("combobox", { name: "Device type" }).click();
  await page.getByRole("option", { name: "TV", exact: true }).click();
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(row).toContainText("set");
  await expect(row).toContainText("TV");
  expect((await (await page.request.get(`${API}/clients/e2e-roku`)).json()).kind).toBe("tv");

  // Clean up for the other tests.
  expect((await page.request.delete(`${API}/clients/e2e-roku`)).status()).toBe(204);
  expect((await page.request.delete(`${API}/groups/e2e-iot`)).status()).toBe(204);
  await page.getByRole("link", { name: "Settings", exact: true }).click();
  await page.getByRole("tab", { name: "Device names" }).click();
  await source.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No sources yet.")).toBeVisible();
});
