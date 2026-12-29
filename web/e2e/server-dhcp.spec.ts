import { expect, test } from "@playwright/test";
import { login } from "./helpers";

test("dhcp: scopes, reservations, on/off", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "DHCP" }).click();
  await expect(page.getByRole("heading", { name: "DHCP" })).toBeVisible();
  const main = page.getByRole("main");
  await expect(main.getByText("No scopes yet.")).toBeVisible();

  await page.getByRole("button", { name: "Add a scope" }).click();
  const drawer = page.getByRole("dialog");
  await drawer.getByRole("textbox", { name: /^Name/ }).fill("lan");
  await drawer.getByRole("textbox", { name: /^First address/ }).fill("192.168.77.100");
  await drawer.getByRole("textbox", { name: /^Last address/ }).fill("192.168.77.199");
  await drawer.getByRole("textbox", { name: "Domain name" }).fill("home.arpa");
  await drawer.getByRole("textbox", { name: "Excluded addresses" }).fill("192.168.77.150 - 192.168.77.159");
  await drawer.getByRole("button", { name: "Add a reservation" }).click();
  await drawer.getByRole("textbox", { name: "MAC address" }).fill("aa:bb:cc:dd:ee:ff");
  await drawer.getByRole("textbox", { name: "Address", exact: true }).fill("192.168.77.10");
  await drawer.getByRole("textbox", { name: "Host name" }).fill("nas");
  // Added after .10, but shown before it once saved: reservations are in address order.
  await drawer.getByRole("button", { name: "Add a reservation" }).click();
  await drawer.getByRole("textbox", { name: "MAC address" }).nth(1).fill("aa:bb:cc:dd:ee:01");
  await drawer.getByRole("textbox", { name: "Address", exact: true }).nth(1).fill("192.168.77.9");
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("cell", { name: "lan" })).toBeVisible();
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(main.getByText("192.168.77.100 – 192.168.77.199")).toBeVisible();
  await main.getByRole("button", { name: "Edit" }).click();
  const addresses = drawer.getByRole("textbox", { name: "Address", exact: true });
  await expect(addresses).toHaveCount(2);
  await expect(addresses.nth(0)).toHaveValue("192.168.77.9");
  await expect(addresses.nth(1)).toHaveValue("192.168.77.10");
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // A bad scope is refused with the reason.
  await main.getByRole("button", { name: "Edit" }).click();
  await drawer.getByRole("textbox", { name: /^Subnet mask/ }).fill("255.0.255.0");
  await drawer.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText(/subnet mask 255.0.255.0 is not usable/)).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("dialog")).toHaveCount(0);

  // On/off needs a restart.
  await main.getByRole("switch", { name: "Serve DHCP" }).click();
  await expect(main.getByText(/applies after a restart/)).toBeVisible();
  await main.getByRole("switch", { name: "Serve DHCP" }).click();
  await expect(main.getByText(/applies after a restart/)).toHaveCount(0);

  await main.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(main.getByText("No scopes yet.")).toBeVisible();
});
