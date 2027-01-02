import { createHmac } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import { login } from "./helpers";

test.describe.configure({ mode: "serial" });

const ERIN = "erin password";

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s) for a base32 secret, `offset` steps from now. */
function totp(secret: string, offset = 0): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret.replace(/=+$/, "")) bits += alphabet.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const step = Math.floor(Date.now() / 1000 / 30) + offset;
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(step));
  const h = createHmac("sha1", key).update(msg).digest();
  const o = h[h.length - 1] & 0x0f;
  return ((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).toString().padStart(6, "0");
}

async function logout(page: Page) {
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
}

async function signIn(page: Page, user: string, password: string) {
  await page.getByLabel("Username").fill(user);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

test("administration: roles, users, zone access", async ({ page }) => {
  await login(page);
  const main = page.getByRole("main");
  const dialog = page.getByRole("dialog");

  // A role that may view and modify zones.
  await page.getByRole("link", { name: "Roles" }).click();
  await expect(main.getByTestId("role-Administrators")).toBeVisible();
  await page.getByRole("button", { name: "New role" }).click();
  // Each access heading sits over its column of checkboxes, without touching the next one,
  // also in a narrow window.
  for (const width of [1280, 700]) {
    await page.setViewportSize({ width, height: 900 });
    const boxes = [];
    for (const a of ["View", "Modify", "Delete"]) {
      const head = await dialog.getByRole("columnheader").getByText(a, { exact: true }).boundingBox();
      const check = await dialog.getByRole("checkbox", { name: `Zones: ${a}` }).boundingBox();
      expect(head && check).toBeTruthy();
      expect(Math.abs(head!.x + head!.width / 2 - (check!.x + check!.width / 2))).toBeLessThan(4);
      boxes.push(head!);
    }
    for (let i = 1; i < boxes.length; i++) expect(boxes[i].x).toBeGreaterThanOrEqual(boxes[i - 1].x + boxes[i - 1].width);
    expect(boxes[1].x - boxes[0].x).toBeGreaterThanOrEqual(56);
  }
  await page.setViewportSize({ width: 1280, height: 720 });
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("Zone editors");
  await dialog.getByRole("checkbox", { name: "Zones: Modify" }).check();
  await expect(dialog.getByRole("checkbox", { name: "Zones: View" })).toBeChecked();
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(main.getByTestId("role-Zone editors")).toContainText("Zones");

  // A user in it.
  await page.getByRole("link", { name: "Users" }).click();
  await page.getByRole("button", { name: "New user" }).click();
  await dialog.getByRole("textbox", { name: /^Username/ }).fill("erin");
  await dialog.getByLabel("Password", { exact: true }).fill(ERIN);
  await dialog.getByRole("combobox", { name: "Roles" }).click();
  await page.getByRole("option", { name: "Zone editors" }).click();
  await dialog.getByRole("button", { name: "Create" }).click();
  await expect(main.getByRole("row", { name: /erin/ })).toContainText("Zone editors");

  // Two zones; erin may only view one of them.
  for (const z of ["open.test", "locked.test"]) {
    await page.getByRole("link", { name: "Zones" }).click();
    await page.getByRole("button", { name: "Add a zone" }).click();
    await page.getByLabel("Zone name").fill(z);
    await page.getByRole("dialog").getByRole("button", { name: "Add a zone" }).click();
    await expect(page.getByRole("heading", { name: `${z}.` })).toBeVisible();
  }
  await page.getByRole("tab", { name: "Access" }).click();
  await page.getByRole("switch", { name: "Use an access list for this zone" }).check();
  await expect(main.getByText("Nobody but Administrators may use this zone.")).toBeVisible();
  await main.getByRole("combobox", { name: "Add a user or role" }).click();
  await page.getByRole("option", { name: "erin" }).click();
  await main.getByRole("button", { name: "Add", exact: true }).click();
  await expect(main.getByRole("checkbox", { name: "erin: View" })).toBeChecked();
  await expect(main.getByRole("checkbox", { name: "erin: Modify" })).not.toBeChecked();
  await main.getByRole("button", { name: "Save access" }).click();
  // The role's and the user's notifications may still be open.
  await expect(page.getByText("Saved").last()).toBeVisible();

  // Sessions lists the administrator's own login.
  await page.getByRole("link", { name: "Sessions" }).click();
  await expect(main.getByText("this session")).toBeVisible();

  // As erin: both zones, but only one editable; no administration.
  await logout(page);
  await signIn(page, "erin", ERIN);
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByRole("link", { name: "Users" })).toHaveCount(0);
  await page.getByRole("link", { name: "Zones" }).click();
  await main.getByRole("link", { name: "locked.test." }).click();
  await expect(page.getByRole("heading", { name: "locked.test." })).toBeVisible();
  await expect(main.getByText("SOA", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Add a record" })).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Access" })).toHaveCount(0);
  await page.getByRole("link", { name: "Zones" }).click();
  await main.getByRole("link", { name: "open.test." }).click();
  await expect(page.getByRole("button", { name: "Add a record" })).toBeVisible();
});

test("two-factor authentication", async ({ page }) => {
  await page.goto("/login");
  await signIn(page, "erin", ERIN);
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Account and API tokens" }).click();
  await page.getByRole("button", { name: "Turn on" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.locator("svg").first()).toBeVisible();
  const secret = (await dialog.getByTestId("totp-secret").textContent())!.trim();
  await dialog.getByRole("textbox", { name: "2. Enter the code the app shows" }).fill(totp(secret));
  await dialog.getByRole("button", { name: "Turn on" }).click();
  const codes = (await dialog.getByTestId("recovery-codes").textContent())!.trim().split(/\s+/);
  expect(codes).toHaveLength(10);
  await dialog.getByRole("button", { name: "Done" }).click();
  await expect(page.getByText("10 recovery codes left")).toBeVisible();

  // The login now asks for a code after the password.
  await logout(page);
  await signIn(page, "erin", ERIN);
  const code = page.getByRole("textbox", { name: "Authentication code" });
  await expect(code).toBeVisible();
  await code.fill("000000");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("wrong");
  // The next step's code (the current one was used to turn it on).
  await code.fill(totp(secret, 1));
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();

  // A recovery code works once.
  await logout(page);
  await signIn(page, "erin", ERIN);
  await code.fill(codes[0]);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Account and API tokens" }).click();
  await expect(page.getByText("9 recovery codes left")).toBeVisible();

  // Turn it off again.
  await page.getByRole("button", { name: "Turn off" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(ERIN);
  await page.getByRole("dialog").getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByText("Two-factor authentication is off")).toBeVisible();
});
