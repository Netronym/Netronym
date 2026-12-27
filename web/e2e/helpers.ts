import { expect, type Page } from "@playwright/test";

export const PASSWORD = "long enough password";

/** Signs in as admin, creating the account first if the server is new. */
export async function login(page: Page) {
  await page.goto("/");
  if (/\/setup$/.test(page.url()) || (await page.getByRole("button", { name: "Create the administrator" }).count()) > 0) {
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Repeat the password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create the administrator" }).click();
  } else {
    await page.goto("/login");
    await page.getByLabel("Username").fill("admin");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByRole("button", { name: "Sign in" }).click();
  }
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

/** Waits until every notification has closed (they sit top right, over tabs and header
 * buttons, and stay open while hovered). */
export async function dismissNotifications(page: Page) {
  await page.mouse.move(0, 0);
  await expect(page.getByRole("alert")).toHaveCount(0, { timeout: 15_000 });
}
