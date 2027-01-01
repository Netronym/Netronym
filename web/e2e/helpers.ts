import { createSocket } from "node:dgram";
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

/** A hand-built DNS query: id, RD, one question (name, A, IN). */
function query(id: number, name: string): Buffer {
  const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  const head = Buffer.from([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
  return Buffer.concat([head, ...labels, Buffer.from([0, 0, 1, 0, 1])]);
}

/** Sends the queries to the server's DNS port and waits for every reply. */
export async function askDns(names: string[]): Promise<void> {
  const socket = createSocket("udp4");
  let left = names.length;
  const done = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${left} queries unanswered`)), 15_000);
    socket.on("message", () => {
      if (--left === 0) {
        clearTimeout(timer);
        resolve();
      }
    });
  });
  names.forEach((n, i) => socket.send(query(i + 1, n), 5399, "127.0.0.1"));
  await done;
  socket.close();
}
