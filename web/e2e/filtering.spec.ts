import { expect, test } from "@playwright/test";
import fs from "node:fs";
import path from "node:path";
import { askDns } from "./helpers";

const PASSWORD = "long enough password";

// The tests share one server and run in order: setup first.
test.describe.configure({ mode: "serial" });

test("first-run setup creates the administrator", async ({ page }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/setup$/);
  // From the server itself no setup code is needed.
  await expect(page.getByLabel("Setup code")).toHaveCount(0);
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByLabel("Repeat the password").fill("different password");
  await page.getByRole("button", { name: "Create the administrator" }).click();
  await expect(page.getByText("The passwords differ")).toBeVisible();
  await page.getByLabel("Repeat the password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create the administrator" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByText("Protection")).toBeVisible();
});

async function login(page: import("@playwright/test").Page) {
  await page.goto("/login");
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

test("a wrong password is refused, the right one signs in", async ({ page }) => {
  await page.goto("/filtering/rules");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Username").fill("admin");
  await page.getByLabel("Password", { exact: true }).fill("wrong password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toContainText("invalid username or password");
  await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  // Back where the user was going.
  await expect(page.getByRole("heading", { name: "Custom rules" })).toBeVisible();
});

test("custom rules block and the checker names the rule", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Custom rules" }).click();
  await page.getByLabel("Custom rules").fill("||ads.e2e.test^\n@@||ok.ads.e2e.test^");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Rules saved and applied")).toBeVisible();

  await page.getByRole("link", { name: "Check a name" }).click();
  await page.getByLabel("Domain name").fill("x.ads.e2e.test");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Blocked by a rule")).toBeVisible();
  await expect(page.getByRole("cell", { name: "||ads.e2e.test^" }).first()).toBeVisible();
  await expect(page.getByRole("cell", { name: "custom rules" }).first()).toBeVisible();
  await page.getByLabel("Domain name").fill("ok.ads.e2e.test");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Allowed by a rule")).toBeVisible();
  // Every rule for the name and where it lives, also when opened from a link (the query log).
  await expect(page.getByText("Every rule for this name, in every list")).toBeVisible();
  await page.goto("/filtering/check?name=x.ads.e2e.test&client=192.0.2.1");
  await expect(page.getByText("Blocked by a rule")).toBeVisible();
  await expect(page.getByRole("cell", { name: "||ads.e2e.test^" }).last()).toBeVisible();
});

test("rewrites, groups and clients", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "DNS rewrites" }).click();
  await page.getByRole("button", { name: "Add a rewrite" }).click();
  await page.getByLabel("Domain", { exact: true }).fill("nas.home.arpa");
  await page.getByLabel("Answer", { exact: true }).fill("192.168.1.10");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.getByRole("cell", { name: "nas.home.arpa" })).toBeVisible();

  await page.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("button", { name: "Add a group" }).click();
  await page.getByRole("textbox", { name: /^Name/ }).fill("kids");
  const networks = page.getByRole("combobox", { name: "Networks" });
  await networks.fill("198.51.100.0/24");
  await networks.press("Enter");
  await page.getByRole("textbox", { name: "Custom rules" }).fill("||games.e2e.test^");
  // A rewrite for the group only.
  await page.getByRole("textbox", { name: "Rewrite domain" }).fill("printer.kids");
  await page.getByRole("textbox", { name: "Rewrite answer" }).fill("192.0.2.77");
  await page.getByRole("dialog").getByRole("button", { name: "Add", exact: true }).click();
  // A response feature: rebinding protection, with one more allowed domain.
  await page.getByLabel("Rebinding protection").getByText("On").click();
  const domains = page.getByRole("combobox", { name: "Domains allowed private addresses" });
  await expect(page.getByText("home.arpa", { exact: true })).toBeVisible();
  await domains.fill("lan");
  await domains.press("Enter");
  await page.getByRole("button", { name: "Save" }).click();
  const main = page.getByRole("main");
  await expect(main.getByText("kids", { exact: true })).toBeVisible();
  await expect(main.getByText("198.51.100.0/24")).toBeVisible();
  await main.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByRole("dialog").getByText("lan", { exact: true })).toBeVisible();
  await expect(page.getByRole("dialog").getByText("printer.kids → 192.0.2.77")).toBeVisible();
  await page.getByRole("button", { name: "Cancel" }).click();

  await page.getByRole("link", { name: "Clients" }).click();
  await page.getByRole("button", { name: "Add a client" }).click();
  await page.getByRole("textbox", { name: /^Name/ }).fill("Tablet");
  const ids = page.getByRole("combobox", { name: "Identifiers" });
  await ids.fill("198.51.100.7");
  await ids.press("Enter");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("cell", { name: "Tablet", exact: true })).toBeVisible();
  await expect(main.getByRole("heading", { name: "Seen on the network" })).toBeVisible();

  // A saved client shows its stable id, and a rename keeps it.
  const dialog = page.getByRole("dialog");
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
  await main.getByRole("button", { name: "Edit" }).first().click();
  await expect(dialog.getByTestId("object-id")).toHaveText(uuid);
  const clientId = await dialog.getByTestId("object-id").innerText();
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("Tablet B");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("cell", { name: "Tablet B", exact: true })).toBeVisible();
  await main.getByRole("button", { name: "Edit" }).first().click();
  await expect(dialog.getByTestId("object-id")).toHaveText(clientId);
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("Tablet");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(main.getByRole("cell", { name: "Tablet", exact: true })).toBeVisible();

  // The group's rule applies to the client; others are not filtered.
  await page.getByRole("link", { name: "Check a name" }).click();
  await page.getByLabel("Domain name").fill("games.e2e.test");
  await page.getByLabel("Client address").fill("198.51.100.7");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Blocked by a rule")).toBeVisible();
  await expect(main.getByText("Tablet")).toBeVisible();
  await page.getByLabel("Client address").fill("192.0.2.1");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Not filtered")).toBeVisible();

  // A disabled group stops applying, and says why on its card.
  await page.getByRole("link", { name: "Groups" }).click();
  await main.getByRole("button", { name: "Edit" }).click();
  await page.getByRole("dialog").getByRole("switch", { name: "Enabled" }).first().click();
  await page.getByRole("textbox", { name: "Comment" }).fill("off for the holidays");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(main.getByText("disabled", { exact: true })).toBeVisible();
  await expect(main.getByText("off for the holidays")).toBeVisible();
  await page.getByRole("link", { name: "Check a name" }).click();
  await page.getByLabel("Domain name").fill("games.e2e.test");
  await page.getByLabel("Client address").fill("198.51.100.7");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Not filtered")).toBeVisible();
});

test("pause a group and a client; edits made elsewhere meanwhile are kept", async ({ page }) => {
  await login(page);
  const api = "/api/v1/filtering";
  expect((await page.request.post(`${api}/groups`, { data: { name: "e2e-pause", networks: ["203.0.113.0/24"], rules: ["||paused.e2e.test^"] } })).status()).toBe(201);
  expect((await page.request.post(`${api}/clients`, { data: { name: "Pause Tablet", ids: ["203.0.113.5"], group: "e2e-pause" } })).status()).toBe(201);
  const main = page.getByRole("main");
  const check = async (client: string, verdict: string) => {
    await page.getByRole("link", { name: "Check a name" }).click();
    await page.getByLabel("Domain name").fill("paused.e2e.test");
    await page.getByLabel("Client address").fill(client);
    await page.getByRole("button", { name: "Check" }).click();
    await expect(page.getByText(verdict, { exact: true })).toBeVisible();
  };

  // A client: pause for an hour, the checker says so, resume.
  await page.getByRole("link", { name: "Clients" }).click();
  await main.getByRole("button", { name: "Pause Pause Tablet" }).click();
  await page.getByRole("menuitem", { name: "1 hour" }).click();
  await expect(main.getByTestId("paused")).toHaveCount(1);
  await check("203.0.113.5", "Not filtered: protection paused");
  await page.getByRole("link", { name: "Clients" }).click();
  await main.getByRole("button", { name: "Resume Pause Tablet" }).click();
  await expect(main.getByTestId("paused")).toHaveCount(0);
  await check("203.0.113.5", "Blocked by a rule");

  // A group: its card, a device on its network, and its clients' rows.
  await page.getByRole("link", { name: "Groups" }).click();
  await main.getByRole("button", { name: "Pause e2e-pause" }).click();
  await page.getByRole("menuitem", { name: "10 minutes" }).click();
  await expect(main.getByTestId("paused")).toHaveCount(1);
  await check("203.0.113.9", "Not filtered: protection paused");
  await page.getByRole("link", { name: "Clients" }).click();
  await expect(main.getByText("paused through group e2e-pause")).toBeVisible();
  await page.getByRole("link", { name: "Groups" }).click();
  await main.getByRole("button", { name: "Resume e2e-pause" }).click();
  await expect(main.getByTestId("paused")).toHaveCount(0);

  // A change made elsewhere to other fields is kept (the UI sends only what it changed).
  const card = main.locator(".mantine-Card-root").filter({ hasText: "e2e-pause" });
  const dialog = page.getByRole("dialog");
  await card.getByRole("button", { name: "Edit" }).click();
  await expect(dialog.getByRole("textbox", { name: "Comment" })).toHaveValue("");
  await dialog.getByRole("textbox", { name: "Comment" }).fill("from the UI");
  expect((await page.request.patch(`${api}/groups/e2e-pause`, { data: { safe_search: { enabled: true } } })).status()).toBe(200);
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved").last()).toBeVisible();
  let group = await (await page.request.get(`${api}/groups/e2e-pause`)).json();
  expect(group.comment).toBe("from the UI");
  expect(group.safe_search.enabled).toBe(true);

  // The same field changed elsewhere: a warning, the user's text kept for another try.
  await expect(dialog).toBeHidden();
  await card.getByRole("button", { name: "Edit" }).click();
  await expect(dialog.getByRole("textbox", { name: "Comment" })).toHaveValue("from the UI");
  await dialog.getByRole("textbox", { name: "Comment" }).fill("mine");
  expect((await page.request.patch(`${api}/groups/e2e-pause`, { data: { comment: "theirs" } })).status()).toBe(200);
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Changed elsewhere", { exact: true })).toBeVisible();
  await expect(dialog.getByRole("textbox", { name: "Comment" })).toHaveValue("mine");
  expect((await (await page.request.get(`${api}/groups/e2e-pause`)).json()).comment).toBe("theirs");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved").last()).toBeVisible();
  group = await (await page.request.get(`${api}/groups/e2e-pause`)).json();
  expect(group.comment).toBe("mine");

  expect((await page.request.delete(`${api}/clients/Pause%20Tablet`)).status()).toBe(204);
  expect((await page.request.delete(`${api}/groups/e2e-pause`)).status()).toBe(204);
});

test("blocked services, pause, dark mode, API token, logout", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Blocked services" }).click();
  await page.getByPlaceholder("Search services").fill("youtube");
  await page.getByRole("checkbox", { name: "YouTube" }).check();
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved")).toBeVisible();
  await page.getByRole("link", { name: "Check a name" }).click();
  await page.getByLabel("Domain name").fill("www.youtube.com");
  await page.getByRole("button", { name: "Check" }).click();
  await expect(page.getByText("Blocked service", { exact: true })).toBeVisible();

  // A whole category at once, then one service back out of it.
  await page.getByRole("link", { name: "Blocked services" }).click();
  await page.getByPlaceholder("Search services").fill("");
  await page.getByRole("checkbox", { name: "Block every service in gaming" }).check();
  await page.getByRole("button", { name: "gaming" }).click();
  await page.getByRole("checkbox", { name: "Steam", exact: true }).uncheck();
  await expect(page.getByRole("checkbox", { name: "Block every service in gaming" })).toHaveAttribute("data-indeterminate", "true");
  await page.getByRole("button", { name: "Save" }).click();
  await expect(page.getByText("Saved").last()).toBeVisible();
  const check = async (name: string, client: string, verdict: string) => {
    await page.getByLabel("Domain name").fill(name);
    await page.getByLabel("Client address").fill(client);
    await page.getByRole("button", { name: "Check" }).click();
    await expect(page.getByText(verdict, { exact: true })).toBeVisible();
  };
  await page.getByRole("link", { name: "Check a name" }).click();
  await check("www.minecraft.net", "192.0.2.1", "Blocked service");
  await check("store.steampowered.com", "192.0.2.1", "Not filtered");

  // A client can choose its own list, even an empty one: it blocks no service.
  await page.getByRole("link", { name: "Clients" }).click();
  await page.getByRole("main").getByRole("button", { name: "Edit" }).first().click();
  await page.getByRole("dialog").getByText("Choose here", { exact: true }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("main").getByText("no services blocked")).toBeVisible();
  await page.getByRole("link", { name: "Check a name" }).click();
  await check("www.minecraft.net", "198.51.100.7", "Not filtered");

  await page.getByRole("link", { name: "Dashboard" }).click();
  await page.getByRole("button", { name: "Pause" }).click();
  await page.getByRole("menuitem", { name: "10 minutes" }).click();
  await expect(page.getByText("Paused", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Resume" }).click();
  await expect(page.getByText("Active", { exact: true })).toBeVisible();

  const html = page.locator("html");
  const before = await html.getAttribute("data-mantine-color-scheme");
  await page.getByRole("button", { name: "Toggle color scheme" }).click();
  await expect(html).not.toHaveAttribute("data-mantine-color-scheme", before ?? "");

  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Account and API tokens" }).click();
  await page.getByRole("button", { name: "New API token" }).click();
  await page.getByRole("textbox", { name: /^Name/ }).fill("e2e script");
  await page.getByRole("button", { name: "Create" }).click();
  const token = await page.locator("pre, code").filter({ hasText: /^nrm_/ }).first().textContent();
  expect(token).toMatch(/^nrm_/);
  // The token works for the API.
  const r = await page.request.get("/api/v1/filtering/rules", { headers: { Authorization: `Bearer ${token}` } });
  expect(r.status()).toBe(200);
  await page.getByRole("button", { name: "Done" }).click();
  await expect(page.getByRole("cell", { name: "e2e script" })).toBeVisible();

  await page.getByRole("button", { name: "Account" }).click();
  await page.getByRole("menuitem", { name: "Log out" }).click();
  await expect(page).toHaveURL(/\/login$/);
});

test("a service of your own is blocked like a built-in one", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Blocked services" }).click();
  await page.getByRole("button", { name: "Add a service" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Id", { exact: true }).fill("e2e_own");
  await dialog.getByLabel("Name", { exact: true }).fill("E2E own");
  // A rule that is not a plain domain is refused before it is sent.
  await dialog.getByLabel("Domains").fill("*.own.e2e-service.test");
  await expect(dialog.getByText("Line 1:")).toBeVisible();
  await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
  await dialog.getByLabel("Domains").fill("own.e2e-service.test\n||other.e2e-service.test^");
  await dialog.getByRole("button", { name: "Save" }).click();
  await expect(page.getByTestId("custom-services").getByRole("cell", { name: "e2e_own", exact: true })).toBeVisible();
  try {
    await page.getByPlaceholder("Search services").fill("e2e own");
    await page.getByRole("checkbox", { name: "E2E own" }).check();
    await expect(page.getByTestId("custom-badge")).toBeVisible();
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await expect(page.getByText("Saved").last()).toBeVisible();
    await page.goto("/filtering/check?name=www.own.e2e-service.test&client=192.0.2.99");
    await expect(page.getByText("Blocked service", { exact: true })).toBeVisible();
    // Still named by the global settings: it cannot be deleted.
    expect((await page.request.delete("/api/v1/filtering/services/custom/e2e_own")).status()).toBe(409);
  } finally {
    const global = await (await page.request.get("/api/v1/filtering/global")).json();
    const ids: string[] = (global.blocked_services?.ids ?? []).filter((id: string) => id !== "e2e_own");
    await page.request.patch("/api/v1/filtering/global", { data: { blocked_services: { ...global.blocked_services, ids } } });
    expect((await page.request.delete("/api/v1/filtering/services/custom/e2e_own")).status()).toBe(204);
  }
});

test("list fields as text, filter list picker, notifications", async ({ page }) => {
  await login(page);
  // A list field switches to one entry per line (for every list field), kept A-Z.
  await page.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("main").getByRole("button", { name: "Edit" }).first().click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("button", { name: "Edit as text, one per line" }).first().click();
  const networks = dialog.getByRole("textbox", { name: /^Networks/ });
  await networks.fill("198.51.100.0/24\n10.9.0.0/16\n\n10.9.0.0/16");
  await networks.blur();
  await expect(networks).toHaveValue("10.9.0.0/16\n198.51.100.0/24");

  // Filter lists: choose here, pick by checkbox, then paste URLs as text.
  await dialog.getByText("Choose the filter lists").click();
  await expect(dialog.getByText(/of \d+ lists chosen/)).toBeVisible();
  const lists = dialog.getByRole("textbox", { name: /^Filter lists/ });
  await lists.fill("https://new-list.e2e.test/hosts.txt");
  await lists.blur();
  await expect(dialog.getByText("1 URLs are not filter lists yet")).toBeVisible();
  await dialog.getByRole("button", { name: "Ignore" }).click();
  await dialog.getByRole("button", { name: "Edit as tags" }).first().click();
  await expect(dialog.getByRole("button", { name: "Choose all" })).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();

  // The bell and the dashboard lead to the notifications page.
  await page.goto("/notifications");
  await expect(page.getByRole("heading", { name: "Notifications" })).toBeVisible();
});

test("the theme button follows the system's dark theme", async ({ browser }) => {
  const context = await browser.newContext({ colorScheme: "dark" });
  const page = await context.newPage();
  await login(page);
  const html = page.locator("html");
  await expect(html).toHaveAttribute("data-mantine-color-scheme", "dark");
  await page.getByRole("button", { name: "Toggle color scheme" }).click();
  await expect(html).toHaveAttribute("data-mantine-color-scheme", "light");
  await context.close();
});

test("groups and clients show what they inherit, and from where", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("main").getByRole("button", { name: "Edit" }).first().click();
  const dialog = page.getByRole("dialog");
  // Filtering is on globally by default; the global blocked services show under Inherit.
  await expect(dialog.getByTestId("inherited").filter({ hasText: "On (default)" }).first()).toBeVisible();
  await expect(dialog.getByText(/services blocked \(from global\)/)).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();

  await page.getByRole("link", { name: "Clients" }).click();
  await page.getByRole("main").getByRole("button", { name: "Edit" }).first().click();
  await expect(dialog.getByText(/Without a group of its own/)).toBeVisible();
  await expect(dialog.getByTestId("inherited").first()).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel" }).click();
});

test("what a group shows it inherits is what the server gives it", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Groups" }).click();
  await page.getByRole("button", { name: "Add a group" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: /^Name/ }).fill("compare");
  const networks = dialog.getByRole("combobox", { name: "Networks" });
  await networks.fill("203.0.113.0/24");
  await networks.press("Enter");
  await dialog.getByRole("button", { name: "Save" }).click();
  const main = page.getByRole("main");
  // Groups are cards; the new one is the last.
  await expect(main.getByText("compare", { exact: true })).toBeVisible();
  await main.getByRole("button", { name: "Edit" }).last().click();
  await expect(dialog.getByRole("textbox", { name: /^Name/ })).toHaveValue("compare");

  const shown = {
    lists: Number(/↳ (\d+) filter lists/.exec((await dialog.getByText(/↳ \d+ filter lists/).textContent()) ?? "")?.[1]),
    services: Number(/(\d+) services blocked/.exec((await dialog.getByText(/services blocked \(/).textContent()) ?? "")?.[1]),
    ttl: Number(/Inherit: (\d+)/.exec((await dialog.getByLabel("TTL of blocked answers (seconds)").getAttribute("placeholder")) ?? "")?.[1]),
    filtering: (await dialog.getByTestId("inherited").first().textContent())?.includes("On"),
  };
  await dialog.getByRole("button", { name: "Cancel" }).click();
  const r = await page.request.get("/api/v1/filtering/effective?group=compare");
  expect(r.status()).toBe(200);
  const got = await r.json();
  expect(shown).toEqual({ lists: got.lists.length, services: got.blocked_services.length, ttl: got.blocked_response_ttl, filtering: got.filtering });
});

test("the delete dialog wraps a long list URL instead of scrolling", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Filter lists" }).click();
  await page.getByRole("button", { name: "Add a list" }).click();
  // No hyphens: browsers may break a line at one, and real list URLs often have none.
  const url = `https://lists.e2e.test/${"AVeryLongPathSegment/".repeat(8)}filter.txt`;
  await page.getByRole("dialog").getByRole("textbox", { name: "URL or file" }).fill(url);
  await page.getByRole("dialog").getByRole("switch", { name: "Enabled" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Add and download" }).click();
  await expect(page.getByRole("dialog", { name: "Add a filter list" })).toHaveCount(0);
  const row = page.getByRole("row").filter({ hasText: "AVeryLongPathSegment" });
  await row.getByRole("button", { name: "Delete" }).click();
  const dialog = page.getByRole("dialog", { name: /^Delete https:/ });
  await expect(dialog.getByText(/Delete https:\/\/lists\.e2e\.test/)).toBeVisible();
  // The title (and so the whole dialog) stays within the dialog's width.
  const widths = await dialog.evaluate((d) => {
    const title = d.querySelector(".mantine-Modal-title") as HTMLElement;
    const header = d.querySelector(".mantine-Modal-header") as HTMLElement;
    return { title: title.scrollWidth, header: header.scrollWidth, dialog: d.clientWidth, dialogScroll: d.scrollWidth };
  });
  expect(widths.header, JSON.stringify(widths)).toBeLessThanOrEqual(widths.dialog + 1);
  expect(widths.dialogScroll, JSON.stringify(widths)).toBeLessThanOrEqual(widths.dialog + 1);
  await dialog.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});

test("seen addresses can be searched, filtered and sorted", async ({ page }) => {
  await login(page);
  await page.getByRole("link", { name: "Clients" }).click();
  const table = page.getByRole("table", { name: "Seen on the network" });
  await expect(table).toBeVisible();
  const addresses = async () => (await table.locator("tbody tr td:first-child").allTextContents()).map((s) => s.trim());
  // The test server sees 127.0.0.1 at least; a wildcard narrows to it, a miss empties the table.
  await page.getByRole("textbox", { name: "Search seen addresses" }).fill("127.0.0.*");
  expect((await addresses()).every((a) => a.startsWith("127.0.0."))).toBe(true);
  await page.getByRole("textbox", { name: "Search seen addresses" }).fill("no-such-host");
  await expect(table.locator("tbody tr")).toHaveCount(0);
  await page.getByRole("textbox", { name: "Search seen addresses" }).fill("");
  // Sorting by address both ways.
  await page.getByRole("button", { name: "Sort by Address" }).click();
  const up = await addresses();
  await page.getByRole("button", { name: "Sort by Address" }).click();
  expect(await addresses()).toEqual([...up].reverse());
});

test("show queries links open the filtered query log", async ({ page }) => {
  await login(page);
  const api = "/api/v1/filtering";
  expect((await page.request.post(`${api}/groups`, { data: { name: "e2e-links", networks: ["127.0.0.0/8"] } })).status()).toBe(201);
  expect((await page.request.post(`${api}/clients`, { data: { name: "e2e Loopback", ids: ["127.0.0.1"], group: "e2e-links" } })).status()).toBe(201);
  const main = page.getByRole("main");
  // A query from 127.0.0.1, answered by the rewrite an earlier test added.
  await page.getByRole("link", { name: "DNS client" }).click();
  await page.getByRole("textbox", { name: "Name", exact: true }).fill("nas.home.arpa");
  await page.getByRole("button", { name: "Query" }).click();
  await expect(main.getByText("192.168.1.10")).toBeVisible();
  const firstRow = main.getByTestId("querylog-row").first();
  const shows = async (text: string) =>
    expect(async () => {
      await page.reload();
      await expect(firstRow).toContainText(text, { timeout: 1000 });
    }).toPass();

  // A group card's link.
  await page.getByRole("link", { name: "Groups" }).click();
  await main.getByRole("link", { name: "Show the queries of e2e-links", exact: true }).click();
  await expect(page).toHaveURL(/\/querylog\?group=e2e-links$/);
  await expect(page.getByRole("combobox", { name: "Group" })).toHaveValue("e2e-links");
  await shows("nas.home.arpa");
  await expect(firstRow).toContainText("e2e-links");

  // A configured client's link (by name), its checker shortcut, and a seen address's link.
  await page.getByRole("link", { name: "Clients" }).click();
  await main.getByRole("link", { name: "Show the queries of e2e Loopback", exact: true }).click();
  await expect(page.getByRole("textbox", { name: "Client", exact: true })).toHaveValue("e2e Loopback");
  await shows("nas.home.arpa");
  await page.getByRole("link", { name: "Clients" }).click();
  await main.getByRole("link", { name: "Check what filtering does for e2e Loopback" }).click();
  await expect(page.getByLabel("Client address")).toHaveValue("127.0.0.1");
  await page.getByRole("link", { name: "Clients" }).click();
  await page.getByRole("table", { name: "Seen on the network" }).getByRole("link", { name: "Show the queries of 127.0.0.1", exact: true }).click();
  await expect(page).toHaveURL(/\/querylog\?client=127\.0\.0\.1$/);
  await shows("nas.home.arpa");

  expect((await page.request.delete(`${api}/clients/${encodeURIComponent("e2e Loopback")}`)).status()).toBe(204);
  expect((await page.request.delete(`${api}/groups/e2e-links`)).status()).toBe(204);
});

test("a client's queries of the last day are counted", async ({ page }) => {
  await login(page);
  const api = "/api/v1/filtering";
  expect((await page.request.post(`${api}/clients`, { data: { name: "e2e Counted", ids: ["127.0.0.1"] } })).status()).toBe(201);
  await askDns(["nas.home.arpa", "nas.home.arpa"]);
  const main = page.getByRole("main");
  await expect
    .poll(
      async () => {
        await page.goto("/filtering/clients");
        const row = main.getByRole("row").filter({ hasText: "e2e Counted" });
        return Number.parseInt((await row.getByTestId("client-queries").textContent({ timeout: 5000 }).catch(() => "0")) ?? "0", 10);
      },
      { timeout: 25_000, intervals: [1000, 2000, 3000] },
    )
    .toBeGreaterThan(0);
  expect((await page.request.delete(`${api}/clients/${encodeURIComponent("e2e Counted")}`)).status()).toBe(204);
});

test("a seen address can be put in a group", async ({ page }) => {
  await login(page);
  const api = "/api/v1/filtering";
  expect((await page.request.post(`${api}/groups`, { data: { name: "Lab" } })).status()).toBe(201);
  await askDns(["nas.home.arpa"]);
  await page.getByRole("link", { name: "Clients" }).click();
  const main = page.getByRole("main");
  const seen = main.getByRole("table", { name: "Seen on the network" });
  await seen.getByRole("button", { name: "Assign 127.0.0.1 to a group" }).click();
  await page.getByRole("menuitem", { name: "Lab" }).click();
  await expect(page.getByText(/is now in Lab/)).toBeVisible();
  const row = main.getByRole("row").filter({ hasText: "127.0.0.1" }).first();
  await expect(row.getByText("Lab", { exact: true })).toBeVisible();
  const clients = (await (await page.request.get(`${api}/clients`)).json()) as { name: string; group?: string; ids: string[] }[];
  const made = clients.find((c) => c.ids.includes("127.0.0.1"));
  expect(made?.group).toBe("Lab");
  // Later tests rely on 127.0.0.1 being unconfigured.
  expect((await page.request.delete(`${api}/clients/${encodeURIComponent(made?.name ?? "")}`)).status()).toBe(204);
  expect((await page.request.delete(`${api}/groups/Lab`)).status()).toBe(204);
});

test("a list with a mirror shows where its copy comes from", async ({ page }) => {
  test.skip(!process.env.NETRONYM_CONFIG, "needs the server's configuration directory");
  await login(page);
  await page.getByRole("link", { name: "Filter lists" }).click();
  await page.getByRole("button", { name: "Add a list" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "URL or file" }).fill("http://127.0.0.1:9/e2e-own.txt");
  await dialog.getByRole("combobox", { name: /^Mirrors/ }).fill("http://user:pw@mirror.e2e.test:8443/e2e.txt?key=K");
  await dialog.getByRole("combobox", { name: /^Mirrors/ }).press("Enter");
  await dialog.getByRole("switch", { name: "Enabled" }).click();
  await dialog.getByRole("button", { name: "Add and download" }).click();
  await expect(page.getByRole("dialog", { name: "Add a filter list" })).toHaveCount(0);
  const row = page.getByRole("row").filter({ hasText: "e2e-own.txt" });
  // The mirror is shown without its secrets.
  await row.locator("summary", { hasText: "Addresses" }).click();
  await expect(row.getByText(/^http:\/\/\*{8}@mirror\.e2e\.test:8443\/e2e\.txt\?\*{8} · mirror/)).toBeVisible();
  await expect(row.getByTestId("badge-mirror")).toHaveCount(0);

  // What a refresh that took the mirror's copy leaves behind.
  const lists = await (await page.request.get("/api/v1/filtering/lists")).json();
  const id = lists.find((l: { url: string }) => l.url.includes("e2e-own.txt")).id;
  const dir = path.join(path.dirname(process.env.NETRONYM_CONFIG ?? ""), "data", "filters");
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(
    path.join(dir, `${id}.json`),
    JSON.stringify({
      source: "http://127.0.0.1:9/e2e-own.txt",
      served_from: "http://user:pw@mirror.e2e.test:8443/e2e.txt?key=K",
      fallback_since: Math.floor(Date.now() / 1000) - 3600,
      url_error: "[127.0.0.1:9] returned HTTP status 500",
    }),
  );
  await page.reload();
  await expect(row.getByTestId("badge-mirror")).toHaveText("Mirror: mirror.e2e.test:8443");
  await row.locator("summary", { hasText: "Addresses" }).click();
  await expect(row.getByText(/in use/)).toBeVisible();

  await row.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});

test("a trial list counts what it would block and can be enforced", async ({ page }) => {
  test.skip(!process.env.NETRONYM_CONFIG, "needs the server's configuration directory");
  fs.writeFileSync(path.join(path.dirname(process.env.NETRONYM_CONFIG ?? ""), "trial-e2e.txt"), "||trial.e2e.test^\n");
  await login(page);
  await page.getByRole("link", { name: "Filter lists" }).click();
  await page.getByRole("button", { name: "Add a list" }).click();
  const dialog = page.getByRole("dialog");
  await dialog.getByRole("textbox", { name: "URL or file" }).fill("trial-e2e.txt");
  await dialog.getByText("Trial", { exact: true }).click();
  await dialog.getByRole("button", { name: "Add and download" }).click();
  await expect(page.getByRole("dialog", { name: "Add a filter list" })).toHaveCount(0);
  const row = page.getByRole("row").filter({ hasText: "trial-e2e.txt" });
  await expect(row.getByText("trial", { exact: true })).toBeVisible();

  // The server doesn't block the name (it can't resolve it either: no upstream), and counts it.
  const answer = await page.request.post("/api/v1/tools/dns-query", { data: { server: "this", name: "trial.e2e.test" } });
  expect(answer.status()).toBe(200);
  expect(JSON.stringify(await answer.json())).not.toContain("0.0.0.0");
  await page.reload();
  await expect(row.getByText(/would have blocked 1 queries/)).toBeVisible();
  await row.getByRole("button", { name: "Top names" }).click();
  await expect(page.getByRole("link", { name: "trial.e2e.test" })).toBeVisible();
  await page.keyboard.press("Escape");

  // Enforcing it blocks the name.
  await row.getByRole("button", { name: "Enforce now" }).click();
  await expect(row.getByText("trial", { exact: true })).toHaveCount(0);
  await page.goto("/filtering/check?name=trial.e2e.test");
  await expect(page.getByText("Blocked by a rule")).toBeVisible();

  await page.getByRole("link", { name: "Filter lists" }).click();
  await row.getByRole("button", { name: "Delete" }).click();
  await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});

test("a rule change can be previewed against the query log", async ({ page }) => {
  await login(page);
  // Not under .test: those names are answered locally, not decided by the filter.
  for (let i = 0; i < 2; i++) {
    const answer = await page.request.post("/api/v1/tools/dns-query", { data: { server: "this", name: "preview.e2e.example.net" } });
    expect(answer.status()).toBe(200);
  }
  await page.getByRole("link", { name: "Custom rules" }).click();
  const rules = page.getByLabel("Custom rules");
  await expect(rules).toBeVisible();
  await rules.fill(`${await rules.inputValue()}\n||preview.e2e.example.net^`);
  await page.getByRole("button", { name: "Preview" }).click();

  const dialog = page.getByRole("dialog", { name: "What this change would have done" });
  await expect(dialog.getByText("Newly blocked")).toBeVisible();
  // Switching the window straight away cancels the run and starts the next one.
  await dialog.getByText("Last hour").click();
  await dialog.getByText("Last 7 days").click();
  await expect(dialog.getByText("Newly blocked")).toBeVisible();
  await expect(dialog.getByText("Another preview is running")).toHaveCount(0);
  const link = dialog.getByRole("link", { name: "preview.e2e.example.net" });
  await expect(link).toBeVisible();
  await expect(dialog.getByRole("row").filter({ hasText: "preview.e2e.example.net" })).toContainText("2");
  await link.click();
  await expect(page).toHaveURL(/querylog\?name=preview\.e2e\.example\.net/);

  // Nothing was saved.
  const saved = await page.request.get("/api/v1/filtering/rules");
  expect(JSON.stringify(await saved.json())).not.toContain("preview.e2e.example.net");
});

test("list health shows hits, overlap and top rules", async ({ page }) => {
  test.skip(!process.env.NETRONYM_CONFIG, "needs the server's configuration directory");
  const dir = path.dirname(process.env.NETRONYM_CONFIG ?? "");
  fs.writeFileSync(path.join(dir, "health-a.txt"), "||health.e2e.example.net^\n||only-a.e2e.example.net^\n");
  fs.writeFileSync(path.join(dir, "health-b.txt"), "||health.e2e.example.net^\n");
  await login(page);
  const add = async (name: string, url: string) => {
    const r = await page.request.post("/api/v1/filtering/lists", { data: { name, url } });
    expect(r.status()).toBe(201);
    return (await r.json()).id as number;
  };
  const idA = await add("Health A", "health-a.txt");
  const idB = await add("Health B", "health-b.txt");

  // Not under .test: those names are answered locally, not decided by the filter.
  const answer = await page.request.post("/api/v1/tools/dns-query", { data: { server: "this", name: "health.e2e.example.net" } });
  expect(answer.status()).toBe(200);

  await page.getByRole("link", { name: "Filter lists" }).click();
  const rowB = page.getByRole("row").filter({ hasText: "Health B" });
  await expect(rowB).toBeVisible();
  await expect
    .poll(
      async () => {
        await page.reload();
        const hits = Number.parseInt((await page.getByTestId(`hits-${idB}`).textContent({ timeout: 5000 }).catch(() => "")) ?? "", 10);
        const covered = await rowB.getByText(/100% also in/).count();
        return hits >= 1 && covered > 0;
      },
      { timeout: 25_000, intervals: [1000, 2000, 3000] },
    )
    .toBe(true);
  await expect(page.getByTestId(`hits-${idA}`)).toContainText("1");

  await rowB.getByRole("button", { name: "Health" }).click();
  const dialog = page.getByRole("dialog", { name: "Health of Health B" });
  await expect(dialog.getByTestId("list-overlap").getByRole("row").filter({ hasText: "Health A" })).toBeVisible();
  await expect(dialog.getByTestId("list-top-rules").getByText("||health.e2e.example.net^")).toBeVisible({ timeout: 30_000 });
  await expect(dialog.getByTestId("removal-suggested")).toBeVisible();
  await page.keyboard.press("Escape");

  // By file name: row B's badge also says "Health A".
  for (const file of ["health-a.txt", "health-b.txt"]) {
    const row = page.getByRole("row").filter({ hasText: file });
    await row.getByRole("button", { name: "Delete" }).click();
    await page.getByRole("dialog").getByRole("button", { name: "Delete" }).click();
    await expect(row).toHaveCount(0);
  }
});

test("a possible over-blocking name lists its devices, with links to their queries", async ({ page }) => {
  test.skip(!process.env.NETRONYM_CONFIG, "needs the server's configuration directory");
  fs.writeFileSync(path.join(path.dirname(process.env.NETRONYM_CONFIG ?? ""), "suspect-e2e.txt"), "||retry.e2e.example.net^\n");
  await login(page);
  const api = "/api/v1/filtering";
  const list = await page.request.post(`${api}/lists`, { data: { name: "Suspect list", url: "suspect-e2e.txt" } });
  expect(list.status()).toBe(201);
  const id = (await list.json()).id as number;
  expect((await page.request.post(`${api}/clients`, { data: { name: "e2e Suspect", ids: ["127.0.0.1"] } })).status()).toBe(201);

  // A retry burst: 12 blocks of one name within a minute from one device.
  await askDns(Array.from({ length: 12 }, () => "retry.e2e.example.net"));
  await page.getByRole("link", { name: "Filter lists" }).click();
  const card = page.getByTestId("suspects");
  const row = card.getByRole("row").filter({ hasText: "retry.e2e.example.net" });
  await expect(row).toBeVisible();

  // The count opens the devices: the name, the address dimmed, and the two links.
  await row.getByTestId("suspect-devices").click();
  const device = page.getByTestId("suspect-device");
  await expect(device).toHaveCount(1);
  await expect(device).toContainText("e2e Suspect");
  await expect(device).toContainText("127.0.0.1");
  await expect(device.getByRole("link", { name: "Device" })).toHaveAttribute("href", "/devices/127.0.0.1");
  await expect(device.getByRole("link", { name: "Queries" })).toHaveAttribute("href", "/querylog?client=127.0.0.1&name=retry.e2e.example.net&kind=blocked");
  await page.keyboard.press("Escape");
  await expect(row.getByRole("link", { name: /Show the blocked queries of/ })).toHaveAttribute("href", "/querylog?name=retry.e2e.example.net&kind=blocked");

  // The link shows the blocked queries of that device.
  await row.getByTestId("suspect-devices").click();
  await page.getByTestId("suspect-device").getByRole("link", { name: "Queries" }).click();
  await expect(page).toHaveURL(/\/querylog\?client=127\.0\.0\.1&name=retry\.e2e\.example\.net&kind=blocked$/);
  await expect(page.getByRole("textbox", { name: "Client", exact: true })).toHaveValue("127.0.0.1");
  await expect(page.getByTestId("querylog-row").first()).toContainText("retry.e2e.example.net");

  expect((await page.request.delete(`${api}/clients/${encodeURIComponent("e2e Suspect")}`)).status()).toBe(204);
  expect((await page.request.delete(`${api}/lists/${id}`)).status()).toBe(204);
  expect((await page.request.delete(`${api}/suspects`)).status()).toBe(204);
});
