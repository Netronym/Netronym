import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Browser, type BrowserContext, type Locator, type Page } from "@playwright/test";
import { PASSWORD } from "../e2e/helpers";
import { liveTraffic, nxdomainStorm, seedApi, settle } from "./demo";

// Captures docs/screenshots/*.png and writes docs/SCREENSHOTS.md from the manifest below, against
// the demo instance that scripts/screenshots.sh starts. One test per image, in order: the first
// one creates the administrator, seeds the instance and freezes the browser's clock.

type Shot = {
  /** `<area>-<page>[-<state>]`; the file is `<id>-<scheme>[-mobile].png`. */
  id: string;
  section: string;
  caption: string;
  path?: string;
  /** Runs after the page has loaded: opens a dialog or a tab. */
  open?: (page: Page) => Promise<void>;
  light?: boolean;
  /** A dialog or form taller than the window: the capture is taken at this height, so the Save button shows. */
  tall?: number;
  /** Regions whose content changes on every run. */
  mask?: (page: Page) => Locator[];
  /** Not a page of the signed-in app: the test runs `run` instead. */
  run?: (browser: Browser) => Promise<void>;
};

const main = (page: Page) => page.getByRole("main");
/** A group's card on the Groups page. */
const groupCard = (page: Page, name: string) => main(page).locator(".mantine-Card-root").filter({ hasText: name });
const dialog = (page: Page) => page.getByRole("dialog");
const API = "/api/v1";

async function rowAction(page: Page, rowText: string | RegExp, button: string | RegExp) {
  await main(page).getByRole("row", { name: rowText }).getByRole("button", { name: button }).first().click();
  await expect(dialog(page).first()).toBeVisible();
}

const PAGES: Shot[] = [
  // Overview
  { id: "overview-dashboard", section: "Overview", caption: "Dashboard", path: "/", light: true, open: async (p) => { await expect(main(p).getByRole("heading", { name: "Upstream health" })).toBeVisible(); } },
  { id: "overview-querylog", section: "Overview", caption: "Query log", path: "/querylog", light: true, open: async (p) => { await expect(p.getByTestId("querylog-row").first()).toBeVisible(); } },
  { id: "overview-querylog-blocked", section: "Overview", caption: "Query log, blocked queries only", path: "/querylog?kind=blocked", open: async (p) => { await expect(p.getByTestId("querylog-row").first()).toBeVisible(); } },
  { id: "overview-visuals-rhythm", section: "Overview", caption: "Visuals: Rhythm", path: "/visuals?tab=rhythm", light: true },
  { id: "overview-visuals-flow", section: "Overview", caption: "Visuals: Flow", path: "/visuals?tab=flow", light: true },
  { id: "overview-visuals-traffic", section: "Overview", caption: "Visuals: Traffic map", path: "/visuals?tab=traffic" },
  { id: "overview-wall", section: "Overview", caption: "Wall display", path: "/wall" },
  { id: "overview-device", section: "Overview", caption: "One device: the Kids tablet", path: "/devices/192.168.1.23" },

  // Monitoring
  { id: "monitor-anomalies", section: "Monitoring", caption: "Unusual activity", path: "/anomalies", open: async (p) => { await expect(main(p).getByRole("button", { name: "Why?" }).first()).toBeVisible(); } },
  { id: "monitor-anomalies-why", section: "Monitoring", caption: "Unusual activity: the evidence behind a finding", path: "/anomalies", open: async (p) => { await main(p).getByRole("button", { name: "Why?" }).first().click(); await expect(p.getByTestId("anomaly-why")).toBeVisible(); } },
  { id: "monitor-anomalies-mute", section: "Monitoring", caption: "Unusual activity: muting findings", path: "/anomalies", open: async (p) => { await main(p).getByRole("button", { name: "Mute…" }).first().click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "monitor-anomalies-settings", section: "Monitoring", caption: "Unusual activity: settings", path: "/anomalies", open: async (p) => { await main(p).getByRole("button", { name: "Settings" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "monitor-system", section: "Monitoring", caption: "System", path: "/system", mask: (p) => [main(p).getByTestId("system-live")] },
  { id: "monitor-logs", section: "Monitoring", caption: "Server log", path: "/logs", mask: (p) => [main(p).getByTestId("server-log")] },
  { id: "monitor-notifications", section: "Monitoring", caption: "Server messages", path: "/notifications" },
  { id: "monitor-cache", section: "Monitoring", caption: "Cache", path: "/cache" },
  { id: "monitor-setup-guide", section: "Monitoring", caption: "Setup guide", path: "/setup-guide" },

  // DHCP
  { id: "dhcp-scopes", section: "DHCP", caption: "DHCP scopes and leases", path: "/dhcp" },
  { id: "dhcp-scope-editor", section: "DHCP", caption: "Editing a DHCP scope", path: "/dhcp", tall: 1250, open: async (p) => { await rowAction(p, /lan/, "Edit"); } },

  // Filtering
  { id: "filtering-rules", section: "Filtering", caption: "Custom rules", path: "/filtering/rules" },
  { id: "filtering-lists", section: "Filtering", caption: "Filter lists", path: "/filtering/lists", light: true },
  { id: "filtering-suspect-devices", section: "Filtering", caption: "The devices behind a possible over-blocking name", path: "/filtering/lists", open: async (p) => { await main(p).getByTestId("suspect-devices").first().click(); await expect(p.getByTestId("suspect-device-list")).toBeVisible(); await expect(p.getByTestId("suspect-device")).toHaveCount(3); } },
  { id: "filtering-list-add", section: "Filtering", caption: "Adding a filter list", path: "/filtering/lists", open: async (p) => { await main(p).getByRole("button", { name: "Add a list" }).click(); await dialog(p).getByRole("textbox", { name: /^Address|URL/i }).first().fill("lists/extra.txt"); } },
  { id: "filtering-list-preview", section: "Filtering", caption: "What a new list would have blocked, replayed from the query log", path: "/filtering/lists", open: async (p) => { await main(p).getByRole("button", { name: "Add a list" }).click(); await dialog(p).getByRole("textbox", { name: /^Address|URL/i }).first().fill("lists/extra.txt"); await dialog(p).getByRole("button", { name: "Preview" }).click(); await expect(p.getByText("What this change would have done")).toBeVisible(); await expect(p.getByText("Replaying the query log")).toHaveCount(0, { timeout: 60_000 }); } },
  { id: "filtering-list-browse", section: "Filtering", caption: "Browsing the list catalog", path: "/filtering/lists", open: async (p) => { await main(p).getByRole("button", { name: "Browse lists" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "filtering-list-health", section: "Filtering", caption: "The health of a list", path: "/filtering/lists", open: async (p) => { await main(p).getByRole("row", { name: /Example ad servers/ }).getByRole("button", { name: "Health" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "filtering-rewrites", section: "Filtering", caption: "DNS rewrites", path: "/filtering/rewrites" },
  { id: "filtering-rewrite-add", section: "Filtering", caption: "Adding a rewrite", path: "/filtering/rewrites", open: async (p) => { await main(p).getByRole("button", { name: "Add a rewrite" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "filtering-clients", section: "Filtering", caption: "Clients", path: "/filtering/clients" },
  { id: "filtering-client-editor", section: "Filtering", caption: "Editing a client", path: "/filtering/clients", open: async (p) => { await rowAction(p, /Kids tablet/, "Edit"); } },
  { id: "filtering-groups", section: "Filtering", caption: "Groups", path: "/filtering/groups" },
  { id: "filtering-group-editor", section: "Filtering", caption: "Editing a group", path: "/filtering/groups", open: async (p) => { await groupCard(p, "Kids").getByRole("button", { name: "Edit" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "filtering-services", section: "Filtering", caption: "Blocked services", path: "/filtering/services" },
  { id: "filtering-service-editor", section: "Filtering", caption: "Editing a service of your own", path: "/filtering/services", open: async (p) => { await main(p).getByRole("button", { name: "Edit Example video" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "filtering-check", section: "Filtering", caption: "Checking what filtering does for a name", path: "/filtering/check?name=games.example&client=192.168.1.23", open: async (p) => { await expect(main(p).getByText("Addresses").or(main(p).getByText(/blocked/i)).first()).toBeVisible(); } },
  { id: "filtering-settings", section: "Filtering", caption: "Filtering settings", path: "/filtering/settings" },

  // Zones
  { id: "zones-list", section: "Zones", caption: "Zone list", path: "/zones" },
  { id: "zones-add", section: "Zones", caption: "Adding a zone", path: "/zones", open: async (p) => { await main(p).getByRole("button", { name: "Add a zone" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "zones-aliases", section: "Zones", caption: "Zone aliases", path: "/zones?tab=aliases" },
  { id: "zones-dnsbl", section: "Zones", caption: "DNSBL", path: "/zones?tab=dnsbl" },
  { id: "zone-records", section: "Zones", caption: "A zone's records", path: "/zones/home.arpa" },
  { id: "zone-record-editor", section: "Zones", caption: "Editing a record", path: "/zones/home.arpa", open: async (p) => { await main(p).getByRole("row", { name: /_ipp/ }).getByRole("button", { name: "Edit" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "zone-options", section: "Zones", caption: "Zone options", path: "/zones/home.arpa", tall: 1250, open: async (p) => { await p.getByRole("tab", { name: "Options" }).click(); } },
  { id: "zone-dnssec", section: "Zones", caption: "DNSSEC", path: "/zones/example.test", open: async (p) => { await p.getByRole("tab", { name: "DNSSEC" }).click(); await expect(main(p).getByRole("cell", { name: "KSK" })).toBeVisible(); } },
  { id: "zone-file", section: "Zones", caption: "Zone file", path: "/zones/home.arpa", open: async (p) => { await p.getByRole("tab", { name: "Zone file" }).click(); } },
  { id: "zone-access", section: "Zones", caption: "Zone access", path: "/zones/home.arpa", open: async (p) => { await p.getByRole("tab", { name: "Access" }).click(); } },
  { id: "zone-secondary", section: "Zones", caption: "A secondary zone", path: "/zones/example.org" },

  // Settings
  { id: "settings-devices", section: "Settings", caption: "Device names", path: "/settings?tab=devices", light: true },
  { id: "settings-client-source-editor", section: "Settings", caption: "Editing a device name source", path: "/settings?tab=devices", open: async (p) => { await rowAction(p, /dnsmasq/, "Edit"); } },
  { id: "settings-notifications", section: "Settings", caption: "Notification channels", path: "/settings?tab=notifications" },
  { id: "settings-notification-channel", section: "Settings", caption: "Editing a notification channel", path: "/settings?tab=notifications", open: async (p) => { await rowAction(p, /Ops webhook/, "Edit"); } },
  { id: "settings-health-checks", section: "Settings", caption: "Health checks", path: "/settings?tab=health-checks" },
  { id: "settings-geoip", section: "Settings", caption: "GeoIP", path: "/settings?tab=geoip" },
  { id: "settings-advanced", section: "Settings", caption: "Advanced settings", path: "/settings?tab=advanced" },
  { id: "settings-backup", section: "Settings", caption: "Backup and restore", path: "/settings/backup" },
  { id: "settings-import", section: "Settings", caption: "Import from another server", path: "/settings/backup", open: async (p) => { await p.getByRole("tab", { name: "Import from another server" }).click(); } },
  { id: "tools-dns-client", section: "Settings", caption: "DNS client", path: "/tools/dns-client", open: async (p) => { await p.getByRole("textbox", { name: "Name", exact: true }).fill("www.example.com"); await p.getByRole("button", { name: "Query" }).click(); await expect(main(p).getByText("NOERROR")).toBeVisible(); } },

  // Admin
  { id: "admin-users", section: "Administration", caption: "Users", path: "/admin/users" },
  { id: "admin-user-editor", section: "Administration", caption: "Editing a user", path: "/admin/users", open: async (p) => { await rowAction(p, /viewer/, "Edit"); } },
  { id: "admin-roles", section: "Administration", caption: "Roles", path: "/admin/roles" },
  { id: "admin-role-editor", section: "Administration", caption: "Editing a role", path: "/admin/roles", open: async (p) => { await main(p).getByTestId("role-Helpdesk").getByRole("button", { name: "Edit" }).click(); await expect(dialog(p)).toBeVisible(); } },
  { id: "admin-sessions", section: "Administration", caption: "Sessions", path: "/admin/sessions" },
  { id: "admin-audit", section: "Administration", caption: "Change history", path: "/admin/audit" },
  { id: "admin-cluster", section: "Administration", caption: "Cluster: create", path: "/admin/cluster" },
  { id: "admin-cluster-join", section: "Administration", caption: "Cluster: join", path: "/admin/cluster", open: async (p) => { await p.getByRole("tab", { name: "Join a cluster" }).click(); } },
  { id: "account", section: "Administration", caption: "Your account", path: "/account" },
  { id: "misc-not-found", section: "Administration", caption: "A page that does not exist", path: "/no-such-page" },
];

const PHONE: Shot[] = [
  { id: "overview-dashboard", section: "Phone", caption: "Dashboard", path: "/" },
  { id: "overview-querylog", section: "Phone", caption: "Query log", path: "/querylog", open: async (p) => { await expect(p.getByTestId("querylog-row").first()).toBeVisible(); } },
  { id: "filtering-lists", section: "Phone", caption: "Filter lists", path: "/filtering/lists" },
  { id: "nav-open", section: "Phone", caption: "The navigation menu", path: "/", open: async (p) => { await p.getByRole("button", { name: "Menu" }).click(); await p.waitForTimeout(400); } },
  { id: "filtering-group-editor", section: "Phone", caption: "Editing a group", path: "/filtering/groups", open: async (p) => { await groupCard(p, "Kids").getByRole("button", { name: "Edit" }).click(); await expect(dialog(p)).toBeVisible(); } },
];

const PUBLIC: Shot[] = [
  { id: "public-setup", section: "Before you sign in", caption: "First-run setup", run: async (b) => { await boot(b); } },
  { id: "public-login", section: "Before you sign in", caption: "Sign in", run: async (b) => {
    const ctx = await b.newContext(CONTEXT);
    const page = await ctx.newPage();
    await page.goto("/login");
    await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
    await expect(page).toHaveScreenshot("public-login-dark.png");
    await ctx.close();
  } },
];

const DESKTOP = { width: 1440, height: 900 };
const PHONE_VIEWPORT = { width: 390, height: 844 };
const CONTEXT = { viewport: DESKTOP, deviceScaleFactor: 1, locale: "en-US", timezoneId: "UTC", colorScheme: "dark" as const };

let ctx: BrowserContext;
let page: Page;
let booted: Promise<void> | undefined;

/** Creates the administrator, seeds the instance and freezes the clock. Once. */
function boot(browser: Browser): Promise<void> {
  booted ??= (async () => {
    ctx = await browser.newContext(CONTEXT);
    page = await ctx.newPage();
    await page.goto("/");
    await expect(page.getByRole("button", { name: "Create the administrator" })).toBeVisible();
    await expect(page).toHaveScreenshot("public-setup-dark.png");
    await page.getByLabel("Password", { exact: true }).fill(PASSWORD);
    await page.getByLabel("Repeat the password").fill(PASSWORD);
    await page.getByRole("button", { name: "Create the administrator" }).click();
    await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
    await seedApi(page);
    await liveTraffic();
    await nxdomainStorm("192.168.1.24");
    await expect
      .poll(async () => ((await (await page.request.get(`${API}/anomalies`)).json()) as { findings?: unknown[] }).findings?.length ?? 0, { timeout: 60_000 })
      .toBeGreaterThan(0);
    await settle(page);
    await page.clock.setFixedTime(Date.now());
  })();
  return booted;
}

/** Waits until the toasts have closed; the page's own alerts stay. */
async function quiet(p: Page) {
  await p.mouse.move(0, 0);
  await expect(p.locator(".mantine-Notifications-root").getByRole("alert")).toHaveCount(0, { timeout: 15_000 });
}

async function setScheme(p: Page, scheme: "dark" | "light") {
  await p.evaluate((s) => localStorage.setItem("mantine-color-scheme-value", s), scheme);
}

async function capture(p: Page, shot: Shot, scheme: "dark" | "light", phone: boolean) {
  await setScheme(p, scheme);
  if (shot.tall && !phone) await p.setViewportSize({ width: DESKTOP.width, height: shot.tall });
  await p.goto(shot.path ?? "/");
  await p.waitForLoadState("networkidle", { timeout: 10_000 }).catch(() => undefined);
  await expect(p.getByRole("heading").first()).toBeVisible();
  await shot.open?.(p);
  await quiet(p);
  await p.mouse.move(0, 0);
  const background = scheme === "dark" ? "#1a1b1e" : "#ffffff";
  await expect(p).toHaveScreenshot(`${shot.id}-${scheme}${phone ? "-mobile" : ""}.png`, { mask: shot.mask?.(p), maskColor: background });
}

const total = PUBLIC.length + PAGES.length + PHONE.length;
const done = new Set<string>();

test.describe.configure({ mode: "serial" });

/** While fixing a shot, GALLERY_KEEP_GOING=1 reports a failure and goes on to the next one
 * (the gallery page is then not written). */
async function guarded(id: string, body: () => Promise<void>) {
  try {
    await body();
  } catch (e) {
    if (!process.env.GALLERY_KEEP_GOING) throw e;
    console.log(`SHOT FAILED ${id}: ${String(e).split("\n").slice(0, 3).join(" | ")}`);
  }
}

for (const shot of PUBLIC) {
  test(`${shot.id}`, async ({ browser }) => {
    await shot.run!(browser);
    done.add(shot.id);
  });
}

test.describe("desktop", () => {
  for (const shot of PAGES) {
    test(`${shot.id}`, async ({ browser }) => {
      await boot(browser);
      await guarded(shot.id, async () => {
        await page.setViewportSize(DESKTOP);
        await capture(page, shot, "dark", false);
        if (shot.light) await capture(page, shot, "light", false);
        done.add(shot.id);
      });
    });
  }
});

test.describe("phone", () => {
  for (const shot of PHONE) {
    test(`${shot.id} on a phone`, async ({ browser }) => {
      await boot(browser);
      await guarded(`${shot.id} (phone)`, async () => {
        await page.setViewportSize(PHONE_VIEWPORT);
        await capture(page, shot, "dark", true);
        done.add(`${shot.id}-phone`);
      });
    });
  }
});

test.afterAll(() => {
  // A partial run (a filter, a failure) leaves the gallery page alone.
  if (done.size !== total) return;
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../docs");
  const img = (file: string, alt: string) => `![${alt}](screenshots/${file})`;
  const sections = new Map<string, Shot[]>();
  for (const s of [...PUBLIC, ...PAGES]) sections.set(s.section, [...(sections.get(s.section) ?? []), s]);
  const lines = [
    "# Screenshots",
    "",
    "Captured from a demo instance with made-up data (documentation addresses, `example.*` names, devices named by their role) by `scripts/screenshots.sh`, and regenerated at each release. Every page is shown in the dark theme; some also in the light one.",
    "",
  ];
  for (const [section, shots] of sections) {
    lines.push(`## ${section}`, "");
    for (const s of shots) {
      lines.push(`### ${s.caption}`, "");
      lines.push(img(`${s.id}-dark.png`, s.caption));
      if (s.light) lines.push("", img(`${s.id}-light.png`, `${s.caption} (light theme)`));
      lines.push("");
    }
  }
  lines.push("## Phone", "", "The same interface at 390 × 844.", "");
  for (const s of PHONE) {
    lines.push(`### ${s.caption}`, "", img(`${s.id}-dark-mobile.png`, `${s.caption} on a phone`), "");
  }
  fs.writeFileSync(path.join(root, "SCREENSHOTS.md"), lines.join("\n"));
});
