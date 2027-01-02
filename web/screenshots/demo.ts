import { createSocket } from "node:dgram";
import { expect, type Page } from "@playwright/test";

const API = "/api/v1";

/** The address bytes of an ECS option's prefix. */
function ecsOption(client: string): Buffer {
  const v6 = client.includes(":");
  let bytes: number[];
  if (v6) {
    const [head, tail = ""] = client.split("::");
    const words = (s: string) => (s ? s.split(":").map((w) => parseInt(w, 16)) : []);
    const h = words(head);
    const t = words(tail);
    const all = [...h, ...Array(8 - h.length - t.length).fill(0), ...t];
    bytes = all.flatMap((w) => [w >> 8, w & 255]);
  } else {
    bytes = client.split(".").map(Number);
  }
  const prefix = v6 ? 128 : 32;
  const data = Buffer.from([0, v6 ? 2 : 1, prefix, 0, ...bytes]);
  return Buffer.concat([Buffer.from([0, 8, data.length >> 8, data.length & 255]), data]);
}

const QTYPES: Record<string, number> = { A: 1, AAAA: 28, HTTPS: 65, TXT: 16, MX: 15 };

/** A hand-built DNS query: RD set, one question, an OPT record with an EDNS Client Subnet
 * option naming `client` (the server trusts 127.0.0.1 as a proxy, so this names the client). */
function query(id: number, name: string, qtype: string, client: string): Buffer {
  const labels = name.split(".").map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l)]));
  const head = Buffer.from([id >> 8, id & 255, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1]);
  const t = QTYPES[qtype];
  const question = Buffer.concat([...labels, Buffer.from([0, t >> 8, t & 255, 0, 1])]);
  const option = ecsOption(client);
  const opt = Buffer.concat([Buffer.from([0, 0, 41, 4, 208, 0, 0, 0, 0, option.length >> 8, option.length & 255]), option]);
  return Buffer.concat([head, question, opt]);
}

/** Asks the demo server's DNS port as `client` and waits for every answer. */
export async function askDnsAs(client: string, names: string[], opts: { qtype?: string } = {}): Promise<void> {
  const socket = createSocket("udp4");
  let left = names.length;
  const done = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`${left} queries unanswered`)), 20_000);
    socket.on("message", () => {
      if (--left === 0) {
        clearTimeout(timer);
        resolve();
      }
    });
  });
  names.forEach((n, i) => socket.send(query(i + 1, n, opts.qtype ?? "A", client), 5399, "127.0.0.1"));
  await done;
  socket.close();
}

async function ok(r: { status(): number; text(): Promise<string> }, what: string) {
  if (r.status() >= 300) throw new Error(`${what}: ${r.status()} ${await r.text()}`);
}

/** Waits until the statistics stop changing (the queue behind them is drained). */
export async function settle(page: Page) {
  let last = "";
  for (let i = 0; i < 40; i++) {
    const now = JSON.stringify(await (await page.request.get(`${API}/stats`)).json());
    if (now === last) break;
    last = now;
    await page.waitForTimeout(500);
  }
  await page.waitForLoadState("networkidle");
}

const LAN_HOSTS: [string, string][] = [
  ["router", "192.168.1.1"],
  ["laptop", "192.168.1.10"],
  ["work-phone", "192.168.1.11"],
  ["printer", "192.168.1.112"],
  ["nas", "192.168.1.120"],
  ["tv", "192.168.1.40"],
  ["thermostat", "192.168.1.41"],
  ["doorbell", "192.168.1.42"],
];

/** Creates zones, users and roles through the API (which also fills the change history). */
export async function seedApi(page: Page) {
  const req = page.request;
  const post = async (path: string, data: unknown, what: string) => ok(await req.post(`${API}${path}`, { data }), what);

  await post("/zones", { name: "home.arpa", kind: "primary" }, "zone home.arpa");
  for (const [name, ip] of LAN_HOSTS) {
    await post("/zones/home.arpa/records", { name, type: "A", rdata: ip, ttl: 300, ptr: true, create_ptr_zone: true }, `record ${name}`);
  }
  await post("/zones/home.arpa/records", { name: "laptop", type: "AAAA", rdata: "2001:db8::1a", ttl: 300 }, "AAAA");
  await post("/zones/home.arpa/records", { name: "_ipp._tcp", type: "SRV", rdata: "0 0 631 printer.home.arpa.", ttl: 300 }, "SRV");
  await post("/zones/home.arpa/records", { name: "@", type: "TXT", rdata: '"managed by the demo instance"', ttl: 300 }, "TXT");

  await post("/zones", { name: "example.test", kind: "primary" }, "zone example.test");
  for (const [name, ip] of [["@", "192.0.2.80"], ["www", "192.0.2.80"], ["api", "192.0.2.81"]]) {
    await post("/zones/example.test/records", { name, type: "A", rdata: ip, ttl: 300 }, `record ${name}`);
  }
  await post("/zones/example.test/records", { name: "@", type: "MX", rdata: "10 mail.example.test.", ttl: 300 }, "MX");
  await post("/zones/example.test/dnssec/sign", { algorithm: "ecdsa", curve: "p256" }, "sign example.test");

  await post(
    "/zones",
    { name: "example.org", kind: "secondary", options: { primary_name_servers: ["127.0.0.1:5397"] } },
    "secondary example.org",
  );
  await post("/zones", { name: "corp.example", kind: "forwarder", forwarder: "udp 127.0.0.1:5396" }, "forwarder corp.example");

  await ok(await req.put(`${API}/dnsbl/files/blocklist.txt`, { data: "192.0.2.66\n198.51.100.0/28\n", headers: { "content-type": "text/plain" } }), "DNSBL file");
  await ok(await req.put(`${API}/dnsbl`, { data: [{ name: "example-blocklist", type: "ip", file: "blocklist.txt", response_txt: "Listed: {ip}" }] }), "DNSBL list");

  await post("/admin/roles", { name: "Helpdesk", description: "Look at the query log and the dashboard, and pause protection.", permissions: { dashboard: ["view"], logs: ["view"], filtering: ["view", "modify"] } }, "role");
  await post("/admin/users", { username: "viewer", display_name: "Viewer", password: "viewer password 1", groups: [] }, "user viewer");
  await post("/admin/users", { username: "helpdesk", display_name: "Helpdesk", password: "helpdesk password 1", groups: ["Helpdesk"] }, "user helpdesk");
}

/** Queries as the LAN's devices: allowed, blocked, rewritten, local and missing names. */
export async function liveTraffic() {
  const allowed = ["www.example.com", "api.example.com", "docs.example.com", "git.example.com", "www.example.org", "news.example.org", "cdn.example.net", "images.example.net"];
  const plan: [string, string[]][] = [
    ["192.168.1.10", [...allowed, "ads.example.com", "adserver.example.net", "laptop.home.arpa", "nas.home.arpa", "metrics.example.com"]],
    ["192.168.1.11", ["mail.example.com", "chat.example.org", "maps.example.net", "pixel.example.net", "banner.example.org"]],
    ["192.168.1.23", ["www.example.com", "games.example", "popup.example.com", "social-widgets.example.net", "images.example.net", "search.example.org"]],
    ["192.168.1.24", ["games.example", "update.example.net", "cdn.example.net", "ads2.example.net"]],
    ["192.168.1.40", ["video.example", "stream.video.example", "cdn.video.example", "metrics.example.com", "update.example.net"]],
    ["192.168.1.41", ["telemetry.example.org", "update.example.net", "time.example.org"]],
    ["192.168.1.42", ["api.example.com", "analytics.example.org", "cdn.example.net"]],
    ["192.168.1.130", ["www.example.com", "maps.example.net", "ads.example.com", "banner.example.org", "shop.example.com"]],
    ["192.168.1.105", ["www.example.com", "news.example.org", "static.example.org", "legacy.example.org"]],
    ["2001:db8::1a", ["www.example.com", "git.example.com", "api.example.com", "cdn.example.net"]],
  ];
  for (let round = 0; round < 3; round++) {
    for (const [client, names] of plan) {
      await askDnsAs(client, names);
      await askDnsAs(client, names.slice(0, 2), { qtype: "AAAA" });
    }
  }
  // A tracker name retried 10 or more times in a minute by two named devices and one unnamed
  // one: a possible over-blocking suspect with three devices.
  for (const client of ["192.168.1.10", "192.168.1.11", "192.168.1.105"]) {
    await askDnsAs(client, Array.from({ length: 12 }, () => "metrics.example.com"));
  }
  await askDnsAs("192.168.1.10", ["nx-one.example.com", "nx-two.example.net", "nx-three.example.org"]);
}

/** An NXDOMAIN storm from one device: the "Many failed lookups" finding. Started early in a
 * calendar minute so all of it falls into one. */
export async function nxdomainStorm(client: string) {
  const second = new Date().getSeconds();
  if (second > 15) await new Promise((r) => setTimeout(r, (62 - second) * 1000));
  await askDnsAs(client, Array.from({ length: 45 }, (_, i) => `nx-storm-${i}.example.com`));
}

export async function expectDashboard(page: Page) {
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}
