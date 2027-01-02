import type { Schemas } from "../api/client";

/** The query log filtered to a client (address or name), a group, a name, how it was answered, an upstream or a response code. */
export function queryLogLink(f: { client?: string; group?: string; name?: string; kind?: string; upstream?: string; rcode?: string }): string {
  const q = new URLSearchParams();
  if (f.client) q.set("client", f.client);
  if (f.group) q.set("group", f.group);
  if (f.name) q.set("name", f.name);
  if (f.kind) q.set("kind", f.kind);
  if (f.upstream) q.set("upstream", f.upstream);
  if (f.rcode) q.set("rcode", f.rcode);
  return `/querylog?${q.toString()}`;
}

/** A device page: its address, or a persistent client's name. */
export const deviceLink = (client: string) => `/devices/${encodeURIComponent(client)}`;

/** What a possible over-blocking suspect was blocked for: the query log's blocked queries of a name, of one device when given. */
export const suspectQueriesLink = (name: string, client?: string) => queryLogLink({ client, name, kind: "blocked" });

const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
export const isIp = (s: string) => !MAC.test(s) && (IPV4.test(s) || (s.includes(":") && /^[0-9a-f:.]+$/i.test(s)));

/**
 * The checker preset to a persistent client: one of its addresses, else an address it was seen
 * at, else its network's address, else its ClientID; null when none of these (MAC or host: only,
 * never seen).
 */
export function checkLink(c: { name: string; ids: string[] }, seen: Pick<Schemas["RuntimeClientInfo"], "ip" | "client">[] = []): string | null {
  const network = c.ids.filter((i) => i.includes("/")).map((i) => i.split("/")[0]).find(isIp);
  const ip = c.ids.find(isIp) ?? seen.find((r) => r.client === c.name)?.ip ?? network;
  if (ip) return `/filtering/check?client=${encodeURIComponent(ip)}`;
  const id = c.ids.find((i) => !i.includes("/") && !i.startsWith("host:") && !MAC.test(i) && !isIp(i));
  return id ? `/filtering/check?client_id=${encodeURIComponent(id)}` : null;
}
