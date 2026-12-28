// What a group or client inherits, worked out as the server does (netronym-filter's `resolve`):
// for each setting, the most specific level that sets it wins (client, then group, then global);
// custom rules and rewrites of every level apply together.
import type { Schemas } from "../api/client";

type Policy = Schemas["Policy"];

/** A level above the one being edited, most specific first. */
export type Level = { policy: Policy; source: string };

export type Inherited<T> = { value: T; source: string };

/** The value of `key` from the first level that sets it, or `null` (the built-in default). */
export function inherited<K extends keyof Policy>(levels: Level[], key: K): Inherited<NonNullable<Policy[K]>> | null {
  for (const l of levels) {
    const v = l.policy[key];
    if (v != null) return { value: v as NonNullable<Policy[K]>, source: l.source };
  }
  return null;
}

/** The custom rules or rewrites each level adds, for the levels that have some. */
export function additive(levels: Level[], key: "rules" | "rewrites"): { source: string; count: number }[] {
  return levels.map((l) => ({ source: l.source, count: l.policy[key]?.length ?? 0 })).filter((x) => x.count > 0);
}

function ipv4(s: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  if (parts.some((p) => p > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

/** `ip` (an IPv4 address) inside `net` (`a.b.c.d/len` or an address); `null` for other forms. */
function prefixWithin(ip: string, net: string): number | null {
  const [addr, len = "32"] = net.trim().split("/");
  const a = ipv4(ip);
  const n = ipv4(addr);
  const l = Number(len);
  if (a == null || n == null || !Number.isInteger(l) || l < 0 || l > 32) return null;
  const mask = l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0;
  return (a & mask) >>> 0 === (n & mask) >>> 0 ? l : null;
}

/**
 * The group the server gives the first IPv4 address among a client's identifiers, by network:
 * the longest matching prefix, as the server picks it. `null` when no identifier is an address
 * in a group's networks.
 */
export function groupByAddress<G extends { name: string; networks?: string[] | null; enabled?: boolean | null }>(
  ids: string[],
  groups: G[],
): G | null {
  for (const id of ids) {
    if (ipv4(id) == null) continue;
    let best: { group: G; len: number } | null = null;
    for (const g of groups) {
      if (g.enabled === false) continue;
      for (const net of g.networks ?? []) {
        const len = prefixWithin(id, net);
        if (len != null && (!best || len > best.len)) best = { group: g, len };
      }
    }
    if (best) return best.group;
  }
  return null;
}
