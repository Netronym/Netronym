// Sorting and filtering helpers for tables of clients and addresses.

/** A key that orders IPv4 before IPv6 and each numerically (10.0.0.9 before 10.0.0.10). */
export function ipKey(ip: string): string {
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (v4) return `4${v4.slice(1).map((p) => p.padStart(3, "0")).join("")}`;
  const [head, tail = ""] = ip.toLowerCase().split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = ip.includes("::") ? [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t] : h;
  return `6${groups.map((g) => g.padStart(4, "0")).join("")}`;
}

/**
 * Whether any of `fields` matches `query`: a case-insensitive substring, or with `*` (any
 * characters) and `?` (one character) a whole-field pattern, as the query log's search.
 */
export function matchesQuery(fields: (string | null | undefined)[], query: string): boolean {
  const q = query.trim().toLowerCase();
  if (!q) return true;
  const values = fields.filter((f): f is string => !!f).map((f) => f.toLowerCase());
  if (/[*?]/.test(q)) {
    const re = new RegExp(`^${q.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`);
    return values.some((v) => re.test(v));
  }
  return values.some((v) => v.includes(q));
}

export type SortDir = "asc" | "desc";

/** Compares for sorting; empty values go last whichever the direction. */
export function compareBy<T>(a: T, b: T, key: (x: T) => string | number | null | undefined, dir: SortDir): number {
  const ka = key(a);
  const kb = key(b);
  const ea = ka == null || ka === "";
  const eb = kb == null || kb === "";
  if (ea || eb) return ea === eb ? 0 : ea ? 1 : -1;
  const c = typeof ka === "number" && typeof kb === "number" ? ka - kb : String(ka).localeCompare(String(kb), undefined, { numeric: true, sensitivity: "base" });
  return dir === "asc" ? c : -c;
}
