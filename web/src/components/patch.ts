import { unwrap } from "../api/client";

type Obj = Record<string, unknown>;

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

/** Without null/undefined members (null and absent mean the same in a merge patch), recursively. */
export function prune(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(prune);
  if (isObj(v)) {
    const out: Obj = {};
    for (const [k, x] of Object.entries(v)) {
      if (x == null) continue;
      out[k] = prune(x);
    }
    return out;
  }
  return v;
}

/** Structural equality, independent of key order. */
export function deepEqual(a: unknown, b: unknown): boolean {
  if (Array.isArray(a) || Array.isArray(b)) {
    return Array.isArray(a) && Array.isArray(b) && a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  }
  if (isObj(a) && isObj(b)) {
    const ka = Object.keys(a);
    return ka.length === Object.keys(b).length && ka.every((k) => k in b && deepEqual(a[k], b[k]));
  }
  return a === b;
}

/** An RFC 7386 merge patch turning `from` into `to`; {} when equal. */
export function mergePatch(from: unknown, to: unknown): Obj {
  const f = (prune(from) ?? {}) as Obj;
  const t = (prune(to) ?? {}) as Obj;
  const patch: Obj = {};
  for (const k of Object.keys(f)) {
    if (!(k in t)) patch[k] = null;
  }
  for (const [k, v] of Object.entries(t)) {
    if (deepEqual(f[k], v)) continue;
    patch[k] = isObj(f[k]) && isObj(v) ? mergePatch(f[k], v) : v;
  }
  return patch;
}

function merge(target: unknown, patch: unknown): unknown {
  if (!isObj(patch)) return patch;
  const out: Obj = isObj(target) ? { ...target } : {};
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) delete out[k];
    else out[k] = merge(out[k], v);
  }
  return out;
}

/** `target` with the merge patch applied, as a new value. */
export function applyPatch<T>(target: T, patch: Obj): T {
  return merge(target, patch) as T;
}

/** Top-level keys whose values differ. */
export function changedKeys(a: Obj, b: Obj): string[] {
  const pa = prune(a) as Obj;
  const pb = prune(b) as Obj;
  return [...new Set([...Object.keys(pa), ...Object.keys(pb)])].filter((k) => !deepEqual(pa[k], pb[k]));
}

/** The object changed elsewhere in the fields the user changed too. */
export class EditConflict extends Error {
  constructor(
    public fields: string[],
    public fresh: unknown,
    public base: Obj,
    public etag: string | null,
    public patch: Obj,
  ) {
    super(`changed elsewhere: ${fields.join(", ")}`);
  }
}

/** The ETag header of an answer. */
export function etagOf(r: { response: Response }): string | null {
  return r.response.headers.get("ETag");
}

type Sent<T> = { data?: T; error?: unknown; response: Response };

/**
 * Saves `next` as a diff from `base` with If-Match. On 412 it reads the object again and resends
 * once when the other change touched other fields, else throws an EditConflict. null: there was
 * nothing to save.
 */
export async function patchWithRetry<T>(o: {
  base: Obj;
  next: Obj;
  etag: string | null;
  send: (patch: Obj, etag: string | null) => Promise<Sent<T>>;
  reread: () => Promise<{ raw: unknown; value: Obj; etag: string | null }>;
}): Promise<T | null> {
  const patch = mergePatch(o.base, o.next);
  if (Object.keys(patch).length === 0) return null;
  const r = await o.send(patch, o.etag);
  if (r.response.status !== 412) return unwrap(Promise.resolve(r));
  const fresh = await o.reread();
  const theirs = changedKeys(o.base, fresh.value);
  const overlap = Object.keys(patch).filter((k) => theirs.includes(k));
  if (overlap.length === 0) return unwrap(o.send(patch, fresh.etag));
  throw new EditConflict(overlap, fresh.raw, fresh.value, fresh.etag, patch);
}
