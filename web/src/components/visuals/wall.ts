// Helpers of the wall display (`/wall`).
import type { Schemas } from "../../api/client";
import { mergeLive } from "../live";

export type Panel = "kpi" | "map" | "flow" | "rhythm";

export const PANELS: Panel[] = ["map", "flow", "rhythm", "kpi"];

/** The panels named in `?panels=` (known ones, once each, in the order given); all of them when none is. */
export function parsePanels(s?: string | null): Panel[] {
  const seen: Panel[] = [];
  for (const p of (s ?? "").split(",").map((x) => x.trim())) {
    if ((PANELS as string[]).includes(p) && !seen.includes(p as Panel)) seen.push(p as Panel);
  }
  return seen.length ? seen : [...PANELS];
}

export const DEFAULT_EVERY = 20;

/** Seconds a panel stays (`?every=`): 5 to 300, 20 when missing or not a number. */
export function parseEvery(s?: string | null): number {
  const n = Number(s);
  if (!s || !Number.isFinite(n)) return DEFAULT_EVERY;
  return Math.min(300, Math.max(5, Math.round(n)));
}

/** The panel after (`dir` 1) or before (-1) `i` of `n`, around. */
export function nextIndex(i: number, n: number, dir: 1 | -1): number {
  return n <= 0 ? 0 : (((i + dir) % n) + n) % n;
}

export const TICKER_CAP = 50;

/** The ticker's rows (newest first) with `incoming` (oldest first) on top: no repeats, at most `cap`. */
export function pushTicker(prev: Schemas["LogRow"][], incoming: Schemas["LogRow"][], cap = TICKER_CAP): Schemas["LogRow"][] {
  return mergeLive(prev, incoming, cap);
}

/** All panels at once on a big screen (`auto`) or when asked for (`grid`); else one at a time. */
export function chooseLayout(w: number, h: number, param?: string | null): "grid" | "single" {
  return param === "grid" || ((param ?? "auto") === "auto" && w >= 1800 && h >= 1000) ? "grid" : "single";
}
