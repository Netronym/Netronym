import type { Schemas } from "../api/client";

type List = Schemas["ListInfo"];

/** The PUT body for a list with `change` applied, keeping every other field (PUT replaces). */
export function listUpdateBody(
  l: List,
  change: Partial<{ name: string | null; url: string; kind: "block" | "allow"; enabled: boolean; comment: string | null; mode: "enforce" | "trial" }> = {},
) {
  return {
    name: l.name ?? null,
    url: l.url,
    kind: l.kind ?? "block",
    enabled: l.enabled ?? true,
    comment: l.comment ?? null,
    mode: l.mode ?? "enforce",
    ...change,
  };
}
