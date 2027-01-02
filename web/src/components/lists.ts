import type { Schemas } from "../api/client";
import i18n from "../i18n";

type List = Schemas["ListInfo"];
type Health = Schemas["ListHealth"];

/** The PUT body for a list with `change` applied, keeping every other field (PUT replaces). */
export function listUpdateBody(
  l: List,
  change: Partial<{
    name: string | null;
    url: string;
    kind: "block" | "allow";
    enabled: boolean;
    comment: string | null;
    mode: "enforce" | "trial";
    stale_after_days: number | null;
    mirrors: string[] | null;
  }> = {},
) {
  return {
    name: l.name ?? null,
    url: l.url,
    kind: l.kind ?? "block",
    enabled: l.enabled ?? true,
    comment: l.comment ?? null,
    mode: l.mode ?? "enforce",
    stale_after_days: l.stale_after_days ?? null,
    mirrors: l.mirrors ?? null,
    ...change,
  };
}

/** The health window: "24 h", "7 days". */
export function spanLabel(days: number): string {
  return days === 1 ? i18n.t("24 h") : i18n.t("{{n}} days", { n: days });
}

/** The mirrors field of a form: entries win; none with the checkbox ticked leaves the catalog's address in charge (null), unticked turns mirrors off ([]). */
export function mirrorsBody(entries: string[], useCatalog: boolean): string[] | null {
  return entries.length > 0 ? entries : useCatalog ? null : [];
}

export type HealthBadge = { key: string; color: string; label: string; tooltip: string };

/** The badges for a list's health, worst first. `name` gives a list's display name. */
export function healthBadges(h: Health | undefined, days: number, name: (id: number) => string): HealthBadge[] {
  if (!h) return [];
  const out: HealthBadge[] = [];
  const span = spanLabel(days);
  if (h.idle) {
    out.push({
      key: "idle",
      color: "orange",
      label: i18n.t("No matches in {{span}}", { span }),
      tooltip: i18n.t("No query was decided by a rule of this list in the last {{span}}, though it was loaded and counted the whole time.", { span }),
    });
  }
  if (h.stale_since) {
    const date = new Date(h.stale_since).toLocaleDateString();
    out.push({
      key: "stale",
      color: "yellow",
      label: i18n.t("Unchanged since {{date}}", { date }),
      tooltip: i18n.t("The content hasn't changed for {{n}} days or more: its source may no longer be maintained.", { n: h.stale_after_days }),
    });
  }
  if (h.covered_by) {
    out.push({
      key: "covered",
      color: "gray",
      label: i18n.t("{{p}}% also in {{name}}", { p: h.covered_by.percent, name: name(h.covered_by.list_id) }),
      tooltip: i18n.t("Most of this list's rules are in {{name}} as well, so this list adds little.", { name: name(h.covered_by.list_id) }),
    });
  } else if (h.loaded && h.rules > 0 && h.unique_rules === 0) {
    out.push({
      key: "no-unique",
      color: "gray",
      label: i18n.t("No unique rules"),
      tooltip: i18n.t("Every rule of this list is in another list or a custom rule."),
    });
  }
  return out;
}

/** Whether removing the list would likely change nothing: another list holds most of its rules and
 *  every query it decided was decided by another list too. */
export function removalSuggested(h: Health): boolean {
  return h.loaded && !!h.covered_by && h.sole_hits === 0;
}
