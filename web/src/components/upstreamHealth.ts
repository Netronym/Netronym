import type { components } from "../api/schema";

/** Helpers for the dashboard's upstream health card. */

export type BreakerState = "closed" | "open" | "half_open" | string;

/** The badge for a circuit breaker: the text is an English key for `t()`. */
export function breakerBadge(state: BreakerState): { color: string; label: string } {
  switch (state) {
    case "closed":
      return { color: "green", label: "OK" };
    case "half_open":
      return { color: "yellow", label: "Probing" };
    case "open":
      return { color: "red", label: "Down" };
    default:
      return { color: "gray", label: state };
  }
}

function ms(v: number | null | undefined): string {
  if (v == null) return "—";
  return v < 10 ? v.toFixed(1) : String(Math.round(v));
}

/** "12 / 40 / 95 ms", or "—" when nothing was measured. */
export function formatPercentiles(p50?: number | null, p95?: number | null, p99?: number | null): string {
  if (p50 == null && p95 == null && p99 == null) return "—";
  return `${ms(p50)} / ${ms(p95)} / ${ms(p99)} ms`;
}

/** A 0 to 1 rate as a percentage with one decimal under 10 %. */
export function formatRate(rate: number): string {
  const pct = rate * 100;
  return `${pct < 10 && pct > 0 ? pct.toFixed(1) : Math.round(pct)}%`;
}

type Dnssec = components["schemas"]["UpstreamDnssec"];
type Checks = components["schemas"]["UpstreamCheckCounts"];

/** "1,234 secure · 2 bogus" (secure and bogus first; zero parts left out), or "—" when none. */
export function formatDnssec(d: Dnssec): string {
  const parts: [number, string][] = [
    [d.secure, "secure"],
    [d.bogus, "bogus"],
    [d.insecure, "insecure"],
    [d.indeterminate, "indeterminate"],
  ];
  const shown = parts.filter(([n]) => n > 0).map(([n, label]) => `${n.toLocaleString("en-US")} ${label}`);
  return shown.length ? shown.join(" · ") : "—";
}

/** "97% same" of the answered checks, with a color; `null` when nothing was checked. */
export function checkSummary(c: Checks): { text: string; color: string } | null {
  const total = c.same + c.different_addresses + c.different_rcode + c.filtered + c.reference_filtered + c.unanswered;
  if (total === 0) return null;
  const answered = total - c.unanswered;
  const significant = c.filtered + c.different_rcode;
  const pct = answered > 0 ? Math.round((c.same / answered) * 100) : 0;
  const color = c.recent_significant * 4 >= c.recent && c.recent >= 20 ? "red" : significant > 0 ? "yellow" : "green";
  return { text: `${pct}% same`, color };
}

/** The English label of a check result, a key for `t()`. */
export function resultLabel(result: string): string {
  switch (result) {
    case "same":
      return "Same";
    case "different_addresses":
      return "Different addresses";
    case "different_rcode":
      return "Different response code";
    case "filtered":
      return "Filtered by this upstream";
    case "reference_filtered":
      return "Filtered by the other upstream";
    case "unanswered":
      return "Unanswered";
    default:
      return result;
  }
}
