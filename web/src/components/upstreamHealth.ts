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
