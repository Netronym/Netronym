/** Helpers for the Cache page's size card. */
import type { components } from "../api/schema";

type Step = components["schemas"]["CacheSizingStep"];

/** The badge color for a verdict. */
export function sizingColor(verdict: string): string {
  switch (verdict) {
    case "grow":
      return "orange";
    case "ok":
      return "green";
    case "shrink":
      return "blue";
    default:
      return "gray";
  }
}

/** One row of the steps table: "+25%", "12,500" and "+0.4% (1,234)". */
export function formatStep(step: Step): { size: string; entries: string; extra: string } {
  return {
    size: `+${step.size_percent - 100}%`,
    entries: step.entries.toLocaleString("en-US"),
    extra: `+${step.extra_hit_percent.toFixed(1)}% (${step.extra_hits.toLocaleString("en-US")})`,
  };
}
