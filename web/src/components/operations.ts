/** Helpers for the System page: probes, times and the support package URL. */

export type ProbeState = "ok" | "failing" | "skipped" | "pending";

interface ProbeLike {
  ok?: boolean | null;
  skipped?: string | null;
}

/** What a probe result shows: skipped listeners have a reason, `ok` is absent until probed. */
export function probeState(r: ProbeLike): ProbeState {
  if (r.skipped) return "skipped";
  if (r.ok === true) return "ok";
  if (r.ok === false) return "failing";
  return "pending";
}

/** "3.2 ms", "120 ms", or "—" when nothing was measured. */
export function latencyText(ms?: number | null): string {
  if (ms == null) return "—";
  return ms < 10 ? `${ms.toFixed(1)} ms` : `${Math.round(ms)} ms`;
}

/** "12 s ago", "5 min ago", "3 h ago", "2 d ago" (Unix seconds), or "never". */
export function agoText(unixSecs?: number | null, nowSecs: number = Math.floor(Date.now() / 1000)): string {
  if (unixSecs == null) return "never";
  const d = Math.max(0, nowSecs - unixSecs);
  if (d < 60) return `${d} s ago`;
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return `${Math.floor(d / 86400)} d ago`;
}

/** The request path of a support package. */
export function supportPackageUrl(logs: boolean, keepAddresses: boolean): string {
  return `/system/support-package?logs=${logs}&addresses=${keepAddresses ? "keep" : "pseudonymize"}`;
}

/** The file name in a `Content-Disposition: attachment; filename="..."` header. */
export function dispositionName(header: string | null, fallback = "netronym-support.tar.gz"): string {
  const m = header?.match(/filename="?([^";]+)"?/i);
  return m?.[1] && !/[\\/]/.test(m[1]) ? m[1] : fallback;
}
