/** The limits the server enforces on `[[filtering.service]]`. */
export const MAX_RULES = 1000;
export const MAX_NAME = 64;

const ID = /^[a-z0-9_]{1,64}$/;

export const validServiceId = (id: string) => ID.test(id);

/**
 * Why `rule` is not a domain a custom service may block (`example.com` or `||example.com^`), or
 * null when it is. The server has the last word.
 */
export function ruleError(rule: string): string | null {
  const r = rule.trim();
  let d = r;
  if (r.startsWith("||")) {
    if (!r.endsWith("^")) return "Write a domain (example.com or ||example.com^)";
    d = r.slice(2, -1);
  }
  if (d.endsWith(".")) d = d.slice(0, -1);
  // eslint-disable-next-line no-control-regex
  if (/[^\x00-\x7f]/.test(d)) return "Write an internationalized name in its xn-- (punycode) form";
  if (d === "" || !/^[A-Za-z0-9_.-]+$/.test(d)) return "Write a domain (example.com or ||example.com^); exceptions, options, wildcards and hosts lines belong in a filter list";
  if (d.length > 253) return "A domain has at most 253 characters";
  const labels = d.split(".");
  if (labels.some((l) => l === "" || l.length > 63)) return "Each part between the dots has 1 to 63 characters";
  if (labels.length < 2) return "A domain needs a dot: a whole top-level domain can't be blocked here";
  if (labels.length === 4 && labels.every((l) => /^\d+$/.test(l))) return "An IP address is not a domain";
  return null;
}

/** The first problem with the rules typed one per line, as [line number, message]; blank lines are skipped. */
export function rulesProblem(text: string): [number, string] | null {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === "") continue;
    const e = ruleError(lines[i]);
    if (e) return [i + 1, e];
  }
  return null;
}

/** The rules typed one per line, without blank lines. */
export const ruleLines = (text: string) =>
  text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l !== "");
