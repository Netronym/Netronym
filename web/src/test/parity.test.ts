// Everything the API can do should be reachable from the UI: the minimal image has no shell, so
// the web UI is the only way to run it. Each route must be referenced somewhere in web/src.
import spec from "../../../crates/netronym-api/openapi.json";

const sources = Object.entries(import.meta.glob(["../**/*.{ts,tsx}", "!../test/**", "!../api/schema.d.ts"], { query: "?raw", import: "default", eager: true }) as Record<string, string>);

/** Routes meant for other programs, not people. */
const NOT_FOR_THE_UI: Record<string, string> = {
  "/cluster/node/": "node-to-node cluster traffic",
  "/metrics": "Prometheus",
  "/session/oidc/callback": "the identity provider redirects here",
};

function referenced(path: string): boolean {
  const pattern = path
    .split(/\{[^}]+\}/)
    .map((part) => part.replace(/[.*+?^$()|[\]\\]/g, "\\$&"))
    .join("[^\"'`]*");
  const re = new RegExp(`["'\`}]${pattern}(["'\`?]|\\$\\{)`);
  return sources.some(([, text]) => re.test(text));
}

describe("UI parity with the API", () => {
  it("references every route", () => {
    const missing = Object.keys((spec as { paths: Record<string, unknown> }).paths).filter(
      (p) => !Object.keys(NOT_FOR_THE_UI).some((prefix) => p.startsWith(prefix)) && !referenced(p),
    );
    expect(missing).toEqual([]);
  });
});
