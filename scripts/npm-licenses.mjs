// Prints the licenses of the npm packages that the web UI bundle is built from (the production
// dependencies in web/package-lock.json), in the format of THIRD-PARTY-LICENSES. Run from web/
// after `npm ci` (scripts/web.sh licenses). Deterministic: sorted, identical texts grouped.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";

const lock = JSON.parse(readFileSync("package-lock.json", "utf8"));
const wanted = Object.entries(lock.packages)
  .filter(([path, p]) => path !== "" && !p.dev)
  .map(([path, p]) => ({ path, name: path.replace(/^.*node_modules\//, ""), version: p.version }))
  .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

const groups = new Map();
const problems = [];
for (const { path, name, version } of wanted) {
  const dir = join(path);
  const pkgFile = join(dir, "package.json");
  if (!existsSync(pkgFile)) {
    problems.push(`${name}: ${dir} is missing (run npm ci)`);
    continue;
  }
  const pkg = JSON.parse(readFileSync(pkgFile, "utf8"));
  if (pkg.version !== version) {
    problems.push(`${name}: installed ${pkg.version}, lock file says ${version} (run npm ci)`);
    continue;
  }
  const license =
    typeof pkg.license === "string"
      ? pkg.license
      : (pkg.license && pkg.license.type) || (pkg.licenses || []).map((l) => l.type).join(" OR ");
  const files = readdirSync(dir)
    .filter((f) => /^(licen[cs]e|copying|notice)(\.|$|-)/i.test(f))
    .sort();
  const texts = files.map((f) => readFileSync(join(dir, f), "utf8").replace(/\r\n/g, "\n").trim());
  if (texts.length === 0) {
    problems.push(`${name}@${version}: no license file (license: ${license})`);
    continue;
  }
  const text = texts.join("\n\n");
  const key = `${license}\n${text}`;
  if (!groups.has(key)) groups.set(key, { license, text, used: [] });
  groups.get(key).used.push(`${name} ${version}`);
}
if (problems.length) {
  console.error(problems.join("\n"));
  process.exit(1);
}

const out = [];
const sorted = [...groups.values()].sort(
  (a, b) => (a.license + a.used[0] < b.license + b.used[0] ? -1 : 1),
);
for (const g of sorted) {
  out.push("-".repeat(80), g.license, "", "Used by:");
  for (const u of g.used) out.push(`  - ${u}`);
  out.push("", g.text, "");
}
process.stdout.write(out.join("\n") + "\n");
