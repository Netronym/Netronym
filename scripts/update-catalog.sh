#!/usr/bin/env bash
# Rebuilds the built-in catalogs (crates/netronym-filter/data/catalog/{lists,services}.json)
# from Netronym/Catalog:  scripts/update-catalog.sh [--force] [BASE]
#   BASE: a URL (default https://raw.githubusercontent.com/Netronym/Catalog/main) or a local
#   checkout of the Catalog repository. A local checkout with uncommitted changes or without
#   commits is refused (the bundles would record no or a wrong commit) unless --force is given.
set -euo pipefail
cd "$(dirname "$0")/.."
force=0
if [ "${1:-}" = "--force" ]; then force=1; shift; fi
python3 - "${1:-https://raw.githubusercontent.com/Netronym/Catalog/main}" "$force" <<'EOF'
import json, os, subprocess, sys, time, urllib.parse, urllib.request

base = sys.argv[1]
force = sys.argv[2] == "1"
remote = base.startswith(("http://", "https://"))
out = "crates/netronym-filter/data/catalog"
canonical = "https://raw.githubusercontent.com/Netronym/Catalog/main/"


def load(location):
    if remote:
        req = urllib.request.Request(location, headers={"User-Agent": "Netronym-update-catalog"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.load(resp)
    with open(location, encoding="utf-8") as f:
        return json.load(f)


def commit():
    try:
        if remote:
            req = urllib.request.Request(
                "https://api.github.com/repos/Netronym/Catalog/commits/main",
                headers={"User-Agent": "Netronym-update-catalog"})
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)["sha"]
        return subprocess.run(["git", "-C", base, "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
    except Exception:
        return None


def check_checkout():
    """A local checkout must be committed, so the recorded commit describes the bundled data."""
    problems = []
    head = subprocess.run(["git", "-C", base, "rev-parse", "--verify", "-q", "HEAD"],
                          capture_output=True, text=True)
    if head.returncode != 0:
        problems.append("it has no commits (the bundles will record \"commit\": null)")
    status = subprocess.run(["git", "-C", base, "status", "--porcelain"], capture_output=True, text=True)
    if status.returncode == 0 and status.stdout.strip():
        problems.append("it has uncommitted changes (the recorded commit will not match the data)")
    if problems:
        verdict = "warning" if force else "error"
        print(f"{verdict}: the Catalog checkout {base}: " + "; ".join(problems), file=sys.stderr)
        if not force:
            print("commit it first, or pass --force to bundle it anyway", file=sys.stderr)
            sys.exit(1)


if not remote:
    check_checkout()
sha = commit()
now = int(time.time())
os.makedirs(out, exist_ok=True)
for kind, name in (("lists", "lists.json"), ("services", "services.json")):
    where = urllib.parse.urljoin(base.rstrip("/") + "/", name) if remote else os.path.join(base, name)
    index = load(where)
    sources = {}
    for src in index["sources"]:
        url = src["url"]
        if remote:
            sources[src["id"]] = load(urllib.parse.urljoin(where, url))
        else:
            sources[src["id"]] = load(url if os.path.isabs(url) else os.path.join(os.path.dirname(where), url))
    bundle = {"format": 1, "kind": kind, "fetched_at": now, "index_url": canonical + name,
              "commit": sha, "index": index, "sources": sources}
    with open(f"{out}/{name}", "w", encoding="utf-8") as f:
        f.write(json.dumps(bundle, indent=1, ensure_ascii=False, sort_keys=True) + "\n")
print(f"catalogs updated to {sha}; run scripts/cargo.sh test -p netronym-filter")
EOF
