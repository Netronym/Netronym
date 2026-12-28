#!/usr/bin/env bash
# Sets Netronym's version everywhere it is written, or checks that they agree.
#
#   scripts/set-version.sh 0.3.0        # or 0.3.0-rc.1
#   scripts/set-version.sh --check      # exit 1 when the files disagree
#   scripts/set-version.sh --current    # print the version
#
# The places: the workspace Cargo.toml (every crate inherits it) and the workspace crates in
# Cargo.lock, web/package.json and web/package-lock.json, and the OpenAPI document
# (crates/netronym-api/openapi.json, generated from the crate version). The docs name no
# version, so they need no change. Needs python3 only (no cargo or npm).
set -euo pipefail
cd "$(dirname "$0")/.."

exec python3 - "$@" <<'PY'
import json, re, sys
from pathlib import Path

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?$")

def cargo_version():
    m = re.search(r'^\[workspace\.package\]\n(?:.*\n)*?version = "([^"]+)"', Path("Cargo.toml").read_text(), re.M)
    if not m:
        sys.exit("no [workspace.package] version in Cargo.toml")
    return m.group(1)

def members(lock):
    """Workspace crates in Cargo.lock: name and version of packages without a source."""
    out = []
    for block in lock.split("\n[[package]]\n")[1:]:
        if "\nsource = " in "\n" + block:
            continue
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        if name and version and name.group(1).startswith("netronym"):
            out.append((name.group(1), version.group(1)))
    return out

def found():
    """Every place's version, by label."""
    lock = Path("Cargo.lock").read_text()
    pkg = json.loads(Path("web/package.json").read_text())
    plock = json.loads(Path("web/package-lock.json").read_text())
    api = json.loads(Path("crates/netronym-api/openapi.json").read_text())
    places = {"Cargo.toml": cargo_version()}
    for name, v in members(lock):
        places[f"Cargo.lock {name}"] = v
    places["web/package.json"] = pkg["version"]
    places["web/package-lock.json"] = plock["version"]
    places["web/package-lock.json packages[\"\"]"] = plock["packages"][""]["version"]
    places["openapi.json info.version"] = api["info"]["version"]
    return places

def replace_first(path, pattern, new, count):
    text = path.read_text()
    updated, n = re.subn(pattern, new, text, count=count)
    if n != count:
        sys.exit(f"{path}: expected {count} version line(s), found {n}")
    path.write_text(updated)

def set_version(new):
    old = cargo_version()
    if not SEMVER.match(new):
        sys.exit(f"{new!r} is not a version like 1.2.3 or 1.2.3-rc.1")
    # Cargo.toml: the [workspace.package] version.
    toml = Path("Cargo.toml")
    text = toml.read_text()
    text = re.sub(r'(^\[workspace\.package\]\n(?:.*\n)*?version = ")[^"]+(")', rf"\g<1>{new}\g<2>", text, count=1, flags=re.M)
    toml.write_text(text)
    # Cargo.lock: the workspace crates (no source line).
    lock = Path("Cargo.lock")
    blocks = lock.read_text().split("\n[[package]]\n")
    for i, block in enumerate(blocks[1:], 1):
        if "\nsource = " in "\n" + block or not re.search(r'^name = "netronym', block, re.M):
            continue
        blocks[i] = re.sub(r'^version = "[^"]+"', f'version = "{new}"', block, count=1, flags=re.M)
    lock.write_text("\n[[package]]\n".join(blocks))
    # web: the package's own version (the first one in each file; two in the lock file).
    pv = json.loads(Path("web/package.json").read_text())["version"]
    replace_first(Path("web/package.json"), rf'"version": "{re.escape(pv)}"', f'"version": "{new}"', 1)
    replace_first(Path("web/package-lock.json"), rf'"version": "{re.escape(pv)}"', f'"version": "{new}"', 2)
    # OpenAPI: info.version, the first version in the document.
    av = json.loads(Path("crates/netronym-api/openapi.json").read_text())["info"]["version"]
    replace_first(Path("crates/netronym-api/openapi.json"), rf'"version": "{re.escape(av)}"', f'"version": "{new}"', 1)
    bad = {k: v for k, v in found().items() if v != new}
    if bad:
        sys.exit(f"not updated: {bad}")
    print(f"{old} -> {new}")

def check():
    places = found()
    want = places["Cargo.toml"]
    bad = {k: v for k, v in places.items() if v != want}
    if bad:
        print(f"Cargo.toml says {want}, but:", file=sys.stderr)
        for k, v in bad.items():
            print(f"  {k}: {v}", file=sys.stderr)
        print("Run scripts/set-version.sh VERSION to make them agree.", file=sys.stderr)
        sys.exit(1)
    print(f"{want}: {len(places)} places agree")

args = sys.argv[1:]
if args == ["--check"]:
    check()
elif args == ["--current"]:
    print(cargo_version())
elif len(args) == 1 and not args[0].startswith("-"):
    set_version(args[0].removeprefix("v"))
else:
    sys.exit(__doc__ or "usage: scripts/set-version.sh VERSION | --check | --current")
PY
