#!/usr/bin/env bash
# Checks Netronym's licensing bookkeeping (see NOTICE and REUSE.toml):
#   scripts/check-citations.sh                # what CI runs: provenance manifest, module citations,
#                                             # REUSE.toml provenance blocks, licence files and strings
#   scripts/check-citations.sh --unlisted     # print tracked .rs/.go files missing from the manifest
#   scripts/check-citations.sh --print-reuse  # print the REUSE.toml provenance blocks the manifest implies
#   scripts/check-citations.sh --upstream     # also check that cited upstream files exist in local
#                                             # checkouts (TECHNITIUM_DNS_SERVER, TECHNITIUM_LIBRARY,
#                                             # ADGUARD_HOME, URLFILTER, HOSTLISTS_REGISTRY, TELLTALEDNS;
#                                             # defaults: sibling directories of this checkout)
# scripts/provenance.tsv lists every tracked .rs and .go file as `original` or
# `derived:<upstreams>` (technitium, adguard, telltale; several joined with "+", sorted). A derived
# file's module docs (`//!`; for Go, the comment above `package`) have a paragraph starting
# "Derived from " or "Adapted from " that names each upstream project and at least one upstream
# file in backticks. A derived file whose upstream files carry another copyright holder lists it
# in an optional third column (`;`-separated, as written in REUSE.toml). Needs git and python3
# (3.11 or later).
set -euo pipefail
cd "$(dirname "$0")/.."

exec python3 - "$@" <<'PY'
import fnmatch, json, os, re, subprocess, sys, tomllib
from pathlib import Path

MANIFEST = Path("scripts/provenance.tsv")
UPSTREAMS = {
    "adguard": (["AdGuard Home", "urlfilter", "HostlistsRegistry"], "AdGuard Software Ltd"),
    "technitium": (["Technitium DNS Server", "TechnitiumLibrary"],
                   "2015-2026 Shreyas Zare <shreyas@technitium.com>"),
    "telltale": (["TelltaleDNS"], "2026 The TelltaleDNS Authors"),
}
ROOTS = {
    "Technitium DNS Server": ("TECHNITIUM_DNS_SERVER", "../TechnitiumDnsServer-fork"),
    "TechnitiumLibrary": ("TECHNITIUM_LIBRARY", "../TechnitiumLibrary-fork"),
    "AdGuard Home": ("ADGUARD_HOME", "../AdGuardHome-fork"),
    "urlfilter": ("URLFILTER", "../urlfilter"),
    "HostlistsRegistry": ("HOSTLISTS_REGISTRY", "../HostlistsRegistry"),
    "TelltaleDNS": ("TELLTALEDNS", "../telltaledns"),
}
NAMES = {n: u for u, (names, _) in UPSTREAMS.items() for n in names}
CITE = re.compile(r"^(Derived|Adapted) from ")
PATH = re.compile(r"`([^`\s]*(?:/|\.(?:cs|go|rs|toml|json|txt|leases))[^`\s]*)`")
# Dependency allow-lists: they name the licences accepted for third-party packages, so they may
# mention licences Netronym itself is not under.
ALLOW_LISTS = {"deny.toml", "packaging/licenses/about.toml"}
EXTRAS = {}
errors = []

def tracked():
    out = subprocess.run(["git", "ls-files", "-z", "--", "*.rs", "*.go"],
                         check=True, capture_output=True, text=True).stdout
    return sorted(p for p in out.split("\0") if p)

def manifest():
    entries, prev = {}, ""
    for n, line in enumerate(MANIFEST.read_text().splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) not in (2, 3):
            errors.append(f"{MANIFEST}:{n}: expected PATH<TAB>STATUS[<TAB>EXTRA HOLDERS]")
            continue
        path, status = parts[:2]
        if len(parts) == 3:
            EXTRAS[path] = tuple(h.strip() for h in parts[2].split(";") if h.strip())
            if not EXTRAS[path] or not status.startswith("derived:"):
                errors.append(f"{MANIFEST}:{n}: extra holders only on derived files, and not empty")
        if path <= prev:
            errors.append(f"{MANIFEST}:{n}: not sorted, or listed twice: {path}")
        prev = path
        if status == "original":
            entries[path] = ()
        elif status.startswith("derived:"):
            ups = status[len("derived:"):].split("+")
            if any(u not in UPSTREAMS for u in ups) or ups != sorted(set(ups)):
                errors.append(f"{MANIFEST}:{n}: bad status {status}")
            entries[path] = tuple(ups)
        else:
            errors.append(f"{MANIFEST}:{n}: bad status {status}")
    return entries

def header(path):
    """The file's module documentation, one string per line, without the comment markers."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if path.endswith(".rs"):
        return [l[3:].strip() for l in lines if l.startswith("//!")]
    out = []
    for l in lines:
        if l.startswith("package "):
            break
        out.append(l[2:].strip() if l.startswith("//") else "")
    return out

def citations(path):
    paras, cur = [], []
    for l in header(path) + [""]:
        if l:
            cur.append(l)
        elif cur:
            paras.append(" ".join(cur))
            cur = []
    return [p for p in paras if CITE.match(p)]

def expected_blocks(entries):
    combos = {}
    for p, ups in entries.items():
        if ups:
            combos.setdefault((ups, EXTRAS.get(p, ())), []).append(p)
    blocks = []
    for ups, extra in sorted(combos):
        blocks.append({
            "path": sorted(combos[ups, extra]),
            "precedence": "override",
            "SPDX-FileComment": "provenance:" + "+".join(ups),
            "SPDX-FileCopyrightText": ["Netronym contributors"] + [UPSTREAMS[u][1] for u in ups] + list(extra),
            "SPDX-License-Identifier": "GPL-3.0-only AND MIT" if "telltale" in ups else "GPL-3.0-only",
        })
    return blocks

def print_blocks(blocks):
    for b in blocks:
        print("[[annotations]]")
        print("path = [")
        for p in b["path"]:
            print(f'    "{p}",')
        print("]")
        print(f'precedence = "{b["precedence"]}"')
        print(f'SPDX-FileComment = "{b["SPDX-FileComment"]}"')
        print("SPDX-FileCopyrightText = [" + ", ".join(f'"{c}"' for c in b["SPDX-FileCopyrightText"]) + "]")
        print(f'SPDX-License-Identifier = "{b["SPDX-License-Identifier"]}"')
        print()

def expand(token):
    m = re.search(r"\{([^{}]*)\}", token)
    if not m:
        return [token]
    return [x for alt in m.group(1).split(",") for x in expand(token[:m.start()] + alt + token[m.end():])]

_index = {}
def upstream_has(name, token):
    env, default = ROOTS[name]
    root = Path(os.environ.get(env, default))
    if not root.is_dir():
        return None
    if name not in _index:
        _index[name] = [str(p.relative_to(root)).replace(os.sep, "/") for p in root.rglob("*")
                        if p.is_file() and ".git" not in p.parts and "node_modules" not in p.parts]
    for pat in expand(token):
        pat = pat.rstrip("/")
        if any(("/" + r).endswith("/" + pat) or ("/" + pat + "/") in ("/" + r)
               or fnmatch.fnmatch(r, pat) or fnmatch.fnmatch(r, "*/" + pat)
               or fnmatch.fnmatch(r, pat + "/*") or fnmatch.fnmatch(r, "*/" + pat + "/*")
               for r in _index[name]):
            return True
    return False

def main(args):
    entries = manifest()
    files = tracked()
    if "--unlisted" in args:
        for p in files:
            if p not in entries:
                print(f"{p}\toriginal")
        return 0
    if "--print-reuse" in args:
        print_blocks(expected_blocks(entries))
        return 0
    for p in sorted(set(files) - set(entries)):
        errors.append(f"{p}: not in {MANIFEST} (scripts/check-citations.sh --unlisted)")
    for p in sorted(set(entries) - set(files)):
        errors.append(f"{MANIFEST}: {p} is not a tracked file")
    skipped = set()
    for p, ups in sorted(entries.items()):
        if p not in files:
            continue
        cites = citations(p)
        if not ups:
            if cites:
                errors.append(f"{p}: has a \"Derived from\"/\"Adapted from\" paragraph but is listed as original")
            continue
        if not cites:
            errors.append(f"{p}: derived, but its module docs have no \"Derived from\"/\"Adapted from\" paragraph")
            continue
        text = " ".join(cites)
        named = {u for n, u in NAMES.items() if n in text}
        for u in ups:
            if u not in named:
                errors.append(f"{p}: derived from {u}, but the citation names none of {UPSTREAMS[u][0]}")
        for u in sorted(named - set(ups)):
            errors.append(f"{p}: the citation names {u}, which the manifest does not list")
        if not PATH.search(text):
            errors.append(f"{p}: the citation names no upstream file in backticks")
        if "--upstream" in args:
            for para in cites:
                for m in PATH.finditer(para):
                    before = [(para.rfind(n, 0, m.start()), n) for n in NAMES]
                    pos, name = max(before)
                    if pos < 0:
                        errors.append(f"{p}: `{m.group(1)}` follows no project name")
                        continue
                    found = upstream_has(name, m.group(1))
                    if found is None:
                        skipped.add(name)
                    elif not found:
                        errors.append(f"{p}: `{m.group(1)}` not found in {name}")
    reuse = tomllib.loads(Path("REUSE.toml").read_text())
    anns = reuse.get("annotations", [])
    prov = [a for a in anns if str(a.get("SPDX-FileComment", "")).startswith("provenance:")]
    norm = lambda a: {**a, "path": sorted([a["path"]] if isinstance(a["path"], str) else a["path"])}
    if [norm(a) for a in prov] != expected_blocks(entries):
        errors.append("REUSE.toml: the provenance blocks differ from scripts/provenance.tsv "
                      "(scripts/check-citations.sh --print-reuse prints them)")
    if prov and anns[-len(prov):] != prov:
        errors.append("REUSE.toml: the provenance blocks must be the last annotations")
    if Path("LICENSE").read_bytes() != Path("LICENSES/GPL-3.0-only.txt").read_bytes():
        errors.append("LICENSE and LICENSES/GPL-3.0-only.txt differ")
    old = "GPL-3.0-" + "or-later"
    hits = subprocess.run(["git", "grep", "-l", "-F", old], capture_output=True, text=True).stdout.split()
    for h in hits:
        if h not in ALLOW_LISTS:
            errors.append(f"{h}: mentions {old}; Netronym is GPL-3.0-only")
    # The project-licence fields themselves.
    if tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["license"] != "GPL-3.0-only":
        errors.append("Cargo.toml: the workspace license is not GPL-3.0-only")
    if json.loads(Path("web/package.json").read_text()).get("license") != "GPL-3.0-only":
        errors.append("web/package.json: the license is not GPL-3.0-only")
    if json.loads(Path("crates/netronym-api/openapi.json").read_text())["info"]["license"]["name"] != "GPL-3.0-only":
        errors.append("crates/netronym-api/openapi.json: the license is not GPL-3.0-only")
    labels = re.findall(r'org\.opencontainers\.image\.licenses="([^"]*)"', Path("Containerfile").read_text())
    if not labels or set(labels) != {"GPL-3.0-only"}:
        errors.append("Containerfile: the image licenses labels are not all GPL-3.0-only")
    for name in sorted(skipped):
        print(f"note: no local checkout of {name}; its paths were not checked", file=sys.stderr)
    for e in errors:
        print(e, file=sys.stderr)
    if errors:
        return 1
    print(f"provenance: {len(entries)} files, {sum(1 for u in entries.values() if u)} derived")
    return 0

sys.exit(main(sys.argv[1:]))
PY
