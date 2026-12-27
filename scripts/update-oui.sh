#!/usr/bin/env bash
# Refreshes crates/netronym-api/data/oui.tsv.gz (MAC address prefix -> vendor) from the IEEE
# MA-L registry.
set -euo pipefail
cd "$(dirname "$0")/.."
out=crates/netronym-api/data
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
curl -fsSL -H "User-Agent: curl/8" https://standards-oui.ieee.org/oui/oui.txt -o "$tmp"
python3 - "$tmp" "$out" <<'PY'
import datetime, gzip, re, sys
src, out = sys.argv[1], sys.argv[2]
rows = {}
for line in open(src, encoding="utf-8", errors="replace"):
    m = re.match(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.*\S)?\s*$", line)
    if m and m.group(2):
        rows[m.group(1)] = m.group(2).strip()
if len(rows) < 10000:
    sys.exit(f"only {len(rows)} entries: the download looks wrong")
data = "".join(f"{k}\t{v}\n" for k, v in sorted(rows.items())).encode()
# mtime=0 keeps the file byte-identical for identical content.
with open(f"{out}/oui.tsv.gz", "wb") as f:
    f.write(gzip.compress(data, 9, mtime=0))
today = datetime.date.today().isoformat()
open(f"{out}/README.md", "w").write(
    "# oui.tsv.gz\n\nMAC address prefixes (IEEE MA-L assignments) and their organisations, from\n"
    f"<https://standards-oui.ieee.org/oui/oui.txt>, taken {today} ({len(rows)} entries).\n"
    "Refresh with `scripts/update-oui.sh`.\n"
)
print(f"oui.tsv.gz: {len(rows)} entries")
PY
