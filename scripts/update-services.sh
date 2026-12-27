#!/usr/bin/env bash
# Refreshes crates/netronym-filter/data/services.json from AdGuard's HostlistsRegistry.
set -euo pipefail
cd "$(dirname "$0")/.."
out=crates/netronym-filter/data
curl -fsSL https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/assets/services.json -o "$out/services.json"
python3 - "$out/README.md" <<'EOF'
import json, re, sys, urllib.request
sha = json.load(urllib.request.urlopen("https://api.github.com/repos/AdguardTeam/HostlistsRegistry/commits/main"))["sha"]
path = sys.argv[1]
text = re.sub(r"at commit `[0-9a-f]+`", f"at commit `{sha}`", open(path).read())
open(path, "w").write(text)
print(f"services.json updated to {sha}; run the netronym-filter tests")
EOF
