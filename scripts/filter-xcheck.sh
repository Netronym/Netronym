#!/usr/bin/env bash
# Cross-checks netronym-filter against AdGuard Home's own rule matching.
#
#   scripts/filter-xcheck.sh            regenerate tests/xcheck/adguard.txt and
#                                       tests/xcheck-full/adguard.txt in crates/netronym-filter
#                                       (AdGuard Home's answers for the committed corpora)
#   scripts/filter-xcheck.sh big [URL...]
#                                       download real block lists (default: AdGuard DNS filter
#                                       and the OISD small list), query every domain they name
#                                       plus subdomain and look-alike variants, and compare
#                                       every answer (nothing is committed)
#
# AdGuard Home runs from ../AdGuardHome-fork (copied, never modified) in a golang container;
# Netronym's side is `cargo run --example xcheck`. Needs podman and network access.
set -euo pipefail
cd "$(dirname "$0")/.."

AGH=${AGH:-../AdGuardHome-fork}
GO_IMAGE=${GO_IMAGE:-docker.io/library/golang:1.26-bookworm}
CORPUS=crates/netronym-filter/tests/xcheck
[ -d "$AGH/internal/filtering" ] || { echo "AdGuard Home checkout not found at $AGH"; exit 1; }

adguard() { # corpus-dir output-file [full]
  local dir out run=TestNetronymXcheck env=XCHECK_DIR
  [ "${3:-}" = full ] && run=TestNetronymXcheckFull env=XCHECK_FULL_DIR
  dir=$(cd "$1" && pwd); out=$(cd "$(dirname "$2")" && pwd)/$(basename "$2")
  podman run --rm \
    -v "$(cd "$AGH" && pwd)":/agh:ro,z -v "$dir":/corpus:ro,z -v "$(dirname "$out")":/out:z \
    -v "$PWD/scripts/filter-xcheck":/xcheck:ro,z \
    -v netronym-go-mod:/go/pkg/mod -e GOTOOLCHAIN=auto -e GOFLAGS=-mod=mod \
    -e "$env"=/corpus -e XCHECK_OUT="/out/$(basename "$out")" -e RUN="$run" \
    "$GO_IMAGE" bash -c '
      set -e
      cp -r /agh /tmp/agh
      cp /xcheck/*_test.go /tmp/agh/internal/filtering/
      cd /tmp/agh/internal/filtering
      go test -count=1 -run "^$RUN\$" . >/tmp/go.log 2>&1 || { tail -40 /tmp/go.log; exit 1; }'
}

netronym() { # corpus-dir output-file
  scripts/cargo.sh run -q --release -p netronym-filter --example xcheck -- "$1" > "$2"
}

if [ "${1:-}" != big ]; then
  adguard "$CORPUS" "$CORPUS/adguard.txt"
  echo "wrote $CORPUS/adguard.txt ($(wc -l < "$CORPUS/adguard.txt") queries)"
  adguard "$CORPUS-full" "$CORPUS-full/adguard.txt" full
  echo "wrote $CORPUS-full/adguard.txt ($(wc -l < "$CORPUS-full/adguard.txt") queries)"
  scripts/cargo.sh test -q -p netronym-filter --test adguard_xcheck
  exit
fi

shift
URLS=("$@")
[ ${#URLS[@]} -gt 0 ] || URLS=(
  https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
  https://small.oisd.nl/
)
WORK=$(mktemp -d -p target filter-xcheck.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
: > "$WORK/block.txt"
for u in "${URLS[@]}"; do
  echo "downloading $u"
  curl -fsSL "$u" >> "$WORK/block.txt"
  echo >> "$WORK/block.txt"
done
printf '! no allowlist\n' > "$WORK/allow.txt"
# Every name the lists mention, as itself, with a subdomain, and with a prefix glued on;
# a quarter of them also as AAAA and HTTPS queries.
python3 - "$WORK" <<'EOF'
import random, re, sys
work = sys.argv[1]
names = set()
for line in open(f"{work}/block.txt", encoding="utf-8", errors="replace"):
    for m in re.finditer(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.[A-Za-z]{2,}", line):
        names.add(m.group(0).lower().strip("."))
random.seed(1)
with open(f"{work}/queries.txt", "w") as q:
    for n in sorted(names):
        for host in (n, "sub." + n, "x" + n):
            q.write(f"{host}|A|-|-|-\n")
        if random.random() < 0.25:
            q.write(f"{n}|AAAA|-|-|-\n{n}|HTTPS|-|-|-\n")
print(f"{len(names)} names")
EOF
echo "AdGuard Home..."; adguard "$WORK" "$WORK/adguard.txt"
echo "Netronym..."; netronym "$WORK" "$WORK/netronym.txt"
# The decision is the reason, the CNAME and the rewrite answer. When rules rank equally the
# reported rule may differ: AdGuard Home's order is that of its index, Netronym reports the
# longest matching ||domain^ rule first.
decision() { sed -E 's/ \| .* \| cname=/ | cname=/' "$1"; }
decision "$WORK/adguard.txt" > "$WORK/adguard.decisions"
decision "$WORK/netronym.txt" > "$WORK/netronym.decisions"
total=$(wc -l < "$WORK/adguard.txt")
rules=$(diff "$WORK/adguard.txt" "$WORK/netronym.txt" | grep -c '^<' || true)
diffs=$(diff "$WORK/adguard.decisions" "$WORK/netronym.decisions" | grep -c '^<' || true)
echo "$total queries: $diffs decided differently, $((rules - diffs)) more report another equally ranked rule"
if [ "$diffs" -gt 0 ]; then
  diff "$WORK/adguard.decisions" "$WORK/netronym.decisions" | head -40
  exit 1
fi
