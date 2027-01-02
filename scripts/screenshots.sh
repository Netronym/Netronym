#!/usr/bin/env bash
# Captures the screenshot gallery (docs/screenshots/*.png and docs/SCREENSHOTS.md) from a demo
# instance with made-up data (web/screenshots/fixtures), in podman with no network. Builds the UI,
# the release binary and the history seeder first unless NO_BUILD=1.
#   scripts/screenshots.sh [playwright args...]     # e.g. -g "dashboard" to capture a subset
# An image is rewritten only when more than 1% of its pixels differ (--update-snapshots=changed
# with maxDiffPixelRatio 0.01 in the config): the demo queries are sent live, so times and counts
# differ on every run, and a tighter threshold would rewrite the busy pages each time. A smaller
# change (a relabelled button) needs the PNG deleted first. Look
# through the changed images, then commit them as "Update the screenshots" (docs/RELEASING.md). A
# run with a filter does not rewrite docs/SCREENSHOTS.md.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${NETRONYM_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.66.1-noble}"
if [ "${NO_BUILD:-}" != 1 ]; then
  "$ROOT/scripts/web.sh" build >/dev/null
  "$ROOT/scripts/cargo.sh" build --release --bin netronymd
  "$ROOT/scripts/cargo.sh" build --release -p netronym-stats --example demo_seed
fi
mkdir -p "$ROOT/docs/screenshots"
podman run --rm --ipc=host --network=none ${PODMAN_EXTRA:-} \
  -v "$ROOT":/workspace:Z \
  -w /workspace/web "$IMAGE" \
  bash -c '
    set -e
    work=$(mktemp -d)
    cp -r /workspace/web/screenshots/fixtures/. "$work/"
    cd "$work"
    logs() {
      echo "--- demo log"; tail -40 "$work/demo.log" 2>/dev/null || true
      echo "--- upstream log"; tail -20 "$work/upstream.log" 2>/dev/null || true
    }
    wait_port() {
      for _ in $(seq 100); do
        if (exec 3<>/dev/tcp/127.0.0.1/$1) 2>/dev/null; then return 0; fi
        sleep 0.2
      done
      echo "nothing listens on port $1" >&2
      logs >&2
      return 1
    }
    /workspace/target/release/netronymd --config upstream.toml >upstream.log 2>&1 &
    upstream=$!
    wait_port 8064
    /workspace/target/release/examples/demo_seed --data-dir "$work/data"
    /workspace/target/release/netronymd --config netronym.toml >demo.log 2>&1 &
    demo=$!
    wait_port 8053
    cd /workspace/web
    code=0
    npx playwright test -c playwright.screenshots.config.ts --update-snapshots=changed "$@" || code=$?
    kill $upstream $demo 2>/dev/null || true
    if [ $code -ne 0 ]; then logs; fi
    exit $code
  ' bash "$@"
cd "$ROOT"
echo
git status --short -uall docs/screenshots docs/SCREENSHOTS.md
if command -v oxipng >/dev/null; then
  git ls-files -mo --exclude-standard docs/screenshots | { grep '\.png$' || true; } | xargs -r oxipng -o 3 --strip safe --quiet
else
  echo "oxipng is not installed: the new images are not recompressed (optional)."
fi
echo "$(find docs/screenshots -name '*.png' | wc -l) images, $(du -ch docs/screenshots/*.png | tail -1 | cut -f1) in docs/screenshots"
echo "Look through the images, then commit them as \"Update the screenshots\"."
