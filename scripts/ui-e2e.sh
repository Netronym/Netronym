#!/usr/bin/env bash
# Browser tests of the web UI (Playwright, in podman) against a real netronymd with the UI
# embedded. Builds the UI and the release binary first unless NO_BUILD=1.
#   scripts/ui-e2e.sh [playwright args...]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${NETRONYM_PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.66.1-noble}"
if [ "${NO_BUILD:-}" != 1 ]; then
  "$ROOT/scripts/web.sh" build >/dev/null
  "$ROOT/scripts/cargo.sh" build --release --bin netronymd
fi
podman run --rm --ipc=host ${PODMAN_EXTRA:-} \
  -v "$ROOT":/workspace:Z \
  -w /workspace/web "$IMAGE" \
  bash -c '
    set -e
    work=$(mktemp -d)
    cat > "$work/netronym.toml" <<TOML
listen = ["127.0.0.1:5399"]
data_dir = "data"
server_domain = "ns1.e2e.test"
[http]
listen = ["127.0.0.1:8053"]
[recursion]
mode = "allow"
[forwarding]
forwarders = ["127.0.0.1:9"]
[log]
dir = "logs"
[filtering]
hosts_files = []
[catalog]
lists_url = "/workspace/web/e2e/fixtures/catalog/lists.json"
services_url = "/workspace/web/e2e/fixtures/catalog/services.json"
TOML
    /workspace/target/release/netronymd --config "$work/netronym.toml" >"$work/netronymd.log" 2>&1 &
    pid=$!
    # A second server with the UI under a base path (e2e/basepath.spec.ts).
    mkdir -p "$work/bp"
    cat > "$work/bp/netronym.toml" <<TOML
listen = ["127.0.0.1:5398"]
data_dir = "data"
[http]
listen = ["127.0.0.1:8055"]
base_path = "/netronym"
[forwarding]
forwarders = ["127.0.0.1:9"]
[filtering]
hosts_files = []
TOML
    /workspace/target/release/netronymd --config "$work/bp/netronym.toml" >"$work/bp/netronymd.log" 2>&1 &
    bppid=$!
    for port in 8053 8055; do
      for _ in $(seq 50); do
        if (exec 3<>/dev/tcp/127.0.0.1/$port) 2>/dev/null; then break; fi
        sleep 0.2
      done
    done
    code=0
    SCREENSHOTS="${SCREENSHOTS:-}" NETRONYM_CONFIG="$work/netronym.toml" NETRONYM_BASEPATH_URL=http://127.0.0.1:8055 npx playwright test "$@" || code=$?
    kill $pid $bppid 2>/dev/null || true
    if [ $code -ne 0 ]; then echo "--- netronymd log"; tail -40 "$work/netronymd.log"; fi
    exit $code
  ' bash "$@"
