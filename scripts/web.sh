#!/usr/bin/env bash
# Runs npm for the web UI inside a podman container (no host Node install).
#   scripts/web.sh install          # npm ci (or npm install when there is no lock file)
#   scripts/web.sh build            # type-check, generate the API types, build web/dist
#   scripts/web.sh api              # regenerate src/api/schema.d.ts from openapi.json
#   scripts/web.sh test             # unit tests (vitest)
#   scripts/web.sh licenses         # licenses of the production dependencies (see third-party-licenses.sh)
#   scripts/web.sh npm ARGS...      # any npm command
# netronym-api embeds web/dist; rebuild the Rust binary after `build` for release builds.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${NETRONYM_NODE_IMAGE:-docker.io/library/node:22-bookworm}"
podman volume exists netronym-npm-cache || podman volume create netronym-npm-cache >/dev/null
run() {
  podman run --rm ${PODMAN_EXTRA:-} \
    -v "$ROOT":/workspace:Z \
    -v netronym-npm-cache:/root/.npm \
    -w /workspace/web "$IMAGE" "$@"
}
cmd="${1:-build}"
shift || true
case "$cmd" in
  install) run bash -c 'if [ -f package-lock.json ]; then npm ci; else npm install; fi' ;;
  build) run bash -c 'npm run api && npm run typecheck && npm run build' ;;
  api) run npm run api ;;
  test) run npm test ;;
  licenses) run bash -c '[ -d node_modules ] || npm ci --silent; node ../scripts/npm-licenses.mjs' ;;
  npm) run npm "$@" ;;
  *) echo "unknown command $cmd" >&2; exit 2 ;;
esac
