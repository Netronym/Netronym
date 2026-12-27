#!/usr/bin/env bash
# Run a cargo-fuzz target in a nightly podman container.
# Usage: scripts/fuzz.sh <target> [seconds]    (default 600 seconds)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="$1"; SECS="${2:-600}"
IMAGE="${NETRONYM_NIGHTLY_IMAGE:-docker.io/rustlang/rust:nightly-bookworm}"
podman volume exists netronym-cargo-registry || podman volume create netronym-cargo-registry >/dev/null
podman volume exists netronym-cargo-bin-nightly || podman volume create netronym-cargo-bin-nightly >/dev/null
exec podman run --rm --user 0 \
  -v "$ROOT":/workspace:Z \
  -v netronym-cargo-registry:/usr/local/cargo/registry \
  -v netronym-cargo-bin-nightly:/opt/cargo-bin \
  -w /workspace/fuzz "$IMAGE" bash -c '
    set -e
    export PATH=/opt/cargo-bin/bin:$PATH
    command -v cargo-fuzz >/dev/null || cargo install --root /opt/cargo-bin cargo-fuzz --locked
    mkdir -p corpus/'"$TARGET"'
    seeds=""; [ -d seeds/'"$TARGET"' ] && seeds=seeds/'"$TARGET"'
    cargo fuzz run '"$TARGET"' corpus/'"$TARGET"' $seeds -- -max_total_time='"$SECS"' -max_len=4096
  '
