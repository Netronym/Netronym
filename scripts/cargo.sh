#!/usr/bin/env bash
# Run cargo inside a podman container (no host toolchain install). Usage: scripts/cargo.sh check --workspace
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${NETRONYM_RUST_IMAGE:-docker.io/library/rust:1-bookworm}"
podman volume exists netronym-cargo-registry || podman volume create netronym-cargo-registry >/dev/null
exec podman run --rm ${PODMAN_EXTRA:-} \
  -v "$ROOT":/workspace:Z \
  -v netronym-cargo-registry:/usr/local/cargo/registry \
  -w /workspace "$IMAGE" \
  bash -c 'rustup component add clippy rustfmt >/dev/null 2>&1 || true; cargo "$@"' cargo "$@"
