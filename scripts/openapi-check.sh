#!/usr/bin/env bash
# Validates the checked-in OpenAPI document with openapi-spec-validator (in podman).
# Regenerate it first with: PODMAN_EXTRA="-e UPDATE_OPENAPI=1" scripts/cargo.sh test -p netronym-api --test session openapi
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
podman run --rm -v "$ROOT/crates/netronym-api/openapi.json":/spec.json:Z,ro \
  docker.io/library/python:3-slim \
  sh -c 'pip install -q --root-user-action=ignore openapi-spec-validator >/dev/null 2>&1 && openapi-spec-validator /spec.json'
