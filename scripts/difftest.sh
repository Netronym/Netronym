#!/usr/bin/env bash
# Differential test: serve tests/corpus/auth.zone from Technitium and from Netronym (both in
# podman), send tests/corpus/auth.queries to both and diff the responses.
# Usage: scripts/difftest.sh [technitium image tag]   (default: latest)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
ZONE=difftest.example
UP_DNS=15353; UP_WEB=15380; RS_DNS=25353
NAME_UP=netronym-difftest-upstream
NAME_RS=netronym-difftest-netronym
WORK="$(mktemp -d)"
cleanup() { podman rm -f "$NAME_UP" "$NAME_RS" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT

echo "== starting upstream technitium/dns-server:$TAG"
podman run -d --name "$NAME_UP" \
  -p 127.0.0.1:$UP_DNS:53/udp -p 127.0.0.1:$UP_DNS:53/tcp -p 127.0.0.1:$UP_WEB:5380/tcp \
  -e DNS_SERVER_DOMAIN=difftest-upstream -e DNS_SERVER_ADMIN_PASSWORD=difftest \
  -e DNS_SERVER_RECURSION=Deny \
  "docker.io/technitium/dns-server:$TAG" >/dev/null

api() { curl -fsS "$@"; }
for _ in $(seq 60); do api "http://127.0.0.1:$UP_WEB/" >/dev/null 2>&1 && break; sleep 1; done
TOKEN=$(api "http://127.0.0.1:$UP_WEB/api/user/login?user=admin&pass=difftest" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$TOKEN" ] || { echo "login to upstream failed"; exit 1; }
api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=$ZONE&type=Primary" >/dev/null
api -X POST -H 'Content-Type: text/plain' --data-binary @"$ROOT/tests/corpus/auth.zone" \
  "http://127.0.0.1:$UP_WEB/api/zones/import?token=$TOKEN&zone=$ZONE&overwriteZone=true&overwriteSoaSerial=true" >/dev/null
api "http://127.0.0.1:$UP_WEB/api/settings/get?token=$TOKEN" | grep -o '"version":"[^"]*"' || true

echo "== building and starting Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd --example difftest
cp "$ROOT/tests/corpus/auth.zone" "$WORK/"
cat > "$WORK/netronym.toml" <<TOML
listen = ["0.0.0.0:53"]
[recursion]
mode = "deny"
[[zone]]
name = "$ZONE"
file = "auth.zone"
TOML
podman run -d --name "$NAME_RS" -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
  -v "$ROOT/target/release/netronymd":/usr/local/bin/netronymd:ro,Z -v "$WORK":/etc/netronym:Z \
  docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
sleep 1

echo "== comparing (- upstream, + Netronym)"
"$ROOT/target/release/examples/difftest" "127.0.0.1:$UP_DNS" "127.0.0.1:$RS_DNS" "$ROOT/tests/corpus/auth.queries"
