#!/usr/bin/env bash
# Single sign-on against a real OpenID Connect provider (dex, mock connector, HTTPS with a
# throwaway CA) on a podman network; a curl container plays the browser:
#   1. The browser is sent to dex and back; the user (in group "authors") signs up with the
#      mapped role and is logged in with a session cookie.
#   2. A second sign-in finds the account; the mapped role is kept.
#   3. A wrong client secret fails cleanly back on the login page.
# Needs podman, openssl and jq on the host.
set -euo pipefail
[ -n "${DEBUG:-}" ] && set -x
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET=netronym-oidc; SUBNET=10.89.77.0/24; DEX_IP=10.89.77.2; NODE_IP=10.89.77.3
DEX_IMAGE="${NETRONYM_DEX_IMAGE:-ghcr.io/dexidp/dex:v2.41.1}"
CURL_IMAGE="${NETRONYM_CURL_IMAGE:-docker.io/curlimages/curl:8.11.1}"
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f netronym-oidc-dex netronym-oidc-node >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
for t in openssl jq; do command -v $t >/dev/null || { echo "$t is required"; exit 1; }; done
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"
podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null

echo "== a throwaway CA and dex's certificate"
mkdir -p "$WORK/dex" "$WORK/node"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
  -subj /CN=interop-ca -keyout "$WORK/ca.key" -out "$WORK/node/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=dex \
  -keyout "$WORK/dex/tls.key" -out "$WORK/dex.csr" 2>/dev/null
printf 'subjectAltName=IP:%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$DEX_IP" > "$WORK/ext"
openssl x509 -req -in "$WORK/dex.csr" -CA "$WORK/node/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
  -days 1 -extfile "$WORK/ext" -out "$WORK/dex/tls.crt" 2>/dev/null
chmod 644 "$WORK/dex/tls.key"

ISSUER="https://$DEX_IP:5556/dex"
CALLBACK="http://$NODE_IP:8053/api/v1/session/oidc/callback"
cat > "$WORK/dex/config.yaml" <<YAML
issuer: $ISSUER
storage:
  type: memory
web:
  https: 0.0.0.0:5556
  tlsCert: /etc/dex/tls.crt
  tlsKey: /etc/dex/tls.key
oauth2:
  skipApprovalScreen: true
staticClients:
- id: netronym
  secret: s3cret
  name: Netronym
  redirectURIs: ['$CALLBACK']
connectors:
- type: mockCallback
  id: mock
  name: Example
YAML
podman run -d --name netronym-oidc-dex --network "$NET" --ip "$DEX_IP" \
  -v "$WORK/dex":/etc/dex:z "$DEX_IMAGE" dex serve /etc/dex/config.yaml >/dev/null

PASSWORD="oidc interop password"
# start_node SECRET: netronymd with [http.oidc] using client secret SECRET.
start_node() {
  podman rm -f netronym-oidc-node >/dev/null 2>&1 || true
  rm -rf "$WORK/node/data"
  cat > "$WORK/node/netronym.toml" <<TOML
listen = ["127.0.0.1:53"]
data_dir = "data"
[http]
listen = ["0.0.0.0:8053"]
[http.oidc]
enabled = true
issuer = "$ISSUER"
client_id = "netronym"
client_secret = "$1"
ca_file = "ca.pem"
public_url = "http://$NODE_IP:8053"
scopes = ["openid", "profile", "email", "groups"]
username_claim = "email"
allow_signup = true
group_map = { "authors" = "Administrators" }
[filtering]
hosts_files = []
TOML
  podman run -d --name netronym-oidc-node --network "$NET" --ip "$NODE_IP" \
    -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK/node":/etc/netronym:z \
    docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
}
# browser SCRIPT: runs a shell script in a curl container on the network (cookies in /w/jar).
browser() {
  podman run --rm --user 0 --network "$NET" -v "$WORK":/w:z "$CURL_IMAGE" sh -c "$1"
}

echo "== 1. sign up through dex"
start_node s3cret
browser "for i in \$(seq 50); do curl -s http://$NODE_IP:8053/api/v1/status >/dev/null && break; sleep 0.2; done
  curl -sk -c /w/jar -b /w/jar https://$DEX_IP:5556/dex/.well-known/openid-configuration >/dev/null" || true
browser "curl -s -o /w/status.json http://$NODE_IP:8053/api/v1/status"
check "the status offers single sign-on" [ "$(jq .sso "$WORK/status.json")" = true ]
signin() {
  rm -f "$WORK/jar"
  browser "curl -sk -L -c /w/jar -b /w/jar -o /w/final.html -w '%{url_effective}' \
    'http://$NODE_IP:8053/api/v1/session/oidc/login?return_to=/zones' > /w/final.url
    curl -s -b /w/jar -o /w/session.json -w '%{http_code}' http://$NODE_IP:8053/api/v1/session > /w/session.code"
}
signin
check "the browser came back to the callback" grep -q "/api/v1/session/oidc/callback" "$WORK/final.url"
[ -n "${DEBUG_OIDC:-}" ] && { cat "$WORK/final.html"; echo; podman logs netronym-oidc-node 2>&1 | grep -i "sign-on" | tail -5; }
check "the page continues to /zones" grep -q 'url=/zones' "$WORK/final.html"
check "the browser is logged in" [ "$(cat "$WORK/session.code")" = 200 ]
check "as the provider's user" [ "$(jq -r .username "$WORK/session.json")" = kilgore@kilgore.trout ]
check "with the mapped role" [ "$(jq -r '.permissions.administration | index("delete") != null' "$WORK/session.json")" = true ]

echo "== 2. the next sign-in finds the account"
signin
check "logged in again" [ "$(cat "$WORK/session.code")" = 200 ]

echo "== 3. a wrong client secret"
start_node wrong-secret
signin
check "back on the login page with the reason" grep -q 'login?sso_error=' "$WORK/final.html"
check "not logged in" [ "$(cat "$WORK/session.code")" = 401 ]

if [ "$FAILED" != 0 ]; then
  echo "== node log"; podman logs netronym-oidc-node 2>&1 | tail -30
  echo "== dex log"; podman logs netronym-oidc-dex 2>&1 | tail -20
  exit 1
fi
echo "== all OIDC interop checks passed"
