#!/usr/bin/env bash
# TSIG interoperability check (RFC 8945), every algorithm in both directions:
#   1. BIND's dig signs queries to Netronym and verifies Netronym's signed responses.
#   2. Netronym's client code (examples/tsigquery) signs queries to Technitium and
#      verifies Technitium's signed responses.
# Wrong-secret queries must be rejected in both setups. Needs podman and dig on the host.
# Usage: scripts/tsig-interop.sh [technitium image tag]   (default: latest)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
ZONE=tsig.example
UP_DNS=15363; UP_WEB=15390; RS_DNS=25363
NAME_UP=netronym-tsig-upstream
NAME_RS=netronym-tsig-netronym
WORK="$(mktemp -d)"
cleanup() { podman rm -f "$NAME_UP" "$NAME_RS" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
command -v dig >/dev/null || { echo "dig is required"; exit 1; }

SECRET=$(head -c 32 /dev/urandom | base64)
WRONG=$(head -c 32 /dev/urandom | base64)
ALGS=(hmac-md5 hmac-sha1 hmac-sha224 hmac-sha256 hmac-sha256-128 hmac-sha384 hmac-sha384-192 hmac-sha512 hmac-sha512-256)
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd --example tsigquery

cat > "$WORK/tsig.zone" <<ZONE
\$TTL 300
@   SOA ns hostmaster 1 3600 600 86400 300
@   NS  ns
ns  A   192.0.2.53
www A   192.0.2.80
ZONE
{
  echo 'listen = ["0.0.0.0:53"]'
  echo 'data_dir = "data"'
  echo '[recursion]'
  echo 'mode = "deny"'
  for a in "${ALGS[@]}"; do
    printf '[[tsig_key]]\nname = "%s.key"\nalgorithm = "%s"\nsecret = "%s"\n' "$a" "$a" "$SECRET"
  done
  printf '[[zone]]\nname = "%s"\nfile = "tsig.zone"\n' "$ZONE"
} > "$WORK/netronym.toml"
podman run -d --name "$NAME_RS" -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
  -v "$ROOT/target/release/netronymd":/usr/local/bin/netronymd:ro,Z -v "$WORK":/etc/netronym:Z \
  docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
sleep 1

echo "== dig (BIND) -> Netronym"
# BIND writes hmac-sha256-128 and friends as the base algorithm with a truncated MAC, which
# upstream (and Netronym) answer with BADKEY, so only the untruncated algorithms are checked.
for a in hmac-md5 hmac-sha1 hmac-sha224 hmac-sha256 hmac-sha384 hmac-sha512; do
  for proto in +notcp +tcp; do
    out=$(dig @127.0.0.1 -p $RS_DNS $proto +norec -y "$a:$a.key:$SECRET" www.$ZONE A 2>&1 || true)
    if grep -q "status: NOERROR" <<<"$out" && grep -q "TSIG PSEUDOSECTION" <<<"$out" \
      && ! grep -qiE "failure|couldn't verify|expected a TSIG" <<<"$out"; then
      pass "$a $proto"
    else
      fail "$a $proto"; echo "$out" | sed 's/^/      /'
    fi
  done
  out=$(dig @127.0.0.1 -p $RS_DNS +norec -y "$a:$a.key:$WRONG" www.$ZONE A 2>&1 || true)
  if grep -q "status: NOTAUTH" <<<"$out" && grep -q "BADSIG" <<<"$out"; then
    pass "$a wrong secret rejected (BADSIG)"
  else
    fail "$a wrong secret"; echo "$out" | sed 's/^/      /'
  fi
done

echo "== starting upstream technitium/dns-server:$TAG"
podman run -d --name "$NAME_UP" \
  -p 127.0.0.1:$UP_DNS:53/udp -p 127.0.0.1:$UP_DNS:53/tcp -p 127.0.0.1:$UP_WEB:5380/tcp \
  -e DNS_SERVER_DOMAIN=tsig-upstream -e DNS_SERVER_ADMIN_PASSWORD=tsigtest \
  -e DNS_SERVER_RECURSION=Deny \
  "docker.io/technitium/dns-server:$TAG" >/dev/null
api() { curl -fsS "$@"; }
for _ in $(seq 60); do api "http://127.0.0.1:$UP_WEB/" >/dev/null 2>&1 && break; sleep 1; done
TOKEN=$(api "http://127.0.0.1:$UP_WEB/api/user/login?user=admin&pass=tsigtest" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$TOKEN" ] || { echo "login to upstream failed"; exit 1; }
api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=$ZONE&type=Primary" >/dev/null
api -X POST -H 'Content-Type: text/plain' --data-binary @"$WORK/tsig.zone" \
  "http://127.0.0.1:$UP_WEB/api/zones/import?token=$TOKEN&zone=$ZONE&overwriteZone=true" >/dev/null
# Technitium does not support hmac-sha224.
UP_ALGS=(hmac-md5.sig-alg.reg.int hmac-sha1 hmac-sha256 hmac-sha256-128 hmac-sha384 hmac-sha384-192 hmac-sha512 hmac-sha512-256)
KEYS=""
# Despite APIDOCS, every field is "|"-separated: name|secret|algorithm|name|...
for a in "${UP_ALGS[@]}"; do KEYS="$KEYS|$a.key|$SECRET|$a"; done
api --get "http://127.0.0.1:$UP_WEB/api/settings/set" --data-urlencode "token=$TOKEN" \
  --data-urlencode "tsigKeys=${KEYS#|}" >/dev/null
api "http://127.0.0.1:$UP_WEB/api/settings/get?token=$TOKEN" | grep -o '"version":"[^"]*"' || true

echo "== Netronym client -> Technitium"
Q="$ROOT/target/release/examples/tsigquery"
for a in "${UP_ALGS[@]}"; do
  out=$("$Q" 127.0.0.1:$UP_DNS "$a.key" "$a" "$SECRET" www.$ZONE A 2>&1 || true)
  if [[ "$out" == "OK NOERROR answers=1" ]]; then pass "$a"; else fail "$a: $out"; fi
  out=$("$Q" 127.0.0.1:$UP_DNS "$a.key" "$a" "$WRONG" www.$ZONE A 2>&1 || true)
  if [[ "$out" == *"TSIG error BADSIG"* ]]; then pass "$a wrong secret rejected (BADSIG)"; else fail "$a wrong secret: $out"; fi
done
out=$("$Q" 127.0.0.1:$UP_DNS "unknown.key" hmac-sha256 "$SECRET" www.$ZONE A 2>&1 || true)
if [[ "$out" == *"TSIG error BADKEY"* ]]; then pass "unknown key rejected (BADKEY)"; else fail "unknown key: $out"; fi

echo "== Netronym client -> Netronym"
for a in "${ALGS[@]}"; do
  out=$("$Q" 127.0.0.1:$RS_DNS "$a.key" "$a" "$SECRET" www.$ZONE A 2>&1 || true)
  if [[ "$out" == "OK NOERROR answers=1" ]]; then pass "$a"; else fail "$a: $out"; fi
done

if [ "$FAILED" -ne 0 ]; then echo "TSIG interop: FAILURES"; exit 1; fi
echo "TSIG interop: all checks passed"
