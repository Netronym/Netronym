#!/usr/bin/env bash
# Imports, end to end. Part 1, Technitium: a real Technitium DNS Server is configured through its API
# (scripts/technitium-fixture.sh), backed up, the backup imported with
# `netronymd import-technitium`, and Netronym started on the result. Then both servers get
# the same queries and must give the same answers (records, disabled records and zones, the
# custom blocking address, allowed domains), the DNSSEC-signed zone must still be signed, and
# the imported users and API token must work. Part 2, AdGuard Home: a configured AdGuard Home
# (scripts/adguard-fixture.sh) and Netronym on `netronymd import-adguard` of its
# configuration give the same answers (rewrites, user rules, blocked services, custom
# blocking address), and the administrator's password works. Part 3, Pi-hole: a configured
# Pi-hole v6 (scripts/pihole-fixture.sh) and Netronym on `netronymd import-pihole` of its
# Teleporter archive sit on one podman network, and clients at the addresses of Pi-hole's
# groups (Default, kids, Default + iot) get the same answers from both; the web password works.
# Needs podman, curl, jq and dig on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UP_DNS=25390; RS_DNS=25391; RS_WEB=25392
NAME_RS=netronym-import-interop
NET=netronym-import-interop
DIG_IMAGE=docker.io/internetsystemsconsortium/bind9:9.20
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f netronym-technitium-fixture netronym-adguard-fixture netronym-pihole-fixture \
    "$NAME_RS" "$NAME_RS-agh" "$NAME_RS-ph" >/dev/null 2>&1 || true
  podman network rm -f "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
for t in curl jq dig; do command -v $t >/dev/null || { echo "$t is required"; exit 1; }; done
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"

echo "== configuring Technitium"
KEEP=1 OUT="$WORK/tech" DNS_PORT=$UP_DNS "$ROOT/scripts/technitium-fixture.sh" >"$WORK/fixture.log" 2>&1 \
  || { cat "$WORK/fixture.log"; exit 1; }
CI_TOKEN=$(cat "$WORK/tech/ci-token")

echo "== importing"
mkdir -p "$WORK/rs"
podman run --rm -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim \
  netronymd -c /work/rs/netronym.toml import-technitium /work/tech/backup.zip --data-dir /work/rs/data \
  >"$WORK/import.log" 2>&1 || { cat "$WORK/import.log"; exit 1; }
head -3 "$WORK/rs/import-report.txt" | sed 's/^/  /'
# Local ports for the test; the imported listeners are Technitium's.
sed -i -e 's|^listen = .*|listen = ["0.0.0.0:53"]|' "$WORK/rs/netronym.toml"
sed -i -e 's|^data_dir = .*|data_dir = "/work/rs/data"|' "$WORK/rs/netronym.toml"
# Both servers recurse for the test client, so blocking applies (the fixture's ACL is a LAN).
sed -i -e 's|mode = "use-specified-network-acl"|mode = "allow"|' "$WORK/rs/netronym.toml"
curl -sf "http://127.0.0.1:25380/api/settings/set" --data-urlencode "token=$CI_TOKEN" \
  --data-urlencode "recursion=Allow" >/dev/null
podman run -d --name "$NAME_RS" -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
  -p 127.0.0.1:$RS_WEB:8053/tcp -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim netronymd -c /work/rs/netronym.toml >/dev/null
for _ in $(seq 100); do
  dig +short +time=1 +tries=1 @127.0.0.1 -p $RS_DNS www.fixture.lab A | grep -q . && break; sleep 0.2
done

# answer PORT NAME TYPE: rcode and sorted answer data (TTLs and signatures left out).
answer() {
  local rd="${4:-+norecurse}"
  local out; out=$(dig +time=2 +tries=1 $rd @127.0.0.1 -p "$1" "$2" "$3")
  local rcode; rcode=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$out")
  if [ -z "$rcode" ]; then echo "NO-ANSWER"; return; fi
  local data; data=$(dig +short +time=2 +tries=1 $rd @127.0.0.1 -p "$1" "$2" "$3" | sort | tr '\n' ' ')
  echo "$rcode $data"
}
same() {
  local up rs; up=$(answer $UP_DNS "$1" "$2" "${3:-+norecurse}"); rs=$(answer $RS_DNS "$1" "$2" "${3:-+norecurse}")
  if [ "$up" = "$rs" ]; then pass "$1 $2: $rs"; else fail "$1 $2: technitium '$up' netronym '$rs'"; fi
}

echo "== same answers"
same www.fixture.lab A
same www.fixture.lab AAAA
same fixture.lab MX
same fixture.lab TXT
same alias.fixture.lab CNAME
same _sip._tcp.fixture.lab SRV
same off.fixture.lab A
same nothing.fixture.lab A
same fixture.lab SOA
same fixture.lab NS
same 2.0.192.in-addr.arpa SOA
same blocked.fixture.test A +recurse
same blocked.fixture.test AAAA +recurse
same sub.ads.fixture.test A +recurse

echo "== DNSSEC"
check "signed.lab answers with signatures" bash -c "dig +dnssec +time=2 +tries=1 @127.0.0.1 -p $RS_DNS signed.lab SOA | grep -q RRSIG"
UP_KEYS=$(dig +short +time=2 +tries=1 @127.0.0.1 -p $UP_DNS signed.lab DNSKEY | sort)
RS_KEYS=$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS signed.lab DNSKEY | sort)
check "the same DNSKEYs" [ "$UP_KEYS" = "$RS_KEYS" ]

echo "== users and tokens"
check "bob logs in with his Technitium password" bash -c \
  "curl -sf http://127.0.0.1:$RS_WEB/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"bob\",\"password\":\"bob password\",\"cookie\":false}' >/dev/null"
check "the Technitium API token works" bash -c \
  "curl -sf http://127.0.0.1:$RS_WEB/api/v1/zones -H 'authorization: Bearer $CI_TOKEN' | jq -e 'length > 0' >/dev/null"

if [ "$FAILED" != 0 ]; then
  echo "== import report"; cat "$WORK/rs/import-report.txt"
  echo "== netronym log"; podman logs "$NAME_RS" 2>&1 | tail -30
  exit 1
fi
podman rm -f netronym-technitium-fixture "$NAME_RS" >/dev/null

echo "== configuring AdGuard Home"
AGH_DNS=25393; RS2_DNS=25394; RS2_WEB=25395
KEEP=1 OUT="$WORK/agh" DNS_PORT=$AGH_DNS "$ROOT/scripts/adguard-fixture.sh" >"$WORK/agh.log" 2>&1 \
  || { cat "$WORK/agh.log"; exit 1; }
echo "== importing"
mkdir -p "$WORK/rs2"
podman run --rm -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim \
  netronymd -c /work/rs2/netronym.toml import-adguard /work/agh/AdGuardHome.yaml --data-dir /work/rs2/data \
  >"$WORK/import2.log" 2>&1 || { cat "$WORK/import2.log"; exit 1; }
head -3 "$WORK/rs2/import-report.txt" | sed 's/^/  /'
sed -i -e 's|^listen = .*|listen = ["0.0.0.0:53"]|' "$WORK/rs2/netronym.toml"
podman run -d --name "$NAME_RS-agh" -p 127.0.0.1:$RS2_DNS:53/udp -p 127.0.0.1:$RS2_DNS:53/tcp \
  -p 127.0.0.1:$RS2_WEB:3000/tcp -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim netronymd -c /work/rs2/netronym.toml >/dev/null
for _ in $(seq 100); do
  dig +short +time=1 +tries=1 @127.0.0.1 -p $RS2_DNS nas.fixture.lan A | grep -q . && break; sleep 0.2
done
UP_DNS=$AGH_DNS; RS_DNS=$RS2_DNS
echo "== same answers"
same nas.fixture.lan A +recurse
same web.apps.fixture.lan A +recurse
same ads.fixture.test A +recurse
same sub.ads.fixture.test AAAA +recurse
same hosts.fixture.test A +recurse
same bad.fixture.test A +recurse
same www.tiktok.com A +recurse
check "admin logs in with the AdGuard Home password" bash -c \
  "curl -sf http://127.0.0.1:$RS2_WEB/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"admin\",\"password\":\"fixture password\",\"cookie\":false}' >/dev/null"
if [ "$FAILED" != 0 ]; then
  echo "== import report"; cat "$WORK/rs2/import-report.txt"
  echo "== netronym log"; podman logs "$NAME_RS-agh" 2>&1 | tail -30
  exit 1
fi
podman rm -f netronym-adguard-fixture "$NAME_RS-agh" >/dev/null

echo "== configuring Pi-hole"
podman network rm -f "$NET" >/dev/null 2>&1 || true
podman network create --subnet 10.89.77.0/24 "$NET" >/dev/null
KEEP=1 OUT="$WORK/ph" NETWORK="$NET" IP=10.89.77.2 "$ROOT/scripts/pihole-fixture.sh" >"$WORK/ph.log" 2>&1 \
  || { cat "$WORK/ph.log"; exit 1; }
echo "== importing"
mkdir -p "$WORK/rs3"
podman run --rm -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim \
  netronymd -c /work/rs3/netronym.toml import-pihole /work/ph/teleporter.zip --data-dir /work/rs3/data \
  >"$WORK/import3.log" 2>&1 || { cat "$WORK/import3.log"; exit 1; }
head -3 "$WORK/rs3/import-report.txt" | sed 's/^/  /'
RS3_WEB=25396
podman run -d --name "$NAME_RS-ph" --network "$NET" --ip 10.89.77.3 -p 127.0.0.1:$RS3_WEB:80/tcp \
  -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/work:Z \
  docker.io/library/debian:bookworm-slim netronymd -c /work/rs3/netronym.toml >/dev/null
# from CLIENT SERVER NAME TYPE: rcode and sorted answer data, asked from address CLIENT.
from() {
  podman run --rm --network "$NET" --ip "$1" --entrypoint sh "$DIG_IMAGE" -c "
    out=\$(dig +time=3 +tries=2 @$2 $3 $4)
    rcode=\$(echo \"\$out\" | sed -n 's/.*status: \\([A-Z]*\\).*/\\1/p')
    [ -n \"\$rcode\" ] || { echo NO-ANSWER; exit; }
    echo \"\$rcode \$(dig +short +time=3 +tries=2 @$2 $3 $4 | sort | tr '\\n' ' ')\""
}
for _ in $(seq 100); do
  from 10.89.77.99 10.89.77.3 nas.fixture.lan A | grep -q 192.0.2.10 && break; sleep 0.3
done
same_from() {
  local up rs; up=$(from "$1" 10.89.77.2 "$2" "$3"); rs=$(from "$1" 10.89.77.3 "$2" "$3")
  if [ "$up" = "$rs" ]; then pass "$1: $2 $3: $rs"; else fail "$1: $2 $3: pi-hole '$up' netronym '$rs'"; fi
}
echo "== same answers"
# Default group (an address no client entry has).
same_from 10.89.77.99 nas.fixture.lan A
same_from 10.89.77.99 nas.fixture.lan AAAA
same_from 10.89.77.99 media.fixture.lan A
same_from 10.89.77.99 blocked.fixture.test A
same_from 10.89.77.99 blocked.fixture.test AAAA
same_from 10.89.77.99 ads3.fixture.test A
same_from 10.89.77.99 v6only.fixture.test AAAA
same_from 10.89.77.99 games.fixture.test A
same_from 10.89.77.99 iot-only.fixture.test A
# kids only.
same_from 10.89.77.50 blocked.fixture.test A
same_from 10.89.77.50 x.games.fixture.test A
same_from 10.89.77.50 ads7.fixture.test A
same_from 10.89.77.50 v6only.fixture.test AAAA
# Default + iot.
same_from 10.89.77.5 iot-only.fixture.test A
same_from 10.89.77.5 ads3.fixture.test A
same_from 10.89.77.5 games.fixture.test A
check "admin logs in with the Pi-hole password" bash -c \
  "curl -sf http://127.0.0.1:$RS3_WEB/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"admin\",\"password\":\"fixture password\",\"cookie\":false}' >/dev/null"
if [ "$FAILED" != 0 ]; then
  echo "== import report"; cat "$WORK/rs3/import-report.txt"
  echo "== netronym log"; podman logs "$NAME_RS-ph" 2>&1 | tail -30
  exit 1
fi
echo "== all import interop checks passed"
