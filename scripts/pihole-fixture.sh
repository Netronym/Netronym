#!/usr/bin/env bash
# Builds an export of a real Pi-hole v6 configured through its REST API with a bit of
# everything (groups, clients, lists, domains, local records, conditional forwarding, DHCP):
# its Teleporter archive in OUT (default target/pihole-real/v6), to compare with the
# synthetic fixtures of the import tests (scripts/pihole-fixtures.py). Don't commit the
# export: it contains files written by Pi-hole (EUPL-1.2).
# Usage: scripts/pihole-fixture.sh [image tag]   (default: latest). Needs podman, curl and jq.
# KEEP=1 leaves the container running (scripts/import-interop.sh compares against it);
# NETWORK and IP put it on a podman network at that address.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
NAME=netronym-pihole-fixture; WEB=25382
OUT="${OUT:-$ROOT/target/pihole-real/v6}"
WORK="$(mktemp -d)"
PASSWORD="fixture password"
cleanup() {
  [ "${KEEP:-}" = 1 ] || podman rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

podman rm -f "$NAME" >/dev/null 2>&1 || true
podman run -d --no-hosts --name "$NAME" -p 127.0.0.1:$WEB:80/tcp \
  ${NETWORK:+--network "$NETWORK"} ${IP:+--ip "$IP"} \
  -e FTLCONF_webserver_api_password="$PASSWORD" -e TZ=UTC \
  "docker.io/pihole/pihole:$TAG" >/dev/null
BASE="http://127.0.0.1:$WEB/api"
for _ in $(seq 120); do curl -sf "$BASE/info/login" >/dev/null 2>&1 && break; sleep 0.5; done
SID=$(curl -sf "$BASE/auth" -d "{\"password\":\"$PASSWORD\"}" | jq -r .session.sid)
# call METHOD PATH JSON: fails unless Pi-hole accepts it without errors.
call() {
  local code; code=$(curl -s -o "$WORK/out" -w '%{http_code}' -X "$1" -H "X-FTL-SID: $SID" \
    -H 'content-type: application/json' "$BASE/$2" -d "$3")
  case "$code" in 200|201) ;; *) echo "$2 failed ($code): $(cat "$WORK/out")"; exit 1 ;; esac
  if jq -e '(.processed.errors // []) | length > 0' "$WORK/out" >/dev/null; then
    echo "$2 failed: $(cat "$WORK/out")"; exit 1
  fi
}
VERSION=$(curl -sf -H "X-FTL-SID: $SID" "$BASE/info/version" | jq -r .version.ftl.local.version)
echo "== Pi-hole FTL $VERSION"

echo "== groups"
call POST groups '{"name": "kids", "comment": "children", "enabled": true}'        # id 1
call POST groups '{"name": "iot", "comment": "devices", "enabled": true}'          # id 2
call POST groups '{"name": "paused", "comment": "a disabled group", "enabled": false}' # id 3

echo "== lists"
call POST 'lists?type=block' '{"address": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt", "comment": "everyone", "groups": [0, 1, 2], "enabled": true}'
call POST 'lists?type=block' '{"address": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_7.txt", "comment": "kids only", "groups": [1], "enabled": true}'
call POST 'lists?type=block' '{"address": "https://example.invalid/off.txt", "comment": "switched off", "groups": [0], "enabled": false}'
call POST 'lists?type=allow' '{"address": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", "comment": "allow list", "groups": [0], "enabled": true}'

echo "== domains"
call POST domains/deny/exact '{"domain": "blocked.fixture.test", "comment": "default", "groups": [0, 1], "enabled": true}'
call POST domains/deny/exact '{"domain": "iot-only.fixture.test", "groups": [2], "enabled": true}'
call POST domains/deny/exact '{"domain": "off.fixture.test", "groups": [0], "enabled": false}'
call POST domains/deny/regex '{"domain": "^ads[0-9]*\\.fixture\\.test$", "groups": [0, 1, 2], "enabled": true}'
call POST domains/deny/regex '{"domain": "(\\.|^)games\\.fixture\\.test$", "comment": "kids games", "groups": [1], "enabled": true}'
call POST domains/deny/regex '{"domain": "^v6only\\.fixture\\.test$;querytype=AAAA", "groups": [0], "enabled": true}'
call POST domains/allow/exact '{"domain": "ads7.fixture.test", "groups": [0], "enabled": true}'
call POST domains/allow/regex '{"domain": "^good[0-9]+\\.games\\.fixture\\.test$", "groups": [1], "enabled": true}'
call POST domains/deny/exact '{"domain": "paused.fixture.test", "groups": [3], "enabled": true}'

echo "== clients"
call POST clients '{"client": "10.89.77.50", "comment": "kid laptop", "groups": [1]}'
call POST clients '{"client": "10.89.77.0/28", "comment": "iot subnet", "groups": [0, 2]}'
call POST clients '{"client": "aa:bb:cc:dd:ee:01", "comment": "tablet", "groups": [1, 2]}'
call POST clients '{"client": "laptop.lan", "comment": "by name", "groups": [1]}'
call POST clients '{"client": ":eth1", "comment": "by interface", "groups": [2]}'

echo "== settings"
call PATCH config '{"config": {
  "dns": {
    "upstreams": ["9.9.9.9", "1.1.1.1#5335", "2620:fe::fe"],
    "hosts": ["192.0.2.10 nas.fixture.lan nas", "2001:db8::10 nas.fixture.lan"],
    "cnameRecords": ["media.fixture.lan,nas.fixture.lan", "tv.fixture.lan,nas.fixture.lan,300"],
    "revServers": ["true,192.168.0.0/16,192.168.1.1,corp.lan", "false,10.0.0.0/8,10.0.0.1#5353,off.lan"],
    "listeningMode": "ALL", "dnssec": true, "blockTTL": 60, "bogusPriv": true,
    "domain": {"name": "fixture.lan"},
    "cache": {"size": 20000},
    "blocking": {"mode": "IP"},
    "reply": {"blocking": {"force4": true, "IPv4": "192.0.2.250", "force6": true, "IPv6": "2001:db8::250"}},
    "rateLimit": {"count": 500, "interval": 60}
  },
  "dhcp": {
    "active": false, "start": "192.168.77.100", "end": "192.168.77.200",
    "router": "192.168.77.1", "netmask": "255.255.255.0", "leaseTime": "12h",
    "hosts": ["aa:bb:cc:dd:ee:ff,192.168.77.110,nas", "aa:bb:cc:dd:ee:02,192.168.77.111"]
  },
  "database": {"maxDBdays": 30}
}}'

echo "== teleporter"
sleep 2
mkdir -p "$OUT"
curl -sf -H "X-FTL-SID: $SID" "$BASE/teleporter" -o "$OUT/teleporter.zip"
echo "$VERSION" > "$OUT/VERSION"
unzip -l "$OUT/teleporter.zip" | tail -1 | sed 's/^/  /'
echo "== wrote $OUT/teleporter.zip"
