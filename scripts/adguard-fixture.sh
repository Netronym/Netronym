#!/usr/bin/env bash
# Builds tests/fixtures/adguard/AdGuardHome.yaml: a real AdGuard Home configured through its
# HTTP API with a bit of everything (the import tests, `netronym-import`, read it).
# Usage: scripts/adguard-fixture.sh [image tag]   (default: latest). Needs podman and curl.
# KEEP=1 leaves the container running (scripts/import-interop.sh compares against it);
# DNS_PORT publishes its DNS port.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
NAME=netronym-adguard-fixture; WEB=25381
OUT="${OUT:-$ROOT/tests/fixtures/adguard}"
WORK="$(mktemp -d)"
cleanup() {
  [ "${KEEP:-}" = 1 ] || podman rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

podman rm -f "$NAME" >/dev/null 2>&1 || true
mkdir -p "$WORK/conf" "$WORK/work"
podman run -d --no-hosts --name "$NAME" -p 127.0.0.1:$WEB:3000/tcp \
  ${DNS_PORT:+-p 127.0.0.1:$DNS_PORT:53/udp -p 127.0.0.1:$DNS_PORT:53/tcp} \
  -v "$WORK/conf":/opt/adguardhome/conf:Z -v "$WORK/work":/opt/adguardhome/work:Z \
  "docker.io/adguard/adguardhome:$TAG" >/dev/null
BASE="http://127.0.0.1:$WEB/control"
for _ in $(seq 120); do curl -sf "$BASE/install/get_addresses" >/dev/null 2>&1 && break; sleep 0.5; done
curl -sf "$BASE/install/configure" -H 'content-type: application/json' -d '{
  "web": {"ip": "0.0.0.0", "port": 3000}, "dns": {"ip": "0.0.0.0", "port": 53},
  "username": "admin", "password": "fixture password"}' >/dev/null
for _ in $(seq 60); do curl -sf -u admin:'fixture password' "$BASE/status" >/dev/null 2>&1 && break; sleep 0.5; done
# post PATH JSON: fails unless AdGuard Home accepts it.
post() {
  local code; code=$(curl -s -o "$WORK/out" -w '%{http_code}' -u admin:'fixture password' \
    -H 'content-type: application/json' "$BASE/$1" -d "$2")
  [ "$code" = 200 ] || { echo "$1 failed ($code): $(cat "$WORK/out")"; exit 1; }
}
put() {
  local code; code=$(curl -s -o "$WORK/out" -w '%{http_code}' -X PUT -u admin:'fixture password' \
    -H 'content-type: application/json' "$BASE/$1" -d "$2")
  [ "$code" = 200 ] || { echo "$1 failed ($code): $(cat "$WORK/out")"; exit 1; }
}
VERSION=$(curl -sf -u admin:'fixture password' "$BASE/status" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
echo "== AdGuard Home $VERSION"

echo "== DNS settings"
post dns_config '{
  "upstream_dns": ["https://dns.quad9.net/dns-query", "tls://1.1.1.1", "[/corp.lan/]192.0.2.53", "8.8.8.8"],
  "bootstrap_dns": ["9.9.9.10"], "fallback_dns": ["1.0.0.1"],
  "upstream_mode": "parallel", "upstream_timeout": 7,
  "ratelimit": 30, "ratelimit_whitelist": ["10.2.0.1"],
  "blocking_mode": "custom_ip", "blocking_ipv4": "192.0.2.250", "blocking_ipv6": "2001:db8::250",
  "blocked_response_ttl": 60, "edns_cs_enabled": true, "dnssec_enabled": true,
  "disable_ipv6": false, "cache_size": 5000000, "cache_ttl_min": 30, "cache_ttl_max": 86400,
  "cache_optimistic": true, "local_ptr_upstreams": ["192.0.2.1"], "use_private_ptr_resolvers": true}'
post access/set '{"allowed_clients": [], "disallowed_clients": ["198.51.100.0/24"], "blocked_hosts": ["version.bind", "id.server", "hostname.bind", "bad.fixture.test"]}'

echo "== filtering"
post filtering/add_url '{"name": "list one", "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt", "whitelist": false}'
post filtering/add_url '{"name": "allow one", "url": "https://adguardteam.github.io/HostlistsRegistry/assets/filter_11.txt", "whitelist": true}'
post filtering/set_rules '{"rules": ["||ads.fixture.test^", "@@||good.fixture.test^", "! a comment", "192.0.2.77 hosts.fixture.test", "||kids-only.fixture.test^$client=kids"]}'
post filtering/config '{"enabled": true, "interval": 12}'
post rewrite/add '{"domain": "nas.fixture.lan", "answer": "192.0.2.10"}'
post rewrite/add '{"domain": "*.apps.fixture.lan", "answer": "nas.fixture.lan"}'
put blocked_services/update '{"ids": ["tiktok", "facebook"], "schedule": {"time_zone": "Local"}}'
put safesearch/settings '{"enabled": true, "bing": true, "duckduckgo": true, "ecosia": false, "google": true, "pixabay": false, "yandex": false, "youtube": true}'
curl -sf -X POST -u admin:'fixture password' "$BASE/safebrowsing/enable" >/dev/null
put querylog/config/update '{"enabled": true, "interval": 604800000, "anonymize_client_ip": false, "ignored": ["ignored.fixture.test"]}'

echo "== clients"
post clients/add '{"name": "kids tablet", "ids": ["192.168.50.10", "aa:bb:cc:dd:ee:01", "kids-tablet"],
  "tags": ["user_child", "device_tablet"], "use_global_settings": false, "filtering_enabled": true,
  "parental_enabled": true, "safebrowsing_enabled": true,
  "safe_search": {"enabled": true, "bing": true, "duckduckgo": true, "ecosia": true, "google": true, "pixabay": true, "yandex": true, "youtube": true},
  "use_global_blocked_services": false, "blocked_services": ["youtube", "roblox"],
  "blocked_services_schedule": {"time_zone": "UTC", "mon": {"start": 0, "end": 86340000}},
  "upstreams": ["1.1.1.3"], "ignore_querylog": false, "ignore_statistics": true}'
post clients/add '{"name": "office", "ids": ["10.9.0.0/16"], "use_global_settings": true,
  "use_global_blocked_services": true, "filtering_enabled": false}'

echo "== DHCP"
post dhcp/set_config '{"enabled": false, "interface_name": "eth0",
  "v4": {"gateway_ip": "192.168.77.1", "subnet_mask": "255.255.255.0", "range_start": "192.168.77.100", "range_end": "192.168.77.200", "lease_duration": 43200}}' \
  || echo "  (DHCP configuration refused in the container; skipped)"
post dhcp/add_static_lease '{"mac": "aa:bb:cc:dd:ee:ff", "ip": "192.168.77.110", "hostname": "nas"}' \
  || echo "  (static lease refused; skipped)"

echo "== saving"
sleep 2
mkdir -p "$OUT"
cp "$WORK/conf/AdGuardHome.yaml" "$OUT/AdGuardHome.yaml"
echo "$VERSION" > "$OUT/VERSION"
grep -c . "$OUT/AdGuardHome.yaml" | sed 's/^/  lines: /'
echo "== wrote $OUT/AdGuardHome.yaml"
