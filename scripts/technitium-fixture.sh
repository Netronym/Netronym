#!/usr/bin/env bash
# Builds tests/fixtures/technitium/backup.zip: a real Technitium DNS Server (the version the
# reference fork is at) configured through its HTTP API with a bit of everything, then backed
# up. The import tests (`netronym-import`) read it.
# Usage: scripts/technitium-fixture.sh [image tag]   (default: latest). Needs podman and curl.
# KEEP=1 leaves the container running (scripts/import-interop.sh compares against it) and
# writes the API token of "ci" to $OUT/ci-token.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
NAME=netronym-technitium-fixture; WEB=25380
OUT="${OUT:-$ROOT/tests/fixtures/technitium}"
cleanup() { [ "${KEEP:-}" = 1 ] || podman rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

podman rm -f "$NAME" >/dev/null 2>&1 || true
podman run -d --no-hosts --name "$NAME" -p 127.0.0.1:$WEB:5380/tcp ${DNS_PORT:+-p 127.0.0.1:$DNS_PORT:53/udp -p 127.0.0.1:$DNS_PORT:53/tcp} \
  -e DNS_SERVER_DOMAIN=fixture-upstream -e DNS_SERVER_ADMIN_PASSWORD=fixture \
  "docker.io/technitium/dns-server:$TAG" >/dev/null
BASE="http://127.0.0.1:$WEB/api"
for _ in $(seq 120); do curl -sf "$BASE/user/login?user=admin&pass=fixture" >/dev/null 2>&1 && break; sleep 0.5; done
TOKEN=$(curl -sf "$BASE/user/login?user=admin&pass=fixture" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$TOKEN" ] || { echo "cannot log in"; podman logs "$NAME" | tail; exit 1; }
# call PATH [curl args...]: fails unless the API says ok.
call() {
  local path="$1"; shift
  local out; out=$(curl -sf "$BASE/$path" --data-urlencode "token=$TOKEN" "$@")
  grep -q '"status":"ok"' <<<"$out" || { echo "$path failed: $out"; exit 1; }
}
VERSION=$(curl -sf "$BASE/settings/get?token=$TOKEN" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p')
echo "== Technitium $VERSION"

echo "== settings"
call settings/set \
  --data-urlencode "dnsServerDomain=fixture.lab" \
  --data-urlencode "dnsServerLocalEndPoints=0.0.0.0:53,[::]:53" \
  --data-urlencode "defaultRecordTtl=1800" \
  --data-urlencode "defaultNsRecordTtl=7200" \
  --data-urlencode "defaultSoaRecordTtl=600" \
  --data-urlencode "useSoaSerialDateScheme=true" \
  --data-urlencode "minSoaRefresh=120" \
  --data-urlencode "minSoaRetry=60" \
  --data-urlencode "zoneTransferAllowedNetworks=10.0.0.0/8" \
  --data-urlencode "notifyAllowedNetworks=10.1.0.0/16" \
  --data-urlencode "udpPayloadSize=1400" \
  --data-urlencode "dnssecValidation=false" \
  --data-urlencode "eDnsClientSubnet=true" \
  --data-urlencode "qpmLimitSampleMinutes=3" \
  --data-urlencode "qpmLimitUdpTruncationPercentage=25" \
  --data-urlencode "qpmLimitBypassList=10.2.0.0/16" \
  --data-urlencode "clientTimeout=3000" \
  --data-urlencode "tcpSendTimeout=8000" \
  --data-urlencode "tcpReceiveTimeout=9000" \
  --data-urlencode "listenBacklog=200" \
  --data-urlencode "maxConcurrentResolutionsPerCore=50" \
  --data-urlencode "recursion=UseSpecifiedNetworkACL" \
  --data-urlencode "recursionNetworkACL=192.168.0.0/16,!192.168.1.1" \
  --data-urlencode "randomizeName=false" \
  --data-urlencode "qnameMinimization=false" \
  --data-urlencode "locallyServedDnsZones=false" \
  --data-urlencode "resolverRetries=3" \
  --data-urlencode "resolverTimeout=1500" \
  --data-urlencode "resolverConcurrency=3" \
  --data-urlencode "resolverMaxStackCount=20" \
  --data-urlencode "saveCache=false" \
  --data-urlencode "serveStale=false" \
  --data-urlencode "cacheMaximumEntries=5000" \
  --data-urlencode "cacheMinimumRecordTtl=30" \
  --data-urlencode "cacheMaximumRecordTtl=86400" \
  --data-urlencode "cacheNegativeRecordTtl=120" \
  --data-urlencode "cacheFailureRecordTtl=15" \
  --data-urlencode "enableCachePrefetch=false" \
  --data-urlencode "enableBlocking=true" \
  --data-urlencode "allowTxtBlockingReport=false" \
  --data-urlencode "blockingBypassList=10.3.3.3" \
  --data-urlencode "blockingType=CustomAddress" \
  --data-urlencode "customBlockingAddresses=192.0.2.250,2001:db8::250" \
  --data-urlencode "blockingAnswerTtl=60" \
  --data-urlencode "blockListUrls=https://example.com/list1.txt,https://example.com/list2.txt" \
  --data-urlencode "blockListUpdateIntervalHours=12" \
  --data-urlencode "forwarders=cloudflare-dns.com (1.1.1.1),dns.quad9.net (9.9.9.9)" \
  --data-urlencode "forwarderProtocol=Tls" \
  --data-urlencode "concurrentForwarding=false" \
  --data-urlencode "forwarderRetries=2" \
  --data-urlencode "forwarderTimeout=2500" \
  --data-urlencode "forwarderConcurrency=1" \
  --data-urlencode "tsigKeys=xfr.fixture.lab|c2VjcmV0c2VjcmV0c2VjcmV0|hmac-sha256" \
  --data-urlencode "logQueries=true" \
  --data-urlencode "maxStatFileDays=30"

echo "== allowed and blocked"
call allowed/add --data-urlencode "domain=allowed.fixture.test"
call blocked/add --data-urlencode "domain=blocked.fixture.test"
call blocked/add --data-urlencode "domain=ads.fixture.test"

echo "== zones"
call zones/create --data-urlencode "zone=fixture.lab" --data-urlencode "type=Primary"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=www.fixture.lab" \
  --data-urlencode "type=A" --data-urlencode "ttl=300" --data-urlencode "ipAddress=192.0.2.10" \
  --data-urlencode "comments=web server"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=www.fixture.lab" \
  --data-urlencode "type=AAAA" --data-urlencode "ttl=300" --data-urlencode "ipAddress=2001:db8::10"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=fixture.lab" \
  --data-urlencode "type=MX" --data-urlencode "preference=10" --data-urlencode "exchange=mail.fixture.lab"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=fixture.lab" \
  --data-urlencode "type=TXT" --data-urlencode "text=v=spf1 -all"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=alias.fixture.lab" \
  --data-urlencode "type=CNAME" --data-urlencode "cname=www.fixture.lab"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=_sip._tcp.fixture.lab" \
  --data-urlencode "type=SRV" --data-urlencode "priority=10" --data-urlencode "weight=5" \
  --data-urlencode "port=5060" --data-urlencode "target=sip.fixture.lab"
call zones/records/add --data-urlencode "zone=fixture.lab" --data-urlencode "domain=off.fixture.lab" \
  --data-urlencode "type=A" --data-urlencode "ipAddress=192.0.2.11"
call zones/records/update --data-urlencode "zone=fixture.lab" --data-urlencode "domain=off.fixture.lab" \
  --data-urlencode "type=A" --data-urlencode "ipAddress=192.0.2.11" --data-urlencode "newIpAddress=192.0.2.11" \
  --data-urlencode "disable=true"
call zones/options/set --data-urlencode "zone=fixture.lab" --data-urlencode "zoneTransfer=AllowOnlyZoneNameServers" \
  --data-urlencode "notify=SpecifiedNameServers" --data-urlencode "notifyNameServers=192.0.2.2"
call zones/create --data-urlencode "zone=corp.lab" --data-urlencode "type=Forwarder" \
  --data-urlencode "protocol=Udp" --data-urlencode "forwarder=192.0.2.53"
call zones/create --data-urlencode "zone=catalog.lab" --data-urlencode "type=Catalog"
call zones/create --data-urlencode "zone=member.lab" --data-urlencode "type=Primary" --data-urlencode "catalog=catalog.lab"
call zones/create --data-urlencode "zone=signed.lab" --data-urlencode "type=Primary"
call zones/dnssec/sign --data-urlencode "zone=signed.lab" --data-urlencode "algorithm=ECDSA" \
  --data-urlencode "curve=P256" --data-urlencode "dnsKeyTtl=3600" --data-urlencode "zskRolloverDays=30" \
  --data-urlencode "nxProof=NSEC3" --data-urlencode "iterations=0" --data-urlencode "saltLength=0"
call zones/create --data-urlencode "zone=2.0.192.in-addr.arpa" --data-urlencode "type=Primary"
call zones/disable --data-urlencode "zone=member.lab"

echo "== users, roles, tokens"
call admin/users/create --data-urlencode "user=bob" --data-urlencode "pass=bob password" \
  --data-urlencode "displayName=Bob"
call admin/groups/create --data-urlencode "group=Zone Editors" --data-urlencode "description=edit some zones"
call admin/users/set --data-urlencode "user=bob" --data-urlencode "memberOfGroups=Zone Editors"
CI=$(curl -sf "$BASE/admin/sessions/createToken" --data-urlencode "token=$TOKEN" --data-urlencode "user=admin" --data-urlencode "tokenName=ci")
grep -q '"status":"ok"' <<<"$CI" || { echo "createToken failed: $CI"; exit 1; }
call zones/permissions/set --data-urlencode "zone=fixture.lab" \
  --data-urlencode "userPermissions=bob|true|true|false" \
  --data-urlencode "groupPermissions=Zone Editors|true|true|true|Administrators|true|true|true"

echo "== DHCP"
call dhcp/scopes/set --data-urlencode "name=lan" --data-urlencode "startingAddress=192.168.77.100" \
  --data-urlencode "endingAddress=192.168.77.200" --data-urlencode "subnetMask=255.255.255.0" \
  --data-urlencode "leaseTimeDays=0" --data-urlencode "leaseTimeHours=12" \
  --data-urlencode "domainName=home.lab" --data-urlencode "routerAddress=192.168.77.1" \
  --data-urlencode "dnsServers=192.168.77.2" --data-urlencode "exclusions=192.168.77.150|192.168.77.159" \
  --data-urlencode "reservedLeases=nas|aa-bb-cc-dd-ee-ff|192.168.77.110|the NAS"

echo "== backup (after the delayed saves)"
sleep 15
mkdir -p "$OUT"
curl -sf -o "$OUT/backup.zip" "$BASE/settings/backup?token=$TOKEN&blockLists=true&logs=false&scopes=true&apps=true&stats=false&zones=true&allowedZones=true&blockedZones=true&dnsSettings=true&logSettings=true&authConfig=true&clusterConfig=true&webServiceSettings=true"
echo "$VERSION" > "$OUT/VERSION"
if [ "${KEEP:-}" = 1 ]; then
  sed -n 's/.*"token":"\([^"]*\)".*/\1/p' <<<"$CI" > "$OUT/ci-token"
fi
unzip -l "$OUT/backup.zip"
echo "== wrote $OUT/backup.zip"
