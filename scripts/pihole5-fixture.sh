#!/usr/bin/env bash
# Builds an export of a real Pi-hole v5 configured with its own command line
# (`pihole -a ...`, `pihole -b/-w/--regex`, and SQL on gravity.db for groups and clients, as
# its web interface does): its Teleporter (teleporter.tar.gz) and its configuration folders
# (etc-pihole.tar.gz: /etc/pihole without the downloaded domains, and /etc/dnsmasq.d), in OUT
# (default target/pihole-real/v5), to compare with the synthetic fixtures of the import tests
# (scripts/pihole-fixtures.py). Don't commit the export: it contains files written by
# Pi-hole (EUPL-1.2).
# Usage: scripts/pihole5-fixture.sh [image tag]   (default: 2024.07.0, the last v5).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-2024.07.0}"
NAME=netronym-pihole5-fixture
OUT="${OUT:-$ROOT/target/pihole-real/v5}"
cleanup() { podman rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

podman rm -f "$NAME" >/dev/null 2>&1 || true
podman run -d --no-hosts --name "$NAME" -e WEBPASSWORD="fixture password" -e TZ=UTC \
  "docker.io/pihole/pihole:$TAG" >/dev/null
for _ in $(seq 180); do
  podman exec "$NAME" sh -c 'test -s /etc/pihole/gravity.db && pidof pihole-FTL' >/dev/null 2>&1 && break
  sleep 1
done
sleep 5
x() { podman exec "$NAME" "$@" >/dev/null; }
sql() { podman exec "$NAME" pihole-FTL sqlite3 -ni /etc/pihole/gravity.db "$1"; }
VERSION=$(podman exec "$NAME" pihole -v -c 2>/dev/null | sed -n 's/.*Pi-hole version is \(v[0-9.]*\).*/\1/p' | head -1)
echo "== Pi-hole $VERSION"

echo "== lists and domains"
x pihole -a adlist add "https://adguardteam.github.io/HostlistsRegistry/assets/filter_9.txt" "everyone"
x pihole -a adlist add "https://adguardteam.github.io/HostlistsRegistry/assets/filter_7.txt" "kids only"
x pihole -b -nr blocked.fixture.test --comment "default"
x pihole -b -nr iot-only.fixture.test
x pihole --regex -nr '^ads[0-9]*\.fixture\.test$'
x pihole --regex -nr '(\.|^)games\.fixture\.test$'
x pihole -w -nr ads7.fixture.test
x pihole --white-regex -nr '^good[0-9]+\.games\.fixture\.test$'

echo "== groups and clients"
sql "INSERT INTO \"group\" (name, description) VALUES ('kids', 'children');"
sql "INSERT INTO \"group\" (name, description) VALUES ('iot', 'devices');"
sql "INSERT INTO client (ip, comment) VALUES ('10.89.77.50', 'kid laptop');"
sql "INSERT INTO client (ip, comment) VALUES ('10.89.77.0/28', 'iot subnet');"
# New clients are put in the Default group; the kid's laptop leaves it.
sql "DELETE FROM client_by_group WHERE client_id = (SELECT id FROM client WHERE ip = '10.89.77.50');"
sql "INSERT INTO client_by_group SELECT c.id, g.id FROM client c, \"group\" g WHERE c.ip = '10.89.77.50' AND g.name = 'kids';"
sql "INSERT INTO client_by_group SELECT c.id, g.id FROM client c, \"group\" g WHERE c.ip = '10.89.77.0/28' AND g.name = 'iot';"
sql "INSERT INTO adlist_by_group SELECT a.id, g.id FROM adlist a, \"group\" g WHERE a.comment = 'kids only' AND g.name = 'kids';"
sql "DELETE FROM adlist_by_group WHERE group_id = 0 AND adlist_id = (SELECT id FROM adlist WHERE comment = 'kids only');"
sql "INSERT INTO domainlist_by_group SELECT d.id, g.id FROM domainlist d, \"group\" g WHERE d.domain IN ('blocked.fixture.test', '(\\.|^)games\\.fixture\\.test\$', '^good[0-9]+\\.games\\.fixture\\.test\$') AND g.name = 'kids';"
sql "INSERT INTO domainlist_by_group SELECT d.id, g.id FROM domainlist d, \"group\" g WHERE d.domain = 'iot-only.fixture.test' AND g.name = 'iot';"
sql "DELETE FROM domainlist_by_group WHERE group_id = 0 AND domainlist_id IN (SELECT id FROM domainlist WHERE domain IN ('iot-only.fixture.test', '(\\.|^)games\\.fixture\\.test\$', '^good[0-9]+\\.games\\.fixture\\.test\$'));"

echo "== settings"
x pihole -a setdns "9.9.9.9,1.1.1.1#5335" domain-needed bogus-priv dnssec rev-server 192.168.0.0/16 192.168.1.1 corp.lan
x pihole -a addcustomdns 192.0.2.10 nas.fixture.lan false
x pihole -a addcustomcname media.fixture.lan nas.fixture.lan false
x pihole -a enabledhcp 192.168.77.100 192.168.77.200 192.168.77.1 12 fixture.lan false false
x pihole -a disabledhcp
x pihole -a addstaticdhcp aa:bb:cc:dd:ee:ff 192.168.77.110 nas
x pihole -a ratelimit 500 60 false
podman exec "$NAME" sh -c 'printf "BLOCKINGMODE=IP\nMAXDBDAYS=30\nBLOCK_IPV4=192.0.2.250\nBLOCK_IPV6=2001:db8::250\n" >> /etc/pihole/pihole-FTL.conf'

echo "== teleporter"
mkdir -p "$OUT"
podman exec -w /tmp "$NAME" pihole -a -t teleporter.tar.gz >/dev/null
podman cp "$NAME:/tmp/teleporter.tar.gz" "$OUT/teleporter.tar.gz"
podman exec "$NAME" sh -c 'mkdir -p /tmp/f/etc && cp -r /etc/pihole /etc/dnsmasq.d /tmp/f/etc/ &&
  rm -f /tmp/f/etc/pihole/pihole-FTL.db /tmp/f/etc/pihole/*.list.* /tmp/f/etc/pihole/list.* /tmp/f/etc/pihole/gravity_old.db &&
  rm -rf /tmp/f/etc/pihole/migration_backup /tmp/f/etc/pihole/listsCache &&
  pihole-FTL sqlite3 /tmp/f/etc/pihole/gravity.db "DELETE FROM gravity; VACUUM;" &&
  tar -czf /tmp/etc-pihole.tar.gz -C /tmp/f etc'
podman cp "$NAME:/tmp/etc-pihole.tar.gz" "$OUT/etc-pihole.tar.gz"
echo "$VERSION" > "$OUT/VERSION"
ls -la "$OUT" | sed 's/^/  /'
