#!/usr/bin/env bash
# DHCP interoperability with BusyBox udhcpc on a podman network:
#   1. udhcpc gets a lease from Netronym (DISCOVER/OFFER/REQUEST/ACK over broadcast) with the
#      scope's options; the lease's name appears in DNS (A and PTR, zones created).
#   2. Asking again (requested address) returns the same address.
#   3. A reservation gets its fixed address and name.
#   4. udhcpc releases (SIGUSR2): the records go.
#   5. The lease file survives a restart.
# Needs podman and dig on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET=netronym-dhcp; SUBNET=10.89.78.0/24; RS_IP=10.89.78.2; RS_DNS=25374
NAME_RS=netronym-dhcp-server; IMAGE_CLIENT=docker.io/library/busybox:latest
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f "$NAME_RS" >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
command -v dig >/dev/null || { echo "dig is required"; exit 1; }
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"
cat > "$WORK/netronym.toml" <<TOML
listen = ["0.0.0.0:53"]
data_dir = "data"
[http]
listen = []
[recursion]
mode = "deny"
[filtering]
hosts_files = []
[dhcp]
enabled = true
[[dhcp.scope]]
name = "test"
range = ["10.89.78.100", "10.89.78.150"]
subnet_mask = "255.255.255.0"
router = "10.89.78.1"
domain_name = "dhcp.test"
domain_search = ["dhcp.test"]
lease_hours = 1
reservations = [{ mac = "02:00:00:00:00:99", address = "10.89.78.50", host_name = "fixed" }]
TOML
cat > "$WORK/script.sh" <<'SH'
#!/bin/sh
[ "$1" = bound ] || [ "$1" = renew ] || exit 0
# Configure the address so a later RELEASE can be sent from it.
ip addr add "$ip/24" dev "$interface" 2>/dev/null || true
echo "LEASE ip=$ip subnet=$subnet router=$router dns=$dns domain=$domain search=$search lease=$lease serverid=$serverid"
SH
chmod +x "$WORK/script.sh"

podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null
start_server() {
  podman run -d --name "$NAME_RS" --network "$NET" --ip "$RS_IP" \
    -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
    -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/etc/netronym:Z \
    -e NETRONYM_LOG=info,netronym_server::dhcp=debug docker.io/library/debian:bookworm-slim \
    netronymd --config /etc/netronym/netronym.toml >/dev/null
  for _ in $(seq 50); do podman logs "$NAME_RS" 2>&1 | grep -q "DHCP server started" && return; sleep 0.2; done
  echo "netronymd did not start"; podman logs "$NAME_RS" 2>&1 | tail -20; exit 1
}
start_server

# Runs udhcpc in a fresh client container; prints its LEASE line.
client() {
  local mac="$1"; shift
  podman run --rm --network "$NET" --mac-address "$mac" --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$WORK/script.sh":/script.sh:ro,Z "$IMAGE_CLIENT" \
    udhcpc -i eth0 -f -q -n -t 4 -T 2 -s /script.sh -O search "$@" 2>&1 | grep '^LEASE' || true
}
dns() { dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS "$@"; }

echo "== 1. lease"
L1=$(client 02:00:00:00:00:01 -x hostname:testbox)
echo "  $L1"
IP1=$(echo "$L1" | sed -n 's/.*ip=\([0-9.]*\).*/\1/p')
check "address from the range" bash -c "[[ '$IP1' == 10.89.78.1[0-5][0-9] ]]"
check "subnet mask" bash -c "echo '$L1' | grep -q 'subnet=255.255.255.0'"
check "router" bash -c "echo '$L1' | grep -q 'router=10.89.78.1 '"
check "DNS server is Netronym" bash -c "echo '$L1' | grep -q 'dns=$RS_IP'"
check "domain" bash -c "echo '$L1' | grep -q 'domain=dhcp.test'"
check "search list" bash -c "echo '$L1' | grep -q 'search=dhcp.test'"
check "lease time" bash -c "echo '$L1' | grep -q 'lease=3600'"
check "server identifier" bash -c "echo '$L1' | grep -q 'serverid=$RS_IP'"
check "A record" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS testbox.dhcp.test A)\" = '$IP1' ]"
REV=$(echo "$IP1" | awk -F. '{print $4"."$3"."$2"."$1".in-addr.arpa"}')
check "PTR record" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS $REV PTR)\" = 'testbox.dhcp.test.' ]"

echo "== 2. same client again"
L2=$(client 02:00:00:00:00:01 -x hostname:testbox -r "$IP1")
check "same address" bash -c "echo '$L2' | grep -q 'ip=$IP1 '"

echo "== 3. reservation"
L3=$(client 02:00:00:00:00:99 -x hostname:whatever)
check "reserved address" bash -c "echo '$L3' | grep -q 'ip=10.89.78.50 '"
check "reserved name in DNS" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS fixed.dhcp.test A)\" = '10.89.78.50' ]"

echo "== 4. release"
# BusyBox sends RELEASE on SIGUSR2 while bound (-q -R does not, as the state is left first).
podman run --rm --network "$NET" --mac-address 02:00:00:00:00:01 --cap-add NET_ADMIN --cap-add NET_RAW \
  -v "$WORK/script.sh":/script.sh:ro,Z "$IMAGE_CLIENT" \
  sh -c "udhcpc -i eth0 -f -t 4 -T 2 -s /script.sh -x hostname:testbox -r $IP1 & p=\$!; sleep 3; kill -USR2 \$p; sleep 1; kill \$p" >/dev/null 2>&1
sleep 1
check "A record removed" bash -c "[ -z \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS testbox.dhcp.test A)\" ]"
check "PTR record removed" bash -c "[ -z \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $RS_DNS $REV PTR)\" ]"

echo "== 5. restart keeps leases"
podman rm -f "$NAME_RS" >/dev/null
start_server
check "lease file restored" bash -c "grep -q '10.89.78.50' '$WORK/data/dhcp/leases.json'"
L5=$(client 02:00:00:00:00:99)
check "reserved client renews" bash -c "echo '$L5' | grep -q 'ip=10.89.78.50 '"

if [ "$FAILED" != 0 ]; then
  echo "== server log"; podman logs "$NAME_RS" 2>&1 | tail -40
  exit 1
fi
echo "== all DHCP interop checks passed"
