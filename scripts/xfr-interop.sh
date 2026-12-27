#!/usr/bin/env bash
# Zone transfer interoperability, both directions:
#   1. BIND's dig against Netronym as primary: AXFR, IXFR, TSIG-signed AXFR, refusals.
#   2. Technitium as a secondary of Netronym (plain and TSIG zones): initial transfer, then a
#      change made with `netronymd zone add` reaches Technitium through NOTIFY + IXFR.
#   3. Netronym as a secondary of Technitium (plain, TSIG and XFR-over-TLS zones): initial
#      transfer, then a change made through Technitium's API reaches Netronym through
#      NOTIFY + IXFR.
#   4. Dynamic updates with BIND's nsupdate: the same UPDATE requests answered alike by
#      Technitium and Netronym as primaries, changes reaching the secondary, TSIG security
#      policies, and an UPDATE sent to the Netronym secondary forwarded to Technitium.
#   5. Conditional forwarder zones (forwarding to Technitium, secondary forwarder zones in both
#      directions) and ANAME answers compared with Technitium.
#   6. ZONEMD (RFC 8976 appendix A zones): Netronym verifies Technitium's transfer; Technitium's
#      copy of Netronym's zone is compared record for record.
#   7. Catalog zones (RFC 9432): each server provisions the other's catalog members as a
#      secondary catalog, and follows additions and removals.
# Needs podman, dig, nsupdate and openssl on the host.
# Usage: scripts/xfr-interop.sh [technitium image tag]   (default: latest)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TAG="${1:-latest}"
NET=netronym-xfr; SUBNET=10.89.77.0/24; RS_IP=10.89.77.2; UP_IP=10.89.77.3
RS_DNS=25373; UP_DNS=15373; UP_WEB=15383
NAME_UP=netronym-xfr-upstream; NAME_RS=netronym-xfr-netronym
WORK="$(mktemp -d)"
# Kept apart from $WORK: relabelling that for the Netronym container (:Z) would lock Technitium out.
TECH="$(mktemp -d)"
cleanup() {
  podman rm -f "$NAME_UP" "$NAME_RS" >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK" "$TECH"
}
trap cleanup EXIT
command -v dig >/dev/null && command -v nsupdate >/dev/null || { echo "dig and nsupdate are required"; exit 1; }
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

SECRET=$(head -c 32 /dev/urandom | base64)
# CA and server certificate for Technitium's DNS-over-TLS (XFR-over-TLS primary).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=xfr test CA" \
  -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=tech.test" \
  -keyout "$WORK/tech.key" -out "$WORK/tech.csr" 2>/dev/null
printf 'subjectAltName=DNS:tech.test,IP:%s\n' "10.89.77.3" > "$WORK/san.ext"
openssl x509 -req -in "$WORK/tech.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
  -days 2 -extfile "$WORK/san.ext" -out "$WORK/tech.pem" 2>/dev/null
openssl pkcs12 -export -inkey "$WORK/tech.key" -in "$WORK/tech.pem" -certfile "$WORK/ca.pem" \
  -passout pass:xfrtest -out "$WORK/tech.pfx" 2>/dev/null
cp "$WORK/tech.pfx" "$TECH/"
BIN="$ROOT/target/release/netronymd"

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
cat > "$WORK/netronym.toml" <<TOML
listen = ["0.0.0.0:53"]
data_dir = "data"
[recursion]
mode = "deny"
[authoritative]
xfr_tls_ca = "ca.pem"
min_soa_refresh = 5
min_soa_retry = 5
[[tsig_key]]
name = "xfr.key"
algorithm = "hmac-sha256"
secret = "$SECRET"
TOML
zone_file() {
  cat <<ZONE
\$TTL 300
@    SOA ns1 hostmaster 1 60 30 86400 300
@    NS  ns1
@    NS  ns2
ns1  A   $RS_IP
ns2  A   $UP_IP
www  A   192.0.2.80
ZONE
  for i in $(seq 1 800); do echo "h$i A 192.0.2.$((i % 250 + 1))"; done
}
zone_file > "$WORK/plain.zone"; zone_file > "$WORK/signed.zone"
nd() { "$BIN" --config "$WORK/netronym.toml" "$@"; }
nd zone import plain.test "$WORK/plain.zone" >/dev/null
nd zone import signed.test "$WORK/signed.zone" >/dev/null
# plain.test: transfers to anyone, NOTIFY to its secondary NS (Technitium) by default.
nd zone set plain.test zone_transfer=allow >/dev/null
nd zone set signed.test zone_transfer=allow 'zone_transfer_tsig_key_names=["xfr.key"]' >/dev/null

podman network create --subnet "$SUBNET" "$NET" >/dev/null
start_netronym() {
  podman run -d --name "$NAME_RS" --network "$NET" --ip "$RS_IP" \
    -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
    -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/etc/netronym:Z \
    -e NETRONYM_LOG=info,netronym_server::refresh=debug docker.io/library/debian:bookworm-slim \
    netronymd --config /etc/netronym/netronym.toml >/dev/null
  # dig exits 0 on a timeout too: wait for an actual answer.
  for _ in $(seq 100); do dig +time=1 +tries=1 @127.0.0.1 -p $RS_DNS www.plain.test A 2>/dev/null | grep -q "status: NOERROR" && return; sleep 0.2; done
  echo "netronymd did not start"; podman logs "$NAME_RS" 2>&1 | tail -20; exit 1
}
start_netronym

D() { dig @127.0.0.1 -p $RS_DNS +norec +time=3 +tries=1 "$@"; }
echo "== dig (BIND) -> Netronym"
records=$(D +noall +answer plain.test AXFR | grep -vc '^;' || true)
check "AXFR plain.test ($records records)" test "$records" -eq 807
check "AXFR over a multi-message stream (16K split)" bash -c "dig @127.0.0.1 -p $RS_DNS plain.test AXFR | grep -q 'XFR size: 807 records (messages [2-9]'"
out=$(D signed.test AXFR || true)
check "unsigned AXFR of TSIG zone refused" grep -q "Transfer failed" <<<"$out"
records=$(D +noall +answer -y "hmac-sha256:xfr.key:$SECRET" signed.test AXFR | grep -vc '^;' || true)
check "TSIG-signed AXFR of signed.test ($records records)" test "$records" -eq 807
out=$(D -y "hmac-sha256:xfr.key:$SECRET" signed.test AXFR 2>&1)
if grep -qiE "failure|couldn't verify|could not verify|tsig verify" <<<"$out"; then fail "TSIG chain verified by dig"; else pass "TSIG chain verified by dig"; fi
out=$(D +noall +answer plain.test IXFR=1)
check "IXFR at current serial returns one SOA" test "$(grep -c SOA <<<"$out")" -eq 1

echo "== Technitium as secondary"
podman run -d --name "$NAME_UP" --network "$NET" --ip "$UP_IP" \
  -p 127.0.0.1:$UP_DNS:53/udp -p 127.0.0.1:$UP_DNS:53/tcp -p 127.0.0.1:$UP_WEB:5380/tcp -v "$TECH":/etc/tech:Z \
  -e DNS_SERVER_DOMAIN=xfr-upstream -e DNS_SERVER_ADMIN_PASSWORD=xfrtest -e DNS_SERVER_RECURSION=Deny \
  "docker.io/technitium/dns-server:$TAG" >/dev/null
api() { curl -fsS "$@"; }
for _ in $(seq 60); do api "http://127.0.0.1:$UP_WEB/" >/dev/null 2>&1 && break; sleep 1; done
TOKEN=$(api "http://127.0.0.1:$UP_WEB/api/user/login?user=admin&pass=xfrtest" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$TOKEN" ] || { echo "login to upstream failed"; exit 1; }
api "http://127.0.0.1:$UP_WEB/api/settings/get?token=$TOKEN" | grep -o '"version":"[^"]*"' || true
api --get "http://127.0.0.1:$UP_WEB/api/settings/set" --data-urlencode "token=$TOKEN" \
  --data-urlencode "tsigKeys=xfr.key|$SECRET|hmac-sha256" >/dev/null
api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=plain.test&type=Secondary&primaryNameServerAddresses=$RS_IP" >/dev/null
api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=signed.test&type=Secondary&primaryNameServerAddresses=$RS_IP&tsigKeyName=xfr.key" >/dev/null
U() { dig @127.0.0.1 -p $UP_DNS +norec +short +time=2 +tries=1 "$@"; }
wait_for() { # name expected
  for _ in $(seq 40); do [ "$(U "$1" A)" = "$2" ] && return 0; sleep 0.5; done; return 1
}
check "Technitium transferred plain.test" wait_for www.plain.test 192.0.2.80
check "Technitium transferred signed.test (TSIG)" wait_for h800.signed.test 192.0.2.51

echo "== change on Netronym reaches Technitium (NOTIFY + IXFR)"
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone add plain.test "new 300 A 192.0.2.123" >/dev/null
nd zone remove plain.test "h1 A 192.0.2.2" >/dev/null
nd zone add signed.test "new 300 A 192.0.2.124" >/dev/null
start_netronym
check "plain.test change propagated" wait_for new.plain.test 192.0.2.123
check "plain.test deletion propagated" bash -c "for _ in \$(seq 20); do [ -z \"\$(dig @127.0.0.1 -p $UP_DNS +norec +short h1.plain.test A)\" ] && exit 0; sleep 0.5; done; exit 1"
check "signed.test change propagated (TSIG)" wait_for new.signed.test 192.0.2.124
logs=$(podman logs "$NAME_RS" 2>&1 | sed "s/\x1b\[[0-9;]*m//g")
check "Netronym sent NOTIFY to Technitium" grep -q "notified zone=plain.test. name_server=ns2.plain.test." <<<"$logs"
check "Technitium used IXFR" grep -q "qtype=IXFR" <<<"$logs"
out=$(D +noall +answer plain.test IXFR=1)
check "dig IXFR from serial 1 is incremental" bash -c "grep -q 'new.plain.test.*192.0.2.123' <<<\"\$0\" && [ \$(grep -c SOA <<<\"\$0\") -ge 3 ]" "$out"

echo "== Netronym as secondary of Technitium"
api --get "http://127.0.0.1:$UP_WEB/api/settings/set" --data-urlencode "token=$TOKEN" \
  --data-urlencode "enableDnsOverTls=true" --data-urlencode "dnsTlsCertificatePath=/etc/tech/tech.pfx" \
  --data-urlencode "dnsTlsCertificatePassword=xfrtest" | grep -q '"status":"ok"' \
  || { echo "enabling DNS-over-TLS on Technitium failed"; exit 1; }
for z in up-plain up-signed up-tls; do
  api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=$z.test&type=Primary" >/dev/null
  zone_file | sed "s/^ns1  A   $RS_IP/ns1  A   $UP_IP/; s/^ns2  A   $UP_IP/ns2  A   $RS_IP/" > "$WORK/$z.zone"
  api -X POST -H 'Content-Type: text/plain' --data-binary @"$WORK/$z.zone" \
    "http://127.0.0.1:$UP_WEB/api/zones/import?token=$TOKEN&zone=$z.test&overwriteZone=true" >/dev/null
  # Transfers to anyone, NOTIFY to the zone's NS (Netronym is ns2).
  api "http://127.0.0.1:$UP_WEB/api/zones/options/set?token=$TOKEN&zone=$z.test&zoneTransfer=Allow&notify=ZoneNameServers" >/dev/null
done
api "http://127.0.0.1:$UP_WEB/api/zones/options/set?token=$TOKEN&zone=up-signed.test&zoneTransfer=Allow&zoneTransferTsigKeyNames=xfr.key&notify=ZoneNameServers" >/dev/null
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone create up-plain.test secondary "primary_name_servers=[\"$UP_IP\"]" zone_transfer=allow update=allow >/dev/null
# Dynamic updates: plain.test open, signed.test only with the key, for names under dyn.
nd zone set plain.test update=allow >/dev/null
nd zone set signed.test update=allow 'update_policies={ "xfr.key" = { "*.dyn.signed.test" = ["A", "TXT"] } }' >/dev/null
nd zone create up-signed.test secondary "primary_name_servers=[\"$UP_IP\"]" primary_zone_transfer_tsig_key_name=xfr.key >/dev/null
nd zone create up-tls.test secondary "primary_name_servers=[\"tech.test ($UP_IP)\"]" primary_zone_transfer_protocol=tls >/dev/null
start_netronym
N() { dig @127.0.0.1 -p $RS_DNS +norec +short +time=2 +tries=1 "$@"; }
wait_rs() { for _ in $(seq 60); do [ "$(N "$1" A)" = "$2" ] && return 0; sleep 0.5; done; return 1; }
check "Netronym transferred up-plain.test" wait_rs www.up-plain.test 192.0.2.80
check "Netronym transferred up-signed.test (TSIG)" wait_rs h800.up-signed.test 192.0.2.51
check "Netronym transferred up-tls.test (XFR-over-TLS)" wait_rs www.up-tls.test 192.0.2.80
for z in up-plain up-signed up-tls; do
  api "http://127.0.0.1:$UP_WEB/api/zones/records/add?token=$TOKEN&zone=$z.test&domain=added.$z.test&type=A&ttl=300&ipAddress=192.0.2.200" >/dev/null
  api "http://127.0.0.1:$UP_WEB/api/zones/records/delete?token=$TOKEN&zone=$z.test&domain=www.$z.test&type=A&ipAddress=192.0.2.80" >/dev/null
done
for z in up-plain up-signed up-tls; do
  check "$z.test change reached Netronym" wait_rs added.$z.test 192.0.2.200
  check "$z.test deletion reached Netronym" bash -c "for _ in \$(seq 20); do [ -z \"\$(dig @127.0.0.1 -p $RS_DNS +norec +short www.$z.test A)\" ] && exit 0; sleep 0.5; done; exit 1"
done
logs=$(podman logs "$NAME_RS" 2>&1 | sed "s/\x1b\[[0-9;]*m//g")
check "Netronym accepted NOTIFY from Technitium" grep -q "NOTIFY received zone=up-plain.test." <<<"$logs"
check "Netronym used IXFR" grep -q 'zone refreshed zone=up-plain.test. .*kind="IXFR"\|zone refreshed zone=up-plain.test. .*kind=IXFR' <<<"$logs"
out=$(D +noall +answer up-plain.test AXFR)
check "Netronym serves its copy onward (AXFR)" grep -q "added.up-plain.test" <<<"$out"

echo "== dynamic updates (nsupdate)"
# Prints the RCODE of one UPDATE: server port zone, then nsupdate commands on stdin.
nsu() {
  local out
  out=$( { echo "server 127.0.0.1 $1"; echo "zone $2"; cat; echo send; } | nsupdate ${KEYARG:+-y "$KEYARG"} 2>&1)
  if [ -z "$out" ]; then echo NOERROR; else sed -n 's/.*update failed: //p' <<<"$out" | head -1; fi
}
# The same requests against Technitium (up-plain.test) and Netronym (plain.test) as primaries.
api "http://127.0.0.1:$UP_WEB/api/zones/options/set?token=$TOKEN&zone=up-plain.test&update=Allow" >/dev/null
for case in "prereq yxrrset missing.@ A" "prereq nxdomain ns1.@" "prereq yxdomain nothere.@" \
            "prereq nxrrset ns1.@ A" "prereq yxrrset ns1.@ A|update add pre.@ 300 A 192.0.2.7" \
            "update add x.other.test 300 A 192.0.2.1" "update add ok.@ 300 TXT hello"; do
  run_case() { tr '|' '\n' <<<"${case//@/$2}" | nsu "$1" "$2"; }
  up=$(run_case $UP_DNS up-plain.test); rs=$(run_case $RS_DNS plain.test)
  check "UPDATE '$case': Technitium $up, Netronym $rs" test "$up" = "$rs"
done
check "UPDATE applied on Netronym" test "$(N ok.plain.test TXT)" = '"hello"'
out=$(printf 'update add nsu.plain.test 300 A 192.0.2.150\n' | nsu $RS_DNS plain.test)
check "nsupdate add on Netronym primary" test "$out" = NOERROR
check "added record reached Technitium (NOTIFY + IXFR)" wait_for nsu.plain.test 192.0.2.150
out=$(printf 'update delete nsu.plain.test A\n' | nsu $RS_DNS plain.test)
check "nsupdate delete on Netronym primary" test "$out" = NOERROR
check "deletion reached Technitium" bash -c "for _ in \$(seq 60); do [ -z \"\$(dig @127.0.0.1 -p $UP_DNS +norec +short nsu.plain.test A)\" ] && exit 0; sleep 0.5; done; exit 1"
out=$(printf 'update add h.dyn.signed.test 300 A 192.0.2.151\n' | nsu $RS_DNS signed.test)
check "unsigned UPDATE refused by the security policy" test "$out" = REFUSED
out=$(printf 'update add h.dyn.signed.test 300 A 192.0.2.151\n' | KEYARG="hmac-sha256:xfr.key:$SECRET" nsu $RS_DNS signed.test)
check "TSIG-signed UPDATE within the policy" test "$out" = NOERROR
out=$(printf 'update add other.signed.test 300 A 192.0.2.152\n' | KEYARG="hmac-sha256:xfr.key:$SECRET" nsu $RS_DNS signed.test)
check "TSIG-signed UPDATE outside the policy refused" test "$out" = REFUSED
check "signed update reached Technitium (TSIG IXFR)" wait_for h.dyn.signed.test 192.0.2.151
out=$(printf 'update add fwd.up-plain.test 300 A 192.0.2.160\n' | nsu $RS_DNS up-plain.test)
check "UPDATE to Netronym secondary forwarded to Technitium" test "$out" = NOERROR
check "forwarded update applied on Technitium" test "$(U fwd.up-plain.test A)" = 192.0.2.160
check "forwarded update came back to Netronym" wait_rs fwd.up-plain.test 192.0.2.160

echo "== conditional forwarder zones and ANAME"
U_API() { api "http://127.0.0.1:$UP_WEB/api/$1?token=$TOKEN&$2" >/dev/null; }
# Technitium: primary cf.test (the forwarding target), forwarder zone tf.test with a local
# record, NOTIFY to Netronym; ANAME in up-plain.test.
U_API zones/create "zone=cf.test&type=Primary"
U_API zones/records/add "zone=cf.test&domain=www.cf.test&type=A&ttl=300&ipAddress=192.0.2.90"
U_API zones/create "zone=tf.test&type=Forwarder&protocol=Udp&forwarder=192.0.2.1"
U_API zones/records/add "zone=tf.test&domain=www.tf.test&type=A&ttl=300&ipAddress=192.0.2.92"
U_API zones/options/set "zone=tf.test&zoneTransfer=Allow&notify=SpecifiedNameServers&notifyNameServers=$RS_IP"
U_API zones/records/add "zone=up-plain.test&domain=an.up-plain.test&type=ANAME&ttl=300&aname=h5.up-plain.test"
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone create cf.test forwarder "forwarder=Udp $UP_IP" >/dev/null
nd zone add cf.test "local 300 A 192.0.2.91" >/dev/null
nd zone create nf.test forwarder "forwarder=Tcp 192.0.2.53" zone_transfer=allow >/dev/null
nd zone add nf.test "lab 0 FWD Udp 192.0.2.54" >/dev/null
nd zone create tf.test secondary-forwarder "primary_name_servers=[\"$UP_IP\"]" >/dev/null
nd zone add plain.test "an 300 ANAME h5" >/dev/null
start_netronym
out=$(N www.cf.test A)
check "Netronym forwards cf.test to Technitium ($out)" test "$out" = 192.0.2.90
out=$(D +noall +answer local.cf.test A)
check "forwarder zone record answered locally" grep -q "192.0.2.91" <<<"$out"
out=$(D nope.cf.test A | grep -o 'status: [A-Z]*')
check "forwarded NXDOMAIN ($out)" test "$out" = "status: NXDOMAIN"
api "http://127.0.0.1:$UP_WEB/api/zones/create?token=$TOKEN&zone=nf.test&type=SecondaryForwarder&primaryNameServerAddresses=$RS_IP" >/dev/null
check "Technitium transferred Netronym's forwarder zone (secondary forwarder)" bash -c \
  "for _ in \$(seq 40); do curl -fsS 'http://127.0.0.1:$UP_WEB/api/zones/records/get?token=$TOKEN&zone=nf.test&domain=nf.test&listZone=true' | grep -q '192.0.2.54' && exit 0; sleep 0.5; done; exit 1"
check "Netronym transferred Technitium's forwarder zone (secondary forwarder)" wait_rs www.tf.test 192.0.2.92
U_API zones/records/add "zone=tf.test&domain=new.tf.test&type=A&ttl=300&ipAddress=192.0.2.93"
check "tf.test change reached Netronym (NOTIFY + IXFR)" wait_rs new.tf.test 192.0.2.93
up=$(U an.up-plain.test A); rs=$(N an.plain.test A)
check "ANAME resolved alike (Technitium $up, Netronym $rs)" test -n "$rs" -a "$up" = "$rs"
up=$(dig @127.0.0.1 -p $UP_DNS +norec +noall +answer an.up-plain.test A | awk '{print $1, $4}')
rs=$(D +noall +answer an.plain.test A | awk '{print $1, $4}')
check "ANAME answer owner and type ($rs)" test "${up/up-plain/plain}" = "$rs"

echo "== ZONEMD (RFC 8976 appendix A zones)"
# A.2 (out-of-zone record dropped) on Netronym, verified by a Technitium secondary.
cat > "$WORK/zonemd-a2.zone" <<'ZONE'
$ORIGIN example.
example.      86400  IN  SOA     ns1 admin 2018031900 1800 900 604800 86400
              86400  IN  NS      ns1
              86400  IN  NS      ns2
              86400  IN  ZONEMD  2018031900 1 1 a3b69bad980a3504e1cffcb0fd6397f93848071c93151f552ae2f6b1711d4bd2d8b39808226d7b9db71e34b72077f8fe
ns1           3600   IN  A       203.0.113.63
NS2           3600   IN  AAAA    2001:db8::63
occluded.sub  7200   IN  TXT     "I'm occluded but must be digested"
sub           7200   IN  NS      ns1
duplicate     300    IN  TXT     "I must be digested just once"
duplicate     300    IN  TXT     "I must be digested just once"
UPPERCASE     3600   IN  TXT     "canonicalize uppercase owner names"
*             777    IN  PTR     dont-forget-about-wildcards
mail          3600   IN  MX      20 MAIL1
mail          3600   IN  MX      10 Mail2.Example.
sortme        3600   IN  AAAA    2001:db8::5:61
sortme        3600   IN  AAAA    2001:db8::3:62
sortme        3600   IN  AAAA    2001:db8::4:63
sortme        3600   IN  AAAA    2001:db8::1:65
sortme        3600   IN  AAAA    2001:db8::2:64
non-apex      900    IN  ZONEMD  2018031900 1 1 616c6c6f776564206275742069676e6f7265642e20616c6c6f776564206275742069676e6f7265642e20616c6c6f7765
ZONE
# A.3 on Technitium, verified by a Netronym secondary (without the private-range digests,
# which Technitium cannot load; they are not digested anyway).
cat > "$WORK/zonemd-a3.zone" <<'ZONE'
$ORIGIN example.
example.      86400  IN  SOA     ns1 admin 2018031900 1800 900 604800 86400
example.      86400  IN  NS      ns1.example.
example.      86400  IN  NS      ns2.example.
example.      86400  IN  ZONEMD  2018031900 1 1 62e6cf51b02e54b9b5f967d547ce43136792901f9f88e637493daaf401c92c279dd10f0edb1c56f8080211f8480ee306
example.      86400  IN  ZONEMD  2018031900 1 2 08cfa1115c7b948c4163a901270395ea226a930cd2cbcf2fa9a5e6eb85f37c8a4e114d884e66f176eab121cb02db7d652e0cc4827e7a3204f166b47e5613fd27
ns1.example.  3600   IN  A       203.0.113.63
ns2.example.  86400  IN  TXT     "This example has multiple digests"
NS2.EXAMPLE.  3600   IN  AAAA    2001:db8::63
ZONE
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone import example "$WORK/zonemd-a2.zone" >/dev/null
nd zone set example zone_transfer=allow notify=none >/dev/null
start_netronym
# Technitium cannot verify ZONEMD as a secondary: it reads the ZONEMD by querying itself, and
# the zone is inactive during its first transfer, so validation fails and the zone stays
# inactive. Instead check that its copy of the transfer is record for record what Netronym
# digested (Netronym's own verification of these zones is covered by its unit tests).
U_API zones/create "zone=example&type=Secondary&primaryNameServerAddresses=$RS_IP"
U_API zones/options/set "zone=example&zoneTransfer=Allow"
check "Technitium's copy of the A.2 zone matches Netronym's" bash -c \
  "for _ in \$(seq 40); do a=\$(dig @127.0.0.1 -p $UP_DNS +noall +answer example AXFR | awk '{ \$3=\"\"; print tolower(\$0) }' | sort -u); \
   b=\$(dig @127.0.0.1 -p $RS_DNS +noall +answer example AXFR | awk '{ \$3=\"\"; print tolower(\$0) }' | sort -u); \
   [ -n \"\$a\" ] && [ \"\$a\" = \"\$b\" ] && exit 0; sleep 0.5; done; diff <(echo \"\$a\") <(echo \"\$b\"); exit 1"
U_API zones/delete "zone=example"
U_API zones/create "zone=example&type=Primary"
api -X POST -H 'Content-Type: text/plain' --data-binary @"$WORK/zonemd-a3.zone" \
  "http://127.0.0.1:$UP_WEB/api/zones/import?token=$TOKEN&zone=example&overwriteZone=true&overwriteSoaSerial=true" >/dev/null
U_API zones/options/set "zone=example&zoneTransfer=Allow"
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone delete example >/dev/null
nd zone create example secondary "primary_name_servers=[\"$UP_IP\"]" validate_zone=true >/dev/null
start_netronym
check "Netronym verified Technitium's ZONEMD (A.3)" bash -c \
  "for _ in \$(seq 40); do podman logs $NAME_RS 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | grep -q 'ZONEMD validation succeeded zone=example.' && exit 0; sleep 0.5; done; exit 1"

echo "== catalog zones (RFC 9432)"
# Technitium: catalog tcat.test with primary member tm1.test, announced to Netronym.
U_API zones/create "zone=tcat.test&type=Catalog"
U_API zones/options/set "zone=tcat.test&zoneTransfer=Allow&notify=SpecifiedNameServers&notifyNameServers=$RS_IP"
U_API zones/create "zone=tm1.test&type=Primary&catalog=tcat.test"
U_API zones/records/add "zone=tm1.test&domain=www.tm1.test&type=A&ttl=300&ipAddress=192.0.2.95"
# Netronym: catalog ncat.test with a primary and a forwarder member.
podman stop -t 2 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
printf '$TTL 300\n@ SOA ns1 hostmaster 1 60 30 86400 300\n@ NS ns1\nns1 A %s\nwww A 192.0.2.96\n' "$RS_IP" > "$WORK/m1.zone"
nd zone create ncat.test catalog zone_transfer=allow >/dev/null
nd zone import m1.test "$WORK/m1.zone" >/dev/null
nd zone set m1.test catalog=ncat.test >/dev/null
nd zone create mf.test forwarder "forwarder=Udp 192.0.2.53" catalog=ncat.test >/dev/null
nd zone create tcat.test secondary-catalog "primary_name_servers=[\"$UP_IP\"]" >/dev/null
start_netronym
check "Netronym provisioned Technitium's catalog member (tm1.test)" wait_rs www.tm1.test 192.0.2.95
U_API zones/create "zone=tm2.test&type=Primary&catalog=tcat.test"
U_API zones/records/add "zone=tm2.test&domain=www.tm2.test&type=A&ttl=300&ipAddress=192.0.2.97"
check "a new Technitium catalog member reached Netronym (NOTIFY + IXFR)" wait_rs www.tm2.test 192.0.2.97
U_API zones/create "zone=ncat.test&type=SecondaryCatalog&primaryNameServerAddresses=$RS_IP"
zone_type() { curl -fsS "http://127.0.0.1:$UP_WEB/api/zones/list?token=$TOKEN" | grep -o "\"name\":\"$1\"[^}]*\"type\":\"[A-Za-z]*\"" | grep -o '"type":"[A-Za-z]*"' | head -1; }
check "Technitium provisioned Netronym's primary member as secondary (m1.test)" \
  bash -c "for _ in \$(seq 40); do [ \"\$(dig @127.0.0.1 -p $UP_DNS +norec +short www.m1.test A)\" = 192.0.2.96 ] && exit 0; sleep 0.5; done; exit 1"
out=$(zone_type mf.test)
check "Technitium provisioned Netronym's forwarder member as secondary forwarder ($out)" test "$out" = '"type":"SecondaryForwarder"'
U_API zones/delete "zone=tm2.test"
check "a member deleted on Technitium leaves Netronym" bash -c \
  "for _ in \$(seq 40); do [ \"\$(dig @127.0.0.1 -p $RS_DNS +norec www.tm2.test A | grep -o 'status: [A-Z]*')\" = 'status: REFUSED' ] && exit 0; sleep 0.5; done; exit 1"

if [ "$FAILED" -ne 0 ]; then
  # Keep both servers' logs for diagnosing failures.
  LOGS="$ROOT/target/xfr-interop-logs"; mkdir -p "$LOGS"
  podman logs "$NAME_RS" 2>&1 | sed "s/\x1b\[[0-9;]*m//g" > "$LOGS/netronym.log" || true
  curl -fsS "http://127.0.0.1:$UP_WEB/api/logs/download?token=$TOKEN&fileName=$(date -u +%F)" > "$LOGS/technitium.log" || true
  echo "--- Netronym log (warnings; full logs in $LOGS)"
  grep -iE "warn|error" "$LOGS/netronym.log" | tail -30
  echo "XFR interop: FAILURES"; exit 1
fi
echo "XFR interop: all checks passed"
