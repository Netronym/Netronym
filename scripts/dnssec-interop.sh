#!/usr/bin/env bash
# DNSSEC zone signing interoperability: zones signed by Netronym (`netronymd zone dnssec sign`)
# with every algorithm family and both denial methods, checked by BIND:
#   1. `dnssec-verify` on each zone as transferred by AXFR (signatures, NSEC/NSEC3 chain).
#   2. `delv` validating answers straight from Netronym, from each zone's DS trust anchor.
#   3. BIND `named` as a validating resolver (static-stub zones, DS trust anchors): AD on
#      positive, wildcard, NXDOMAIN and NODATA answers, including records changed after signing.
#   4. Technitium as a validating recursive resolver, given a root zone signed by Netronym (with
#      the zones' DS records) as its root hints and trust anchor.
#   5. ZONEMD (RFC 8976) published by Netronym on a signed (NSEC3) and an unsigned zone, edited
#      after publishing, verified by ldns `ldns-verify-zone -ZZ` (signatures, chain and digest)
#      and `-Z` (digest only); ldns also verifies every algorithm zone above.
#   6. BIND `named` as a secondary: a change made on Netronym reaches it by IXFR and its copy
#      still verifies.
#   7. Key rollovers with a 2-second DNSSEC timer (zone roll.interop, low TTLs), validated by
#      `delv` from the Netronym-signed root throughout: the KSK becomes active once the root has
#      its DS, CDS/CDNSKEY announce it and BIND's `dnssec-cds` accepts them; a ZSK rollover runs
#      to the end; a KSK rollover gets its new DS set from `dnssec-cds` reading the CDS records,
#      and the old KSK retires and is revoked (RFC 5011). Then a safe unsigning: RFC 8078 delete
#      CDS/CDNSKEY are published, and once the DS is removed at the root the zone unsigns itself,
#      staying resolvable (secure, then insecure, never bogus).
# Needs podman, dig and delv on the host.
# Usage: scripts/dnssec-interop.sh [technitium image tag]   (default: latest)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIND_IMAGE=docker.io/internetsystemsconsortium/bind9:9.20
NET=netronym-dnssec; SUBNET=10.89.78.0/24; RS_IP=10.89.78.2; BIND_IP=10.89.78.3; SEC_IP=10.89.78.4
TECH_IP=10.89.78.5
RS_DNS=25374; BIND_DNS=25375; SEC_DNS=25376; TECH_DNS=25377
TECH_TAG="${1:-latest}"
NAME_RS=netronym-dnssec-netronym; NAME_BIND=netronym-dnssec-bind; NAME_SEC=netronym-dnssec-secondary
NAME_TECH=netronym-dnssec-technitium
WORK="$(mktemp -d)"
BINDDIR="$(mktemp -d)"
cleanup() {
  [ -n "${KEEP:-}" ] && { echo "kept: $WORK $BINDDIR (containers running)"; return; }
  podman rm -f "$NAME_RS" "$NAME_BIND" "$NAME_SEC" "$NAME_TECH" >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  podman unshare rm -rf "$BINDDIR" 2>/dev/null || rm -rf "$BINDDIR"
  rm -rf "$WORK"
}
trap cleanup EXIT
command -v dig >/dev/null && command -v delv >/dev/null || { echo "dig and delv are required"; exit 1; }
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
BIN="$ROOT/target/release/netronymd"

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
podman pull -q "$BIND_IMAGE" >/dev/null
cat > "$WORK/netronym.toml" <<TOML
listen = ["0.0.0.0:53"]
data_dir = "data"
[recursion]
mode = "deny"
[authoritative]
dnssec_timer_interval = 2
TOML
nd() { "$BIN" --config "$WORK/netronym.toml" "$@"; }

# zone name -> signing options (not under .test: Technitium answers that special-use TLD itself)
declare -A ZONES=(
  [ecdsa.interop]="algorithm=ecdsa curve=p256 nx_proof=nsec3 iterations=0 salt_length=8"
  [p384.interop]="algorithm=ecdsa curve=p384 nx_proof=nsec"
  [rsa.interop]="algorithm=rsa hash=sha256 ksk_size=2048 zsk_size=1024 nx_proof=nsec"
  [rsa512.interop]="algorithm=rsa hash=sha512 ksk_size=2048 zsk_size=2048 nx_proof=nsec3 iterations=2 salt_length=4"
  [rsasha1.interop]="algorithm=rsa hash=sha1 ksk_size=2048 zsk_size=1024 nx_proof=nsec3"
  [ed25519.interop]="algorithm=eddsa curve=ed25519 nx_proof=nsec"
  [ed448.interop]="algorithm=eddsa curve=ed448 nx_proof=nsec3 salt_length=16"
)
echo "== signing zones with netronymd zone dnssec sign"
for z in "${!ZONES[@]}"; do
  cat > "$WORK/$z.zone" <<ZONE
\$TTL 300
@        SOA ns1 hostmaster 1 5 5 86400 300
@        NS  ns1
ns1      A   $RS_IP
www      A   192.0.2.80
www      AAAA 2001:db8::80
@        MX  10 mail
mail     A   192.0.2.25
alias    CNAME www
*.wild   TXT "wildcard"
a.b.c    TXT "below empty non-terminals"
gone     A   192.0.2.99
sub      NS  ns.sub
ns.sub   A   192.0.2.53
ZONE
  nd zone import "$z" "$WORK/$z.zone" >/dev/null
  nd zone set "$z" zone_transfer=allow notify=none >/dev/null
  # shellcheck disable=SC2086
  nd zone dnssec sign "$z" ${ZONES[$z]} >/dev/null
  # Changes after signing go through the online signer.
  nd zone add "$z" "late 300 A 192.0.2.81" "www 300 TXT \"changed\"" >/dev/null
  nd zone remove "$z" "gone 300 A 192.0.2.99" >/dev/null
  nd zone dnssec ds "$z" | grep ' DS [0-9]* [0-9]* 2 ' > "$WORK/$z.ds"
done

# Zones publishing ZONEMD, edited afterwards.
for z in zonemd.interop zonemd-plain.interop; do
  printf '$TTL 300\n@ SOA ns1 hostmaster 1 60 30 86400 300\n@ NS ns1\nns1 A %s\nwww A 192.0.2.70\nsub NS ns.sub\nns.sub A 192.0.2.71\n' "$RS_IP" > "$WORK/$z.zone"
  nd zone import "$z" "$WORK/$z.zone" >/dev/null
  nd zone set "$z" zone_transfer=allow notify=none publish_zonemd=true >/dev/null
done
nd zone dnssec sign zonemd.interop algorithm=ecdsa nx_proof=nsec3 >/dev/null
for z in zonemd.interop zonemd-plain.interop; do
  nd zone add "$z" "late 300 A 192.0.2.72" "*.wild 300 TXT \"w\"" >/dev/null
  nd zone remove "$z" "www 300 A 192.0.2.70" >/dev/null
done

# The rollover zone: TTLs of 10 s, so each key state lasts about 20 s.
R=roll.interop
cat > "$WORK/$R.zone" <<ZONE
\$TTL 10
@        SOA ns1 hostmaster 1 5 5 86400 10
@        NS  ns1
ns1      A   $RS_IP
www      A   192.0.2.90
ZONE
nd zone import "$R" "$WORK/$R.zone" >/dev/null
nd zone set "$R" zone_transfer=allow notify=none >/dev/null
nd zone dnssec sign "$R" algorithm=ecdsa nx_proof=nsec3 dnskey_ttl=10 >/dev/null
nd zone dnssec ds "$R" | grep ' DS [0-9]* [0-9]* 2 ' | awk '{ $2 = 10; print }' > "$WORK/$R.ds"

# A root zone signed by Netronym delegating to every test zone, for Technitium.
{
  echo "\$TTL 86400"
  echo ". SOA a.root-servers.interop. hostmaster.root-servers.interop. 1 5 5 86400 300"
  echo ". NS a.root-servers.interop."
  echo "a.root-servers.interop. A $RS_IP"
  for z in "${!ZONES[@]}"; do
    echo "$z. NS ns1.$z."
    echo "ns1.$z. A $RS_IP"
    cut -d' ' -f1,4- "$WORK/$z.ds"
  done
  echo "$R. 10 NS ns1.$R."
  echo "ns1.$R. 10 A $RS_IP"
  cat "$WORK/$R.ds"
} > "$WORK/root.zone"
nd zone import . "$WORK/root.zone" >/dev/null
nd zone set . zone_transfer=allow notify=none >/dev/null
nd zone dnssec sign . algorithm=rsa hash=sha256 nx_proof=nsec >/dev/null
nd zone dnssec ds . | grep ' DS [0-9]* [0-9]* 2 ' > "$WORK/root.ds"

podman network create --subnet "$SUBNET" "$NET" >/dev/null
start_netronym() {
  podman run -d --name "$NAME_RS" --network "$NET" --ip "$RS_IP" \
    -p 127.0.0.1:$RS_DNS:53/udp -p 127.0.0.1:$RS_DNS:53/tcp \
    -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK":/etc/netronym:Z \
    -e NETRONYM_LOG=info docker.io/library/debian:bookworm-slim \
    netronymd --config /etc/netronym/netronym.toml >/dev/null
  # dig exits 0 on a timeout too: wait for an actual answer.
  for _ in $(seq 100); do dig +time=1 +tries=1 @127.0.0.1 -p $RS_DNS www.ecdsa.interop A 2>/dev/null | grep -q "status: NOERROR" && return; sleep 0.2; done
  echo "netronymd did not start"; podman logs "$NAME_RS" 2>&1 | tail -20; exit 1
}
start_netronym

# trust-anchors clause lines for a zone's SHA-256 DS: NAME static-ds TAG ALG 2 "DIGEST";
anchor() { awk '{ printf "  %s static-ds %s %s %s \"%s\";\n", $1, $5, $6, $7, $8 }' "$WORK/$1.ds"; }
alg_of() { awk '{ print $6 }' "$WORK/$1.ds"; }

echo "== dnssec-verify on AXFR (BIND $BIND_IMAGE)"
for z in $(printf '%s\n' "${!ZONES[@]}" | sort); do
  dig @127.0.0.1 -p $RS_DNS +nocmd +nostats +nocomments "$z" AXFR > "$WORK/$z.axfr"
  out=$(podman run --rm --entrypoint dnssec-verify -v "$WORK":/w:ro,z "$BIND_IMAGE" \
    -o "$z" "/w/$z.axfr" 2>&1) || true
  if grep -q "Zone fully signed" <<<"$out"; then
    pass "$z (algorithm $(alg_of "$z")): $(grep -c . "$WORK/$z.axfr") records verify"
  else
    fail "$z: dnssec-verify"; echo "$out" | sed 's/^/       /' | head -20
  fi
done

dig @127.0.0.1 -p $RS_DNS +nocmd +nostats +nocomments . AXFR > "$WORK/root.axfr"
out=$(podman run --rm --entrypoint dnssec-verify -v "$WORK":/w:ro,z "$BIND_IMAGE" -o . /w/root.axfr 2>&1) || true
check "root zone with the DS records verifies" grep -q "Zone fully signed" <<<"$out"

echo "== DNS Cookies (RFC 7873/9018) with BIND's dig"
out=$(dig @127.0.0.1 -p $RS_DNS +norec +cookie www.ecdsa.interop A)
check "Netronym returns a server cookie dig accepts" grep -q "COOKIE: .* (good)" <<<"$out"
sc=$(grep -o "COOKIE: [0-9a-f]*" <<<"$out" | awk '{ print $2 }')
out=$(dig @127.0.0.1 -p $RS_DNS +norec +cookie="$sc" www.ecdsa.interop A)
check "the learned cookie is accepted on the next query" bash -c "grep -q 'status: NOERROR' <<<\"\$1\" && grep -q 'COOKIE: .* (good)' <<<\"\$1\"" _ "$out"
out=$(dig @127.0.0.1 -p $RS_DNS +norec +cookie="${sc:0:16}00112233445566778899aabbccddeeff" +nobadcookie www.ecdsa.interop A)
check "a forged server cookie is ignored, not trusted (fresh cookie in reply)" bash -c "grep -q 'status: NOERROR' <<<\"\$1\" && grep -q 'COOKIE: .* (good)' <<<\"\$1\"" _ "$out"

echo "== ZONEMD published by Netronym, verified by ldns"
dig @127.0.0.1 -p $RS_DNS +nocmd +nostats +nocomments zonemd.interop AXFR > "$WORK/zonemd.axfr"
dig @127.0.0.1 -p $RS_DNS +nocmd +nostats +nocomments zonemd-plain.interop AXFR > "$WORK/zonemd-plain.axfr"
out=$(podman run --rm -v "$WORK":/w:ro,z docker.io/library/debian:bookworm-slim bash -c \
  'apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq ldnsutils >/dev/null 2>&1 || { echo unavailable; exit 0; }
   ldns-verify-zone -ZZ -V 2 /w/zonemd.axfr >/dev/null 2>&1; echo "signed=$?"
   ldns-verify-zone -Z -V 2 /w/zonemd-plain.axfr >/dev/null 2>&1; echo "plain=$?"
   for f in /w/*.interop.axfr; do ldns-verify-zone -V 2 "$f" >/dev/null 2>&1; echo "zone $(basename "$f" .axfr)=$?"; done' 2>/dev/null) || true
if grep -q unavailable <<<"$out" || [ -z "$out" ]; then
  echo "  skip ZONEMD verification: ldnsutils could not be installed"
else
  check "signed zone: DNSSEC and ZONEMD verified (ldns-verify-zone -ZZ)" grep -q "^signed=0$" <<<"$out"
  check "unsigned zone: ZONEMD verified (ldns-verify-zone -Z)" grep -q "^plain=0$" <<<"$out"
  while read -r _ result; do
    check "ldns-verify-zone: ${result%=*}" test "${result##*=}" = 0
  done < <(grep "^zone " <<<"$out")
fi

echo "== delv validating answers from Netronym"
for z in $(printf '%s\n' "${!ZONES[@]}" | sort); do
  { echo "trust-anchors {"; anchor "$z"; echo "};"; } > "$WORK/$z.anchor"
  case "$(alg_of "$z")" in 5|7)
    # Host crypto policies (RHEL/Fedora DEFAULT) make delv refuse SHA-1 signatures; named and
    # dnssec-verify in the BIND image check these zones.
    echo "  skip $z: SHA-1 signatures (host delv crypto policy)"; continue;;
  esac
  dv() { delv @127.0.0.1 -p $RS_DNS -a "$WORK/$z.anchor" +root="$z" +tcp "$@" 2>&1 || true; }
  ok=1
  for q in "www.$z A" "late.$z A" "x.wild.$z TXT" "alias.$z A" "a.b.c.$z TXT"; do
    # shellcheck disable=SC2086
    grep -q "; fully validated" <<<"$(dv $q)" || { ok=0; echo "       not validated: $q"; dv $q | sed 's/^/       /' | head -5; }
  done
  for q in "gone.$z A" "nope.$z A" "www.$z MX" "b.c.$z TXT"; do
    # shellcheck disable=SC2086
    grep -qE "; negative response, fully validated|resolution failed: (ncache)?nxdomain|resolution failed: (ncache)?nxrrset" <<<"$(dv $q)" \
      && ! grep -q "insecure\|unsigned\|broken trust chain" <<<"$(dv $q)" \
      || { ok=0; echo "       negative not validated: $q"; dv $q | sed 's/^/       /' | head -5; }
  done
  check "$z: positive, wildcard, CNAME and negative answers validate" test $ok -eq 1
done

echo "== BIND named as validating resolver"
mkdir -p "$BINDDIR/res" "$BINDDIR/sec"
{
  echo 'options { directory "/var/cache/bind"; listen-on { any; }; listen-on-v6 { none; };'
  echo '  recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation yes;'
  echo '  max-cache-ttl 1; max-ncache-ttl 1; };'
  echo 'trust-anchors {'
  for z in "${!ZONES[@]}"; do anchor "$z"; done
  echo '};'
  for z in "${!ZONES[@]}"; do
    echo "zone \"$z\" { type static-stub; server-addresses { $RS_IP; }; };"
  done
} > "$BINDDIR/res/named.conf"
# A separate named as secondary: BIND sets no AD on zones it serves itself.
cat > "$BINDDIR/sec/named.conf" <<CONF
options { directory "/var/cache/bind"; listen-on { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; };
logging { category xfer-in { default_stderr; }; };
zone "ecdsa.interop" { type secondary; primaries { $RS_IP; }; file "/bind/ecdsa.interop.db";
  masterfile-format text; request-ixfr yes; min-refresh-time 1; min-retry-time 1; };
CONF
podman unshare chown -R 53:53 "$BINDDIR"
podman run -d --name "$NAME_BIND" --network "$NET" --ip "$BIND_IP" \
  -p 127.0.0.1:$BIND_DNS:53/udp -p 127.0.0.1:$BIND_DNS:53/tcp \
  -v "$BINDDIR/res":/bind:Z "$BIND_IMAGE" -g -c /bind/named.conf >/dev/null
podman run -d --name "$NAME_SEC" --network "$NET" --ip "$SEC_IP" \
  -p 127.0.0.1:$SEC_DNS:53/udp -p 127.0.0.1:$SEC_DNS:53/tcp \
  -v "$BINDDIR/sec":/bind:Z "$BIND_IMAGE" -g -c /bind/named.conf >/dev/null
B() { dig @127.0.0.1 -p $BIND_DNS +time=3 +tries=2 +dnssec "$@"; }
for _ in $(seq 50); do B +short www.p384.interop A >/dev/null 2>&1 && break; sleep 0.2; done
ad() { grep -q "flags:[a-z ]* ad[ ;]" <<<"$1"; }
for z in $(printf '%s\n' "${!ZONES[@]}" | sort); do
  ok=1
  for q in "www.$z A NOERROR" "late.$z A NOERROR" "x.wild.$z TXT NOERROR" "alias.$z A NOERROR" \
           "gone.$z A NXDOMAIN" "nope.$z A NXDOMAIN" "www.$z MX NOERROR" "b.c.$z TXT NOERROR"; do
    set -- $q
    out=$(B "$1" "$2")
    if ! grep -q "status: $3" <<<"$out" || ! ad "$out"; then
      ok=0; echo "       $1 $2: expected $3 with AD"; grep -E "status:|flags:" <<<"$out" | sed 's/^/       /'
    fi
  done
  check "$z: validated by named (AD on positive, wildcard and negative answers)" test $ok -eq 1
done
out=$(B sub.ecdsa.interop DS || true)
check "unsigned delegation: absence of DS proven (NSEC3, AD)" bash -c "grep -q 'status: NOERROR' <<<\"\$1\" && grep -q 'ANSWER: 0,' <<<\"\$1\" && grep -q 'flags:[a-z ]* ad[ ;]' <<<\"\$1\"" _ "$out"
out=$(B sub.rsa.interop DS || true)
check "unsigned delegation: absence of DS proven (NSEC, AD)" bash -c "grep -q 'status: NOERROR' <<<\"\$1\" && grep -q 'ANSWER: 0,' <<<\"\$1\" && grep -q 'flags:[a-z ]* ad[ ;]' <<<\"\$1\"" _ "$out"

echo "== Technitium as validating resolver (Netronym-signed root as hints and trust anchor)"
read -r _ _ _ _ RTAG RALG RDT RDIGEST <"$WORK/root.ds"
cat > "$WORK/root-anchors.xml" <<XML
<?xml version="1.0" encoding="UTF-8"?>
<TrustAnchor id="netronym-test" source="scripts/dnssec-interop.sh">
<Zone>.</Zone>
<KeyDigest id="netronym" validFrom="2020-01-01T00:00:00+00:00">
<KeyTag>$RTAG</KeyTag>
<Algorithm>$RALG</Algorithm>
<DigestType>$RDT</DigestType>
<Digest>$RDIGEST</Digest>
</KeyDigest>
</TrustAnchor>
XML
printf '.  3600000  NS  A.ROOT-SERVERS.TEST.\nA.ROOT-SERVERS.TEST.  3600000  A  %s\n' "$RS_IP" > "$WORK/named.root"
podman run -d --name "$NAME_TECH" --network "$NET" --ip "$TECH_IP" \
  -p 127.0.0.1:$TECH_DNS:53/udp -p 127.0.0.1:$TECH_DNS:53/tcp \
  -v "$WORK/named.root":/opt/technitium/dns/named.root:ro,z \
  -v "$WORK/root-anchors.xml":/opt/technitium/dns/root-anchors.xml:ro,z \
  -e DNS_SERVER_DOMAIN=dnssec-resolver -e DNS_SERVER_ADMIN_PASSWORD=dnssectest \
  -e DNS_SERVER_RECURSION=Allow "docker.io/technitium/dns-server:$TECH_TAG" >/dev/null
T() { dig @127.0.0.1 -p $TECH_DNS +time=5 +tries=2 +dnssec "$@"; }
for _ in $(seq 60); do T +short www.p384.interop A 2>/dev/null | grep -q 192.0.2.80 && break; sleep 1; done
for z in $(printf '%s\n' "${!ZONES[@]}" | sort); do
  ok=1
  for q in "www.$z A NOERROR" "late.$z A NOERROR" "x.wild.$z TXT NOERROR" "alias.$z A NOERROR" \
           "gone.$z A NXDOMAIN" "nope.$z A NXDOMAIN" "www.$z MX NOERROR" "b.c.$z TXT NOERROR"; do
    set -- $q
    out=$(T "$1" "$2" || true)
    if ! grep -q "status: $3" <<<"$out" || ! ad "$out"; then
      ok=0; echo "       $1 $2: expected $3 with AD"; grep -E "status:|flags:|EDE" <<<"$out" | sed 's/^/       /'
    fi
  done
  check "$z: validated by Technitium (AD on positive, wildcard and negative answers)" test $ok -eq 1
done

echo "== change on Netronym reaches the BIND secondary by IXFR"
S() { dig @127.0.0.1 -p $SEC_DNS +norec +short "$@"; }
for _ in $(seq 40); do S ecdsa.interop SOA | grep -q . && break; sleep 0.5; done
check "named transferred ecdsa.interop" bash -c "dig @127.0.0.1 -p $SEC_DNS +norec +short ecdsa.interop SOA | grep -q ."
podman stop -t 5 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null
nd zone add ecdsa.interop "ixfr 300 A 192.0.2.82" >/dev/null
nd zone remove ecdsa.interop "late 300 A 192.0.2.81" >/dev/null
SERIAL=$(nd zone show ecdsa.interop | awk '/^serial/ { print $2 }')
start_netronym
for _ in $(seq 60); do S ecdsa.interop SOA | grep -q " $SERIAL " && break; sleep 0.5; done
check "secondary reached serial $SERIAL" bash -c "dig @127.0.0.1 -p $SEC_DNS +norec +short ecdsa.interop SOA | grep -q ' $SERIAL '"
# BIND does not name the transfer type; an IXFR carries far fewer records than the zone.
counts=$(podman logs "$NAME_SEC" 2>&1 | grep -o "ecdsa.interop/IN' from .*Transfer completed: [0-9]* messages, [0-9]* records" | grep -o '[0-9]* records' | cut -d' ' -f1 | tr '\n' ' ')
read -r full incr _ <<<"$counts"
check "named applied it as IXFR ($incr records after a $full-record AXFR)" test "${incr:-999}" -lt "$((full / 2))"
sleep 2
out=$(podman unshare cat "$BINDDIR/sec/ecdsa.interop.db" > "$WORK/sec.db"; podman run --rm --entrypoint dnssec-verify \
  -v "$WORK":/w:ro,z "$BIND_IMAGE" -o ecdsa.interop /w/sec.db 2>&1) || true
check "secondary copy after IXFR verifies" grep -q "Zone fully signed" <<<"$out"
{ echo "trust-anchors {"; anchor ecdsa.interop; echo "};"; } > "$WORK/sec.anchor"
sdv() { delv @127.0.0.1 -p $SEC_DNS -a "$WORK/sec.anchor" +root=ecdsa.interop +tcp "$@" 2>&1 || true; }
check "new record validated from the secondary" grep -q "; fully validated" <<<"$(sdv ixfr.ecdsa.interop A)"
check "removed record proven absent by the secondary" grep -q "negative response, fully validated" <<<"$(sdv late.ecdsa.interop A)"

echo "== key rollovers in $R (DNSSEC timer every 2 s)"
{ echo "trust-anchors {"; awk '{ printf "  . static-ds %s %s %s \"%s\";\n", $5, $6, $7, $8 }' "$WORK/root.ds"; echo "};"; } > "$WORK/root.anchor"
validated() { delv @127.0.0.1 -p $RS_DNS -a "$WORK/root.anchor" +root=. +tcp "www.$R" A 2>&1 | grep -q "; fully validated"; }
# key_tag TYPE STATE: tags of the keys of that type whose state starts with STATE
key_tag() { nd zone show "$R" | awk -v t="$1" -v s="$2" '$1 == "key" && $3 == t && index($6, s) == 1 { print $2 }'; }
until_true() { for _ in $(seq 90); do "$@" && return 0; sleep 1; done; return 1; }
has_key() { [ -n "$(key_tag "$1" "$2")" ]; }
cds_is() { [ "$(dig @127.0.0.1 -p $RS_DNS +norec +short "$R" CDS | awk '{ print $1 }' | sort -u | xargs)" = "$1" ]; }
key_count() { nd zone show "$R" | grep -c " $1 algorithm"; }
keys_are() { [ "$(key_count "$1")" -eq "$2" ]; }
stop_netronym() { podman stop -t 5 "$NAME_RS" >/dev/null; podman rm "$NAME_RS" >/dev/null; }
# dnssec-cds: the DS set a parent derives from the child's CDS records, given its current DS set.
cds_to_ds() {
  dig @127.0.0.1 -p $RS_DNS +norec +dnssec +noall +answer "$R" DNSKEY > "$WORK/child.db"
  dig @127.0.0.1 -p $RS_DNS +norec +dnssec +noall +answer "$R" CDNSKEY >> "$WORK/child.db"
  dig @127.0.0.1 -p $RS_DNS +norec +dnssec +noall +answer "$R" CDS >> "$WORK/child.db"
  cp "$1" "$WORK/dsset-$R."
  podman run --rm --entrypoint dnssec-cds -v "$WORK":/w:z "$BIND_IMAGE" \
    -s -86400 -T 10 -f /w/child.db -d "/w/dsset-$R." "$R" 2>&1
}

check "KSK active once the root has its DS" until_true has_key ksk active
KSK1=$(key_tag ksk active); ZSK1=$(key_tag zsk active)
check "CDS/CDNSKEY announce KSK $KSK1" until_true cds_is "$KSK1"
check "answers validate from the root" validated
out=$(cds_to_ds "$WORK/$R.ds")
check "dnssec-cds accepts the CDS records (DS set unchanged)" bash -c "grep -q ' DS $KSK1 ' <<<\"\$1\" && ! grep -qi 'error\|fail' <<<\"\$1\"" _ "$out"

# ZSK rollover: the successor is published, activated, and the old ZSK retired and removed.
stop_netronym
nd zone dnssec rollover "$R" "$ZSK1" >/dev/null
start_netronym
check "ZSK rollover: successor published" has_key zsk published
check "validates while both ZSKs are published" validated
check "ZSK rollover: successor active, $ZSK1 retired" until_true has_key zsk retired
check "validates after the switch" validated
check "ZSK rollover: $ZSK1 unpublished" until_true keys_are zsk 1
ZSK2=$(key_tag zsk active)
check "one ZSK left ($ZSK2), it signs the zone" bash -c "[ -n '$ZSK2' ] && [ '$ZSK2' != '$ZSK1' ] && dig @127.0.0.1 -p $RS_DNS +norec +dnssec www.$R A | grep -q 'RRSIG.* $ZSK2 $R'"
check "validates after the ZSK rollover" validated

# KSK rollover: the successor becomes ready, CDS switches to it, the parent's new DS set comes
# from dnssec-cds, then the successor activates and the old KSK retires and is revoked.
stop_netronym
nd zone dnssec rollover "$R" "$KSK1" >/dev/null
start_netronym
check "KSK rollover: successor ready" until_true has_key ksk ready
KSK2=$(key_tag ksk ready)
check "CDS switches to $KSK2" until_true cds_is "$KSK2"
check "validates with both KSKs" validated
out=$(cds_to_ds "$WORK/$R.ds")
grep " DS " <<<"$out" | grep -v "^;" > "$WORK/$R.newds" || true
check "dnssec-cds derives the new DS set ($KSK2 only)" bash -c "grep -q ' DS $KSK2 ' '$WORK/$R.newds' && ! grep -q ' DS $KSK1 ' '$WORK/$R.newds'"
stop_netronym
while read -r line; do nd zone remove . "$line" >/dev/null; done < "$WORK/$R.ds"
while read -r line; do nd zone add . "$line" >/dev/null; done < "$WORK/$R.newds"
start_netronym
check "KSK $KSK2 active, $KSK1 retired" until_true has_key ksk retired
check "  ... and $KSK2 is the active KSK" bash -c "[ '$(key_tag ksk active)' = '$KSK2' ]"
check "validates with the new DS at the root" validated
check "old KSK revoked (REVOKE flag, RFC 5011)" until_true has_key ksk revoked
check "DNSKEY RRset holds the revoked key (flags 385)" bash -c "dig @127.0.0.1 -p $RS_DNS +norec +short $R DNSKEY | grep -q '^385 '"
check "validates after the revocation" validated
dig @127.0.0.1 -p $RS_DNS +nocmd +nostats +nocomments "$R" AXFR > "$WORK/$R.axfr"
out=$(podman run --rm --entrypoint dnssec-verify -v "$WORK":/w:ro,z "$BIND_IMAGE" -o "$R" "/w/$R.axfr" 2>&1) || true
check "dnssec-verify after both rollovers" grep -q "Zone fully signed" <<<"$out"

# Safe unsigning (RFC 8078).
stop_netronym
nd zone dnssec unsign "$R" >/dev/null
start_netronym
check "delete CDS published" bash -c "dig @127.0.0.1 -p $RS_DNS +norec +short $R CDS | grep -q '^0 0 0 00'"
check "still signed and validating while the root has the DS" validated
# BIND's dnssec-cds does not implement RFC 8078 deletion (it would derive a DS from the delete
# CDNSKEY), so the records are checked as RFC 8078 section 4 writes them.
check "exactly the RFC 8078 delete records" bash -c "[ \"\$(dig @127.0.0.1 -p $RS_DNS +norec +short $R CDS)\" = '0 0 0 00' ] && [ \"\$(dig @127.0.0.1 -p $RS_DNS +norec +short $R CDNSKEY)\" = '0 3 0 AA==' ]"
stop_netronym
while read -r line; do nd zone remove . "$line" >/dev/null; done < "$WORK/$R.newds"
start_netronym
resolves() { delv @127.0.0.1 -p $RS_DNS -a "$WORK/root.anchor" +root=. +tcp "www.$R" A 2>&1 | grep -qE "; (unsigned answer|fully validated)"; }
check "resolvable right after the DS removal" resolves
unsigned() { ! dig @127.0.0.1 -p $RS_DNS +norec +short "$R" DNSKEY | grep -q .; }
check "the zone unsigned itself" until_true unsigned
check "insecure answer after unsigning (not bogus)" bash -c "delv @127.0.0.1 -p $RS_DNS -a '$WORK/root.anchor' +root=. +tcp www.$R A 2>&1 | grep -q '; unsigned answer'"

[ $FAILED -eq 0 ] || { echo "DNSSEC interop: FAILURES"; exit 1; }
echo "DNSSEC interop: all checks passed"
