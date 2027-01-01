#!/usr/bin/env bash
# Three Netronym nodes clustered on a podman network:
#   1. Node A creates a cluster; its zones (existing and new) are in the cluster catalog.
#   2. Node B joins with A's URL and an administrator login; it pins A's certificate and gets
#      every zone of the cluster through the secondary cluster catalog zone.
#   3. Changes on A reach B (NOTIFY), and so do zones created later on A.
#   4. Zone transfers of cluster zones from elsewhere are still refused.
#   5. Joining with a wrong certificate fingerprint is refused.
#   6. Shared settings: A's users, custom rules and DNS settings reach B; node settings stay.
#   7. Changes made on B are forwarded to A (users, rules, records in cluster zones, new zones).
#   8. Heartbeats: A sees B; B lists the nodes.
#   9. C joins too.
#  10. B leaves: its cluster zones go; A forgets it. B joins again.
#  11. A removes B: B leaves by itself. B joins again.
#  12. A goes down: B's promotion needs force, then B is the primary and C follows it.
#  13. B goes down: C's leave needs force.
# Also: another node's /system, /filtering, /messages and update status (?node=), and putting an
# address a node has seen into a group through that node.
# Needs podman, curl, jq and dig on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET=netronym-cluster; SUBNET=10.89.79.0/24
A_IP=10.89.79.2; B_IP=10.89.79.3; C_IP=10.89.79.4
A_WEB=25443; B_WEB=25444; C_WEB=25445; A_DNS=25353; B_DNS=25354; C_DNS=25355
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f netronym-cluster-a netronym-cluster-b netronym-cluster-c >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
for t in curl jq dig; do command -v $t >/dev/null || { echo "$t is required"; exit 1; }; done
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }
# Retries a check for up to $1 seconds.
eventually() {
  local secs="$1" what="$2"; shift 2
  for _ in $(seq $((secs * 2))); do "$@" && { pass "$what"; return; }; sleep 0.5; done
  fail "$what"
}

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"

podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null

PASSWORD="cluster interop password"
start_node() {
  local name="$1" ip="$2" web="$3" dns="$4"
  mkdir -p "$WORK/$name"
  cat > "$WORK/$name/netronym.toml" <<TOML
listen = ["0.0.0.0:53"]
data_dir = "data"
server_domain = "$name.lab"
[http]
listen = []
https_listen = ["0.0.0.0:8453"]
[recursion]
mode = "deny"
[filtering]
hosts_files = []
TOML
  podman run -d --name "netronym-cluster-$name" --network "$NET" --ip "$ip" \
    -p 127.0.0.1:$dns:53/udp -p 127.0.0.1:$dns:53/tcp -p 127.0.0.1:$web:8453/tcp \
    -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK/$name":/etc/netronym:Z \
    -e NETRONYM_LOG=info,netronym_server::refresh=debug,netronym_server::notify=debug \
    docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
  local code=""
  for _ in $(seq 50); do
    code=$(podman logs "netronym-cluster-$name" 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/.*setup_code=\([A-Z0-9]*\).*/\1/p' | head -1)
    [ -n "$code" ] && break; sleep 0.2
  done
  [ -n "$code" ] || { echo "$name did not start"; podman logs "netronym-cluster-$name" 2>&1 | tail -20; exit 1; }
  for _ in $(seq 50); do curl -ks "https://127.0.0.1:$web/api/v1/status" >/dev/null && break; sleep 0.2; done
  curl -ksf "https://127.0.0.1:$web/api/v1/setup" -H 'content-type: application/json' \
    -d "{\"setup_code\":\"$code\",\"username\":\"admin\",\"password\":\"$PASSWORD\"}" >/dev/null
  curl -ksf "https://127.0.0.1:$web/api/v1/session" -H 'content-type: application/json' \
    -d "{\"username\":\"admin\",\"password\":\"$PASSWORD\",\"cookie\":false}" | jq -r .token > "$WORK/$name.token"
}
# api NODE METHOD PATH [BODY]: prints the body, then the status on the last line.
web_of() { case "$1" in a) echo $A_WEB;; b) echo $B_WEB;; c) echo $C_WEB;; esac; }
dns_of() { case "$1" in a) echo $A_DNS;; b) echo $B_DNS;; c) echo $C_DNS;; esac; }
ip_of() { case "$1" in a) echo $A_IP;; b) echo $B_IP;; c) echo $C_IP;; esac; }
api() {
  local web; web=$(web_of "$1")
  curl -ks -X "$2" "https://127.0.0.1:$web/api/v1$3" -H "authorization: Bearer $(cat "$WORK/$1.token")" \
    -H 'content-type: application/json' ${4:+-d "$4"} -w '\n%{http_code}'
}
status_of() { tail -1 <<<"$1"; }
body_of() { sed '$d' <<<"$1"; }
dns() { local port; port=$(dns_of "$1"); shift; dig +short +time=2 +tries=1 @127.0.0.1 -p "$port" "$@"; }
# join NODE: joins A's cluster; prints the status.
join() {
  local ip; ip=$(ip_of "$1")
  status_of "$(api "$1" POST /cluster/join "{\"primary_url\":\"https://$A_IP:8453/\",\"username\":\"admin\",\"password\":\"$PASSWORD\",\"url\":\"https://$ip:8453/\",\"addresses\":[\"$ip\"],\"node_name\":\"$1\"}")"
}
in_cluster() { [ "$(body_of "$(api "$1" GET /cluster)" | jq -r .initialized)" = true ]; }
not_in_cluster() { [ "$(body_of "$(api "$1" GET /cluster)" | jq -r .initialized)" = false ]; }
serves() { [ "$(dns "$1" "$2" A)" = "$3" ]; }

echo "== starting two nodes"
start_node a "$A_IP" "$A_WEB" "$A_DNS"
start_node b "$B_IP" "$B_WEB" "$B_DNS"
start_node c "$C_IP" "$C_WEB" "$C_DNS"

echo "== 1. node A creates the cluster"
R=$(api a POST /zones '{"name":"shared.lab","kind":"primary"}')
check "zone created on A" [ "$(status_of "$R")" = 201 ]
R=$(api a POST /zones/shared.lab/records '{"name":"www","type":"A","ttl":60,"rdata":"192.0.2.80"}')
check "record added on A" [ "$(status_of "$R")" = 201 ]
R=$(api a POST /cluster "{\"domain\":\"cluster.lab\",\"url\":\"https://$A_IP:8453/\",\"addresses\":[\"$A_IP\"],\"node_name\":\"a\"}")
check "cluster created" [ "$(status_of "$R")" = 201 ]
R=$(api a GET /zones/shared.lab)
check "existing zone is a member" [ "$(body_of "$R" | jq -r .options.catalog)" = "cluster-catalog.cluster.lab." ]
A_FP=$(echo | openssl s_client -connect 127.0.0.1:$A_WEB 2>/dev/null | openssl x509 -outform der 2>/dev/null | sha256sum | cut -d' ' -f1 || true)

echo "== 5. a wrong certificate fingerprint is refused"
WRONG=$(printf '0%.0s' $(seq 64))
R=$(api b POST /cluster/join "{\"primary_url\":\"https://$A_IP:8453/\",\"primary_certificate_sha256\":\"$WRONG\",\"username\":\"admin\",\"password\":\"$PASSWORD\",\"url\":\"https://$B_IP:8453/\",\"addresses\":[\"$B_IP\"],\"node_name\":\"b\"}")
check "join refused (502)" [ "$(status_of "$R")" = 502 ]
check "the reason names the certificate" grep -q "not the pinned" <<<"$(body_of "$R")"

echo "== 2. node B joins"
PIN=""; [ -n "$A_FP" ] && PIN=",\"primary_certificate_sha256\":\"$A_FP\""
R=$(api b POST /cluster/join "{\"primary_url\":\"https://$A_IP:8453/\"$PIN,\"username\":\"admin\",\"password\":\"$PASSWORD\",\"url\":\"https://$B_IP:8453/\",\"addresses\":[\"$B_IP\"],\"node_name\":\"b\"}")
check "join accepted" [ "$(status_of "$R")" = 201 ]
echo "  $(body_of "$R" | jq -c '{role, nodes: [.nodes[] | {name, role}]}')"
R=$(api a GET /cluster)
check "A lists two nodes" [ "$(body_of "$R" | jq '.nodes | length')" = 2 ]
R=$(api b GET /cluster)
check "B pinned A's certificate" [ "$(body_of "$R" | jq -r '.nodes[] | select(.role=="primary") | .certificate_sha256 | length')" = 64 ]
eventually 20 "B serves shared.lab" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS www.shared.lab A)\" = 192.0.2.80 ]"
eventually 20 "B serves the cluster zone" bash -c "dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS cluster.lab NS | grep -q b.cluster.lab"
R=$(api b GET /zones/shared.lab)
check "shared.lab is a secondary zone on B" [ "$(body_of "$R" | jq -r .kind)" = secondary ]

echo "== 3. changes reach B"
R=$(api a POST /zones/shared.lab/records '{"name":"new","type":"A","ttl":60,"rdata":"192.0.2.81"}')
check "record added on A" [ "$(status_of "$R")" = 201 ]
eventually 20 "the new record reaches B" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS new.shared.lab A)\" = 192.0.2.81 ]"
R=$(api a POST /zones '{"name":"later.lab","kind":"primary"}')
check "zone created on A later" [ "$(status_of "$R")" = 201 ]
eventually 30 "the new zone reaches B" bash -c "dig +time=2 +tries=1 @127.0.0.1 -p $B_DNS later.lab SOA | grep -q 'status: NOERROR'"

echo "== 4. others still cannot transfer"
check "AXFR from the host refused" bash -c "dig +time=2 +tries=1 @127.0.0.1 -p $A_DNS shared.lab AXFR | grep -q 'Transfer failed'"

echo "== 6. shared settings reach B"
R=$(api a POST /admin/users '{"username":"carol","password":"carol password"}')
check "user created on A" [ "$(status_of "$R")" = 201 ]
R=$(api a PUT /filtering/rules '{"rules":["||blocked-by-a.test^"]}')
check "rule set on A" [ "$(status_of "$R")" = 200 ]
R=$(api a PATCH /settings '{"cache":{"maximum_entries":4321}}')
check "setting changed on A" [ "$(status_of "$R")" = 200 ]
eventually 20 "the user reaches B" bash -c "curl -ks https://127.0.0.1:$B_WEB/api/v1/admin/users -H 'authorization: Bearer $(cat "$WORK/b.token")' | grep -q carol"
eventually 20 "the rule reaches B" bash -c "curl -ks https://127.0.0.1:$B_WEB/api/v1/filtering/rules -H 'authorization: Bearer $(cat "$WORK/b.token")' | grep -q blocked-by-a"
eventually 20 "the setting reaches B" grep -q "maximum_entries = 4321" "$WORK/b/netronym.toml"
check "B keeps its own server_domain" grep -q 'server_domain = "b.lab"' "$WORK/b/netronym.toml"
check "carol can log in on B" bash -c "curl -ksf https://127.0.0.1:$B_WEB/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"carol\",\"password\":\"carol password\",\"cookie\":false}' >/dev/null"

echo "== 7. changes on B go to A"
R=$(api b PUT /filtering/rules '{"rules":["||blocked-by-b.test^"]}')
check "rule set through B" [ "$(status_of "$R")" = 200 ]
R=$(api a GET /filtering/rules)
check "A has B's rule" grep -q blocked-by-b <<<"$(body_of "$R")"
R=$(api b GET /filtering/rules)
check "B shows its change at once" grep -q blocked-by-b <<<"$(body_of "$R")"
R=$(api b POST /admin/users '{"username":"dave","password":"dave password"}')
check "user created through B" [ "$(status_of "$R")" = 201 ]
R=$(api a GET /admin/users/dave)
check "A has the user" [ "$(status_of "$R")" = 200 ]
R=$(api b POST /zones/shared.lab/records '{"name":"fromb","type":"A","ttl":60,"rdata":"192.0.2.82"}')
check "record added through B" [ "$(status_of "$R")" = 201 ]
check "A has the record" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $A_DNS fromb.shared.lab A)\" = 192.0.2.82 ]"
eventually 20 "B serves the record" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS fromb.shared.lab A)\" = 192.0.2.82 ]"
R=$(api b POST /zones '{"name":"fromb.lab","kind":"primary"}')
check "zone created through B" [ "$(status_of "$R")" = 201 ]
R=$(api a GET /zones/fromb.lab)
check "the zone is a primary zone on A" [ "$(body_of "$R" | jq -r .kind)" = primary ]
eventually 30 "B gets the zone back as a secondary" bash -c "curl -ks https://127.0.0.1:$B_WEB/api/v1/zones/fromb.lab -H 'authorization: Bearer $(cat "$WORK/b.token")' | jq -e '.kind == \"secondary\"' >/dev/null"
R=$(api b PATCH /settings '{"cache":{"maximum_entries":999},"udp_payload_size":1232}')
check "mixed settings patch through B" [ "$(status_of "$R")" = 200 ]
check "the shared part went to A" grep -q "maximum_entries = 999" "$WORK/a/netronym.toml"
check "the local part stayed on B" bash -c "grep -q 'udp_payload_size = 1232' '$WORK/b/netronym.toml' && ! grep -q udp_payload_size '$WORK/a/netronym.toml'"

echo "== 8. heartbeats"
R=$(api a GET /cluster)
check "A has heard from B" [ "$(body_of "$R" | jq '[.nodes[] | select(.role=="secondary") | .last_seen] | .[0] != null')" = true ]
R=$(api b POST /cluster/sync)
check "manual sync on B" [ "$(status_of "$R")" = 200 ]

echo "== 8b. the cluster dashboard and query log"
dns a dash-a.example A >/dev/null || true
dns b dash-b.example A >/dev/null || true
B_NAME=$(body_of "$(api a GET /cluster/nodes)" | jq -r '.[] | select(.is_self == false) | .name')
check "A lists B for the dashboard" [ -n "$B_NAME" ]
eventually 10 "B's dashboard through A" bash -c "[ \"\$(curl -ks 'https://127.0.0.1:$A_WEB/api/v1/stats?node=$B_NAME' -H 'authorization: Bearer $(cat "$WORK/a.token")' | jq '.top_domains | map(.name) | index(\"dash-b.example\") != null')\" = true ]"
eventually 10 "the merged dashboard counts both nodes" bash -c "curl -ks 'https://127.0.0.1:$A_WEB/api/v1/stats?node=cluster&limit=100' -H 'authorization: Bearer $(cat "$WORK/a.token")' | jq -e '[.top_domains[].name] | (index(\"dash-a.example\") != null) and (index(\"dash-b.example\") != null)' >/dev/null"
R=$(api a GET "/querylog?node=cluster&name=dash-&limit=1")
check "the merged log names its nodes" [ "$(body_of "$R" | jq -r '.entries[0].node | length > 0')" = true ]
C=$(body_of "$R" | jq -r .cursor)
R=$(api a GET "/querylog?node=cluster&name=dash-&limit=1&cursor=$C")
check "the next page comes from the other node" [ "$(body_of "$R" | jq -r '.entries[0].node')" != "$(body_of "$(api a GET "/querylog?node=cluster&name=dash-&limit=1")" | jq -r '.entries[0].node')" ]
check "every node answered" [ "$(body_of "$R" | jq '.unreachable_nodes // [] | length')" = 0 ]

echo "== 8b2. per-node views of /system, /filtering, /messages and /system/update"
R=$(api a GET "/system?node=$B_NAME")
check "B's /system through A" [ "$(status_of "$R")" = 200 ]
check "B's version and its lifetime counters" [ "$(body_of "$R" | jq '(.version | length > 0) and .queries_total >= 1 and (.counters_since | length > 0)')" = true ]
R=$(api a GET "/filtering?node=$B_NAME")
check "B's /filtering through A has a revision" [ "$(body_of "$R" | jq 'has("revision")')" = true ]
R=$(api a GET "/system?node=cluster")
check "/system refuses node=cluster" [ "$(status_of "$R")" = 400 ]
R=$(api a GET "/messages?node=cluster")
check "the merged messages are a list" [ "$(body_of "$R" | jq -r type)" = array ]
check "each message names its node" [ "$(body_of "$R" | jq 'all(.[]; (.node | length) > 0)')" = true ]
R=$(api a GET "/system/update?node=$B_NAME")
check "B's update status through A" [ "$(status_of "$R")" = 200 ]
R=$(api a POST "/system/update/check?node=$B_NAME")
check "B's update check through A" bash -c '[ "$1" = 200 ] || [ "$1" = 502 ]' _ "$(status_of "$R")"

echo "== 8b3. assigning a seen address to a group through B"
R=$(api b POST /filtering/groups '{"name":"labgroup"}')
check "group created through B" [ "$(status_of "$R")" = 201 ]
SEEN=$(body_of "$(api b GET /filtering/runtime-clients)" | jq -r '[.[] | select(.queries > 0)] | .[0].ip')
check "B has seen an address" bash -c '[ -n "$1" ] && [ "$1" != null ]' _ "$SEEN"
R=$(api b POST "/filtering/runtime-clients/$SEEN/assign" '{"group":"labgroup"}')
check "the address is assigned through B" [ "$(status_of "$R")" = 201 ]
check "the client has the group" [ "$(body_of "$R" | jq -r .group)" = labgroup ]
R=$(api a GET /filtering/clients)
check "A has the client" [ "$(body_of "$R" | jq --arg ip "$SEEN" '[.[] | select(.ids | index($ip))] | length')" = 1 ]
R=$(api b GET /filtering/clients)
check "B shows it at once" [ "$(body_of "$R" | jq --arg ip "$SEEN" '[.[] | select(.ids | index($ip))] | length')" = 1 ]

echo "== 8c. changing the heartbeat interval and a node's addresses"
R=$(api b PATCH /cluster '{"heartbeat_interval_secs":10}')
check "a secondary cannot set the interval" [ "$(status_of "$R")" = 409 ]
R=$(api a PATCH /cluster '{"heartbeat_interval_secs":10}')
check "the primary sets the interval" [ "$(status_of "$R")" = 200 ]
api b POST /cluster/sync >/dev/null
check "B follows the interval" [ "$(body_of "$(api b GET /cluster)" | jq .heartbeat_interval_secs)" = 10 ]
R=$(api b PATCH /cluster "{\"addresses\":[\"$B_IP\",\"10.89.79.33\"]}")
check "B changes its addresses through A" [ "$(status_of "$R")" = 200 ]
check "A has B's new addresses" [ "$(body_of "$(api a GET /cluster)" | jq -r --arg n "$B_NAME" '.nodes[] | select(.name==$n) | .addresses | length')" = 2 ]
R=$(api b PATCH /cluster "{\"addresses\":[\"$A_IP\"]}")
check "another node's address is refused" [ "$(status_of "$R")" = 409 ]
api b PATCH /cluster "{\"addresses\":[\"$B_IP\"]}" >/dev/null

echo "== 9. node C joins"
check "C joins" [ "$(join c)" = 201 ]
eventually 20 "C serves shared.lab" serves c www.shared.lab 192.0.2.80

echo "== 10. node B leaves and joins again"
R=$(api b POST /cluster/leave)
check "leave accepted" [ "$(status_of "$R")" = 204 ]
R=$(api a GET /cluster)
check "A lists A and C" [ "$(body_of "$R" | jq -c '[.nodes[].name] | sort')" = '["a.cluster.lab","c.cluster.lab"]' ]
R=$(api b GET /zones/shared.lab)
check "B's copy is gone" [ "$(status_of "$R")" = 404 ]
check "B no longer answers for shared.lab" bash -c "! dig +time=2 +tries=1 @127.0.0.1 -p $B_DNS www.shared.lab A | grep -q 'status: NOERROR'"
check "B is in no cluster" not_in_cluster b
check "B joins again" [ "$(join b)" = 201 ]
eventually 20 "B serves shared.lab again" serves b www.shared.lab 192.0.2.80

echo "== 11. A removes B"
B_ID=$(body_of "$(api a GET /cluster)" | jq '.nodes[] | select(.name=="b.cluster.lab") | .id')
R=$(api a DELETE "/cluster/nodes/$B_ID")
check "removal accepted" [ "$(status_of "$R")" = 200 ]
eventually 20 "B left by itself" not_in_cluster b
check "B joins once more" [ "$(join b)" = 201 ]
eventually 20 "B serves shared.lab once more" serves b www.shared.lab 192.0.2.80

echo "== 11b. a signed cluster zone; its keys reach the secondaries"
R=$(api a POST /zones '{"name":"signed.lab","kind":"primary"}')
check "signed.lab created on A" [ "$(status_of "$R")" = 201 ]
api a POST /zones/signed.lab/records '{"name":"www","type":"A","ttl":60,"rdata":"192.0.2.70"}' >/dev/null
R=$(api a POST /zones/signed.lab/dnssec/sign '{"algorithm":"ecdsa"}')
check "signed.lab signed on A" [ "$(status_of "$R")" = 200 ]
KEY_A=$(dig +short +time=2 +tries=1 @127.0.0.1 -p $A_DNS signed.lab DNSKEY | sort)
eventually 30 "B has signed.lab with its DNSKEY" bash -c "[ \"\$(dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS signed.lab DNSKEY | sort)\" = '$KEY_A' ]"
api b POST /cluster/sync >/dev/null
check "B saved the cluster's DNSSEC keys" podman exec netronym-cluster-b test -s /etc/netronym/data/cluster-dnssec-keys.json
check "the copy is private" bash -c "[ \"\$(podman exec netronym-cluster-b stat -c %a /etc/netronym/data/cluster-dnssec-keys.json)\" = 600 ]"

echo "== 12. A goes down; B takes over"
podman stop -t 2 netronym-cluster-a >/dev/null
R=$(api b POST /cluster/promote)
check "promotion without force refused (502)" [ "$(status_of "$R")" = 502 ]
R=$(api b POST "/cluster/promote?force=true")
check "promotion with force" [ "$(status_of "$R")" = 200 ]
echo "  $(body_of "$R" | jq -c '{unsigned_zones, signed_zones, unreachable_nodes, nodes: [.cluster.nodes[] | {name, role}]}')"
check "signed.lab stays signed" [ "$(body_of "$R" | jq -r '.signed_zones | index("signed.lab.") != null')" = true ]
check "B keeps A's DNSKEY" [ "$(dig +short +time=2 +tries=1 @127.0.0.1 -p $B_DNS signed.lab DNSKEY | sort)" = "$KEY_A" ]
R=$(api b POST /zones/signed.lab/records '{"name":"new","type":"A","ttl":60,"rdata":"192.0.2.71"}')
check "record added to signed.lab on B" [ "$(status_of "$R")" = 201 ]
check "B signs it" bash -c "dig +dnssec +time=2 +tries=1 @127.0.0.1 -p $B_DNS new.signed.lab A | grep -q 'RRSIG.*A 13'"
check "B's copy of the keys is gone" bash -c "! podman exec netronym-cluster-b test -e /etc/netronym/data/cluster-dnssec-keys.json"
check "B is the primary" [ "$(body_of "$(api b GET /cluster)" | jq -r .role)" = primary ]
check "shared.lab is a primary zone on B" [ "$(body_of "$(api b GET /zones/shared.lab)" | jq -r .kind)" = primary ]
check "C follows B" [ "$(body_of "$(api c GET /cluster)" | jq -r '.nodes[] | select(.role=="primary") | .name')" = b.cluster.lab ]
R=$(api b POST /zones/shared.lab/records '{"name":"afterpromotion","type":"A","ttl":60,"rdata":"192.0.2.90"}')
check "record added on B" [ "$(status_of "$R")" = 201 ]
eventually 30 "the record reaches C" serves c afterpromotion.shared.lab 192.0.2.90
R=$(api b POST /admin/users '{"username":"erin","password":"erin password"}')
check "user created on B" [ "$(status_of "$R")" = 201 ]
eventually 20 "the user reaches C" bash -c "curl -ks https://127.0.0.1:$C_WEB/api/v1/admin/users/erin -H 'authorization: Bearer $(cat "$WORK/c.token")' -o /dev/null -w '%{http_code}' | grep -q 200"
NS_B=$(dns b cluster.lab NS)
check "B names itself in the cluster zone" bash -c "grep -q b.cluster.lab <<<'$NS_B' && ! grep -q a.cluster.lab <<<'$NS_B'"

echo "== 13. B goes down; C leaves by force"
podman stop -t 2 netronym-cluster-b >/dev/null
R=$(api c POST /cluster/leave)
check "leave without force refused (502)" [ "$(status_of "$R")" = 502 ]
R=$(api c POST "/cluster/leave?force=true")
check "leave with force" [ "$(status_of "$R")" = 204 ]
check "C is in no cluster" not_in_cluster c
check "C's copies are gone" [ "$(status_of "$(api c GET /zones/shared.lab)")" = 404 ]

if [ "$FAILED" != 0 ]; then
  echo "== node A log"; podman logs netronym-cluster-a 2>&1 | tail -40
  echo "== node B log"; podman logs netronym-cluster-b 2>&1 | tail -40
  echo "== node C log"; podman logs netronym-cluster-c 2>&1 | tail -40
  exit 1
fi
echo "== all cluster interop checks passed"
