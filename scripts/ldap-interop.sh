#!/usr/bin/env bash
# LDAP logins against a real OpenLDAP (osixia/openldap, memberOf overlay) on a podman network:
#   1. A directory user in a mapped group signs up with their directory password and gets the
#      mapped role; a wrong password is refused.
#   2. A directory user in no mapped group is refused (sign-up only for mapped users).
#   3. StartTLS and LDAPS (the server's self-signed certificate, accepted with
#      ignore_tls_errors) work too.
#   4. With the directory down, directory users get a clear error; the local administrator
#      still logs in.
# Needs podman, curl and jq on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET=netronym-ldap; SUBNET=10.89.78.0/24; LDAP_IP=10.89.78.2; NODE_IP=10.89.78.3; WEB=25480
IMAGE="${NETRONYM_LDAP_IMAGE:-docker.io/osixia/openldap:1.5.0}"
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f netronym-ldap-server netronym-ldap-node >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
for t in curl jq; do command -v $t >/dev/null || { echo "$t is required"; exit 1; }; done
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"
podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null

echo "== starting OpenLDAP"
podman run -d --name netronym-ldap-server --network "$NET" --ip "$LDAP_IP" \
  -e LDAP_ORGANISATION=Lab -e LDAP_DOMAIN=example.org -e LDAP_ADMIN_PASSWORD=adminpw \
  -e LDAP_TLS_VERIFY_CLIENT=never "$IMAGE" >/dev/null
for _ in $(seq 60); do
  podman exec netronym-ldap-server ldapsearch -x -H ldap://localhost -b dc=example,dc=org \
    -D cn=admin,dc=example,dc=org -w adminpw -s base >/dev/null 2>&1 && break
  sleep 1
done
cat > "$WORK/people.ldif" <<'LDIF'
dn: ou=people,dc=example,dc=org
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=example,dc=org
objectClass: organizationalUnit
ou: groups

dn: uid=alice,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: Example
displayName: Alice Example
userPassword: alice directory pw

dn: uid=bob,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: bob
cn: Bob
sn: Example
userPassword: bob directory pw

dn: cn=dns-admins,ou=groups,dc=example,dc=org
objectClass: groupOfUniqueNames
cn: dns-admins
uniqueMember: uid=alice,ou=people,dc=example,dc=org
LDIF
podman cp "$WORK/people.ldif" netronym-ldap-server:/tmp/people.ldif
podman exec netronym-ldap-server ldapadd -x -H ldap://localhost -D cn=admin,dc=example,dc=org \
  -w adminpw -f /tmp/people.ldif >/dev/null
check "alice has memberOf" bash -c "podman exec netronym-ldap-server ldapsearch -x -H ldap://localhost \
  -D cn=admin,dc=example,dc=org -w adminpw -b ou=people,dc=example,dc=org '(uid=alice)' memberOf | grep -q 'memberOf: cn=dns-admins'"

PASSWORD="ldap interop password"
# start_node TLS PORT: netronymd with [http.ldap] over TLS mode TLS on PORT.
start_node() {
  podman rm -f netronym-ldap-node >/dev/null 2>&1 || true
  rm -rf "$WORK/node"; mkdir -p "$WORK/node"
  cat > "$WORK/node/netronym.toml" <<TOML
listen = ["127.0.0.1:53"]
data_dir = "data"
[http]
listen = ["0.0.0.0:8053"]
[http.ldap]
enabled = true
server = "$LDAP_IP"
port = $2
tls = "$1"
ignore_tls_errors = true
bind_dn = "cn=admin,dc=example,dc=org"
bind_password = "adminpw"
search_base = "dc=example,dc=org"
user_filter = "(uid={username})"
allow_signup = true
group_map = { "dns-admins" = "Administrators" }
[filtering]
hosts_files = []
TOML
  podman run -d --name netronym-ldap-node --network "$NET" --ip "$NODE_IP" \
    -p 127.0.0.1:$WEB:8053/tcp -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK/node":/etc/netronym:Z \
    docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
  for _ in $(seq 50); do curl -s "http://127.0.0.1:$WEB/api/v1/status" >/dev/null && break; sleep 0.2; done
  local code=""
  for _ in $(seq 50); do
    code=$(podman logs netronym-ldap-node 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/.*setup_code=\([A-Z0-9]*\).*/\1/p' | head -1)
    [ -n "$code" ] && break; sleep 0.2
  done
  curl -sf "http://127.0.0.1:$WEB/api/v1/setup" -H 'content-type: application/json' \
    -d "{\"setup_code\":\"$code\",\"username\":\"admin\",\"password\":\"$PASSWORD\"}" >/dev/null
}
# login USER PASSWORD: prints the HTTP status, keeps the body in $WORK/login.json.
login() {
  curl -s -o "$WORK/login.json" -w '%{http_code}' "http://127.0.0.1:$WEB/api/v1/session" \
    -H 'content-type: application/json' -d "{\"username\":\"$1\",\"password\":\"$2\",\"cookie\":false}"
}
admin_token() {
  login admin "$PASSWORD" >/dev/null; jq -r .token "$WORK/login.json"
}

echo "== 1. plain LDAP: sign-up with the mapped role"
start_node none 389
check "alice logs in with her directory password" [ "$(login alice 'alice directory pw')" = 200 ]
TOKEN=$(admin_token)
U=$(curl -s "http://127.0.0.1:$WEB/api/v1/admin/users/alice" -H "authorization: Bearer $TOKEN")
check "alice is an LDAP user in Administrators" [ "$(jq -c '[.source, .groups, .display_name]' <<<"$U")" = '["ldap",["Administrators"],"Alice Example"]' ]
check "a wrong password is refused" [ "$(login alice 'wrong password')" = 401 ]
check "an unknown user is refused" [ "$(login nobody 'whatever pw')" = 401 ]

echo "== 2. no mapped group, no account"
check "bob is refused" [ "$(login bob 'bob directory pw')" = 403 ]
check "the reason says why" grep -q "none of the mapped groups" "$WORK/login.json"

echo "== 3. StartTLS and LDAPS"
start_node starttls 389
check "StartTLS login" [ "$(login alice 'alice directory pw')" = 200 ]
start_node ldaps 636
check "LDAPS login" [ "$(login alice 'alice directory pw')" = 200 ]

echo "== 4. the directory goes down"
podman stop -t 2 netronym-ldap-server >/dev/null
check "a directory user gets 502" [ "$(login alice 'alice directory pw')" = 502 ]
check "the local administrator still logs in" [ "$(login admin "$PASSWORD")" = 200 ]

if [ "$FAILED" != 0 ]; then
  echo "== node log"; podman logs netronym-ldap-node 2>&1 | tail -30
  exit 1
fi
echo "== all LDAP interop checks passed"
