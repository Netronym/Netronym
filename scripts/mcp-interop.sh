#!/usr/bin/env bash
# The MCP server against the official MCP Inspector CLI (a real client, Streamable HTTP):
# lists the tools, reads with a read tool and changes something with a write tool.
# Needs podman and jq on the host.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NET=netronym-mcp; SUBNET=10.89.76.0/24; NODE_IP=10.89.76.2
NODE_IMAGE="${NETRONYM_NODE_IMAGE:-docker.io/library/node:22-bookworm-slim}"
INSPECTOR="${NETRONYM_MCP_INSPECTOR:-@modelcontextprotocol/inspector@0.17.2}"
WORK="$(mktemp -d)"
cleanup() {
  podman rm -f netronym-mcp-node >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT
command -v jq >/dev/null || { echo "jq is required"; exit 1; }
FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }
check() { local what="$1"; shift; if "$@"; then pass "$what"; else fail "$what"; fi; }

echo "== building Netronym"
"$ROOT/scripts/cargo.sh" build --release --bin netronymd
BIN="$ROOT/target/release/netronymd"
podman network rm "$NET" >/dev/null 2>&1 || true
podman network create --subnet "$SUBNET" "$NET" >/dev/null

mkdir -p "$WORK/node"
cat > "$WORK/node/netronym.toml" <<TOML
listen = ["127.0.0.1:53"]
data_dir = "data"
[http]
listen = ["0.0.0.0:8053"]
[recursion]
mode = "deny"
[filtering]
hosts_files = []
rules = ["||ads.test^"]
TOML
podman run -d --name netronym-mcp-node --network "$NET" --ip "$NODE_IP" \
  -v "$BIN":/usr/local/bin/netronymd:ro,Z -v "$WORK/node":/etc/netronym:z \
  docker.io/library/debian:bookworm-slim netronymd --config /etc/netronym/netronym.toml >/dev/null
code=""
for _ in $(seq 50); do
  code=$(podman logs netronym-mcp-node 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | sed -n 's/.*setup_code=\([A-Z0-9]*\).*/\1/p' | head -1)
  [ -n "$code" ] && break; sleep 0.2
done
# client SCRIPT: a node container on the network (npm cache kept across runs).
client() {
  podman run --rm --network "$NET" -v "$WORK":/w:z -v netronym-npm-cache:/root/.npm "$NODE_IMAGE" sh -c "$1"
}
client "node -e \"
  const b = (o) => ({method: 'POST', headers: {'content-type': 'application/json'}, body: JSON.stringify(o)});
  (async () => {
    await fetch('http://$NODE_IP:8053/api/v1/setup', b({setup_code: '$code', username: 'admin', password: 'mcp interop password'}));
    const r = await fetch('http://$NODE_IP:8053/api/v1/session', b({username: 'admin', password: 'mcp interop password', cookie: false}));
    const s = await r.json();
    const t = await fetch('http://$NODE_IP:8053/api/v1/session/tokens', {method: 'POST', headers: {'content-type': 'application/json', authorization: 'Bearer ' + s.token}, body: JSON.stringify({name: 'inspector'})});
    require('fs').writeFileSync('/w/token', (await t.json()).token);
  })();
\""
TOKEN=$(cat "$WORK/token")
check "an API token for the assistant" [ -n "$TOKEN" ]
inspect() {
  client "npx -y $INSPECTOR --cli http://$NODE_IP:8053/api/v1/mcp --transport http --header 'Authorization: Bearer $TOKEN' $1" 2>"$WORK/err" || { cat "$WORK/err" >&2; return 1; }
}

echo "== the MCP Inspector"
inspect "--method tools/list" > "$WORK/tools.json" || true
check "it lists the tools" [ "$(jq '[.tools[].name] | index("check_domain") != null' "$WORK/tools.json" 2>/dev/null)" = true ]
check "with input schemas" [ "$(jq -r '.tools[] | select(.name=="block_domain") | .inputSchema.required[0]' "$WORK/tools.json" 2>/dev/null)" = domain ]
inspect "--method tools/call --tool-name check_domain --tool-arg name=x.ads.test" > "$WORK/check.json" || true
check "a read tool answers" [ "$(jq '.structuredContent.blocked' "$WORK/check.json" 2>/dev/null)" = true ]
inspect "--method tools/call --tool-name block_domain --tool-arg domain=tracker.test" > "$WORK/block.json" || true
check "a write tool changes the server" [ "$(jq '.isError' "$WORK/block.json" 2>/dev/null)" = false ]
inspect "--method tools/call --tool-name check_domain --tool-arg name=www.tracker.test" > "$WORK/check2.json" || true
check "the change is in effect" [ "$(jq '.structuredContent.blocked' "$WORK/check2.json" 2>/dev/null)" = true ]

if [ "$FAILED" != 0 ]; then
  for f in tools check block check2; do echo "== $f"; head -c 600 "$WORK/$f.json" 2>/dev/null; echo; done
  echo "== node log"; podman logs netronym-mcp-node 2>&1 | tail -20
  exit 1
fi
echo "== all MCP interop checks passed"
