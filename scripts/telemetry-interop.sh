#!/usr/bin/env bash
# dnstap and OpenTelemetry interoperability check, against the real tools:
#   1. golang-dnstap (`dnstap`, built in a golang container) reads Netronym's dnstap stream over a
#      Unix socket and over TCP: CLIENT_QUERY and CLIENT_RESPONSE for UDP and TCP queries, the
#      identity, and a reader that goes away and comes back (Netronym reconnects, 1 s doubling
#      to 30 s).
#   2. The OpenTelemetry Collector receives OTLP/HTTP protobuf from Netronym and prints it
#      (debug exporter): the metrics (a Sum, a Gauge and a Histogram converted from /metrics) and a
#      log record per query (`[otlp] logs = true`, with `[log_export]` empty).
# Needs podman (network access for the images and `go install`) and dig on the host. All
# containers use the host network: Netronym answers on 127.0.0.1:25353, the TCP dnstap reader
# listens on 127.0.0.1:16000 and the collector on 127.0.0.1:14318. The work directory is under
# target/.
# Usage: scripts/telemetry-interop.sh        (NO_BUILD=1 reuses target/release/netronymd)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DNS=25353; DNSTAP_TCP=16000; OTLP=14318
ZONE=telemetry.example
GO_IMAGE=docker.io/library/golang:1-bookworm
OTEL_IMAGE=docker.io/otel/opentelemetry-collector:latest
NAMES=(netronym-telemetry-unix netronym-telemetry-tcp netronym-telemetry-otel netronym-telemetry-netronym)
mkdir -p "$ROOT/target"
WORK="$(mktemp -d "$ROOT/target/telemetry-interop.XXXXXX")"
cleanup() { podman rm -f "${NAMES[@]}" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
command -v dig >/dev/null || { echo "dig is required"; exit 1; }

FAILED=0
pass() { echo "  ok   $*"; }
fail() { echo "  FAIL $*"; FAILED=1; }

# wait_for FILE PATTERN SECONDS: succeeds once FILE has a line matching PATTERN (fixed string).
wait_for() {
  local file=$1 pattern=$2 seconds=$3
  for _ in $(seq "$seconds"); do
    grep -qF -- "$pattern" "$file" 2>/dev/null && return 0
    sleep 1
  done
  return 1
}
# check FILE PATTERN WHAT: a pass/fail line.
check() {
  if grep -qF -- "$2" "$1" 2>/dev/null; then pass "$3"; else fail "$3 (no \"$2\" in $(basename "$1"))"; fi
}

if [ "${NO_BUILD:-0}" != 1 ]; then
  echo "== building Netronym"
  "$ROOT/scripts/cargo.sh" build --release --bin netronymd
fi

# A dnstap reader: start_reader NAME "-u /work/x.sock | -l 127.0.0.1:16000" OUTPUT-FILE.
start_reader() {
  podman rm -f "$1" >/dev/null 2>&1 || true
  podman run -d --name "$1" --network host -v "$WORK":/work:z -v netronym-interop-go:/go \
    "$GO_IMAGE" sh -c "[ -x /go/bin/dnstap ] || go install github.com/dnstap/golang-dnstap/dnstap@latest >/work/$1.install 2>&1; exec /go/bin/dnstap $2 -y -w /work/$3" >/dev/null
}

start_netronym() { # the [dnstap] line
  podman rm -f netronym-telemetry-netronym >/dev/null 2>&1 || true
  cat > "$WORK/netronym.toml" <<CONF
listen = ["127.0.0.1:$DNS"]
data_dir = "/work/data"
server_domain = "telemetry.netronym.example"
[recursion]
mode = "deny"
[query_log]
enabled = true
[log_export]
queue = 1000
[dnstap]
$1
[otlp]
endpoint = "http://127.0.0.1:$OTLP"
headers = { X-Interop = "1" }
interval_secs = 5
logs = true
[[zone]]
name = "$ZONE"
file = "telemetry.zone"
CONF
  podman run -d --name netronym-telemetry-netronym --network host \
    -v "$ROOT/target/release/netronymd":/usr/local/bin/netronymd:ro,z -v "$WORK":/work:z \
    docker.io/library/debian:bookworm-slim netronymd --config /work/netronym.toml >/dev/null
  for _ in $(seq 30); do
    dig @127.0.0.1 -p "$DNS" +time=1 +tries=1 +short "www.$ZONE" A 2>/dev/null | grep -q . && return 0
    sleep 1
  done
  echo "Netronym did not answer"; podman logs netronym-telemetry-netronym 2>&1 | tail -20; exit 1
}

queries() { # NAME: three queries over UDP and three over TCP
  for _ in 1 2 3; do
    dig @127.0.0.1 -p "$DNS" +notcp +time=2 +tries=1 +short "$1" A >/dev/null
    dig @127.0.0.1 -p "$DNS" +tcp +time=2 +tries=1 +short "$1" A >/dev/null
  done
}

cat > "$WORK/telemetry.zone" <<ZONE
\$TTL 300
@   SOA ns hostmaster 1 3600 600 86400 300
@   NS  ns
ns  A   192.0.2.53
www A   192.0.2.80
ZONE
cat > "$WORK/otel.yaml" <<CONF
receivers:
  otlp:
    protocols:
      http:
        endpoint: 127.0.0.1:$OTLP
exporters:
  debug:
    verbosity: detailed
service:
  pipelines:
    metrics:
      receivers: [otlp]
      exporters: [debug]
    logs:
      receivers: [otlp]
      exporters: [debug]
CONF
mkdir -p "$WORK/data"

echo "== starting the dnstap reader (Unix socket; the first run builds it, about a minute)"
start_reader netronym-telemetry-unix "-u /work/dnstap.sock" unix.yaml
for _ in $(seq 300); do [ -S "$WORK/dnstap.sock" ] && break; sleep 1; done
[ -S "$WORK/dnstap.sock" ] || { echo "the dnstap reader did not start"; podman logs netronym-telemetry-unix 2>&1 | tail; exit 1; }

echo "== starting the OpenTelemetry Collector"
podman run -d --name netronym-telemetry-otel --network host -v "$WORK/otel.yaml":/etc/otelcol/config.yaml:ro,z \
  "$OTEL_IMAGE" --config /etc/otelcol/config.yaml >/dev/null
for _ in $(seq 60); do (exec 3<>"/dev/tcp/127.0.0.1/$OTLP") 2>/dev/null && break; sleep 1; done

echo "== Netronym -> dnstap (Unix socket) and the collector"
start_netronym 'socket = "/work/dnstap.sock"'
queries "www.$ZONE"
if wait_for "$WORK/unix.yaml" "www.$ZONE" 20; then pass "the reader received the queries"; else fail "nothing reached the Unix reader"; fi
sleep 1
U="$WORK/unix.yaml"
check "$U" "type: CLIENT_QUERY" "CLIENT_QUERY"
check "$U" "type: CLIENT_RESPONSE" "CLIENT_RESPONSE"
check "$U" "socket_protocol: UDP" "socket_protocol UDP"
check "$U" "socket_protocol: TCP" "socket_protocol TCP"
check "$U" "identity:" "identity"
check "$U" "telemetry.netronym.example" "identity is server_domain"
check "$U" "socket_family: INET" "socket_family INET"
check "$U" "query_address: 127.0.0.1" "query_address"

echo "== waiting for an OTLP export (5 s interval)"
podman logs netronym-telemetry-otel >"$WORK/otel.log" 2>&1 || true
wait_for_otel() { podman logs netronym-telemetry-otel >"$WORK/otel.log" 2>&1 || true; grep -qF -- "$1" "$WORK/otel.log"; }
for _ in $(seq 40); do wait_for_otel "dns.question.name" && wait_for_otel "netronym_response_seconds" && break; sleep 1; done
podman logs netronym-telemetry-otel >"$WORK/otel.log" 2>&1 || true
O="$WORK/otel.log"
check "$O" "Name: netronym_queries_total" "metric netronym_queries_total"
check "$O" "DataType: Sum" "a Sum"
check "$O" "IsMonotonic: true" "monotonic"
check "$O" "AggregationTemporality: Cumulative" "cumulative"
check "$O" "DataType: Gauge" "a Gauge"
check "$O" "Name: netronym_response_seconds" "metric netronym_response_seconds"
check "$O" "DataType: Histogram" "a Histogram"
check "$O" "service.name: Str(netronym)" "resource service.name"
check "$O" "host.name: Str(telemetry.netronym.example)" "resource host.name"
check "$O" "Name: netronym_dnstap_messages_total" "dnstap metrics present"
check "$O" "Name: netronym_otlp_exports_total" "otlp export metrics present"
check "$O" "dns.question.name: Str(www.$ZONE)" "log record dns.question.name"
check "$O" "client.address: Str(127.0.0.1)" "log record client.address"

echo "== Netronym -> dnstap (TCP)"
start_reader netronym-telemetry-tcp "-l 127.0.0.1:$DNSTAP_TCP" tcp.yaml
for _ in $(seq 60); do (exec 3<>"/dev/tcp/127.0.0.1/$DNSTAP_TCP") 2>/dev/null && break; sleep 1; done
start_netronym "address = \"127.0.0.1:$DNSTAP_TCP\""
# The writer connects within a second; queries before that are dropped, so wait first.
sleep 3
queries "www.$ZONE"
wait_for "$WORK/tcp.yaml" "www.$ZONE" 20 || true
sleep 1
T="$WORK/tcp.yaml"
check "$T" "type: CLIENT_QUERY" "TCP reader: CLIENT_QUERY"
check "$T" "type: CLIENT_RESPONSE" "TCP reader: CLIENT_RESPONSE"
check "$T" "socket_protocol: UDP" "TCP reader: socket_protocol UDP"
check "$T" "socket_protocol: TCP" "TCP reader: socket_protocol TCP"
check "$T" "www.$ZONE" "TCP reader: the name"

echo "== the reader goes away and comes back"
podman rm -f netronym-telemetry-tcp >/dev/null
sleep 2
for i in 1 2 3 4 5; do dig @127.0.0.1 -p "$DNS" +time=2 +tries=1 +short "gone$i.$ZONE" A >/dev/null; done
start_reader netronym-telemetry-tcp "-l 127.0.0.1:$DNSTAP_TCP" tcp2.yaml
# Netronym retries with a backoff of at most 30 s and drops what comes meanwhile: keep asking.
back=0
for i in $(seq 18); do
  dig @127.0.0.1 -p "$DNS" +time=2 +tries=1 +short "back$i.$ZONE" A >/dev/null
  if grep -qE "back[0-9]+\.$ZONE" "$WORK/tcp2.yaml" 2>/dev/null; then back=1; break; fi
  sleep 2
done
if [ "$back" = 1 ]; then pass "a query arrived after the reader came back"; else fail "no query arrived after the reader came back"; fi

if [ "$FAILED" -ne 0 ]; then
  echo "telemetry interop: FAILURES"
  echo "-- netronym log"; podman logs netronym-telemetry-netronym 2>&1 | tail -15
  exit 1
fi
echo "telemetry interop: all checks passed"
