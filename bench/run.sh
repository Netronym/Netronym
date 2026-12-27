#!/usr/bin/env bash
# Benchmarks Netronym against Technitium DNS Server with dnsperf on two Proxmox LXCs (see
# docs/PERFORMANCE.md): LOAD runs dnsperf, the upstream and the block list; SRV runs one server
# at a time. Results go to bench/results/<date>.md.
#   NODE=root@pve LOAD=7700 SRV=7701 LOAD_IP=192.0.2.10 SRV_IP=192.0.2.11 bench/run.sh
# (or put them in ignore_bench.env in the checkout; ignore_* files are not committed)
# REPS (3) runs per scenario, SECONDS_PER_RUN (15). The binaries must already be in the LXCs:
# /usr/local/bin/netronymd on both, Technitium in /opt/technitium with .NET in /opt/dotnet.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
[ -f "$ROOT/ignore_bench.env" ] && . "$ROOT/ignore_bench.env"
: "${NODE:?set NODE}" "${LOAD:?set LOAD (container ID)}" "${SRV:?set SRV (container ID)}"
: "${LOAD_IP:?set LOAD_IP}" "${SRV_IP:?set SRV_IP}"
SERVERS="${SERVERS:-netronym netronym-nolog technitium}"   # also: netronym-base
SCENARIOS="${SCENARIOS:-auth nx cache block}"
REPS="${REPS:-3}"; DUR="${SECONDS_PER_RUN:-15}"   # at least 10 (CPU is sampled mid-run)
CLIENTS="${CLIENTS:-32}"; THREADS="${THREADS:-4}"; OUTSTANDING="${OUTSTANDING:-500}"
OUT="$ROOT/bench/results"; mkdir -p "$OUT"
STAMP=$(date +%Y-%m-%d_%H%M); RAW="$OUT/$STAMP.csv"; MD="$OUT/$STAMP.md"

# lx ID COMMAND: runs COMMAND with sh in the container.
lx() { ssh -o BatchMode=yes "$NODE" "pct exec $1 -- sh -c $(printf %q "$2")"; }
push() { # push ID FILE...: into /root/bench
  local id="$1"; shift
  scp -q -o BatchMode=yes "$@" "$NODE:/tmp/" 
  for f in "$@"; do ssh -o BatchMode=yes "$NODE" "pct push $id /tmp/$(basename "$f") /root/bench/$(basename "$f") --perms 0755 && rm -f /tmp/$(basename "$f")"; done
}

echo "== preparing"
for id in "$LOAD" "$SRV"; do lx "$id" "mkdir -p /root/bench"; push "$id" "$ROOT"/bench/{gen.py,srv.sh,load.sh}; done
lx "$LOAD" "cd /root/bench && python3 gen.py >/dev/null"
lx "$SRV" "cd /root/bench && python3 gen.py >/dev/null"
lx "$LOAD" "/root/bench/load.sh"
lx "$SRV" "/root/bench/srv.sh stop" || true

echo "server,scenario,rep,qps,avg_latency_ms,lost_pct,cpu_cores,rss_mib" > "$RAW"
for server in $SERVERS; do
  echo "== $server"
  lx "$SRV" "LOAD=$LOAD_IP /root/bench/srv.sh start $server"
  # Fill the cache (and let the filter list settle).
  lx "$LOAD" "dnsperf -s $SRV_IP -d /root/bench/q-warm.txt -n 1 -c 8 -q 200 >/dev/null 2>&1"
  for sc in $SCENARIOS; do
    for rep in $(seq "$REPS"); do
      # CPU over the middle of the run, sampled on the server.
      cpufile=$(mktemp)
      ( sleep 3; lx "$SRV" "/root/bench/srv.sh cpuover $((DUR - 6))" > "$cpufile" ) &
      cpupid=$!
      res=$(lx "$LOAD" "dnsperf -s $SRV_IP -d /root/bench/q-$sc.txt -l $DUR -c $CLIENTS -T $THREADS -q $OUTSTANDING 2>&1")
      wait $cpupid; cores=$(cat "$cpufile"); rm -f "$cpufile"
      rss=$(lx "$SRV" "/root/bench/srv.sh rss")
      qps=$(sed -n 's/.*Queries per second: *\([0-9.]*\).*/\1/p' <<<"$res")
      lat=$(sed -n 's/.*Average Latency (s): *\([0-9.]*\).*/\1/p' <<<"$res")
      lost=$(sed -n 's/.*Queries lost: *[0-9]* (\([0-9.]*\)%).*/\1/p' <<<"$res")
      line="$server,$sc,$rep,$qps,$(awk -v l="$lat" 'BEGIN{printf "%.3f", l*1000}'),$lost,$cores,$((rss / 1024))"
      echo "  $line"; echo "$line" >> "$RAW"
    done
  done
  lx "$SRV" "/root/bench/srv.sh stop"
done

# Medians per server and scenario.
{
  echo "# Benchmark $STAMP"
  echo
  echo "dnsperf: $CLIENTS clients, $THREADS threads, $OUTSTANDING outstanding, ${DUR}s runs; median of $REPS."
  echo
  echo "| Server | Scenario | QPS | Avg latency (ms) | Lost % | Server CPU (cores) | RSS (MiB) |"
  echo "| --- | --- | ---: | ---: | ---: | ---: | ---: |"
  for server in $SERVERS; do for sc in $SCENARIOS; do
    awk -F, -v s="$server" -v c="$sc" '$1==s && $2==c {print}' "$RAW" | sort -t, -k4 -n \
      | awk -F, -v n="$REPS" 'NR==int((n+1)/2) {printf "| %s | %s | %.0f | %s | %s | %s | %s |\n", $1, $2, $4, $5, $6, $7, $8}'
  done; done
} > "$MD"
cat "$MD"
