#!/bin/sh
# On the server container: start or stop one server under test.
#   srv.sh start netronym|netronym-nolog|netronym-base|technitium   srv.sh stop   srv.sh pid
#   (netronym-base runs /usr/local/bin/netronymd-base, an earlier build to compare with)
#   srv.sh cpu   (the server's user+system CPU ticks)     srv.sh rss   (resident KiB)
set -eu
# LOAD: the load generator's address (bench/run.sh passes it).
LOAD="${LOAD:-}"
B=/root/bench
pidof_srv() { pgrep -f 'netronymd(-base)? --config /root/nb|DnsServerApp.dll' | head -1; }
case "$1" in
  stop)
    p=$(pidof_srv || true); [ -n "$p" ] && kill "$p" && sleep 2; pkill -9 -f 'netronymd(-base)? --config /root/nb|DnsServerApp.dll' 2>/dev/null || true
    rm -rf /root/nb /etc/dns ;;
  pid) pidof_srv ;;
  cpu) awk '{print $14+$15}' /proc/"$(pidof_srv)"/stat ;;
  # cpuover SECONDS: CPU cores the server used over the next SECONDS (sampled here, so the
  # measurement has no ssh overhead).
  cpuover)
    p=$(pidof_srv); a=$(awk '{print $14+$15}' /proc/"$p"/stat); sleep "$2"
    b=$(awk '{print $14+$15}' /proc/"$p"/stat); awk -v a="$a" -v b="$b" -v d="$2" 'BEGIN{printf "%.2f", (b-a)/100/d}' ;;
  rss) awk '/VmRSS/{print $2}' /proc/"$(pidof_srv)"/status ;;
  start)
    [ -n "$LOAD" ] || { echo "srv.sh: set LOAD to the load generator's address" >&2; exit 2; }
    mkdir -p /root/nb
    case "$2" in
      netronym|netronym-nolog|netronym-base)
        log=true; [ "$2" = netronym-nolog ] && log=false
        bin=/usr/local/bin/netronymd; [ "$2" = netronym-base ] && bin=/usr/local/bin/netronymd-base
        cat > /root/nb/netronym.toml <<CFG
listen = ["0.0.0.0:53"]
data_dir = "/root/nb/data"
[recursion]
mode = "allow"
[forwarding]
forwarders = ["$LOAD:5300"]
[cache]
maximum_entries = 100000
save = false
[http]
listen = ["127.0.0.1:8053"]
[query_log]
enabled = $log
[rate_limit]
bypass = ["$LOAD"]
[[filtering.filter_list]]
id = 1
url = "http://$LOAD:8000/block.txt"
[[zone]]
name = "bench.test"
file = "$B/bench.test.zone"
CFG
        NETRONYM_LOG=warn setsid "$bin" --config /root/nb/netronym.toml >/root/nb/log 2>&1 < /dev/null &
        ;;
      technitium)
        mkdir -p /etc/dns
        DNS_SERVER_ADMIN_PASSWORD=bench DNS_SERVER_RECURSION=Allow DNS_SERVER_FORWARDERS="$LOAD:5300" \
          DNS_SERVER_BLOCK_LIST_URLS="http://$LOAD:8000/block.txt" DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1 \
          setsid /opt/dotnet/dotnet /opt/technitium/DnsServerApp.dll /etc/dns >/root/nb/log 2>&1 < /dev/null &
        A=http://127.0.0.1:5380/api
        for _ in $(seq 120); do T=$(curl -sf "$A/user/login?user=admin&pass=bench" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'); [ -n "$T" ] && break; sleep 0.5; done
        curl -sf "$A/settings/set?token=$T&cacheMaximumEntries=100000&qpmLimitBypassList=$LOAD" >/dev/null
        curl -sf "$A/zones/create?token=$T&zone=bench.test&type=Primary" >/dev/null
        curl -sf -X POST -H 'content-type: text/plain' --data-binary @"$B/bench.test.zone" \
          "$A/zones/import?token=$T&zone=bench.test&overwrite=true" | grep -q '"status":"ok"'
        ;;
    esac
    # Ready when the zone answers and the block list is loaded.
    for _ in $(seq 240); do
      dig +short +time=1 +tries=1 @127.0.0.1 h1.bench.test A | grep -q . \
        && dig +time=1 +tries=1 @127.0.0.1 ad0.tracker0.example A | grep -qE 'EDE: 15|^ad0.*0\.0\.0\.0$' && exit 0
      sleep 0.5
    done
    echo "server did not become ready" >&2; tail -20 /root/nb/log >&2; exit 1 ;;
esac
