#!/bin/sh
# On the load generator: the upstream the servers forward to (Netronym, authoritative for
# up.test on port 5300) and the block list over HTTP (port 8000).
set -eu
B=/root/bench
pkill -f 'netronymd --config /root/up' 2>/dev/null || true
pkill -f 'http.server 8000' 2>/dev/null || true
sleep 1
rm -rf /root/up && mkdir -p /root/up
cat > /root/up/netronym.toml <<CFG
listen = ["0.0.0.0:5300"]
data_dir = "/root/up/data"
[http]
listen = []
[query_log]
enabled = false
[[zone]]
name = "up.test"
file = "$B/up.test.zone"
CFG
NETRONYM_LOG=warn setsid /usr/local/bin/netronymd --config /root/up/netronym.toml >/root/up/log 2>&1 < /dev/null &
cd $B && setsid python3 -m http.server 8000 --bind 0.0.0.0 >/dev/null 2>&1 < /dev/null &
for _ in $(seq 60); do dig +short +time=1 +tries=1 @127.0.0.1 -p 5300 h1.up.test A | grep -q . && exit 0; sleep 0.5; done
echo "upstream did not start" >&2; exit 1
