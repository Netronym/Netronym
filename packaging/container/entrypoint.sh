#!/bin/sh
# Started as root (the default): makes the configuration and data folders the netronym user's,
# then runs netronymd as that user, keeping only the rights to bind ports below 1024 (DNS 53,
# DHCP 67, HTTPS 443; so host networking works too) and to send pings (the DHCP ping check),
# when the container has them. Started with --user, or NETRONYM_RUN_AS_ROOT=1: runs as is.
set -e
if [ "$(id -u)" = 0 ] && [ "${NETRONYM_RUN_AS_ROOT:-}" != 1 ]; then
  for d in /etc/netronym "${NETRONYM_DATA_DIR:-/var/lib/netronym}"; do
    mkdir -p "$d"
    # Only what isn't the user's already, so a large data folder is not walked every start.
    find "$d" \( ! -user netronym -o ! -group netronym \) -exec chown netronym:netronym {} +
  done
  bounding=$(sed -n 's/^CapBnd:[[:space:]]*//p' /proc/self/status)
  caps=""
  # CAP_NET_BIND_SERVICE is bit 10, CAP_NET_RAW bit 13.
  [ $(( 0x$bounding >> 10 & 1 )) = 1 ] && caps="$caps,+net_bind_service"
  [ $(( 0x$bounding >> 13 & 1 )) = 1 ] && caps="$caps,+net_raw"
  exec setpriv --reuid=netronym --regid=netronym --init-groups \
    --inh-caps="-all$caps" --ambient-caps="-all$caps" --bounding-set="-all$caps" \
    --no-new-privs netronymd "$@"
fi
exec netronymd "$@"
