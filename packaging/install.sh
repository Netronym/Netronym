#!/bin/sh
# Installs Netronym from this release folder (the extracted netronym-*-linux-*.tar.gz):
# netronymd into /usr/local/bin, the systemd service, and the netronym user; then starts it.
#   sudo ./install.sh              install or upgrade, enable and (re)start the service
#   sudo ./install.sh --no-start   install without enabling or starting
#   sudo ./install.sh --uninstall  remove the program and service (keeps /etc/netronym and
#                                  /var/lib/netronym; add --purge to remove them too)
set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
BIN=/usr/local/bin/netronymd
UNIT=/etc/systemd/system/netronym.service
start=1 uninstall=0 purge=0
for a in "$@"; do
  case "$a" in
    --no-start) start=0 ;;
    --uninstall) uninstall=1 ;;
    --purge) purge=1 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "unknown option $a" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "run as root (sudo $0)" >&2; exit 1; }
have_systemd() { [ -d /run/systemd/system ]; }

if [ $uninstall = 1 ]; then
  if have_systemd; then
    systemctl disable --now netronym.service 2>/dev/null || true
  fi
  rm -f "$UNIT" "$BIN" /etc/sysusers.d/netronym.conf
  have_systemd && systemctl daemon-reload
  if [ $purge = 1 ]; then
    rm -rf /etc/netronym /var/lib/netronym /var/log/netronym /etc/default/netronym
    userdel netronym 2>/dev/null || true
    echo "Netronym, its configuration and its data are removed."
  else
    echo "Netronym is removed; /etc/netronym and /var/lib/netronym are kept (--purge removes them)."
  fi
  exit 0
fi

[ -x "$HERE/netronymd" ] || { echo "$HERE/netronymd is missing: run install.sh from the release folder" >&2; exit 1; }
"$HERE/netronymd" --help >/dev/null 2>&1 || { echo "netronymd does not run on this machine (wrong architecture?)" >&2; exit 1; }

echo "== the netronym user"
install -D -m 0644 "$HERE/systemd/netronym.sysusers" /etc/sysusers.d/netronym.conf
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers /etc/sysusers.d/netronym.conf
elif ! id netronym >/dev/null 2>&1; then
  useradd --system --user-group --home-dir /var/lib/netronym --shell /usr/sbin/nologin netronym
fi

echo "== $BIN"
install -m 0755 "$HERE/netronymd" "$BIN.new"
mv -f "$BIN.new" "$BIN"
if [ ! -e /etc/default/netronym ] && [ ! -e /etc/sysconfig/netronym ]; then
  install -m 0640 "$HERE/netronym.env" /etc/default/netronym
fi
install -d -m 0750 -o netronym -g netronym /etc/netronym /var/lib/netronym

if ! have_systemd; then
  echo "systemd is not running: start it with"
  echo "  NETRONYM_DATA_DIR=/var/lib/netronym $BIN --config /etc/netronym/netronym.toml"
  exit 0
fi
echo "== $UNIT"
sed "s|/usr/bin/netronymd|$BIN|g" "$HERE/systemd/netronym.service" > "$UNIT"
chmod 0644 "$UNIT"
systemctl daemon-reload
[ $start = 1 ] || { echo "installed; start with: systemctl enable --now netronym"; exit 0; }

# Something else on port 53 (systemd-resolved's stub listener, dnsmasq, another DNS server)?
if command -v ss >/dev/null 2>&1 && ! systemctl is-active --quiet netronym; then
  busy=$(ss -Hlnup 'sport = :53' 2>/dev/null | head -3)
  if [ -n "$busy" ]; then
    echo "note: port 53 is in use:"; echo "$busy" | sed 's/^/  /'
    echo "  Netronym listens on this host's other addresses instead (127.0.0.1 and the LAN"
    echo "  addresses). To free 0.0.0.0:53 from systemd-resolved, set DNSStubListener=no in"
    echo "  /etc/systemd/resolved.conf and restart it."
  fi
fi
systemctl enable netronym.service >/dev/null 2>&1
systemctl restart netronym.service
sleep 2
if systemctl is-active --quiet netronym; then
  echo "== Netronym is running: the web UI is at http://$(hostname -f 2>/dev/null || hostname):8053"
  journalctl -u netronym --no-pager -n 50 2>/dev/null | grep -o 'setup_code=[A-Z0-9]*' | tail -1 \
    | sed 's/^/   first login needs /' || true
else
  echo "Netronym did not start: journalctl -u netronym" >&2
  exit 1
fi
