systemd-sysusers /usr/lib/sysusers.d/netronym.conf >/dev/null 2>&1 || :
systemctl daemon-reload >/dev/null 2>&1 || :
if [ "$1" -eq 1 ]; then
  # First install: enabled only if the system's preset says so (Fedora convention).
  systemctl preset netronym.service >/dev/null 2>&1 || :
fi
