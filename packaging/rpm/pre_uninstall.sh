if [ "$1" -eq 0 ]; then
  systemctl disable --now netronym.service >/dev/null 2>&1 || :
fi
