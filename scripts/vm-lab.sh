#!/usr/bin/env bash
# Real-VM package tests on a Proxmox VE node.
#
#   scripts/vm-lab.sh up       create the VMs (tagged "temporary") from cloud images
#   scripts/vm-lab.sh test     install the packages and run the checks
#   scripts/vm-lab.sh down     destroy the VMs
#
# Settings come from the environment or from ignore_vm-lab.env in the checkout (VM_LAB_ENV
# names another file; ignore_* files are not committed):
#   PVE=root@pve.example.lan                 the Proxmox node (SSH as root, key login)
#   NET=192.0.2 GW=192.0.2.1                 a /24 with internet access; VMs get NET.240-.243
#   VLAN=                                    its VLAN tag on BRIDGE, if any
#   IMAGES=/var/lib/vz/template/qcow  STORAGE=local-lvm  BRIDGE=vmbr0
#   LAB_BRIDGE=vmbr2                         a bridge without uplink, for the DHCP test
#
# Packages come from target/dist (scripts/package.sh amd64).
set -euo pipefail
cd "$(dirname "$0")/.."

ENV_FILE=${VM_LAB_ENV:-ignore_vm-lab.env}
# shellcheck disable=SC1090
[ -f "$ENV_FILE" ] && . "$ENV_FILE"
: "${PVE:?set PVE (see the header)}" "${NET:?set NET}" "${GW:?set GW}"
IMAGES=${IMAGES:-/var/lib/vz/template/qcow}
STORAGE=${STORAGE:-local-lvm}
BRIDGE=${BRIDGE:-vmbr0}
VLAN=${VLAN:-}
LAB_BRIDGE=${LAB_BRIDGE:-vmbr2}
KEY=${KEY:-$HOME/.ssh/id_ed25519.pub}
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5)

# vmid name image address package lab-nic
VMS=(
  "7710 nlab-fedora45 Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 240 rpm server"
  "7711 nlab-rocky10 Rocky-10-GenericCloud-Base.20251104.x86_64.qcow2 241 rpm -"
  "7712 nlab-ubuntu2404 ubuntu-24.04-noble-server-cloudimg-amd64.img 242 deb -"
  "7713 nlab-client ubuntu-24.04-noble-server-cloudimg-amd64.img 243 - client"
)

pve() { ssh "${SSH_OPTS[@]}" "$PVE" "$@"; }
vm() { local ip=$1; shift; ssh "${SSH_OPTS[@]}" -J "$PVE" "lab@$ip" "$@"; }
log() { printf '\n== %s\n' "$*"; }

up() {
  scp "${SSH_OPTS[@]}" "$KEY" "$PVE:/root/nlab-key.pub" >/dev/null
  for spec in "${VMS[@]}"; do
    read -r id name image host _pkg lab <<<"$spec"
    if pve "qm status $id" >/dev/null 2>&1; then echo "$id exists"; continue; fi
    log "create $id $name"
    local lab_net=""
    case $lab in
      server) lab_net="--net1 virtio,bridge=$LAB_BRIDGE --ipconfig1 ip=192.168.77.1/24" ;;
      client) lab_net="--net1 virtio,bridge=$LAB_BRIDGE --ipconfig1 ip=dhcp" ;;
    esac
    pve "set -e
      qm create $id --name $name --tags temporary --memory 2048 --cores 2 --cpu host \
        --net0 virtio,bridge=$BRIDGE${VLAN:+,tag=$VLAN} $lab_net --scsihw virtio-scsi-single \
        --serial0 socket --vga serial0 --agent enabled=1 --ostype l26
      qm set $id --scsi0 $STORAGE:0,import-from=$IMAGES/$image,discard=on >/dev/null
      qm resize $id scsi0 10G
      qm set $id --ide2 $STORAGE:cloudinit --boot order=scsi0 \
        --ciuser lab --sshkeys /root/nlab-key.pub --ipconfig0 ip=$NET.$host/24,gw=$GW \
        --nameserver 1.1.1.1 --searchdomain lab.internal >/dev/null
      qm start $id"
  done
  for spec in "${VMS[@]}"; do
    read -r _id name _image host _ <<<"$spec"
    printf 'waiting for %s (%s.%s)' "$name" "$NET" "$host"
    for _ in $(seq 1 90); do
      if vm "$NET.$host" 'timeout 600 sudo cloud-init status --wait >/dev/null 2>&1; true' 2>/dev/null; then echo " ok"; continue 2; fi
      printf .; sleep 5
    done
    echo " timeout"; exit 1
  done
}

down() {
  for spec in "${VMS[@]}"; do
    read -r id _ <<<"$spec"
    pve "qm status $id >/dev/null 2>&1 && { qm stop $id --skiplock 1 >/dev/null 2>&1; qm destroy $id --purge 1 --destroy-unreferenced-disks 1; echo destroyed $id; } || true"
  done
  pve "rm -f /root/nlab-key.pub"
}

FAIL=0
check() { local what=$1; shift; if "$@"; then echo "PASS $what"; else echo "FAIL $what"; FAIL=1; fi; }

test_host() {
  local name=$1 ip=$2 pkg=$3 file
  log "$name ($ip): install the $pkg package"
  case $pkg in
    rpm) file=$(ls -t target/dist/netronym-*.x86_64.rpm | head -1) ;;
    deb) file=$(ls -t target/dist/netronym_*_amd64.deb | head -1) ;;
  esac
  scp "${SSH_OPTS[@]}" -o "ProxyJump=$PVE" "$file" "lab@$ip:/tmp/" >/dev/null
  vm "$ip" "sudo cloud-init status --wait >/dev/null 2>&1; cat /etc/os-release | grep PRETTY; uname -r
    if command -v getenforce >/dev/null; then echo SELinux: \$(getenforce); fi
    systemctl is-active systemd-resolved 2>/dev/null | sed 's/^/systemd-resolved: /'"
  # Start from a clean first install.
  vm "$ip" "case $pkg in rpm) sudo dnf remove -y -q netronym ;; deb) sudo apt-get purge -y -q netronym ;; esac >/dev/null 2>&1
    sudo rm -rf /etc/netronym /var/lib/netronym /var/log/netronym; true"
  case $pkg in
    rpm) vm "$ip" "sudo dnf install -y -q /tmp/$(basename "$file") 2>&1 | tail -3
      systemctl is-enabled --quiet netronym && echo 'enabled by preset' || sudo systemctl enable --now netronym" ;;
    deb) vm "$ip" "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q /tmp/$(basename "$file") 2>&1 | tail -3" ;;
  esac
  vm "$ip" "for i in \$(seq 1 30); do curl -sf -o /dev/null http://127.0.0.1:8053/api/v1/status && break; sleep 1; done; true"

  check "$name: service active" vm "$ip" "systemctl is-active --quiet netronym"
  check "$name: service enabled" vm "$ip" "systemctl is-enabled --quiet netronym"
  check "$name: runs as netronym" vm "$ip" "test \"\$(ps -o user= -C netronymd)\" = netronym"
  check "$name: http health" vm "$ip" "curl -sf http://127.0.0.1:8053/api/v1/status >/dev/null"
  check "$name: web ui served" vm "$ip" "curl -sf http://127.0.0.1:8053/ | grep -q '<div id=\"root\">'"
  check "$name: remote http" pve "curl -sf --max-time 5 http://$ip:8053/api/v1/status -o /dev/null"
  check "$name: healthcheck command" vm "$ip" "sudo -u netronym netronymd healthcheck"
  check "$name: first admin via setup (loopback)" vm "$ip" "curl -sf -c /tmp/jar -H 'Content-Type: application/json' \
    -d '{\"username\":\"admin\",\"password\":\"lab-password-1\"}' http://127.0.0.1:8053/api/v1/setup >/dev/null"
  check "$name: login" vm "$ip" "curl -sf -H 'Content-Type: application/json' \
    -d '{\"username\":\"admin\",\"password\":\"lab-password-1\",\"cookie\":false}' http://127.0.0.1:8053/api/v1/session |
    grep -o '\"token\":\"[^\"]*' | cut -d'\"' -f4 > /tmp/token && test -s /tmp/token"
  check "$name: resolves locally" vm "$ip" "getent hosts example.com >/dev/null; python3 - <<'PY' || dig +short @127.0.0.1 example.com A | grep -Eq '^[0-9]+\\.'
import socket, struct, sys
q = struct.pack('>HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + b'\\x07example\\x03com\\x00' + struct.pack('>HH', 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(q, ('127.0.0.1', 53))
r = s.recv(512); sys.exit(0 if struct.unpack('>H', r[6:8])[0] > 0 else 1)
PY"
  check "$name: resolves from the LAN" pve "dig +time=3 +tries=2 +short @$ip example.com A | grep -Eq '^[0-9]+\\.'"
  check "$name: host resolver still works" vm "$ip" "getent hosts example.com >/dev/null"
  check "$name: no denials in journal" vm "$ip" "! sudo journalctl -u netronym --no-pager | grep -Ei 'permission denied|address in use|panicked'"
  if vm "$ip" "command -v ausearch >/dev/null"; then
    check "$name: no SELinux AVCs" vm "$ip" "! sudo ausearch -m avc,user_avc -ts boot 2>/dev/null | grep -i netronym"
  fi
  check "$name: survives restart" vm "$ip" "sudo systemctl restart netronym && sleep 2 && systemctl is-active --quiet netronym"
  check "$name: config preserved on reinstall" vm "$ip" "sudo sh -c 'echo \"# lab marker\" >> /etc/netronym/netronym.toml' &&
    case $pkg in rpm) sudo dnf reinstall -y -q /tmp/$(basename "$file") >/dev/null 2>&1 ;; deb) sudo apt-get install -y -q --reinstall /tmp/$(basename "$file") >/dev/null 2>&1 ;; esac &&
    sudo grep -q 'lab marker' /etc/netronym/netronym.toml && systemctl is-active --quiet netronym"
  # Kept in place for the DHCP and resperf steps; uninstall is checked last (test_uninstall).
}

test_uninstall() {
  local name=$1 ip=$2 pkg=$3
  log "$name: uninstall"
  case $pkg in
    rpm) vm "$ip" "sudo dnf remove -y -q netronym >/dev/null 2>&1" ;;
    deb) vm "$ip" "sudo apt-get remove -y -q netronym >/dev/null 2>&1" ;;
  esac
  check "$name: removal stops the service" vm "$ip" "! pgrep -x netronymd >/dev/null && ! systemctl is-active --quiet netronym"
  check "$name: removal keeps the configuration and data" vm "$ip" "sudo test -f /etc/netronym/netronym.toml && sudo test -d /var/lib/netronym"
  check "$name: port 53 free again" vm "$ip" "! sudo ss -lnup | grep -q 'netronymd'"
  if [ "$pkg" = deb ]; then
    vm "$ip" "sudo apt-get purge -y -q netronym >/dev/null 2>&1"
    check "$name: purge removes the configuration and data" vm "$ip" "! sudo test -e /etc/netronym && ! sudo test -e /var/lib/netronym"
  fi
}

test_dhcp() {
  local server=$NET.240 client=$NET.243
  log "DHCP on the isolated bridge $LAB_BRIDGE"
  vm "$server" "sudo grep -q '^\\[dhcp\\]' /etc/netronym/netronym.toml || sudo tee -a /etc/netronym/netronym.toml >/dev/null <<'EOF'

[dhcp]
enabled = true

[[dhcp.scope]]
name = \"lab\"
range = [\"192.168.77.100\", \"192.168.77.150\"]
subnet_mask = \"255.255.255.0\"
lease_hours = 1
ping_check = true
domain_name = \"lab.home.arpa\"
EOF
sudo systemctl restart netronym; sleep 3
sudo firewall-cmd --add-service=dhcp --add-service=dns >/dev/null 2>&1 || true"
  # Renew on the client's lab NIC (the second one).
  vm "$client" "nic=\$(ip -o link | awk -F': ' '\$2 ~ /^(ens|eth)/ {print \$2}' | sed -n 2p)
    sudo hostnamectl set-hostname nlab-client
    sudo networkctl reconfigure \$nic; sleep 8
    ip -4 -o addr show \$nic"
  check "dhcp: client got a lease" vm "$client" "ip -4 -o addr | grep -q 'inet 192.168.77.1[0-4][0-9]\|inet 192.168.77.150'"
  check "dhcp: lease listed on the server" vm "$server" "sudo grep -q nlab-client /var/lib/netronym/dhcp/leases.json"
  check "dhcp: name registered in DNS" pve "dig +short @$server nlab-client.lab.home.arpa A | grep -q '^192.168.77.'"
  check "dhcp: PTR registered" pve "addr=\$(dig +short @$server nlab-client.lab.home.arpa A); dig +short @$server -x \$addr | grep -q nlab-client"
}

test_probe() {
  local server=$NET.240 client=$NET.243
  log "rogue DHCP probe"
  vm "$client" "sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q dnsmasq-base >/dev/null 2>&1
    nic=\$(ip -o link | awk -F': ' '\$2 ~ /^(ens|eth)/ {print \$2}' | sed -n 2p)
    [ -f /tmp/nlab-rogue.pid ] && sudo kill \$(cat /tmp/nlab-rogue.pid) 2>/dev/null; true
    sudo dnsmasq --pid-file=/tmp/nlab-rogue.pid --conf-file=/dev/null --port=0 --interface=\$nic --bind-interfaces \
      --dhcp-range=192.168.77.200,192.168.77.210,1h --dhcp-authoritative --log-dhcp"
  sleep 1
  local out
  out=$(vm "$server" "curl -s -H \"Authorization: Bearer \$(cat /tmp/token)\" -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:8053/api/v1/dhcp/scopes/lab/probe")
  echo "$out"
  check "probe: finds the rogue server" grep -q '192.168.77' <<<"$out"
  vm "$client" "sudo kill \$(cat /tmp/nlab-rogue.pid) 2>/dev/null || true"
}

test_perf() {
  local server=${1:-$NET.240} client=$NET.243
  log "resperf from the client against $server"
  # The default rate limit (600 queries a minute per address) would drop a benchmark.
  vm "$server" "sudo grep -q '^\\[rate_limit\\]' /etc/netronym/netronym.toml ||
    printf '\\n[rate_limit]\\nbypass = [\\\"$client/32\\\"]\\n' | sudo tee -a /etc/netronym/netronym.toml >/dev/null
    sudo systemctl reload netronym; sleep 2"
  vm "$client" "command -v resperf >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q dnsperf >/dev/null 2>&1
    rm -f /tmp/names; for d in example.com example.org example.net wikipedia.org debian.org fedoraproject.org rockylinux.org ubuntu.com kernel.org rust-lang.org; do
      for t in A AAAA MX TXT NS; do echo \"\$d \$t\" >> /tmp/names; done; done
    # Warm the cache, then measure a cached-answer load ramp.
    dnsperf -s $server -d /tmp/names -n 2 -q 50 >/dev/null 2>&1
    [ -s /tmp/names-big ] || for i in \$(seq 40000); do cat /tmp/names; done > /tmp/names-big
    resperf -s $server -d /tmp/names-big -m 60000 -r 30 -c 10 -q 4000 2>&1 | grep -E 'Queries|Response codes|Maximum throughput|Lost at that point'"
}

test_all() {
  for spec in "${VMS[@]}"; do
    read -r _id name _image host pkg _ <<<"$spec"
    [ "$pkg" = - ] || test_host "$name" "$NET.$host" "$pkg"
  done
  test_dhcp
  test_probe
  test_perf
  for spec in "${VMS[@]}"; do
    read -r _id name _image host pkg _ <<<"$spec"
    [ "$pkg" = - ] || test_uninstall "$name" "$NET.$host" "$pkg"
  done
  log "result"
  [ $FAIL = 0 ] && echo "all checks passed" || { echo "some checks failed"; exit 1; }
}

case ${1:-} in
  up) up ;;
  test) test_all ;;
  host) test_host "$2" "$3" "$4" ;;
  dhcp) test_dhcp ;;
  probe) test_probe ;;
  uninstall) test_uninstall "$2" "$3" "$4" ;;
  perf) test_perf "${2:-}" ;;
  down) down ;;
  *) sed -n '2,13p' "$0"; exit 2 ;;
esac
