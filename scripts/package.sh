#!/usr/bin/env bash
# Builds Netronym's Linux packages into target/dist/: a .deb, an .rpm and a release tarball
# (netronymd, install.sh, the systemd unit) per architecture, from the Containerfile's build
# stage (web UI plus a cross-compiled release binary), with podman.
#   scripts/package.sh [ARCH...]        # default: this machine's; e.g. amd64 arm64
#   scripts/package.sh test [ARCH]      # install them into Debian and Fedora containers running
#                                       # systemd and check the service (needs a build first)
# VERSION defaults as in scripts/image.sh.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="$ROOT/target/dist"
RUST_IMAGE="${NETRONYM_RUST_IMAGE:-docker.io/library/rust:1-bookworm}"
native=$(podman info --format '{{.Host.Arch}}')
base=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
if git -C "$ROOT" describe --exact-match --tags >/dev/null 2>&1; then dev=""
else dev="dev.$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo local)"; fi
VERSION="${VERSION:-$base${dev:+-$dev}}"
triple() {
  case "$1" in
    amd64) echo x86_64-unknown-linux-gnu ;;
    arm64) echo aarch64-unknown-linux-gnu ;;
    *) echo "unsupported architecture $1" >&2; exit 2 ;;
  esac
}
rpmarch() { case "$1" in amd64) echo x86_64 ;; arm64) echo aarch64 ;; esac; }

build() {
  local archs=("$@"); [ ${#archs[@]} -gt 0 ] || archs=("$native")
  mkdir -p "$DIST"
  podman volume exists netronym-cargo-registry || podman volume create netronym-cargo-registry >/dev/null
  podman volume exists netronym-cargo-bin || podman volume create netronym-cargo-bin >/dev/null
  for a in "${archs[@]}"; do
    local t; t=$(triple "$a")
    echo "== netronymd for linux/$a"
    rm -rf "$DIST/.bin-$a"
    podman build --platform "linux/$a" --target binary --output "type=local,dest=$DIST/.bin-$a" \
      -f "$ROOT/Containerfile" "$ROOT" >"$DIST/.build-$a.log" 2>&1 \
      || { tail -30 "$DIST/.build-$a.log"; exit 1; }
    install -D -m 0755 "$DIST/.bin-$a/netronymd" "$ROOT/target/$t/release/netronymd"

    echo "== .deb and .rpm for $a"
    podman run --rm -v "$ROOT":/workspace:Z -v netronym-cargo-registry:/usr/local/cargo/registry \
      -v netronym-cargo-bin:/opt/cargo-bin -w /workspace -e T="$t" -e DEV="$dev" -e BASE="$base" \
      "$RUST_IMAGE" bash -c '
        set -e
        export PATH=/opt/cargo-bin/bin:$PATH
        command -v cargo-deb >/dev/null || cargo install --locked --root /opt/cargo-bin cargo-deb
        command -v cargo-generate-rpm >/dev/null || cargo install --locked --root /opt/cargo-bin cargo-generate-rpm
        debver=$BASE${DEV:+~$DEV}
        cargo deb -p netronymd --no-build --no-strip --target "$T" --deb-version "$debver" -o target/dist/
        if [ -n "$DEV" ]; then
          cargo generate-rpm -p crates/netronymd --target "$T" -o target/dist/ -s "release = \"0.$DEV\""
        else
          cargo generate-rpm -p crates/netronymd --target "$T" -o target/dist/
        fi'

    echo "== tarball for $a"
    local name="netronym-$VERSION-linux-$a"
    local stage="$DIST/.stage/$name"
    rm -rf "$DIST/.stage"; mkdir -p "$stage/systemd" "$stage/docs"
    install -m 0755 "$DIST/.bin-$a/netronymd" "$ROOT/packaging/install.sh" "$stage/"
    install -m 0644 "$ROOT/packaging/netronym.env" "$ROOT/LICENSE" "$ROOT/NOTICE" \
      "$ROOT/THIRD-PARTY-LICENSES" "$ROOT/README.md" "$stage/"
    install -d "$stage/LICENSES" && install -m 0644 "$ROOT"/LICENSES/* "$stage/LICENSES/"
    install -m 0644 "$ROOT/packaging/systemd/netronym.service" "$ROOT/packaging/systemd/netronym.sysusers" "$stage/systemd/"
    install -m 0644 "$ROOT/docs/ENVIRONMENT.md" "$ROOT/docs/MIGRATION.md" "$stage/docs/"
    tar -C "$DIST/.stage" -czf "$DIST/$name.tar.gz" --owner=0 --group=0 "$name"
    rm -rf "$DIST/.stage" "$DIST/.bin-$a"
  done
  (cd "$DIST" && sha256sum -- *.deb *.rpm *.tar.gz > SHA256SUMS)
  ls -la "$DIST" | grep -E '\.(deb|rpm|tar\.gz)$|SHA256SUMS' | sed 's/^/  /'
}

# One distribution's check: an image with systemd, the package installed, the service started.
test_in() {
  local label="$1" image="$2" setup="$3" install="$4" arch="$5"
  local name="netronym-pkg-test-$label" failed=0
  echo "== $label ($image, $arch)"
  podman rm -f "$name" >/dev/null 2>&1 || true
  printf 'FROM %s\nRUN %s\nCMD ["/sbin/init"]\n' "$image" "$setup" \
    | podman build -q --platform "linux/$arch" -t "netronym-pkg-test:$label-$arch" -f - "$DIST" >/dev/null
  # SELinux doesn't let a container's systemd map the qemu interpreter, so emulated test
  # containers (only those) run unconfined; the host's policy is left as it is.
  local emulated=()
  [ "$arch" != "$native" ] && emulated=(--security-opt label=disable)
  podman run -d --name "$name" --platform "linux/$arch" "${emulated[@]}" --systemd=always -v "$DIST":/dist:ro,Z "netronym-pkg-test:$label-$arch" >/dev/null
  for _ in $(seq 60); do
    podman exec "$name" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded' && break
    sleep 0.5
  done
  podman exec "$name" sh -c 'printf "NETRONYM_ADMIN_PASSWORD=package test password\n" > /tmp/env'
  podman exec "$name" sh -c "$install" >"$DIST/.test-$label.log" 2>&1 \
    || { cat "$DIST/.test-$label.log"; failed=1; }
  check() {
    local what="$1"; shift
    if podman exec "$name" sh -c "$*" >/dev/null 2>&1; then echo "  ok   $what"
    else echo "  FAIL $what"; failed=1; fi
  }
  for _ in $(seq 60); do
    podman exec "$name" curl -sf http://127.0.0.1:8053/api/v1/status >/dev/null 2>&1 && break
    sleep 0.5
  done
  check "the service is active" "systemctl is-active --quiet netronym"
  check "it runs as netronym" "[ \"\$(ps -o user= -C netronymd)\" = netronym ]"
  check "it answers DNS on port 53" "dig +short +time=2 @127.0.0.1 localhost A | grep -qx 127.0.0.1"
  check "the web UI answers" "curl -sf http://127.0.0.1:8053/ | grep -qi '<html'"
  check "the administrator from the environment file logs in" \
    "curl -sf http://127.0.0.1:8053/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"admin\",\"password\":\"package test password\",\"cookie\":false}'"
  check "the configuration was written" "test -s /etc/netronym/netronym.toml"
  check "reload (SIGHUP) keeps it running" \
    "systemctl reload netronym && sleep 1 && systemctl is-active --quiet netronym"
  # The in-place restart (the API's, which re-executes the process under the same PID) must not
  # be taken for a stop: with STOPPING=1 systemd waits TimeoutStopSec (20 s), then signals the
  # new process. So wait longer than that and look at the journal.
  podman exec -i "$name" sh -c 'cat > /tmp/inplace.sh' <<'INPLACE'
set -e
body='{"username":"admin","password":"package test password","cookie":false}'
tok=$(curl -sf http://127.0.0.1:8053/api/v1/session -H 'content-type: application/json' -d "$body" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$tok" ]
pid=$(systemctl show -p MainPID --value netronym)
since=$(date '+%Y-%m-%d %H:%M:%S')
curl -sf -o /dev/null -X POST -H "Authorization: Bearer $tok" http://127.0.0.1:8053/api/v1/server/restart
for _ in $(seq 60); do
  journalctl -u netronym --since "$since" --no-pager | grep -q 'restarting' && break
  sleep 0.5
done
sleep 30
[ "$(systemctl show -p ActiveState --value netronym)" = active ]
[ "$(systemctl show -p SubState --value netronym)" = running ]
[ "$(systemctl show -p MainPID --value netronym)" = "$pid" ]
curl -sf http://127.0.0.1:8053/api/v1/status | grep -q '"setup_required":false'
dig +short +time=2 @127.0.0.1 localhost A | grep -qx 127.0.0.1
journalctl -u netronym --since "$since" --no-pager | grep -q 'restarting'
! journalctl -u netronym --since "$since" --no-pager | grep -Ei "SIGKILL|SIGTERM|timed out|Killing|Stopping|Stopped|Failed with result"
INPLACE
  check "an in-place restart (API) is no stop: the unit stays active, same PID, nothing killed" \
    "sh /tmp/inplace.sh"
  check "restart keeps the data" \
    "systemctl restart netronym && sleep 2 && curl -sf http://127.0.0.1:8053/api/v1/status | grep -q '\"setup_required\":false'"
  [ $failed = 0 ] || podman exec "$name" journalctl -u netronym --no-pager -n 30
  podman rm -f "$name" >/dev/null
  return $failed
}

test_all() {
  local a="${1:-$native}" deb rpm tgz failed=0
  deb=$(basename "$(ls "$DIST"/netronym_*_"$a".deb | tail -1)")
  rpm=$(basename "$(ls "$DIST"/netronym-*."$(rpmarch "$a")".rpm | tail -1)")
  tgz=$(basename "$(ls "$DIST"/netronym-*-linux-"$a".tar.gz | tail -1)")
  test_in debian docker.io/library/debian:bookworm \
    "apt-get update -q && apt-get install -yq systemd systemd-sysv dbus dnsutils curl procps && apt-get clean && rm -f /usr/sbin/policy-rc.d" \
    "mkdir -p /etc/default && cp /tmp/env /etc/default/netronym && apt-get install -yq -o Dpkg::Options::=--force-confold /dist/$deb" "$a" \
    || failed=1
  if [ "$a" = "$native" ]; then
    test_in fedora registry.fedoraproject.org/fedora:latest \
      "dnf install -yq systemd bind-utils curl procps-ng && dnf clean all" \
      "dnf install -yq /dist/$rpm && cp /tmp/env /etc/sysconfig/netronym && systemctl enable --now netronym" "$a" \
      || failed=1
  else
    # Fedora's systemd cannot set up its units' sandboxing under qemu-user (its own journald
    # and logind fail there too), so emulated runs check the package and binary without it.
    echo "== fedora (registry.fedoraproject.org/fedora:latest, $a, without systemd)"
    if podman run --rm --platform "linux/$a" -v "$DIST":/dist:ro,Z registry.fedoraproject.org/fedora:latest sh -c "
        dnf install -yq /dist/$rpm bind-utils >/dev/null 2>&1 && getent passwd netronym >/dev/null &&
        test -f /usr/lib/systemd/system/netronym.service &&
        (NETRONYM_DATA_DIR=/tmp/d NETRONYM_DNS_LISTEN=127.0.0.1:53 netronymd --config /tmp/n.toml >/dev/null 2>&1 &) &&
        for i in \$(seq 60); do dig +short +time=1 +tries=1 @127.0.0.1 localhost A | grep -qx 127.0.0.1 && exit 0; sleep 0.5; done; exit 1"
    then echo "  ok   the package installs (user, unit) and netronymd answers DNS"
    else echo "  FAIL the package installs (user, unit) and netronymd answers DNS"; failed=1; fi
  fi
  test_in tarball docker.io/library/debian:bookworm \
    "apt-get update -q && apt-get install -yq systemd systemd-sysv dbus dnsutils curl procps iproute2 && apt-get clean" \
    "mkdir -p /etc/default && cp /tmp/env /etc/default/netronym && cd /tmp && tar xzf /dist/$tgz && ./netronym-*/install.sh" "$a" \
    || failed=1
  [ $failed = 0 ] && echo "== package checks passed ($a)"
  return $failed
}

case "${1:-}" in
  test) shift; test_all "$@" ;;
  *) build "$@" ;;
esac
