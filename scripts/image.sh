#!/usr/bin/env bash
# Builds Netronym's container images with podman from this checkout: the Debian slim one
# (:VERSION, :latest) and the minimal one (:VERSION-minimal, :latest-minimal; scratch with only
# netronymd, no shell). VARIANTS="debian minimal" (the default) picks them.
#   scripts/image.sh build [ARCH...]   # default: this machine's; e.g. amd64 arm64
#   scripts/image.sh push  [ARCH...]   # build, then push the manifest lists
#   scripts/image.sh test  [ARCH]      # run the built images and check DNS, the web UI and setup
#   scripts/image.sh push-arch ARCH    # (release CI) push the built :VERSION[-minimal]-ARCH images
#   scripts/image.sh manifest ARCH...  # (release CI) join pushed -ARCH images into :VERSION[-minimal]
#                                      # (and :latest[-minimal] with LATEST=1); DIGESTS=FILE gets
#                                      # one IMAGE@DIGEST line per pushed list, for signing
# PODMAN_BUILD_ARGS adds options to podman build (CI: --ulimit nofile=65536:65536).
# IMAGE (default ghcr.io/netronym/netronym) and VERSION (default: the workspace version, plus
# -dev.<commit> when the tree isn't a tagged release) name the image. Pushing needs
# `podman login ghcr.io` first.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${IMAGE:-ghcr.io/netronym/netronym}"
cmd="${1:-build}"; shift || true
native=$(podman info --format '{{.Host.Arch}}')
archs=("$@"); [ ${#archs[@]} -gt 0 ] || archs=("$native")
version() {
  local v; v=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)
  if git -C "$ROOT" describe --exact-match --tags >/dev/null 2>&1; then echo "$v"
  else echo "$v-dev.$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo local)"; fi
}
VERSION="${VERSION:-$(version)}"
read -r -a variants <<<"${VARIANTS:-debian minimal}"
suffix() { [ "$1" = minimal ] && echo -minimal || true; }

build() {
  for v in "${variants[@]}"; do
    local tag="$VERSION$(suffix "$v")" target=()
    [ "$v" = minimal ] && target=(--target minimal)
    podman manifest rm "$IMAGE:$tag" >/dev/null 2>&1 || true
    podman manifest create "$IMAGE:$tag" >/dev/null
    for a in "${archs[@]}"; do
      echo "== building $IMAGE:$tag for linux/$a"
      # shellcheck disable=SC2086
      podman build --format docker --platform "linux/$a" "${target[@]}" ${PODMAN_BUILD_ARGS:-} --manifest "$IMAGE:$tag" \
        --build-arg VERSION="$VERSION" --build-arg REVISION="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || true)" \
        ${SOURCE:+--build-arg SOURCE="$SOURCE"} \
        -t "$IMAGE:$tag-$a" -f "$ROOT/Containerfile" "$ROOT"
    done
    echo "== built $IMAGE:$tag (${archs[*]})"
  done
}

test_image() {
  local failed=0
  for v in "${variants[@]}"; do test_variant "$v" || failed=1; done
  return $failed
}

test_variant() {
  local variant="$1" a="${archs[0]}" name=netronym-image-test dns=25397 web=25398 vol
  local tag="$VERSION$(suffix "$variant")"
  vol=$(mktemp -d); mkdir -p "$vol/etc" "$vol/data"
  # The minimal image runs as uid 8053 directly: host folders must be its own.
  [ "$variant" = minimal ] && podman unshare chown 8053:8053 "$vol/etc" "$vol/data"
  trap "podman rm -f $name >/dev/null 2>&1 || true; podman unshare rm -rf '$vol'; trap - RETURN" RETURN
  podman rm -f $name >/dev/null 2>&1 || true
  echo "== starting $IMAGE:$tag-$a"
  # Under qemu-user emulation the kernel runs the interpreter, so the minimal image's file
  # capability for port 53 doesn't apply; the sysctl stands in for it there.
  local emulated=()
  [ "$a" != "$native" ] && emulated=(--sysctl net.ipv4.ip_unprivileged_port_start=53)
  podman run -d --name $name --platform "linux/$a" "${emulated[@]}" -p 127.0.0.1:$dns:53/udp -p 127.0.0.1:$dns:53/tcp \
    -p 127.0.0.1:$web:8053/tcp -v "$vol/etc":/etc/netronym:Z -v "$vol/data":/var/lib/netronym:Z \
    -e NETRONYM_ADMIN_PASSWORD="image test password" -e NETRONYM_FORWARDERS=192.0.2.1 \
    "$IMAGE:$tag-$a" >/dev/null
  local ok=0
  for _ in $(seq 120); do
    curl -sf "http://127.0.0.1:$web/api/v1/status" >/dev/null 2>&1 && { ok=1; break; }; sleep 0.5
  done
  [ $ok = 1 ] || { podman logs $name; echo "FAIL the web UI did not start"; return 1; }
  local failed=0
  check() { local what="$1"; shift; if "$@"; then echo "  ok   $what"; else echo "  FAIL $what"; failed=1; fi; }
  check "answers DNS (localhost A)" bash -c "dig +short +time=2 @127.0.0.1 -p $dns localhost A | grep -qx 127.0.0.1"
  check "the web UI is served" bash -c "curl -sf http://127.0.0.1:$web/ | grep -qi '<html'"
  check "the administrator from the environment logs in" bash -c \
    "curl -sf http://127.0.0.1:$web/api/v1/session -H 'content-type: application/json' -d '{\"username\":\"admin\",\"password\":\"image test password\",\"cookie\":false}' >/dev/null"
  check "runs as the netronym user" bash -c "podman top $name user | tail -n +2 | grep -qxE 'netronym|8053'"
  check "the configuration was written from the environment" bash -c \
    "podman unshare grep -q NETRONYM_FORWARDERS '$vol/etc/netronym.toml'"
  if [ "$variant" = minimal ]; then
    check "there is no shell" bash -c "! podman exec $name sh -c true 2>/dev/null && ! podman exec $name /bin/sh -c true 2>/dev/null"
    check "netronymd healthcheck works" podman exec $name /usr/local/bin/netronymd --config /etc/netronym/netronym.toml healthcheck
  else
    check "dig is in the image" podman exec $name dig -v
  fi
  for _ in $(seq 60); do
    [ "$(podman inspect -f '{{.State.Health.Status}}' $name 2>/dev/null)" = healthy ] && break
    podman healthcheck run $name >/dev/null 2>&1 || true; sleep 1
  done
  check "the health check passes" bash -c "[ \"\$(podman inspect -f '{{.State.Health.Status}}' $name)\" = healthy ]"
  echo "== restarting"
  podman restart $name >/dev/null
  for _ in $(seq 120); do curl -sf "http://127.0.0.1:$web/api/v1/status" >/dev/null 2>&1 && break; sleep 0.5; done
  check "the data survives a restart" bash -c \
    "curl -sf http://127.0.0.1:$web/api/v1/status | grep -q '\"setup_required\":false'"
  [ $failed = 0 ] || { podman logs $name 2>&1 | tail -30; return 1; }
  echo "== image checks passed ($variant, $a)"
}

case "$cmd" in
  build) build ;;
  push)
    build
    for v in "${variants[@]}"; do
      sfx=$(suffix "$v")
      podman manifest push --all "$IMAGE:$VERSION$sfx" "docker://$IMAGE:$VERSION$sfx"
      podman manifest push --all "$IMAGE:$VERSION$sfx" "docker://$IMAGE:latest$sfx"
    done
    ;;
  test) test_image ;;
  push-arch)
    for v in "${variants[@]}"; do
      for a in "${archs[@]}"; do
        tag="$VERSION$(suffix "$v")-$a"
        podman push "$IMAGE:$tag" "docker://$IMAGE:$tag"
      done
    done
    ;;
  manifest)
    for v in "${variants[@]}"; do
      sfx=$(suffix "$v"); list="$IMAGE:$VERSION$sfx"
      podman manifest rm "$list" >/dev/null 2>&1 || true
      podman manifest create "$list" >/dev/null
      for a in "${archs[@]}"; do podman manifest add "$list" "docker://$IMAGE:$VERSION$sfx-$a" >/dev/null; done
      targets=("$VERSION$sfx"); [ "${LATEST:-0}" = 1 ] && targets+=("latest$sfx")
      for t in "${targets[@]}"; do
        df=$(mktemp)
        podman manifest push --all --digestfile "$df" "$list" "docker://$IMAGE:$t"
        [ -n "${DIGESTS:-}" ] && echo "$IMAGE@$(cat "$df")" >>"$DIGESTS"
        rm -f "$df"
      done
    done
    [ -n "${DIGESTS:-}" ] && sort -u -o "$DIGESTS" "$DIGESTS"
    ;;
  *) echo "unknown command $cmd" >&2; exit 2 ;;
esac
