#!/usr/bin/env bash
# Runs every cargo-fuzz target for SECONDS each (default 1200), JOBS at a time (default 2), in
# the nightly container (the checkout is mounted with the shared SELinux label, :z, as the
# containers run side by side; don't start a :Z container on the checkout meanwhile, such as
# scripts/cargo.sh, as that relabels it private), and summarizes: runs, coverage, corpus size, and any crash artifact.
#   scripts/fuzz-campaign.sh [SECONDS] [JOBS] [TARGET...]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SECS="${1:-1200}"; JOBS="${2:-2}"; shift 2 2>/dev/null || shift $# 
targets=("$@")
[ ${#targets[@]} -gt 0 ] || mapfile -t targets < <(sed -n 's/^name = "\(.*\)"/\1/p' "$ROOT/fuzz/Cargo.toml" | grep -v netronym-fuzz)
LOGS="$ROOT/fuzz/campaign"; mkdir -p "$LOGS"
IMAGE="${NETRONYM_NIGHTLY_IMAGE:-docker.io/rustlang/rust:nightly-bookworm}"
echo "== building ${#targets[@]} targets"
podman run --rm --user 0 -v "$ROOT":/workspace:z -v netronym-cargo-registry:/usr/local/cargo/registry \
  -v netronym-cargo-bin-nightly:/opt/cargo-bin -w /workspace/fuzz "$IMAGE" bash -c '
    export PATH=/opt/cargo-bin/bin:$PATH
    command -v cargo-fuzz >/dev/null || cargo install --root /opt/cargo-bin cargo-fuzz --locked
    cargo fuzz build -O >/tmp/fuzz-build.log 2>&1 || { grep -E "^error" -A12 /tmp/fuzz-build.log | head -60; exit 1; }' || { echo "build failed"; exit 1; }
run_one() {
  local t="$1"
  podman run --rm --user 0 -v "$ROOT":/workspace:z -v netronym-cargo-registry:/usr/local/cargo/registry \
    -v netronym-cargo-bin-nightly:/opt/cargo-bin -w /workspace/fuzz "$IMAGE" bash -c "
      export PATH=/opt/cargo-bin/bin:\$PATH
      mkdir -p corpus/$t artifacts/$t
      seeds=''; [ -d seeds/$t ] && seeds=seeds/$t
      cargo fuzz run -O $t corpus/$t \$seeds -- -max_total_time=$SECS -max_len=4096 -rss_limit_mb=2048 -timeout=10
    " >"$LOGS/$t.log" 2>&1 && echo "$t ok" || echo "$t FAILED"
}
export -f run_one; export ROOT IMAGE SECS LOGS
printf '%s\n' "${targets[@]}" | xargs -P "$JOBS" -I{} bash -c 'run_one {}'
echo "== summary"
for t in "${targets[@]}"; do
  last=$(grep -E "^#[0-9]+.*(DONE|pulse|NEW|REDUCE)" "$LOGS/$t.log" | tail -1)
  runs=$(sed -n 's/^#\([0-9]*\).*/\1/p' <<<"$last"); cov=$(sed -n 's/.*cov: \([0-9]*\).*/\1/p' <<<"$last")
  crash=$(grep -cE "^(==[0-9]+== ERROR|thread .* panicked|SUMMARY: libFuzzer)" "$LOGS/$t.log" || true)
  if [ "$crash" != 0 ]; then status="CRASH ($LOGS/$t.log)"
  elif ! grep -qE "^#[0-9]+[[:space:]]+DONE" "$LOGS/$t.log"; then status="DID NOT FINISH ($LOGS/$t.log)"
  else status=clean; fi
  printf '%-26s runs %-12s cov %-6s corpus %-6s %s\n' "$t" "${runs:-?}" "${cov:-?}" \
    "$(ls "$ROOT/fuzz/corpus/$t" 2>/dev/null | wc -l)" "$status"
done
