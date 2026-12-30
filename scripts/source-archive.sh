#!/usr/bin/env bash
# Writes the source archives of a release into target/dist/ (GPL-3.0 section 6: the source
# code the release's packages and images are built from):
#   netronym-VERSION-source.tar.gz   `git archive` of HEAD (commit it first: uncommitted
#                                    changes are not included)
#   netronym-VERSION-vendor.tar.gz   the Rust dependencies (`cargo vendor --locked`), to unpack
#                                    over the source archive (it adds netronym-VERSION/vendor/)
# Build offline from both (needs the web UI built first: scripts/web.sh build, or npm in web/):
#   cargo build --offline --locked --release -p netronymd \
#     --config 'source.crates-io.replace-with="vendored-sources"' \
#     --config 'source.vendored-sources.directory="vendor"'
# VERSION defaults as in scripts/image.sh. Uses the host's cargo when there is one, else
# scripts/cargo.sh (podman).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
version() {
  local v; v=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
  if git describe --exact-match --tags >/dev/null 2>&1; then echo "$v"
  else echo "$v-dev.$(git rev-parse --short HEAD)"; fi
}
VERSION="${VERSION:-$(version)}"
name="netronym-$VERSION"
DIST=target/dist
STAGE=target/source-stage
mtime=$(git log -1 --format=%ct HEAD)
mkdir -p "$DIST"
[ -z "$(git status --porcelain --untracked-files=no)" ] \
  || echo "warning: uncommitted changes are not in the source archive" >&2

echo "== $name-source.tar.gz"
git archive --format=tar --prefix="$name/" HEAD | gzip -n -9 >"$DIST/$name-source.tar.gz"

echo "== $name-vendor.tar.gz"
rm -rf "$STAGE"; mkdir -p "$STAGE/$name"
if command -v cargo >/dev/null; then
  cargo vendor --locked --versioned-dirs -q "$STAGE/$name/vendor" >/dev/null
else
  scripts/cargo.sh vendor --locked --versioned-dirs -q "$STAGE/$name/vendor" >/dev/null
fi
tar -C "$STAGE" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$mtime" -cf - "$name" \
  | gzip -n -9 >"$DIST/$name-vendor.tar.gz"
rm -rf "$STAGE"
ls -la "$DIST/$name-source.tar.gz" "$DIST/$name-vendor.tar.gz" | sed 's/^/  /'
