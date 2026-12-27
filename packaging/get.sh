#!/bin/sh
# Netronym's one-line installer, published with each release as install.sh:
#
#   curl -fsSL https://github.com/Netronym/Netronym/releases/latest/download/install.sh | sudo sh
#
# Downloads the latest release tarball for this machine (x86-64 or ARM64 Linux), checks it
# against the release's SHA256SUMS (and that file's signature when cosign is installed),
# and runs the tarball's install.sh: netronymd into /usr/local/bin, the netronym user and
# the systemd service, which it then (re)starts. Running it again upgrades; the
# configuration and data are kept.
#
# Options (after `sh -s --` when piped):
#   --version X.Y.Z   a specific release instead of the latest
#   --no-start        install without enabling or starting the service
#   --force           reinstall even when this version is already installed
#   --uninstall       remove Netronym (keeps /etc/netronym and /var/lib/netronym)
#   --purge           with --uninstall, remove those too
# e.g. curl -fsSL .../install.sh | sudo sh -s -- --version 0.2.0
#
# NETRONYM_DOWNLOAD_URL replaces https://github.com/Netronym/Netronym/releases (a mirror).
set -eu

REPO_URL="https://github.com/Netronym/Netronym"
BASE="${NETRONYM_DOWNLOAD_URL:-$REPO_URL/releases}"
BIN=/usr/local/bin/netronymd
version="" force=0 uninstall=0 pass=""

say() { printf '%s\n' "$*"; }
die() { printf 'netronym install: %s\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
  case "$1" in
    --version) [ $# -ge 2 ] || die "--version needs a version"; version="${2#v}"; shift ;;
    --version=*) version="${1#--version=}"; version="${version#v}" ;;
    --force) force=1 ;;
    --no-start) pass="$pass --no-start" ;;
    --uninstall) uninstall=1; pass="$pass --uninstall" ;;
    --purge) pass="$pass --purge" ;;
    -h|--help) sed -n '2,21p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || say "see $REPO_URL"; exit 0 ;;
    *) die "unknown option $1 (--help lists them)" ;;
  esac
  shift
done

[ "$(id -u)" = 0 ] || die "run as root: curl -fsSL ... | sudo sh"
[ "$(uname -s)" = Linux ] || die "Netronym's release builds are for Linux"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) die "no release build for $(uname -m) (x86_64 and aarch64 are built)" ;;
esac

# A .deb or .rpm install is upgraded by its package manager; two copies would fight over
# the service.
if command -v dpkg-query >/dev/null 2>&1 && dpkg-query -W -f '${Status}' netronym 2>/dev/null | grep -q 'ok installed'; then
  die "Netronym is installed from its .deb package: upgrade it with apt (or remove it first)"
fi
if command -v rpm >/dev/null 2>&1 && rpm -q netronym >/dev/null 2>&1; then
  die "Netronym is installed from its .rpm package: upgrade it with dnf (or remove it first)"
fi

if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --retry 3 -o "$2" "$1"; }
  final_url() { curl -fsSLI -o /dev/null -w '%{url_effective}' "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q -O "$2" "$1"; }
  final_url() { wget -q --spider -S "$1" 2>&1 | sed -n 's/^ *[Ll]ocation: *//p' | tail -1 | tr -d '\r'; }
else
  die "curl or wget is needed"
fi
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is needed (coreutils)"
command -v tar >/dev/null 2>&1 || die "tar is needed"

if [ -z "$version" ]; then
  tag=$(final_url "$BASE/latest" | sed -n 's#.*/tag/\(v[^/]*\)$#\1#p')
  [ -n "$tag" ] || die "could not find the latest release at $BASE/latest"
  version="${tag#v}"
fi

if [ $uninstall = 0 ] && [ $force = 0 ] && [ -x "$BIN" ]; then
  current=$("$BIN" -V 2>/dev/null | awk '{print $2}')
  if [ "$current" = "$version" ]; then
    say "Netronym $version is already installed (--force reinstalls it)."
    exit 0
  fi
  [ -n "$current" ] && say "== upgrading Netronym $current to $version"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 130' INT TERM
name="netronym-$version-linux-$arch"
url="$BASE/download/v$version"
say "== downloading $name.tar.gz"
fetch "$url/$name.tar.gz" "$work/$name.tar.gz" || die "download failed: $url/$name.tar.gz"
fetch "$url/SHA256SUMS" "$work/SHA256SUMS" || die "download failed: $url/SHA256SUMS"

if command -v cosign >/dev/null 2>&1; then
  fetch "$url/SHA256SUMS.sigstore.json" "$work/SHA256SUMS.sigstore.json" \
    || die "download failed: $url/SHA256SUMS.sigstore.json"
  cosign verify-blob "$work/SHA256SUMS" --bundle "$work/SHA256SUMS.sigstore.json" \
    --certificate-identity "$REPO_URL/.github/workflows/release.yml@refs/tags/v$version" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null 2>&1 \
    || die "the signature of SHA256SUMS does not verify"
  say "== SHA256SUMS signature verified (cosign)"
fi
(cd "$work" && grep "  $name.tar.gz\$" SHA256SUMS | sha256sum -c - >/dev/null 2>&1) \
  || die "$name.tar.gz does not match SHA256SUMS"
say "== checksum verified"

tar -xzf "$work/$name.tar.gz" -C "$work"
# shellcheck disable=SC2086
"$work/$name/install.sh" $pass
