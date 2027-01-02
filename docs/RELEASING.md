# Releasing

Releases are published from github.com/Netronym/Netronym by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) when a version tag is pushed.

## Refreshing the built-in catalogs

The block list and service catalogs compiled into the binary come from
[Netronym/Catalog](https://github.com/Netronym/Catalog). Before a release, refresh them:
`scripts/update-catalog.sh`, run `scripts/cargo.sh test -p netronym-filter`, and commit "Update
the built-in catalogs". Prepare release does not do this itself (network data must pass CI
first); it prints a warning when the built-in catalogs are older than 30 days.

## Updating the screenshots

[docs/SCREENSHOTS.md](SCREENSHOTS.md) and the images under `docs/screenshots/` are taken from a
demo instance with made-up data (`web/screenshots/fixtures`), with no network. Before a release,
run `scripts/screenshots.sh` (on a machine with podman; it builds the UI, `netronymd` and the
history seeder unless `NO_BUILD=1`), look through the images that changed, and commit "Update the
screenshots". An image is rewritten only when more than 1% of its pixels differ, which keeps
the run-to-run noise out of the commit (the demo queries are sent live, so the times on the
dashboard, the query log and the charts differ on every run). A change smaller than that, such
as a relabelled button, does not rewrite the image: after a small UI change, delete the page's
PNG and run the script again. Prepare release does not do this itself.

## Cutting a release

From the Actions tab (the usual way):

1. Check that CI passed on `main`.
2. **Actions → Prepare release → Run workflow**, and enter the version: `0.3.0`, or
   `0.3.0-rc.1` for a pre-release (a GitHub pre-release that leaves `:latest` alone; running
   servers' update checks ignore it). It:
   - refuses a version that isn't newer than the current one, a tag that exists already, and a
     `main` whose CI hasn't passed;
   - sets the version in every place with `scripts/set-version.sh` (the workspace `Cargo.toml`,
     the workspace crates in `Cargo.lock`, `web/package.json`, `web/package-lock.json` and the
     OpenAPI document), and regenerates `THIRD-PARTY-LICENSES` (`scripts/third-party-licenses.sh`)
     so that Dependabot's dependency updates are covered;
   - commits "Netronym X.Y.Z" to `main` and tags it `vX.Y.Z` through the GitHub API (the commit
     shows as Verified, signed by GitHub; the tag is not GPG-signed);
   - starts `release.yml` on the tag.

   Pull afterwards (`git pull`): `main` has the version commit. The workflow runs on GitHub
   and can't reach other mirrors, so push the commit and tag to them yourself:
   `git pull && git push gitlab main --tags`.

By hand, for a GPG-signed tag:

1. `scripts/set-version.sh 0.3.0`, run the checks (`scripts/cargo.sh test --workspace`,
   clippy, `scripts/ui-e2e.sh`, `scripts/screenshots.sh`), and commit "Netronym 0.3.0".
2. Tag and push: `git tag -s v0.3.0 -m "Netronym 0.3.0" && git push origin main v0.3.0`.

`scripts/set-version.sh --check` (run by CI) fails when the places disagree, and `--current`
prints the version. The docs name no version, so nothing else needs changing.

The release workflow (either way):
- checks that the tag matches `Cargo.toml`;
- on native amd64 and arm64 runners, builds the .deb, .rpm and tarball
  (`scripts/package.sh`), installs them into Debian and Fedora containers with systemd
  (`scripts/package.sh test`), builds and tests both images (`scripts/image.sh build|test`),
  and pushes `ghcr.io/netronym/netronym:VERSION-ARCH` and `:VERSION-minimal-ARCH`;
- on amd64, writes the source archives (`scripts/source-archive.sh`): the tagged commit and
  the Rust dependencies, which GPL-3.0 section 6 asks for next to the binaries;
- joins them into the multi-architecture `:VERSION`, `:VERSION-minimal` and (for a
  release) `:latest`, `:latest-minimal`;
- writes `SHA256SUMS`, signs it and the images with cosign, and attests build provenance
  for the packages and source archives;
- creates the GitHub release with the packages, the source archives
  (`netronym-VERSION-source.tar.gz`, `netronym-VERSION-vendor.tar.gz`), the one-line installer
  (`install.sh`, from `packaging/get.sh`), `compose.yaml`, `compose.minimal.yaml`,
  `netronym.env`, `SHA256SUMS` and `SHA256SUMS.sigstore.json`, and generated notes.
  `releases/latest/download/<file>` then points at the new release, which is what the
  installer and the README's commands use.

Running servers see the new release within a day (`[update_check]`) and show it on the
dashboard.

## Licensing files

`NOTICE`, `LICENSE`, `LICENSES/` and `THIRD-PARTY-LICENSES` go into every package and image.
Before a release, run `scripts/third-party-licenses.sh` if `Cargo.lock` or
`web/package-lock.json` changed. CI runs `scripts/third-party-licenses.sh --check` on pull
requests from people and fails when `THIRD-PARTY-LICENSES` is out of date; on Dependabot's pull
requests (which can't regenerate it) and on pushes it only regenerates the file, which must
succeed. Prepare release regenerates it into the version commit. `release.yml` checks it
(`--check`, on amd64) before building a tag, which also covers a tag pushed by hand; a dry run
from a branch regenerates it instead, to prove generation works and to package the current
text. After merging Dependabot updates, a pull request from a person may fail the check: run
the script and commit the file. Both workflows
install the same cargo-about (0.9.3) that the script expects. Also run
`scripts/check-citations.sh` (also in CI) after adding or changing Rust files: a new
file must be classified in `scripts/provenance.tsv`, and a derived one needs its "Derived from"
paragraph (a third column of that file lists copyright holders besides the upstream project's
main one, when the upstream files name another). `reuse lint` must pass too.

## Building from the source archives

```sh
mkdir build && cd build
tar -xzf netronym-$V-source.tar.gz && tar -xzf netronym-$V-vendor.tar.gz   # both unpack into netronym-$V/
cd netronym-$V
(cd web && npm ci && npm run build)                  # the web UI that the binary embeds
cargo build --offline --locked --release -p netronymd \
  --config 'source.crates-io.replace-with="vendored-sources"' \
  --config 'source.vendored-sources.directory="vendor"'
```

The npm packages are fetched from the registry at the versions and hashes in
`web/package-lock.json`.

## Signing

Signing is keyless ([Sigstore](https://www.sigstore.dev/)): the workflow signs with a
short-lived certificate for its own GitHub identity, and each signature is recorded in the
public Rekor transparency log. There is no private key to keep. A signature proves that the
file or image was produced by `release.yml` in Netronym/Netronym for that tag.

The .rpm and .deb files themselves are not signed with a GPG key, so `dnf` warns and `rpm -i`
refuses them; check them through the signed `SHA256SUMS` instead (below). A GPG-signed dnf/apt
repository can be added later.

## Verifying a download

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) 2.x:

```sh
V=0.2.0
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.sigstore.json \
  --certificate-identity "https://github.com/Netronym/Netronym/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check --ignore-missing SHA256SUMS
```

A container image:

```sh
cosign verify ghcr.io/netronym/netronym:$V \
  --certificate-identity "https://github.com/Netronym/Netronym/.github/workflows/release.yml@refs/tags/v$V" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The build provenance of a package (with the GitHub CLI):

```sh
gh attestation verify netronym_${V}_amd64.deb --repo Netronym/Netronym
```

## Setting up the repository (once)

- Settings → Actions → General → Workflow permissions: "Read and write permissions" are not
  needed; the workflow asks for what it uses (`contents: write`, `packages: write`,
  `id-token: write`, `attestations: write`).
- After the first release, make the `netronym` package public: the organization's Packages →
  netronym → Package settings → Change visibility, and link it to the repository.
- The arm64 job uses GitHub's `ubuntu-24.04-arm` runner, free for public repositories.
