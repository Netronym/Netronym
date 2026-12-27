# Releasing

Releases are published from github.com/Netronym/Netronym by
[`.github/workflows/release.yml`](../.github/workflows/release.yml) when a version tag is pushed.

## Cutting a release

1. Set the version in the workspace `Cargo.toml` (`[workspace.package] version`), run the
   checks (`scripts/cargo.sh test --workspace`, clippy, `scripts/ui-e2e.sh`), and commit.
2. Tag and push: `git tag -a v0.2.0 -m "Netronym 0.2.0" && git push origin v0.2.0`.
   A tag with a pre-release part (`v0.2.0-rc.1`) makes a GitHub pre-release and leaves
   `:latest` alone; running servers' update checks ignore it.
3. The workflow:
   - checks that the tag matches `Cargo.toml`;
   - on native amd64 and arm64 runners, builds the .deb, .rpm and tarball
     (`scripts/package.sh`), installs them into Debian and Fedora containers with systemd
     (`scripts/package.sh test`), builds and tests both images (`scripts/image.sh build|test`),
     and pushes `ghcr.io/netronym/netronym:VERSION-ARCH` and `:VERSION-minimal-ARCH`;
   - joins them into the multi-architecture `:VERSION`, `:VERSION-minimal` and (for a
     release) `:latest`, `:latest-minimal`;
   - writes `SHA256SUMS`, signs it and the images with cosign, and attests build provenance
     for the packages;
   - creates the GitHub release with the packages, the one-line installer
     (`install.sh`, from `packaging/get.sh`), `compose.yaml`, `compose.minimal.yaml`,
     `netronym.env`, `SHA256SUMS` and `SHA256SUMS.sigstore.json`, and generated notes.
     `releases/latest/download/<file>` then points at the new release, which is what the
     installer and the README's commands use.

Running servers see the new release within a day (`[update_check]`) and show it on the
dashboard.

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
