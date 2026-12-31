# Container images

Two images, both for amd64 and arm64, at `ghcr.io/netronym/netronym`:

| Tag | Contents | Compose file |
| --- | --- | --- |
| `:latest`, `:VERSION` | Debian slim with `netronymd`, `dig` and `curl` for troubleshooting | [compose.yaml](compose.yaml) |
| `:latest-minimal`, `:VERSION-minimal` | only a static `netronymd`, CA certificates, time zones and `/etc/passwd`: no shell, no package manager, no libc. The least to patch and scan. | [compose.minimal.yaml](compose.minimal.yaml) |

## Quick start with Compose

```sh
mkdir netronym && cd netronym
B=https://github.com/Netronym/Netronym/releases/latest/download
curl -fsSLO $B/compose.yaml -O $B/netronym.env       # or compose.minimal.yaml
# Edit netronym.env: uncomment NETRONYM_ADMIN_PASSWORD and set it, plus anything else.
docker compose up -d                                  # -f compose.minimal.yaml for minimal
```

Open `http://HOST:8053` and log in as `admin`. Without a password in `netronym.env`, the
web UI asks for the setup code from `docker compose logs netronym`. `podman compose` works
the same way.

- **Update:** `docker compose pull && docker compose up -d`. The volumes keep the
  configuration and data. To stay on one version, use its tag (`:X.Y.Z` or `:X.Y.Z-minimal`, from the
  releases page) in the compose file instead of `:latest`.
- **netronym.env** lists every variable, commented out, with its default
  ([ENVIRONMENT.md](../../docs/ENVIRONMENT.md) explains each one). The variables apply only
  to the first start, when the config volume has no `netronym.toml`; after that the web UI
  owns the settings.
- **Port 53 in use on the host** (systemd-resolved on Fedora and Ubuntu desktops): publish
  DNS on the host's LAN address only, `"192.168.1.10:53:53/udp"` and the same for tcp, or
  free port 53 as [../README.md](../README.md#port-53-already-in-use) shows.

## Without Compose

```sh
docker run -d --name netronym --restart unless-stopped \
  -p 53:53/udp -p 53:53/tcp -p 8053:8053 \
  -v netronym-config:/etc/netronym -v netronym-data:/var/lib/netronym \
  --env-file netronym.env ghcr.io/netronym/netronym:latest
```

Or `-e NETRONYM_ADMIN_PASSWORD='...'` instead of `--env-file`. Use `podman` the same way;
`:latest-minimal` for the minimal image. Update with `docker pull`, then remove and re-run
the container (the volumes stay).

## Details

- **Volumes:** `/etc/netronym` holds `netronym.toml`, and `/var/lib/netronym` holds the
  zones, users, query log, statistics, DHCP leases and filter lists.
- **User:** the container starts as root, makes both folders belong to the `netronym` user
  (uid 8053), and runs `netronymd` as that user. Of root's rights, it keeps only these two:
  binding ports below 1024 and, if the container has `NET_RAW`, the DHCP ping check.
  `--user` runs it directly as another user, who must be able to write the volumes;
  `NETRONYM_RUN_AS_ROOT=1` keeps root.
- **DHCP:** the DHCP server needs `--network host` (`network_mode: host`) to reach clients.
  This also shows the server clients' real addresses on Docker's default bridge.
- **SELinux:** mount host folders and files with `:Z`, for example
  `-v ./config:/etc/netronym:Z`. Named volumes need nothing.
- **Health:** `netronymd healthcheck` asks the server's first DNS address.
- **Watchdog:** a server that stops answering writes a dump to `/var/lib/netronym/watchdog/` and
  exits with status 70 for the runtime to restart it, at most three times an hour
  (`[watchdog]` in [CONFIGURATION.md](../../docs/CONFIGURATION.md#watchdog)). Run it with
  `--restart unless-stopped` or `on-failure` (the compose file already does); without a restart
  policy the container stays stopped.
- **Verify an image:** the images are signed with cosign; see
  [RELEASING.md](../../docs/RELEASING.md#verifying-a-download).

## The minimal image

- It runs as uid 8053 directly, with no entrypoint script. Named volumes work as they are;
  host folders must belong to 8053 (`sudo chown 8053:8053 ./config ./data`; with rootless
  podman, `podman unshare chown 8053:8053 ./config ./data`).
- Port 53 works because `netronymd` carries the `cap_net_bind_service` file capability, as
  Caddy's image does. Some hardened setups block it:
  - `--security-opt no-new-privileges`: the capability is not granted. Add
    `--sysctl net.ipv4.ip_unprivileged_port_start=53`.
  - `--cap-drop ALL` (as Kubernetes' restricted profile asks): the binary does not start.
    Add `--cap-add NET_BIND_SERVICE`, which that profile allows.
  - When binding still fails, the log says which address and why.
- With host networking, use `--user 0`, or set the sysctl on the host.
- The health check is `netronymd --config /etc/netronym/netronym.toml healthcheck`: it asks
  the server's first DNS address and exits 0 when it answers. Use the same command with
  `podman exec` to check a running server.
- With no shell to troubleshoot from, run `podman exec netronym netronymd --help` to see the
  subcommands, or use a debug container in the same network namespace:
  `podman run --rm -it --network container:netronym docker.io/library/debian:bookworm-slim`.

## Building

`scripts/image.sh build [amd64] [arm64]` builds both images from this checkout
(`VARIANTS=minimal` or `VARIANTS=debian` builds one). The web UI is built in a
Node stage and the binary is cross-compiled in a Rust stage, so an arm64 build doesn't run
under emulation. The minimal image's binary is a static musl build, with zig as the C
toolchain and mimalloc as its allocator. `scripts/image.sh test [ARCH]` runs the built image and checks it: DNS, the
web UI, the administrator from the environment, the health check, and a restart. Running an
arm64 image on an amd64 machine needs qemu-user-static.

`scripts/image.sh push amd64 arm64` builds both architectures and pushes each image as a
manifest list: `:VERSION` and `:latest`, `:VERSION-minimal` and `:latest-minimal`. Log in first with `podman login ghcr.io`. `VERSION` defaults to the
workspace version, plus `-dev.<commit>` when the commit isn't tagged.

## License and source

The licenses are in `/usr/share/licenses/netronym/` in the image (`LICENSE`, `NOTICE`,
`THIRD-PARTY-LICENSES` and `LICENSES/`). The `org.opencontainers.image.source` and
`org.opencontainers.image.revision` labels name the repository and the commit the image was built
from, and each release's `netronym-VERSION-source.tar.gz` and `netronym-VERSION-vendor.tar.gz` hold the source.
