# Installing Netronym

Netronym runs on Linux, x86-64 (amd64) or ARM64. Pick one way:

| | Command | Updates |
| --- | --- | --- |
| [One-line installer](#one-line-installer) (any distribution with systemd) | `curl -fsSL https://github.com/Netronym/Netronym/releases/latest/download/install.sh \| sudo sh` | run it again |
| [Debian, Ubuntu](#debian-and-ubuntu) | `sudo apt install ./netronym_VERSION_amd64.deb` | the next `.deb` |
| [Fedora, RHEL, Rocky, openSUSE](#fedora-rhel-rocky-opensuse) | `sudo dnf install ./netronym-VERSION-1.x86_64.rpm` | the next `.rpm` |
| [Containers](container/README.md) (Docker, Podman) | `docker compose up -d` | `docker compose pull && docker compose up -d` |

Every way installs the same thing: `netronymd` running as the `netronym` system user under
systemd, the configuration in `/etc/netronym/netronym.toml`, the data in
`/var/lib/netronym`, and the log in the journal (`journalctl -u netronym`). The web UI is at
`http://HOST:8053`. Downloads are on the
[releases page](https://github.com/Netronym/Netronym/releases).

The unit is `Type=notify` with `WatchdogSec=120`: systemd marks the service started once the
listeners are up, and restarts it (with a core dump) if the process stops pinging, while
Netronym's own watchdog restarts a stuck runtime or listener (see
[`[watchdog]`](../docs/CONFIGURATION.md#watchdog)).

## One-line installer

```sh
curl -fsSL https://github.com/Netronym/Netronym/releases/latest/download/install.sh | sudo sh
```

It downloads the latest release for this machine, checks it against the release's
`SHA256SUMS` (and, when [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
is installed, that file's signature), installs `netronymd` into `/usr/local/bin` with its
systemd service, and starts it. At the end it prints the web UI's address and, unless an
administrator password was set, the setup code for the first login.

- **Update:** run the same command again. The configuration and data are kept, and nothing
  happens when the latest version is already installed.
- **Options**, passed after `sh -s --`:

  ```sh
  curl -fsSL .../install.sh | sudo sh -s -- --version 0.2.0   # a specific release
  curl -fsSL .../install.sh | sudo sh -s -- --no-start        # install, start later
  curl -fsSL .../install.sh | sudo sh -s -- --uninstall       # remove; keeps the data
  curl -fsSL .../install.sh | sudo sh -s -- --uninstall --purge   # remove everything
  ```
- **Before the first start**, to set the administrator password or other settings: install
  with `--no-start`, edit `/etc/default/netronym` (every variable is listed there, commented
  out), then `sudo systemctl enable --now netronym`.
- **Read it first?** Download it, look, then run it:
  `curl -fsSLO https://github.com/Netronym/Netronym/releases/latest/download/install.sh && less install.sh && sudo sh install.sh`.
- **Offline:** download `netronym-VERSION-linux-ARCH.tar.gz` from the releases page, then
  `tar xzf netronym-*.tar.gz && sudo ./netronym-*/install.sh` (same options, except
  `--version`).

It refuses to run when Netronym was installed from a `.deb` or `.rpm`; update those with
their package manager.

## Debian and Ubuntu

```sh
V=$(curl -fsSL https://api.github.com/repos/Netronym/Netronym/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
curl -fsSLO https://github.com/Netronym/Netronym/releases/download/v$V/netronym_${V}_amd64.deb
sudo apt install ./netronym_${V}_amd64.deb
```

Use `arm64` instead of `amd64` on ARM. The service is enabled and started. Update by
installing the next version's `.deb` the same way; `sudo apt remove netronym` removes it
(`purge` also removes the configuration and data). Settings for the first start go in
`/etc/default/netronym`.

## Fedora, RHEL, Rocky, openSUSE

```sh
V=$(curl -fsSL https://api.github.com/repos/Netronym/Netronym/releases/latest | sed -n 's/.*"tag_name": *"v\([^"]*\)".*/\1/p')
sudo dnf install https://github.com/Netronym/Netronym/releases/download/v$V/netronym-$V-1.x86_64.rpm
sudo systemctl enable --now netronym
```

Use `aarch64` instead of `x86_64` on ARM. As is usual on Fedora, the service is not started
on installation; settings for the first start go in `/etc/sysconfig/netronym` before you
start it. The packages are not GPG-signed yet, so dnf asks to confirm (`rpm -i` refuses
them); check the download against the signed `SHA256SUMS` as
[RELEASING.md](../docs/RELEASING.md#verifying-a-download) shows. Update with the next
version's `.rpm`; `sudo dnf remove netronym` removes it and keeps the data.

## First start

The first start writes `netronym.toml` and prints a setup code to the journal
(`journalctl -u netronym | grep setup_code`). The web UI at `http://HOST:8053` asks for that
code before it creates the first administrator; from the server itself
(`http://127.0.0.1:8053`) no code is needed.

To skip the code, or to choose forwarders, block lists and other settings up front, edit the
environment file before the first start: `/etc/default/netronym` (Debian, Ubuntu, the
installer) or `/etc/sysconfig/netronym` (RPM). It lists every variable, commented out, with
its default ([netronym.env](netronym.env) is the same file; [ENVIRONMENT.md](../docs/ENVIRONMENT.md)
explains each one). They are read only by the first start; afterwards use the web UI or edit
`/etc/netronym/netronym.toml`. The `.deb` starts the service at once; to use the variables there, edit the file, then
`sudo systemctl stop netronym && sudo rm /etc/netronym/netronym.toml && sudo systemctl start netronym`
(on a fresh install only: this resets the settings).

## Port 53 already in use

On many desktops and cloud images (Fedora, Ubuntu), systemd-resolved's stub listener holds
`127.0.0.53:53`, so the default `0.0.0.0:53` cannot be bound. Netronym then listens on each of
the host's addresses instead (127.0.0.1, the LAN addresses), leaves out the taken ones and logs
a warning; the host keeps using resolved. Addresses added later (a new interface, DHCP
renumbering) need a restart. To have `0.0.0.0:53` itself, either:
- set `DNSStubListener=no` in `/etc/systemd/resolved.conf` and run
  `sudo systemctl restart systemd-resolved`; or
- give Netronym fixed addresses: `listen = ["192.0.2.10:53"]` or `["iface:eth0:53"]` in
  `netronym.toml`, or `NETRONYM_DNS_LISTEN` before the first start.

The installer notes when something else is listening on port 53.

## The service

The unit runs `netronymd` as `netronym`, with only the rights to bind ports below 1024 and to
send pings (the DHCP ping check). It is sandboxed: read-only system and no home folders, with
a system call filter and only the network address families it uses.
- `systemctl reload netronym` re-reads the configuration (SIGHUP).
- Restarting from the web UI re-runs the program in place.

## Reporting a problem

`netronymd diagnose` (or *Server log → Support report* in the web UI, or
`GET /api/v1/system/diagnose`) writes a support report. It holds the version and the system,
the configuration with its secrets removed, checks, the data directory and the end of the log.
Read it before you share it, since the log can name clients.

## Building and testing

```sh
scripts/package.sh amd64 arm64     # .deb, .rpm and .tar.gz per architecture, plus SHA256SUMS
scripts/package.sh test [ARCH]     # install each into Debian and Fedora containers with systemd
```

The test checks the service: DNS on port 53, the web UI, the administrator from the
environment file, reload, and restart. Under qemu emulation, Fedora's systemd cannot sandbox
units, so emulated Fedora checks only the package and the binary.

`scripts/vm-lab.sh up|test|down` runs the same checks and more on real virtual machines (a
Proxmox VE node): Fedora and Rocky (SELinux enforcing) with the .rpm, Ubuntu with the .deb,
systemd-resolved, first-run setup, DNS from the LAN, reinstall and removal, DHCP with DNS
registration on an isolated bridge, the rogue DHCP server probe, and resperf. The header lists
its settings.

Releases are built and published by `.github/workflows/release.yml` (see
[RELEASING.md](../docs/RELEASING.md)). The release's `SHA256SUMS` and the images are signed
with cosign (keyless); the .rpm and .deb themselves are not GPG-signed, so Fedora's `rpm -i`
refuses them and `dnf install ./file.rpm` warns but installs them. Check a download against the
signed `SHA256SUMS` as RELEASING.md shows.
