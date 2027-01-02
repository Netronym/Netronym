# Netronym

[![CI](https://github.com/Netronym/Netronym/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Netronym/Netronym/actions/workflows/ci.yml)
[![CodeQL](https://github.com/Netronym/Netronym/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/Netronym/Netronym/security/code-scanning?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/Netronym/Netronym?sort=semver)](https://github.com/Netronym/Netronym/releases/latest)
[![Container image](https://img.shields.io/badge/image-ghcr.io%2Fnetronym%2Fnetronym-blue?logo=podman)](https://github.com/Netronym/Netronym/pkgs/container/netronym)
[![License: GPL-3.0-only](https://img.shields.io/github/license/Netronym/Netronym)](LICENSE)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange?logo=rust)](https://www.rust-lang.org)
[![Dependabot](https://img.shields.io/badge/dependabot-enabled-025e8c?logo=dependabot)](https://github.com/Netronym/Netronym/pulls?q=is%3Apr+author%3Aapp%2Fdependabot)

A DNS server for home and office networks. It serves your own zones, resolves everything else
(itself or through upstream servers, over encrypted DNS if you like), and filters what each
client may reach. A web UI covers all of it.

Netronym is written in Rust. It is a full authoritative and recursive server (zones, DNSSEC
signing and validation, encrypted DNS, clustering) with network-wide filtering built in: block
and allow lists in the AdGuard syntax, custom rules, rewrites and blocked services, with
different settings for each client or group of clients. One server covers what usually takes a
DNS server plus an ad blocker, and it imports existing Technitium DNS Server, AdGuard Home and
Pi-hole installations.

[![The Netronym dashboard](docs/screenshots/overview-dashboard-dark.png)](docs/SCREENSHOTS.md)

More pages, in the dark and light themes and on a phone, are in the [screenshots](docs/SCREENSHOTS.md).

## Features

- **Resolving:**
  - recursive from the root servers, or through forwarders over UDP, TCP, DNS-over-TLS,
    DNS-over-HTTPS (HTTP/2 and HTTP/3) and DNS-over-QUIC;
  - DNSSEC validation;
  - a cache with serve-stale, prefetch and aggressive NSEC;
  - QNAME minimisation, DNS Cookies and EDNS Client Subnet.
- **Hosting zones:**
  - primary, secondary, stub, forwarder and catalog zones;
  - zone transfers (also over TLS), NOTIFY, dynamic updates and TSIG;
  - DNSSEC signing with automatic key rollover;
  - ZONEMD, ANAME/ALIAS, and conditional forwarders through FWD records.
- **Serving clients:**
  - the same encrypted protocols, plus the PROXY protocol and plain DoH behind a reverse proxy;
  - per-client rate limits;
  - per-client names (ClientIDs) for DoT, DoH and DoQ;
  - device names and MAC addresses from the neighbour table, DHCP, routers (UniFi, OPNsense,
    MikroTik, FRITZ!Box), Technitium DNS Server, lease files, mDNS and reverse DNS.
- **Filtering** per client and group:
  - AdGuard-syntax block and allow lists, kept up to date, and a catalog of block lists to browse (AdGuard's HostlistsRegistry and Netronym's own, from Netronym/Catalog);
  - custom rules, DNS rewrites and hosts files;
  - trial lists that count what they would block before you enforce them, and over-blocking suspects (names retried or allowed right after a block);
  - list health: hits per list and rule, overlap, lists that never match, and stale lists;
  - a preview of any filtering change against the last hours of real queries: what would be newly blocked, newly allowed or answered differently, by name and client;
  - blocked services (from the same catalog) with pause schedules, and safe search;
  - timed pauses for everyone, a group or a client (they survive restarts and apply cluster-wide);
  - stable ids on clients and groups, and per-client and per-group query counts, for integrations;
  - DNS64, rebinding protection, AAAA filtering and a block page.
- **Technitium-compatible built-in record types** (failover with health checks, geo, weighted
  round robin, DNSBL, wild IP and others), always on; health checks and GeoIP are under Settings,
  zone aliases and DNSBL lists on the Zones page. Records of other APP classes (such as Split
  Horizon) are kept, but answer SERVFAIL.
- **More:**
  - DHCP with DNS registration;
  - a query log (with a live view) and statistics;
  - visuals: when the network, a device or a name is active (rhythm heatmap), where queries go (group → decision → upstream → response code), what the network is reaching (traffic map by name, site or service), one device's week by domain, and a full-screen wall display;
  - unusual activity per device: query rate spikes, heavy traffic to one domain, many new domains, regular phone-home, NXDOMAIN storms and random-looking names, learned per device, explained, with acknowledge, mute and notifications;
  - change history: who changed what, when, with the difference, for settings, filtering, zones and users;
  - operations: a watchdog that restarts a stuck server and keeps a dump, probes of every listener with certificate expiry warnings, and a support package for bug reports (`netronymd support-package`, or System → Support package);
  - clustering (shared zones and settings over the cluster catalog);
  - users, roles, per-zone access lists, two-factor login, single sign-on (OpenID Connect),
    LDAP and API tokens;
  - an MCP server for AI assistants ([docs/MCP.md](docs/MCP.md));
  - Home Assistant discovery over mDNS (`_netronym._tcp`), lifetime query counters on `GET /api/v1/system`, and per-node views of a cluster (`?node=`);
  - backup, restore and import (from Technitium, AdGuard Home and Pi-hole), choosing the
    sections each time, all from the web UI.
- **Performance:** over 100,000 queries per second on four cores, about twice Technitium DNS
  Server's throughput in the same lab ([docs/PERFORMANCE.md](docs/PERFORMANCE.md)).

## Installing

On Linux (x86-64 or ARM64) with systemd, one command installs it, and running it again
updates it:

```sh
curl -fsSL https://github.com/Netronym/Netronym/releases/latest/download/install.sh | sudo sh
```

With Docker or Podman:

```sh
B=https://github.com/Netronym/Netronym/releases/latest/download
curl -fsSLO $B/compose.yaml -O $B/netronym.env     # set NETRONYM_ADMIN_PASSWORD in netronym.env
docker compose up -d
```

Then open `http://HOST:8053`. `.deb` and `.rpm` packages, the minimal image (no shell, no
package manager) and every option are in [packaging/README.md](packaging/README.md) and
[packaging/container/README.md](packaging/container/README.md).

## Moving from another DNS server

```sh
netronymd import-technitium backup.zip        # a Technitium backup, or its config folder
netronymd import-adguard AdGuardHome.yaml
netronymd import-pihole teleporter.zip        # Pi-hole v6 or v5, or /etc/pihole
```

Each import writes `netronym.toml`, the zones and users, plus a report of what was carried
over, approximated or left out. See [docs/MIGRATION.md](docs/MIGRATION.md).

## Documentation

- [docs/SCREENSHOTS.md](docs/SCREENSHOTS.md): screenshots of the web UI, taken from a demo instance.
- [docs/CONFIGURATION.md](docs/CONFIGURATION.md): every setting in `netronym.toml`.
- [docs/ENVIRONMENT.md](docs/ENVIRONMENT.md): environment variables for the first start.
- [docs/MIGRATION.md](docs/MIGRATION.md): moving from Technitium, AdGuard Home or Pi-hole.
- [docs/SECURITY.md](docs/SECURITY.md): what the server exposes and how it is protected.
- [docs/PERFORMANCE.md](docs/PERFORMANCE.md): benchmarks and how to run them.
- [packaging/README.md](packaging/README.md) and
  [packaging/container/README.md](packaging/container/README.md): installing.
- The HTTP API is described by its OpenAPI document,
  [crates/netronym-api/openapi.json](crates/netronym-api/openapi.json).
  `GET /api/v1/status` (no login) gives the version and a stable `instance_id`.

## The command line

```
netronymd [--config FILE]                  run the server (SIGHUP reloads the configuration)
netronymd [--config FILE] --check          validate the configuration, zones and zone store
netronymd [--config FILE] zone ...         list, show, create, import, export and edit zones
netronymd [--config FILE] filter ...       filter lists, refreshes, and how a query is filtered
netronymd [--config FILE] querylog tail    the newest queries; -f follows the log
netronymd [--config FILE] user ...         list users, reset a password or second factor (offline)
netronymd [--config FILE] filter pause|resume|block|unblock|rule ...
netronymd [--config FILE] cache show|delete|flush ...
                                           change the running server (through its API, on
                                           127.0.0.1 or ::1, with the token in data_dir)
netronymd [--config FILE] healthcheck      exits 0 when the server answers DNS
netronymd tsig generate NAME [ALGORITHM]   a new TSIG key
netronymd [--config FILE] import-technitium|import-adguard|import-pihole SOURCE
```

`netronymd --help` lists every option.

## Building

The toolchains run in containers; nothing is installed on the host.

```sh
scripts/web.sh build                                       # the web UI (embedded in the binary)
scripts/cargo.sh build --release --bin netronymd
scripts/cargo.sh test --workspace
scripts/cargo.sh clippy --workspace --all-targets -- -D warnings
scripts/image.sh build                                     # container images
scripts/package.sh                                         # .deb, .rpm and tarball
scripts/check-citations.sh                                 # licensing: provenance and citations (reuse lint in CI)
scripts/third-party-licenses.sh                            # regenerate THIRD-PARTY-LICENSES (after lock file changes)
```

`scripts/cargo.sh` wraps `podman run` with the official `rust` image and a persistent registry
volume. With a local Rust toolchain, plain `cargo` works too. Interoperability tests against
real BIND, Technitium DNS Server, AdGuard Home, Pi-hole, OpenLDAP and an OpenID Connect
provider are in `scripts/*-interop.sh`; end-to-end UI tests are in `scripts/ui-e2e.sh`, and `scripts/screenshots.sh` takes the
[screenshots](docs/SCREENSHOTS.md) from a demo instance.

The API tests check every JSON response against the OpenAPI document (unknown properties fail).
After changing an API type, regenerate the document with
`UPDATE_OPENAPI=1 scripts/cargo.sh test -p netronym-api --test session openapi` and
`scripts/web.sh api`.

[ROADMAP.md](ROADMAP.md) lists what may come next.

## AI Assistance & Governance

Netronym uses AI assistance (Qwen4, multiple Gemini models, and multiple Anthropic models) to accelerate implementation, tests, and docs against the repo spec. Human oversight remains final: the maintainer owns roadmap decisions, code review, and release sign-off.

It's very early days—the project just went public with a single maintainer—and community contributions are 100% welcome, whether human-written or AI-assisted.

## License

GPL-3.0-only ([LICENSE](LICENSE)). Netronym contains code derived from Technitium DNS Server
(GPL-3.0, "or later") and from AdGuard Home and urlfilter (GPL-3.0), and code adapted from
TelltaleDNS (MIT). [NOTICE](NOTICE) lists the sources, the bundled data and the test fixtures.
Every file's copyright and license is in [REUSE.toml](REUSE.toml) ([REUSE](https://reuse.software)),
with the license texts in [LICENSES/](LICENSES); `scripts/provenance.tsv` says which source files
are derived. [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES) reproduces the licenses of the Rust and
npm packages built into the program. Each release attaches the source code it was built from
(`netronym-VERSION-source.tar.gz`, and `netronym-VERSION-vendor.tar.gz` with the Rust
dependencies). Netronym is not affiliated with Technitium, AdGuard, Pi-hole or TelltaleDNS.
