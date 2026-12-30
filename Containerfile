# Netronym's container images, from this checkout: the default (last) stage is Debian slim
# with dig and curl for troubleshooting; `--target minimal` is scratch with only a static
# netronymd, CA certificates, time zones and the user (no shell, no package manager). Build
# with scripts/image.sh; the Rust stages cross-compile, so arm64 builds don't run under
# emulation.

ARG RUST_IMAGE=docker.io/library/rust:1-bookworm
ARG NODE_IMAGE=docker.io/library/node:22-bookworm
ARG RUNTIME_IMAGE=docker.io/library/debian:bookworm-slim

FROM --platform=$BUILDPLATFORM $NODE_IMAGE AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci
COPY web/ ./
COPY crates/netronym-api/openapi.json /src/crates/netronym-api/openapi.json
RUN npm run api && npm run typecheck && npm run build

FROM --platform=$BUILDPLATFORM $RUST_IMAGE AS build
ARG TARGETARCH
RUN \
    set -e; \
    case "$TARGETARCH" in \
    amd64) echo x86_64-unknown-linux-gnu > /target; pkg=gcc-x86-64-linux-gnu; dpkg_arch=amd64 ;; \
    arm64) echo aarch64-unknown-linux-gnu > /target; pkg=gcc-aarch64-linux-gnu; dpkg_arch=arm64 ;; \
    *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$(dpkg --print-architecture)" != "$dpkg_arch" ]; then \
    apt-get update && apt-get install -y --no-install-recommends "$pkg" libc6-dev-"$dpkg_arch"-cross; \
    rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$(cat /target)"
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc
WORKDIR /src
COPY . .
COPY --from=web /src/web/dist web/dist
# The image's toolchain (which has the target) builds, not rust-toolchain.toml's channel; the
# native target needs no cross linker.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=netronym-registry \
    --mount=type=cache,target=/src/target,id=netronym-target-$TARGETARCH \
    set -e; \
    target=$(cat /target); \
    rm -f rust-toolchain.toml; \
    if [ "$(rustc -vV | sed -n 's/host: //p')" = "$target" ]; then \
    unset CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER CC_x86_64_unknown_linux_gnu; \
    unset CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER CC_aarch64_unknown_linux_gnu; \
    fi; \
    cargo build --locked --release --bin netronymd --target "$target"; \
    install -D target/"$target"/release/netronymd /out/netronymd

# Just the binary, for scripts/package.sh (podman build --target binary --output ...).
FROM scratch AS binary
COPY --from=build /out/netronymd /netronymd

# A static musl binary (with mimalloc), cross-compiled with zig as the C toolchain.
FROM --platform=$BUILDPLATFORM $RUST_IMAGE AS build-static
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=netronym-registry \
    set -e; \
    apt-get update && apt-get install -y --no-install-recommends python3-pip libcap2-bin; \
    rm -rf /var/lib/apt/lists/*; \
    pip3 install --break-system-packages --no-cache-dir ziglang==0.13.0; \
    cargo install --locked cargo-zigbuild
WORKDIR /src
COPY . .
COPY --from=web /src/web/dist web/dist
# zig opens a file per musl source while building libc: the soft open-file limit (1024 on CI
# runners) is raised to the hard one. setcap: ports below 1024 as uid 8053 without a sysctl
# (rootless podman keeps 1024), as Caddy's image does.
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=netronym-registry \
    --mount=type=cache,target=/src/target,id=netronym-target-static \
    set -e; \
    case "$TARGETARCH" in \
    amd64) target=x86_64-unknown-linux-musl ;; \
    arm64) target=aarch64-unknown-linux-musl ;; \
    *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    rm -f rust-toolchain.toml; \
    rustup target add "$target"; \
    ulimit -n "$(ulimit -Hn)"; \
    cargo zigbuild --locked --release --bin netronymd --target "$target"; \
    install -D target/"$target"/release/netronymd /out/netronymd; \
    setcap cap_net_bind_service=+ep /out/netronymd

# The minimal image's files besides the binary (data only, so built on the build machine).
FROM --platform=$BUILDPLATFORM $RUNTIME_IMAGE AS minimal-rootfs
RUN \
    set -e; \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata; \
    mkdir -p /rootfs/etc/ssl/certs /rootfs/usr/share /rootfs/etc/netronym /rootfs/var/lib/netronym /rootfs/tmp; \
    cp /etc/ssl/certs/ca-certificates.crt /rootfs/etc/ssl/certs/; \
    cp -a /usr/share/zoneinfo /rootfs/usr/share/; \
    echo 'netronym:x:8053:8053:Netronym DNS server:/var/lib/netronym:/nonexistent' > /rootfs/etc/passwd; \
    echo 'netronym:x:8053:' > /rootfs/etc/group; \
    chown 8053:8053 /rootfs/etc/netronym /rootfs/var/lib/netronym; \
    chmod 0750 /rootfs/etc/netronym /rootfs/var/lib/netronym; \
    chmod 1777 /rootfs/tmp

FROM scratch AS minimal
ARG VERSION=dev
ARG SOURCE=
ARG REVISION=
COPY --from=minimal-rootfs /rootfs/ /
COPY --from=build-static /out/netronymd /usr/local/bin/netronymd
COPY LICENSE NOTICE THIRD-PARTY-LICENSES /usr/share/licenses/netronym/
COPY LICENSES/ /usr/share/licenses/netronym/LICENSES/
ENV NETRONYM_DATA_DIR=/var/lib/netronym
USER 8053:8053
VOLUME ["/etc/netronym", "/var/lib/netronym"]
ENTRYPOINT ["/usr/local/bin/netronymd"]
CMD ["--config", "/etc/netronym/netronym.toml"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD ["/usr/local/bin/netronymd", "--config", "/etc/netronym/netronym.toml", "healthcheck"]
EXPOSE 53/udp 53/tcp 853/tcp 853/udp 443/tcp 443/udp 8053/tcp 8453/tcp 67/udp
LABEL org.opencontainers.image.title="Netronym (minimal)" \
      org.opencontainers.image.description="DNS server with AdGuard-style filtering, clients and groups; nothing but netronymd" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.source=$SOURCE \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.licenses="GPL-3.0-only"

# The default image: Debian slim.
FROM $RUNTIME_IMAGE
ARG VERSION=dev
ARG SOURCE=
ARG REVISION=
RUN \
    set -e; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates tzdata dnsutils curl; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 8053 netronym; \
    useradd --system --uid 8053 --gid netronym --home-dir /var/lib/netronym --shell /usr/sbin/nologin netronym; \
    install -d -o netronym -g netronym -m 0750 /etc/netronym /var/lib/netronym
COPY --from=build /out/netronymd /usr/local/bin/netronymd
COPY LICENSE NOTICE THIRD-PARTY-LICENSES /usr/share/licenses/netronym/
COPY LICENSES/ /usr/share/licenses/netronym/LICENSES/
COPY packaging/container/entrypoint.sh /usr/local/bin/netronym-entrypoint
ENV NETRONYM_DATA_DIR=/var/lib/netronym
VOLUME ["/etc/netronym", "/var/lib/netronym"]
ENTRYPOINT ["/usr/local/bin/netronym-entrypoint"]
CMD ["--config", "/etc/netronym/netronym.toml"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s \
  CMD ["/usr/local/bin/netronymd", "--config", "/etc/netronym/netronym.toml", "healthcheck"]

# DNS; DNS-over-TLS (TCP) and DNS-over-QUIC (UDP); DNS-over-HTTPS (TCP) and HTTP/3 (UDP); the
# web UI and API (HTTP, HTTPS); DHCP.
EXPOSE 53/udp 53/tcp 853/tcp 853/udp 443/tcp 443/udp 8053/tcp 8453/tcp 67/udp

LABEL org.opencontainers.image.title="Netronym" \
      org.opencontainers.image.description="DNS server with AdGuard-style filtering, clients and groups" \
      org.opencontainers.image.version=$VERSION \
      org.opencontainers.image.source=$SOURCE \
      org.opencontainers.image.revision=$REVISION \
      org.opencontainers.image.licenses="GPL-3.0-only"
