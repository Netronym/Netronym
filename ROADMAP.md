# Roadmap

Netronym's feature set is listed in the [README](README.md). These are the candidates for
later work. Open an issue if one of them matters to you.

## Likely

- A signed dnf/apt repository (packages GPG-signed; releases are already cosign-signed).
- DHCPv6 and router advertisements.
- PROXY protocol in front of DNS-over-TLS and DNS-over-HTTPS (HAProxy in TCP mode).
- UI translations: every string already goes through i18next.

## On request

- WHOIS and tracker information in the query log.
- Packet capture from the web UI.
- A simple SNTP server (chrony and systemd-timesyncd do this better).
- Windows and macOS builds (Linux, x86-64 and ARM64, is the target today).
