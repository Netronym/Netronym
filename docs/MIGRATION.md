# Moving to Netronym

Netronym imports a Technitium DNS Server, AdGuard Home or Pi-hole installation from its files.
The import runs offline (the old server can keep running until you switch) and writes:

- `netronym.toml`, the configuration (`/etc/netronym/netronym.toml`, or `-c FILE`);
- the zones, users, API tokens and data files (GeoIP databases, DNSBL lists) in the data
  folder (`/var/lib/netronym`, or `--data-dir DIR`);
- `import-report.txt` next to the configuration: every setting **mapped**, **approximated**
  (carried over with a different shape or meaning) or **skipped**, with what to do about it.

Nothing is overwritten unless you add `--force`. The import checks the configuration it
writes as `netronymd --check` would, so a server started on it starts.

## The steps

1. **Back up the old server, or copy its files.** Use the backup format each server has:

   | From | Give the import |
   | --- | --- |
   | Technitium | a backup zip (*Settings → Backup*; tick everything), or its config folder (`/etc/dns`) |
   | AdGuard Home | `AdGuardHome.yaml`, or the folder holding it (`data/leases.json` next to it brings static DHCP leases) |
   | Pi-hole v6 | a Teleporter zip (*Settings → Teleporter*), or `/etc/pihole` |
   | Pi-hole v5 | a Teleporter `.tar.gz`, or `/etc/pihole` (with `/etc/dnsmasq.d` beside it) |

2. **Install Netronym** ([packaging/README.md](../packaging/README.md)). To import from the
   web UI, start it and create the administrator. To import from the command line, don't
   start it yet; with the packages, stop the service if it started
   (`sudo systemctl stop netronym`).

3. **Run the import.** From the web UI (the only way with the minimal image, which has no
   shell): *Backup and import → Import from another server*. Pick the source and upload its
   file, then press *Preview* to see what carries over (mapped, approximated, skipped). Then
   tick the sections to bring in: server, resolving, filtering, zones, DHCP, web, logging,
   users, history. The sections you leave out keep this server's settings. Users are left
   out by default so your login keeps working. *Keep this server's listening addresses and
   ports* is on by default, since the old server's ports may not be published or free here.
   The import is applied when Netronym restarts. The same is available as
   `POST /api/v1/settings/import?source=technitium|adguard|pihole` (add `apply=true` and
   `parts=...` to apply it). To bring AdGuard Home's query log and statistics too, upload a
   zip of its folder.

   From the command line, as the user that owns the configuration (root with the packages):

   ```sh
   sudo netronymd import-technitium /path/to/backup.zip
   sudo netronymd import-adguard /path/to/AdGuardHome.yaml
   sudo netronymd import-pihole /path/to/teleporter.zip
   ```

   With the container image, mount the backup and run the import in a one-off container on the
   same volumes:

   ```sh
   podman run --rm -v netronym-config:/etc/netronym -v netronym-data:/var/lib/netronym \
     -v ./backup.zip:/backup.zip:ro,Z ghcr.io/netronym/netronym import-technitium /backup.zip
   ```

   With the packages, give the folders back to the service's user afterwards:
   `sudo chown -R netronym:netronym /etc/netronym /var/lib/netronym`. The container entrypoint
   does this itself.

4. **Read `import-report.txt`**, starting with the *skipped* and *approximated* sections. Most
   entries need nothing; some name a setting to finish by hand. The usual one is a TLS
   certificate: Technitium keeps PFX files and AdGuard Home can keep certificates in its
   settings, while Netronym needs PEM files (`[tls]` and `[http]` in
   [CONFIGURATION.md](CONFIGURATION.md)).

5. **Check, then start:** `netronymd --check`, then `sudo systemctl start netronym` (or start
   the container). Try it before switching clients over: `dig @NEW-SERVER example.com`, and
   check a name each filtering group should block.

6. **Switch** the clients (DHCP's DNS option, or the router), or move the old server's address
   to the new one. Keep the old server's backup.

The web UI logs you in with your old password. Netronym recognises Technitium's PBKDF2,
AdGuard Home's bcrypt and Pi-hole's BALLOON-SHA256 or double-SHA-256 hashes, and replaces them
with Argon2id at the first login.

## From Technitium DNS Server

Almost everything carries over: settings, every zone kind with its options, records, comments,
disabled flags, history and DNSSEC keys. Users, roles, two-factor secrets and API tokens carry
over too, along with DHCP scopes, the record types Netronym has built in, and the logging settings.

- **Blocking:**
  - Allowed and blocked zones become custom rules.
  - Block list URLs become filter lists.
  - Advanced Blocking groups become filtering groups, with their networks; Blocked Services and
    Safe Search follow the networks into the same groups.
  - Drop Requests becomes `[access]`.
- **Apps Netronym has built in as record types** (Failover, Geo Country, Geo Continent, Geo
  Distance, Weighted Round Robin, Wild IP, What Is My DNS, NO DATA, DNS Block List) work with
  your existing APP records without being installed. Their settings become `netronym.toml`
  sections: Failover's health checks `[health_checks]`, the Geo groups `[geoip]` (the MaxMind
  files go to `geoip/`), DNSBL `[dnsbl]` (the list files go to `dnsbl/`), and Zone Alias
  `[zone_aliases]`. Failover's e-mail alerts and web hooks become notification channels (an
  existing channel with the same server, port, security, recipients and user is reused) and
  the events `health_check_down` and `health_check_up`. **Split Horizon and Auto PTR are not
  supported**: their settings are not imported, and their APP records are kept as "Technitium
  APP record (unknown)" and answer SERVFAIL (use rewrites per group or client, and the
  automatic PTR option). Technitium's Apps permission has no equivalent.
  Apps that became settings (DNS64, rebinding protection, NXDOMAIN override, AAAA filtering,
  the block page, query logging) set those settings.
- **Not carried over:**
  - DoT, DoH and DoQ listeners and the web certificate: they need PEM files (the report says
    which).
  - Groups chosen by the listener address a query arrived on: Netronym picks groups by client.
  - Outgoing source addresses and the server-wide outgoing proxy.
  - Current dynamic DHCP leases: clients renew them.

Clustering: build the cluster again in Netronym (*Administration → Cluster*). Netronym nodes
don't join Technitium clusters.

### Things that work differently

- **The web UI is on port 8053** (HTTPS 8453) by default. An imported configuration keeps the
  ports the old server used, so nothing changes unless you want it to.
- **Environment variables** are `NETRONYM_*` ([ENVIRONMENT.md](ENVIRONMENT.md)); Technitium's
  `DNS_SERVER_*` names are not read. Rename them in your container or compose file.
- **The HTTP API** is Netronym's own (`/api/v1`, with an OpenAPI document): scripts written for
  Technitium's API need rewriting. Tokens go in an `Authorization: Bearer` header, not a
  `?token=` query parameter.
- **Settings live in `netronym.toml`**: the web UI writes changes into it, keeping its
  comments, so it can also be edited by hand (then `systemctl reload netronym`).
- **Certificates** are PEM files, not PFX.
- **Backups** are `.tar.gz` archives, not zip files.
- **Wildcards** follow RFC 4592 exactly, so a few unusual wildcard setups (a wildcard with
  names below it, under an empty non-terminal) answer differently.

### Details

- `netronymd import-technitium` reads Technitium's files offline and writes `netronym.toml`
  with a report. Allowed and blocked zones become custom rules (`@@||domain^`, `||domain^`),
  block list URLs filter lists (a leading `!` an allow list), the blocking bypass list a
  client with filtering off, and custom blocking addresses one IPv4 and one IPv6 address.
- Zones keep their options, record comments, disabled flags, history and DNSSEC private keys.
  Zone files from Technitium before 11.0 (zone info version below 12) are reported; changing
  any setting of the zone in Technitium re-saves them.
- Users keep their passwords (PBKDF2 hashes, replaced with Argon2id at the first login) and
  two-factor secrets (SHA-1, 6 digits, 30 s). Section permissions given to a user directly
  become a role named after the user. API tokens keep working; login sessions end.
  Single sign-on and LDAP users are imported as such (they sign in there), and the SSO and
  LDAP settings become `[http.oidc]` and `[http.ldap]` (`{0}` in the user filter becomes
  `{username}`).
- Apps: Advanced Blocking groups become filtering groups (each keeps the global block lists,
  as Technitium applies them to everyone); Blocked Services and Safe Search set the groups
  their networks belong to; Drop Requests becomes `[access]`; the query log apps set the
  built-in query log's retention (earlier entries stay in their database). Groups by
  listener address are reported (Netronym picks groups by client); DoT/DoH host names become
  ClientIDs. Regex list URLs and per-list blocking answers are reported. The built-in record
  type apps become settings sections (see above).
- DHCP: scopes keep every option; current dynamic leases are not imported (clients renew
  them). An address reserved for two MAC addresses keeps its first reservation.
- Not carried over: outgoing source addresses beyond the first single host of each IP family
  (`[recursion] source_ipv4`/`source_ipv6`), the UDP socket pool, update checks, the
  server-wide outgoing proxy, Unix-socket listeners, HTTP/3 for the web service. DoT/DoH/DoQ
  listeners and the web service certificate need a PEM certificate (Technitium uses PFX), so
  the report says how to finish them. The system's hosts file is not answered from, as in
  Technitium.

## From AdGuard Home

Filtering maps one to one, since Netronym's filtering is AdGuard Home's. These carry over:
- filter and allow lists, user rules, DNS rewrites, blocked services with their schedule, and
  safe search;
- persistent clients with their identifiers, tags and own settings (clients that used the
  global settings join the defaults);
- upstreams, with `[/domain/]` upstreams as conditional forwarder zones;
- the rate limit (per minute instead of per second), cache, blocking mode, query log and
  statistics settings;
- DHCP with static leases, and the users.

- **Approximated:**
  - DNS-over-HTTP/3 upstreams are used over DNS-over-HTTPS.
  - The fastest-address mode asks upstreams in parallel.
  - The cache size becomes an entry count (bytes ÷ 512).
  - `aaaa_disabled` empties AAAA answers only for names that have A records.
- **Not carried over:**
  - Safe browsing and parental control: they are AdGuard's lookup services; add malware and
    adult-content filter lists instead.
  - DNS stamps and DNSCrypt.
  - `upstream_dns_file`.
  - Private reverse DNS servers: add conditional forwarder zones.
  - DHCPv6.

### Filtering rules

Rules are read as AdGuard Home reads them; Netronym's filtering is checked against AdGuard
Home's own code (`scripts/filter-xcheck.sh`), and on real lists (AdGuard DNS filter, OISD,
StevenBlack hosts) every decision matches. The few deliberate differences:

- **`$badfilter`** disables only the rule it repeats, with every modifier compared (AdGuard's
  documented meaning). AdGuard Home ignores `$dnstype`, `$denyallow` and `$dnsrewrite` when
  comparing, does not apply badfilters to `$dnsrewrite` rules (a `$dnsrewrite,badfilter` rule
  even acts as a rewrite itself), and when several badfilters match keeps the rules that any
  one of them leaves alone.
- **Hosts-file names** match regardless of case, and a `#` directly after a name ends it;
  AdGuard Home matches only lowercase names and cuts off the character before the `#`.
- **`$dnsrewrite` exceptions** cancel MX, SRV, SVCB and HTTPS rewrites with the same data;
  AdGuard Home compares those values by pointer, so such exceptions never match.
- **`$denyallow` with a wildcard TLD** (`example.*`) and **`$respgeo`** are refused when the
  rule is loaded. AdGuard's documentation excludes the former; the latter needs GeoIP data that
  AdGuard Home doesn't have either, so such rules never matched there.
- **Rules of equal rank**: the query log names the rule for the longest matching domain, then
  the first in list order; AdGuard Home's choice follows its index order. The decision is the
  same.
- **Tags** for `$ctag` may be any lowercase name (`[a-z0-9_]`); AdGuard Home allows only its
  fixed list (`device_*`, `os_*`, `user_*`).
- **Pause schedules** for blocked services allow several ranges per day and ranges that run
  past midnight; AdGuard Home allows one range per day ending by midnight.

Netronym adds **groups**: a named set of settings that clients belong to, explicitly or by
address, between the global settings and a client's own.

### Details

- `netronymd import-adguard` reads `AdGuardHome.yaml` (and `data/leases.json` next to it)
  and writes `netronym.toml` with a report. Filter and allow lists, user rules, rewrites,
  blocked services (with their schedule), safe search and persistent clients with their own
  settings become Netronym's lists, rules, groups and clients; clients using the global
  settings join the default policy. List ids are renumbered from 1.
- Users keep their passwords (bcrypt, replaced with Argon2id at the first login).
- Approximations: DNS-over-HTTP/3 upstreams become DNS-over-HTTPS; the fastest-address mode
  asks upstreams in parallel; bootstrap servers are not needed (Netronym resolves upstream
  names itself); the rate limit is per minute (×60); the cache size is in entries (bytes ÷
  512); `refuse_any` drops ANY queries; `aaaa_disabled` empties AAAA answers only for names
  with A records; answers are DNSSEC-validated even if AdGuard Home had it off; the HTTPS port serves
  DNS-over-HTTPS while the web interface stays on `[http]`.
- Not carried over: safe browsing and parental control (AdGuard's lookup services; the
  report suggests filter lists), DNS stamps and DNSCrypt, `upstream_dns_file`, exceptions to
  domain upstreams (`[/d/]#`), blocked-host patterns other than names, DHCPv6, the outgoing
  HTTP proxy (set `[proxy]` by hand), and certificates pasted into the settings (save them as
  PEM files). Fallback servers, private reverse DNS servers and bogus-NXDOMAIN addresses map
  to `[forwarding]`.

## From Pi-hole

These carry over:
- adlists, keeping their ids, and exact and regex allow and deny domains as custom rules
  (`;querytype=` becomes `$dnstype`);
- groups and clients (by address, network or MAC address);
- local DNS records and CNAMEs as rewrites;
- upstreams, with conditional forwarding (`revServers` and dnsmasq `server=/domain/ip` lines)
  as forwarder zones;
- the blocking mode, rate limit, cache, DHCP range and static leases, query log retention and
  web ports;
- the web password (as the user `admin`) and its two-factor secret.

- **Groups:** a Pi-hole client can be in several groups at once, but a Netronym client is in
  one. Each combination of groups in use becomes one Netronym group, named like
  "kids + iot". The global settings hold the Default group's lists. When the Default group has
  domains that some clients' groups don't, they go in a group named "Default" that covers
  every address. The import's tests check, client by client, that each one gets the same
  decisions as in Pi-hole.
- **Not carried over:**
  - clients known by host name or interface;
  - disabled domains, `;invert` regexes and regexes Rust's regex engine doesn't accept;
  - the app password: create an API token instead;
  - DHCPv6;
  - custom dnsmasq lines other than the ones above (each is listed in the report).

### Details

- `netronymd import-pihole` reads a Teleporter archive (v6 zip, v5 tar.gz) or Pi-hole's
  configuration folder and writes `netronym.toml` with a report. Adlists keep their ids;
  exact domains become rules for that name only (`|example.com^`, `@@|example.com^`) and
  regexes `/regex/` rules (`;querytype=` becomes `$dnstype`).
- Groups: a Pi-hole client can be in several groups and sees all of their lists and domains,
  while a Netronym client has one group. Each set of groups that clients are in becomes one
  Netronym group (named like "kids + iot"). The global settings hold the Default group's
  lists. When the Default group has domains that some clients' groups don't have, those go
  in a group named "Default" that covers every address. Disabled groups are left out.
- The web password keeps working for the user `admin` (BALLOON-SHA256 or v5's double
  SHA-256, replaced with Argon2id at the first login), with its two-factor secret.
- Approximations:
  - Local DNS records and CNAMEs become DNS rewrites, with the default TTL; exact rewrites to an
    address also answer its PTR query.
  - Blocking mode IP without set addresses answers 0.0.0.0 and :: (Pi-hole answered with its
    own address); NODATA gives empty answers through custom addresses.
  - The rate limit is per minute.
  - v5's DHCP subnet mask is 255.255.255.0, and infinite leases last ten years.
  - Answers are DNSSEC-validated even if Pi-hole had DNSSEC off.
  - Listening mode ALL lets everyone use the server; LOCAL answers private networks only.
- Not carried over:
  - clients known by host name or interface;
  - disabled domains;
  - `;invert` regexes and regexes Rust's engine rejects;
  - app passwords;
  - DHCPv6;
  - `pi.hole` and the Pi-hole's own name;
  - dnsmasq lines other than `server=`, `address=`, `cname=`, `dhcp-host=` and `rev-server=`
    (each one is listed in the report).

## Coming from somewhere else

Netronym reads standard zone files: `netronymd zone import example.com example.com.zone` (or
*Zones → Import* in the web UI). To take over zones from a server that can transfer them,
create them as secondary zones of the old server, then once they have transferred, convert
them to primary zones (*Convert* on the zone's page, or
`netronymd zone convert example.com primary`). A whole catalog of zones can be taken over the
same way, by converting a secondary catalog zone. Filter lists in AdGuard, hosts or plain domain format work as they are.

## Upgrading a Netronym configuration

`[forwarding] concurrent` is gone: it was replaced by `strategy` (`"parallel"`, `"sequential"`,
`"fastest"`, `"weighted"` or `"round_robin"`). A configuration that still has `concurrent` does
not load (`netronymd --check` says so): replace `concurrent = true` with `strategy = "parallel"`,
and `concurrent = false` with `strategy = "sequential"`, before restarting.
