# Security

How Netronym protects what it exposes, and how that was checked (2026-12-25). Report
vulnerabilities privately to the maintainer, not in public issues.

## What it exposes

- **DNS** over UDP, TCP, DoT, DoH, DoH3 and DoQ: anyone who can reach these listeners.
- **The web UI and API:** the setup code, then logged-in users with roles, per-zone access
  lists, and optional two-factor login.
- **The block page and DHCP:** reachable by clients on the local network.
- **Cluster endpoints:** a shared cluster token, compared in constant time. With the token a
  node may act for a named user: any request on the primary (changes forwarded by a
  secondary), only reads (GET, HEAD) on a secondary (the cluster-wide dashboard and query
  log); that user's own permissions apply.
- **Imports:** files people bring from elsewhere, such as Technitium backups, `AdGuardHome.yaml`
  and Pi-hole Teleporter archives.
- **mDNS** (`[runtime_clients] mdns`, on by default): a listen-only socket on UDP 5353 that reads
  names from mDNS answers on the local network; it never sends. A record counts only for the
  address its packet came from, and a name expires after 24 hours. Such names only label clients;
  they never identify one by MAC address or by `host:` name.
- **Device name sources** (`[[runtime_clients.source]]`): the server polls the routers and lease
  files you list. A router's answer decides which MAC address an address has, so it can make a
  MAC-identified client match: use `https://` with certificate checking (`tls_ca` for a
  self-signed router) rather than `tls_verify = false` or plain `http://`. A saved secret
  (shown as `********`) stays with its source only while the type, the URL's scheme, host and
  port, `tls_verify` and `tls_ca` are unchanged; after any change it has to be typed again, so
  editing a source cannot send its secret over plain HTTP, to another host or with weaker TLS.

## Amplification and abuse (DNS)

The defaults:
- **ANY over UDP** gets a truncated answer that sends the client to TCP.
- **Zone transfers** are refused over UDP.
- **UDP answers** fit the client's EDNS size, capped at `udp_payload_size` (default 1232).
  Without EDNS the cap is 512 octets.
- **Rate limit** per client address and network: 600 queries a minute per /32 and 6000 per /24
  for IPv4; /128, /64 and /56 for IPv6. Half of the rate-limited UDP queries get a truncated
  answer, so real clients can retry over TCP; the rest are dropped.
- **DNS Cookies** (RFC 7873) are on by default, and `cookies = "required"` truncates UDP queries
  that carry none.
- **Recursion** answers only private networks by default (`allow-only-for-private-networks`).
  An open resolver needs explicit configuration.
- **`[access]`** drops requests by client or by question, for example `version.bind`.
- **Client identity:** the PROXY protocol, an ECS client address and DoH's `X-Real-IP` are only
  honoured from `trusted_proxies`, so a client cannot claim another address to escape its
  filtering group or the rate limit.

## Resolver

- **Spoofing resistance:**
  - Query IDs and source ports come from the OS random generator, and each upstream query uses
    a new socket.
  - Responses must come from the queried address and match the ID, name, type and class, and
    the DNS Cookie when the upstream supports one.
  - Optional 0x20 case randomisation.
- **Bailiwick:** records outside the zone cut are dropped.
- **DNSSEC validation** is on by default, with limits against KeyTrap (CVE-2023-50387) and NSEC3 iteration attacks (CVE-2023-50868).

## Web service

- **Passwords:** Argon2id for new ones. Imported hashes (PBKDF2, bcrypt, Pi-hole) are replaced
  with Argon2id at the first login.
- **Sessions and tokens:**
  - API tokens are stored hashed and only accepted in the `Authorization` header.
  - Cookies are HttpOnly and SameSite=Strict, and changes must send JSON bodies, which defends
    against CSRF.
- **Failed logins:** five failures from an address (an IPv6 /64) block it for five minutes.
  - Each attempt counts as a failure when it starts and is refunded only if it succeeds. Parallel
    attempts therefore cannot all pass the check, and logging into one's own account does not
    reset the count of guesses at someone else's password.
  - Five wrong two-factor codes lock that user's second factor for five minutes from every
    address. Only someone who knows the password can trigger that lock.
- **Per-zone access lists:** looked up under the zone's canonical name, the same name the
  handlers then act on. Zone names in requests must be ASCII (internationalized names in their
  `xn--` form), so a character that only becomes ASCII under Unicode case folding, such as
  U+212A KELVIN SIGN becoming `k`, cannot reach a zone while missing its access list.
- **Setup:** the 60-bit setup code is compared in constant time. The exemption for requests
  from the machine itself uses the real client address, after `trusted_proxies`.
- **Backup restore** accepts only known file names and limits the size.
- **Local files through the API:** filter list and hosts file paths set by filtering editors
  must be under the configuration or data directory (or be `/etc/hosts`), after resolving
  symbolic links; `..` is refused.
- **Optional hardening:** `[http] acl` limits who reaches the web service, `read_only` refuses
  all changes through it, and `login_attempts`/`login_block_secs` tune the lockout.
- **The command line token:** at each start the server writes a new random token to
  `<data_dir>/cli.token` (mode 0600). `netronymd filter|cache|querylog` commands send it to the
  API. The server accepts it only from loopback addresses, as administrator, compared in
  constant time; it is never in backups. Reading it needs the server's user or root, who could
  edit `auth.json` anyway. Over HTTPS the command line does not check the certificate (it is
  often self-signed); the connection stays on this machine.
- **Single sign-on (OIDC):** the authorization code flow with PKCE; the state is bound to
  the browser by a short-lived `SameSite=Lax` cookie and used once; the ID token's signature
  (against the provider's JWKS), issuer, audience, expiry and nonce are checked. Users from the
  provider never take over a local account of the same name; with `signup_only_mapped` only
  members of mapped groups get an account. Callback failures count toward the login throttle.
- **MCP (`/api/v1/mcp`):** each tool is an API call made inside the server with the caller's
  token and address, so every permission check, the access list and read-only mode apply;
  tools a user cannot use are not listed. Requests with a foreign `Origin` are refused.
- **LDAP:** empty passwords are refused before any bind (an unauthenticated bind would
  succeed); the login name is escaped in the search filter; exactly one entry must match.
  LDAPS by default; plain LDAP only when configured. Local users never depend on the
  directory, so an administrator can still log in when it is down.
- **Offline user changes:** `netronymd user` edits `auth.json` directly, for a lost
  administrator password; a running server rereads the file within five seconds.

## Change history

Every change to settings, filtering, zones, users and tokens is recorded with who made it, how,
from where and the difference (see [CONFIGURATION.md](CONFIGURATION.md#audit)).

- **Who may read it:** Administration: View (built-in Administrators, or a custom role given
  it). Nothing writes to the history through the API.
- **No secrets.** Settings secrets, password hashes, second factors and token hashes are
  recorded only as *changed*; request bodies are masked by key name. `audit.db` holds none.
- **Not tamper-proof.** Whoever can edit `<data_dir>/audit.db` (root, or the server's user) can
  rewrite it; there is no hash chain, because without an anchor off the machine it would prove
  nothing. A trigger refuses updates to entries, so edits go around the application, not
  through it. Each entry is also a line in the server log (`netronym::audit`, without the
  difference): ship the log (journald, `[log] dir`) to another machine for a copy that the
  server's user cannot change.
- **Forwarded requests.** A secondary forwards a change to the primary with the user's address,
  how they connected and its own name in headers (`x-netronym-cluster-origin`, `-via`,
  `-address`). The primary believes them only when the request carries the cluster token, as
  it already does for the user's name; a request without it cannot name another origin or
  address.
- **The command line.** `netronymd` names the operating system user in `x-netronym-cli-user`.
  It is believed only with `cli.token` from a loopback address (the token is readable by the
  server's user and root), and says what the local command line claims; anyone able to read the
  token could claim another name.
- **What it cannot see:** changes made by editing files while the server is stopped are noticed
  at the next start as a difference, without an author; a secret changed by hand in
  `netronym.toml` shows no difference.

## Secrets on disk

- These are written mode 0600: `auth.json`, `cli.token`, the zone store (which holds DNSSEC private keys),
  `cluster.json`, `cluster-dnssec-keys.json` (a secondary's copy of the cluster's DNSSEC keys,
  fetched over the pinned cluster channel with the cluster token), and the web and block-page
  keys.
- `audit.db` (the change history) holds no secrets; it is written with the server's umask, like the
  other data files.
- The systemd unit sets `UMask=0027` and runs as the `netronym` user.
- The minimal container image runs as uid 8053, with nothing in it but `netronymd`.

## How it was checked

- **Review:** an independent review of the code reachable without logging in, the web service,
  cluster endpoints, the block page and DHCP, and secrets on disk. It found two medium issues,
  both fixed with regression tests:
  - **Zone access list bypass:** a Unicode spelling of a zone name skipped its access list.
  - **Login lockout bypass:** the lockout could be reset by logging into any account, and
    outrun by parallel attempts.

  It found nothing that someone without an account can exploit.
- **Fuzzing:** 17 cargo-fuzz targets, run by `scripts/fuzz-campaign.sh SECONDS JOBS`; results
  below. They cover:
  - every parser of network input: messages, names, presentation format, zone files, the
    PROXY protocol, DHCP, TSIG, DNSSEC, cache responses, filter rules, name server addresses
    and the zone store;
  - the whole query pipeline (`pipeline_request`);
  - the three importers.
- **Dependencies:** `cargo deny` (advisories, licenses, sources) and `cargo audit`, with no
  accepted advisories. `rsa` 0.10 (constant-time `crypto-bigint`) fixes RUSTSEC-2023-0071;
  Netronym uses it only to sign DNSSEC zones with local keys, with blinding, and never
  decrypts.
- **GitHub scanning:**
  - Dependabot alerts and security updates for Rust crates, npm packages, GitHub Actions and
    base images, with weekly version updates (`.github/dependabot.yml`);
  - CodeQL code scanning;
  - secret scanning with push protection;
  - Trivy scans of the container images on every release and daily (`security.yml`, which
    also runs the advisory check daily), with results in the repository's Security tab.

## Fuzzing results (2026-12-25)

Each target ran 20 minutes, four at a time, on a 22-thread laptop, with no crash, panic or
timeout in any of them. Altogether 522 million inputs were run.

| Target | Runs | Coverage | Corpus |
| --- | ---: | ---: | ---: |
| `message_parse` | 30,535,895 | 2,930 | 6,092 |
| `name_parse` | 80,201,575 | 237 | 1,276 |
| `presentation_parse` | 25,903,694 | 5,583 | 16,466 |
| `zone_file_parse` | 3,165,821 | 2,971 | 6,004 |
| `nameserver_address_parse` | 4,423,436 | 3,994 | 8,301 |
| `cache_response` | 2,360,171 | 3,649 | 4,474 |
| `zone_document_load` | 36,092,169 | 5,934 | 14,109 |
| `tsig_verify` | 20,244,854 | 3,005 | 2,846 |
| `zone_update` | 15,555,487 | 3,704 | 3,571 |
| `dnssec_verify` | 22,053,890 | 2,664 | 4,256 |
| `dnssec_denial` | 19,293,497 | 2,217 | 2,969 |
| `filter_rules` | 194,432 | 15,168 | 7,622 |
| `proxy_header` | 203,076,459 | 217 | 146 |
| `dhcp_message` | 16,731,306 | 767 | 3,672 |
| `import_technitium` | 22,962,026 | 6,628 | 4,444 |
| `import_adguard_pihole` | 8,519,132 | 4,471 | 5,581 |
| `pipeline_request` | 10,916,684 | 6,616 | 1,465 |

`filter_rules` runs slowly because each input compiles regexes. Its coverage comes from the
committed seeds of AdGuard rule syntax.
