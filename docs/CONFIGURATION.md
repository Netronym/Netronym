# Configuration reference

Netronym reads one TOML file, `/etc/netronym/netronym.toml` by default (`netronymd -c FILE` or
`--config FILE` picks another). Every setting is optional; the default is shown in the tables
below, and a missing file section means all of its defaults. Unknown keys are errors. Relative
paths are relative to the directory of the configuration file. The web UI and the HTTP API
write their changes back into this file, keeping comments, order and formatting (`toml_edit`),
so the file stays the one place settings live. `SIGHUP` (`systemctl reload netronym`) re-reads
the file: it is checked in full first, and if anything is wrong nothing changes and the error
is logged; settings that can apply live do so at once, and the log names any changed setting
that needs a restart. Each section below says which applies. `netronymd --check` validates the
configuration, the zone store and the zone files, then exits. On the very first start, when the
file does not exist, `netronymd` writes one from environment variables; see
[ENVIRONMENT.md](ENVIRONMENT.md).

Types: *address* is `IP:port` (`"0.0.0.0:53"`, `"[::]:53"`); *network* is an address or CIDR
network (`"192.168.0.0/16"`); an *ACL* is a list of networks where a leading `!` denies
(`["192.168.0.0/16", "!192.168.1.1"]`, first match wins); *name server address* is any of
`"1.1.1.1"`, `"[2606:4700::1111]:53"`, `"dns.example (192.0.2.1)"`, `"tcp://..."`,
`"tls://..."`, `"https://..."`, `"quic://..."`, `"h3://..."` (sent as DNS-over-HTTPS over
HTTP/2; outgoing HTTP/3 is not supported).

## Top level: listeners and server

These keys sit at the top of the file, before any `[section]`.

Reload: `locally_served_zones` and `trusted_proxies` apply live; everything else here needs a
restart.

Every listener list (here, the encrypted listeners, `[http]` and `[block_page]`) takes
addresses (`192.0.2.1:53`, `[::]:53`) or `iface:NAME:PORT`, which stands for every address
the interface has when the configuration is loaded (IPv6 link-local addresses left out); a
missing interface, or one without addresses, is a configuration error. Addresses added to the
interface later need a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | list of addresses | `["0.0.0.0:53", "[::]:53"]` | Addresses to serve plain DNS on, UDP and TCP on each. `[]` serves encrypted DNS only, when one of the encrypted listeners is set (`netronymd healthcheck` needs a plain listener). |
| `data_dir` | string (path) | `"/var/lib/netronym"` | Server state: the zone store (`<data_dir>/zones`), filter lists, query log, cache file, DHCP leases, users, pauses (`pauses.json`), the instance id (`instance-id`). |
| `server_domain` | string | none | The server's own domain name, used as the SOA MNAME of zones it creates and as the default TLS server name. Unset: the host name in lower case, or `dns-server-1` when that is not a valid domain name. |
| `udp_payload_size` | integer | `1232` | EDNS UDP payload size advertised and used. At least 512. |
| `tcp_receive_timeout_ms` | integer | `10000` | Idle time allowed between requests on a TCP connection, milliseconds. |
| `tcp_send_timeout_ms` | integer | `10000` | Time allowed to send a TCP response, milliseconds. |
| `max_concurrent_requests` | integer | `4096` | Requests processed at once across all listeners; UDP requests over the limit are dropped, TCP connections wait. At least 1. |
| `max_tcp_connections` | integer | `1024` | Open TCP connections across all listeners. At least 1. |
| `tcp_pipeline_depth` | integer | `32` | Pipelined requests in flight per TCP connection (RFC 7766). At least 1. |
| `listen_backlog` | integer | `100` | Pending connections per TCP listener. At least 1. |
| `udp_receive_buffer_kb` | integer | `2048` | Receive buffer of the UDP listener sockets, KiB; 0 keeps the OS default. Otherwise 8 to 65536; Linux caps it at `net.core.rmem_max`. |
| `udp_send_buffer_kb` | integer | `2048` | Send buffer of the UDP listener sockets, KiB; 0 keeps the OS default. Otherwise 8 to 65536; Linux caps it at `net.core.wmem_max`. |
| `dnssec_validation` | boolean | `true` | Validate DNSSEC in recursive resolution (RFC 4035). |
| `root_trust_anchors` | string (path) | none | A `root-anchors.xml` file in IANA's format replacing the built-in root trust anchors. It must hold at least one key digest valid now. |
| `root_trust_anchor_updates` | boolean | `true` | Follow root KSK rollovers automatically (RFC 5011), keeping learned keys in `<data_dir>/root-anchors.json`. |
| `cookies` | string | `"on"` | DNS Cookies (RFC 7873): `on` answers cookies, `off` ignores them, `required` makes UDP requests without a valid server cookie get BADCOOKIE or a truncated reply that sends them to TCP. |
| `cookie_secret` | string | none | Server cookie secret, 32 hex digits; servers behind one anycast address should share it. Unset: random on every start. |
| `cookie_previous_secret` | string | none | A previous secret, 32 hex digits, still accepted during a rollover (RFC 9018). |
| `locally_served_zones` | boolean | `true` | Answer special-use names locally: `localhost`, private reverse zones, `home.arpa`, `.test` and similar. |
| `trusted_proxies` | ACL | `[]` | Proxies and load balancers whose client address information is trusted: an EDNS Client Subnet option with a full-length prefix (/32 or /128) from them names the client. Also the only clients `proxy_listen` serves. |

The encrypted and proxy listeners (`dot_listen`, `doh_listen`, ...) are also top-level keys; see
[Encrypted DNS listeners](#encrypted-dns-listeners-and-tls).

```toml
listen = ["0.0.0.0:53", "[::]:53"]
data_dir = "/var/lib/netronym"
server_domain = "dns1.example.com"
udp_payload_size = 1232
dnssec_validation = true
root_trust_anchor_updates = true
cookies = "on"
cookie_secret = "0123456789abcdef0123456789abcdef"
listen_backlog = 100
udp_receive_buffer_kb = 2048
udp_send_buffer_kb = 2048
locally_served_zones = true
trusted_proxies = ["10.0.0.5"]
```

## [recursion]

The iterative resolver. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | string | `"allow-only-for-private-networks"` | Who may use recursion: `deny`, `allow`, `allow-only-for-private-networks` or `use-specified-network-acl`. |
| `acl` | ACL | `[]` | The networks allowed (or, with `!`, denied) recursion when `mode = "use-specified-network-acl"`. |
| `qname_minimization` | boolean | `true` | Send only the labels each server needs (RFC 9156). |
| `randomize_name` | boolean | `false` | Randomize the letter case of names sent upstream (0x20 encoding). |
| `ipv6` | string | `"disabled"` | Use IPv6 to reach name servers: `disabled`, `enabled` or `preferred`. |
| `retries` | integer | `2` | Retries per name server. |
| `timeout_ms` | integer | `1500` | Wait for one name server's answer, milliseconds. |
| `concurrency` | integer | `2` | Name servers queried at once. At least 1. |
| `max_stack_count` | integer | `16` | Maximum depth of nested resolutions (for name server names, CNAMEs). At least 1. |
| `client_timeout_ms` | integer | `2000` | How long a client waits for a resolution before getting SERVFAIL (or a stale answer), milliseconds. |
| `root_servers` | list of strings | `[]` | Replaces the built-in root hints; `"ip"` or `"ip:port"`. |
| `local_root` | boolean | `false` | Keep a verified local copy of the root zone and resolve from it (RFC 8806). |
| `local_root_sources` | list of strings | `[]` | Where to transfer the root zone from (`"ip"` or `"ip:port"`). Empty: ICANN's root zone transfer service and the root servers that allow AXFR. |
| `max_concurrent_resolutions_per_core` | integer | `100` | Resolutions running at once per CPU core; 50 times as many may wait. At least 1. |
| `source_ipv4` | address | none | The local IPv4 address queries to name servers and forwarders (all transports) are sent from; it must be an address of this host. Unset: the OS chooses. |
| `source_ipv6` | address | none | The same for IPv6. |

```toml
[recursion]
mode = "use-specified-network-acl"
acl = ["192.168.0.0/16", "!192.168.1.1"]
qname_minimization = true
ipv6 = "disabled"
local_root = false
max_concurrent_resolutions_per_core = 100
```

## [forwarding]

With forwarders set, every name not hosted here is resolved through them instead of from the
root. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `forwarders` | list of name server addresses | `[]` | The forwarders, in any name server address form (plain, `tcp://`, `tls://`, `https://`, `quic://`), each optionally followed by `;weight=N` and `;backup` (see below). |
| `strategy` | string | `"parallel"` | How queries are spread over the forwarders: `sequential`, `parallel`, `fastest`, `weighted` or `round_robin` (see below). Replaces the old `concurrent` key. |
| `retries` | integer | `3` | Retries per forwarder. |
| `timeout_ms` | integer | `2000` | Wait for one forwarder's answer, milliseconds. |
| `concurrency` | integer | `2` | Forwarders queried at once by the `parallel` strategy (the others ignore it). At least 1. With more forwarders than this, the fastest (by measured response time) are asked first, and a random order is tried 5% of the time to keep the measurements current: AdGuard Home's load balancing. |
| `fallback` | list of name server addresses | `[]` | Asked when the forwarders, or resolution from the root, give no answer (SERVFAIL, REFUSED, a timeout). |
| `private_ptr_upstreams` | list of name server addresses | `[]` | Reverse lookups of private addresses (RFC 1918, CGNAT, link-local, loopback, ULA) go here instead, usually to the router, which knows its DHCP clients' names. These names also name clients in the query log. Zones hosted here still answer first. |
| `forward_single_label` | boolean | `true` | Forward names without a dot (`nas.`); `false` answers them NXDOMAIN so local names never leak upstream (Pi-hole's `domainNeeded`). |
| `bogus_nxdomain` | list of addresses or networks | `[]` | Answers holding one of these addresses become NXDOMAIN (for upstreams that answer unknown names with an advertising server). |
| `local_domains` | list of domains | `[]` | Domains never forwarded or resolved (`lan`, `home.arpa`): names under them that zones, rewrites and hosts files here do not answer get NXDOMAIN (Pi-hole's local domain). |

The settings page has a "Test the upstream servers" button (`POST /api/v1/tools/test-upstreams`)
that asks each forwarder and fallback server for `example.com` (it ignores `;weight` and
`;backup` and records nothing in the upstream health figures).

**Strategies.** The strategy applies to the forwarders (members and backups) and to the
`upstreams` of groups and clients, which use the server's strategy. Conditional forwarders (FWD
records) keep Technitium's behavior: priority groups, queried together within a group, no
filtering of unhealthy servers.

| `strategy` | What it does |
| --- | --- |
| `sequential` | Asks the forwarders in the order listed; the next one only when one fails. Each gets `retries` tries of `timeout_ms`. |
| `parallel` | Technitium's concurrent forwarding: `concurrency` forwarders are asked at once and the first usable answer wins. With more forwarders than that, the fastest by measured response time go first, with a random order 5% of the time to keep the measurements current. |
| `fastest` | Asks the forwarder with the lowest recent response time (a moving average, alpha 0.2) first, one that has not been measured yet before the others, and 5% of the time a random other one, so measurements stay current. The others follow only when it fails. |
| `weighted` | Smooth weighted round robin (as nginx does it): forwarders take turns in proportion to their `;weight=N`. |
| `round_robin` | Forwarders take turns, one query each. |

With `fastest`, `weighted` and `round_robin` a query that goes to a dead forwarder does not wait
for its full timeout: when a forwarder has not answered within three times its average response
time plus 50 ms (between 100 ms and `timeout_ms`; 500 ms while it has not been measured), the
next one is asked as well, beside it, and the first valid answer wins. The slow attempt is not
cancelled: it runs on for one try of `timeout_ms` and is recorded for what it comes to, so a
forwarder that is slow but alive keeps a closed breaker and its average sees the slow answers,
while a dead one still times out. The last candidate gets the full `retries × timeout_ms`, so a
failover still fits in one query's time.

**Per-upstream options.** An entry of `forwarders` (and of a group's or client's `upstreams`)
may end in `;weight=N` (1 to 100, default 1; used by `weighted`) and `;backup`, in either order,
for example `"https://dns.quad9.net/dns-query (9.9.9.9);weight=3"` or `"9.9.9.9;backup"`. A backup
is asked only while none of the other forwarders is available. `fallback` and
`private_ptr_upstreams` accept `;weight` but not `;backup` (the fallback already is a backup
tier), and at least one forwarder must not be a backup.

**DoH status log.** A DoH upstream answering with a non-2xx HTTP status is logged (warning) at
most once a minute per upstream (host and port, status, and the count held back); probes and
checks don't log.

**Circuit breakers.** Every upstream has a breaker. It opens after 3 failures in a row, or when
more than half of the last 50 attempts failed (with at least 10 of them). Only transport
failures count: timeouts, network, TLS or socket errors and malformed or mismatched responses.
An answer with SERVFAIL, REFUSED or another error code is an answer: it shows in the error
rate and never opens a breaker, and neither does a query cancelled because another forwarder
won. An open upstream is skipped for 10 seconds, doubling after each failed probe up to 5
minutes. Every 5 seconds a background task asks each open upstream whose wait has passed for
`. NS`; any reply closes the breaker. Clients' queries never wait on a probe. Only upstreams in
the configuration are tracked: one removed from it (a forwarder, a group's or client's
upstream) disappears from the statistics and is no longer probed. Conditional forwarders (FWD
records) have statistics of their own, apart from a global forwarder at the same address; they
have no breaker and are not probed. Backups are
asked only when no other forwarder is available, and when every forwarder and backup is open
all of them are asked at once, so a query is never answered SERVFAIL without an attempt.

With serve-stale on and every forwarder and backup open, a stale cached answer is sent at once
instead of after `serve_stale_max_wait_ms`, and the resolution carries on in the background.

The dashboard's "Upstream health" card, `GET /api/v1/stats/upstreams` (`?node=` in a cluster)
and the MCP tool `get_upstream_health` show each upstream's latency percentiles (p50, p95, p99),
error and timeout rates, breaker state and share of the traffic over the last 5 to 10 minutes.
Statistics are kept in memory and start again at every start. `/metrics` has
`netronym_upstream_requests_total`, `netronym_upstream_failures_total{kind}`,
`netronym_upstream_wins_total`, `netronym_upstream_latency_seconds{quantile}` and
`netronym_upstream_breaker_state` (0 closed, 1 half-open, 2 open), each labelled with the
`upstream`.

The same card and route also show, for every upstream (forwarders, backups, fallback, private
reverse servers and group or conditional upstreams), what its answers looked like since start:

- **DNSSEC verdicts**: with `dnssec_validation` on, each validated answer counts as secure,
  insecure, bogus or indeterminate (an answer that failed validation counts as bogus). Counted
  only when validation is on.
- **Extended DNS Errors**: each distinct RFC 8914 code in an upstream's raw answer is counted
  once per answer, with the registry's name (at most 32 codes per upstream). Codes Netronym adds
  itself are not counted.
- **Answer checks**: the results of `[upstream_check]` (see below).

`/metrics` has `netronym_upstream_dnssec_total{upstream,verdict}` (all four verdicts for every
upstream) and `netronym_upstream_ede_total{upstream,code}` (codes seen only).

**`concurrent` was replaced by `strategy`.** A configuration with `[forwarding] concurrent`
fails to load, with a message saying what to write. Replace `concurrent = true` with
`strategy = "parallel"`, and `concurrent = false` with `strategy = "sequential"`. There is no
alias. The imports from Technitium and AdGuard Home write `strategy`.

```toml
[forwarding]
forwarders = ["1.1.1.1", "tls://dns.quad9.net", "https://cloudflare-dns.com/dns-query", "8.8.8.8;backup"]
strategy = "parallel"
fallback = ["9.9.9.9"]
private_ptr_upstreams = ["192.168.1.1"]
```

## [upstream_check]

Second opinions on forwarded answers: is an upstream filtering, or telling you something the
others do not? A sample of the questions the global forwarders answered is asked again of
another upstream, in the background, and the two answers are compared. Off by default. Reload:
needs a restart. In a cluster the section is shared.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Check forwarded answers. |
| `sample_every` | integer | `100` | Check one question in this many, 1 to 1 000 000. |
| `reference` | name server address | `""` | The upstream to compare against, in any form a forwarder takes (without `;backup`). Empty: another member of `[forwarding] forwarders` (not a backup), rotating, skipping those whose breaker is not closed. |

**What is checked.** Only answers the global forwarders (`[forwarding] forwarders`) got from an
upstream: not cache hits, not group or conditional upstreams. Only A and AAAA questions, only
answers with response code NOERROR or NXDOMAIN, and only without EDNS Client Subnet. Names on
`[query_log] ignored` are never sampled. Prefetches through the forwarders are eligible like
any other.

**How answers are compared.** The second query runs in its own task after the client has its
answer, with its own settings (no DNSSEC validation, no ECS, one try of at most 2 seconds, no
health entry), so it never touches the query path, the breakers, the latencies or the share. At
most 8 checks run at once; when none is free, or there is no other upstream to ask, the check is
skipped and counted. The result is counted on the upstream whose answer was checked:

| Result | Meaning |
| --- | --- |
| `same` | The answers agree. Two answers that resolve are the same when their addresses share a network (IPv4 /24, IPv6 /48) or their CNAME targets intersect; order and TTLs are ignored. |
| `different_addresses` | Both resolve, with no network or CNAME target in common. CDNs and geo-DNS do this, so it is informational only. |
| `different_rcode` | Different response codes that are not one side filtering (NXDOMAIN against NODATA, for example). |
| `filtered` | The checked upstream gave no real address while the other did. |
| `reference_filtered` | The other upstream gave no real address while the checked one did. |
| `unanswered` | The other side timed out, failed, or answered with a code other than NOERROR or NXDOMAIN. A flaky reference never blames the checked upstream. |

An answer *resolves* when it has at least one A or AAAA record in the answer section that is
not unspecified (`0.0.0.0`, `::`) or loopback, and the upstream did not block it (Extended DNS
Error 15 to 18 in the answer, or Netronym's own "blocked by the upstream" marker). NXDOMAIN
and NODATA do not resolve. A result is *significant* when it is `filtered` or
`different_rcode`; `different_addresses` never counts against an upstream.

**Where it shows.** The dashboard's "Upstream health" card has a "Checks" column (the share
of answered checks that were `same`, with all six counts in a tooltip) and a "Recent
disagreements" list, and `GET /api/v1/stats/upstreams` has the counts per upstream and a
`checks` object (settings, `skipped`, and the latest 50 disagreements; in a cluster view each
names its node). `/metrics` has `netronym_upstream_checks_total{upstream,result}` (all six
results) and `netronym_upstream_checks_skipped_total` while checks are on. Counts start again at
every start.

The server message `upstream_disagrees` (Warning) appears when an upstream has at least 20
answered checks among its last 64 and a quarter or more of them are significant, and stays until
fewer than a fifth are. One message names every such upstream (sorted by name, with its share of
significant checks). It can send notifications like the other messages.

**Privacy.** The examples name the questions. They are kept in memory only, only while
`[query_log] enabled = true` (turning the query log off clears them; the counts go on), and no
client address is stored with them, so `anonymize_client_ip` has nothing to act on. Nothing is
written to disk. Names are stored in lower case without the final dot.

```toml
[upstream_check]
enabled = true
sample_every = 100
reference = "tls://dns.quad9.net"
```

## [proxy]

An outgoing proxy for resolution, forwarders and filter list downloads. Off unless the section is present. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `type` | string | required | `socks5` (carries UDP when the proxy supports UDP ASSOCIATE, so Tor works) or `http` (CONNECT; TCP only, so UDP queries go over TCP). |
| `address` | string | required | Host name or address with the port. |
| `username`, `password` | strings | none | Proxy credentials. The password shows as `********` in the settings API. |
| `bypass` | list of strings | loopback, link-local, `localhost` | Destinations reached directly: addresses, networks and domains (with their subdomains). |

With a proxy, forwarder host names are resolved by the proxy (so `.onion` forwarders work).
Conditional forwarder zones (FWD records) can still set or turn off their own proxy.

```toml
[proxy]
type = "socks5"
address = "127.0.0.1:9050"
bypass = ["192.168.0.0/16", "lan"]
```

## [cache]

The resolver cache. Reload: needs a restart. The Cache page (and `GET /api/v1/cache`) browses
it by name; a name and everything below it can be removed, or the whole cache flushed.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `maximum_entries` | integer | `10000` | Maximum cached entries; 0 means no limit. |
| `minimum_ttl` | integer | `10` | Records are cached for at least this many seconds. |
| `maximum_ttl` | integer | `604800` | Records are cached for at most this many seconds (7 days). |
| `negative_ttl` | integer | `300` | Seconds NXDOMAIN and NODATA answers without an SOA are cached; with an SOA, its minimum (RFC 2308) applies. |
| `failure_ttl` | integer | `10` | Seconds failed resolutions (SERVFAIL, failed DNSSEC validation) are cached. |
| `serve_stale` | boolean | `true` | Answer from expired records when resolution fails (RFC 8767). |
| `serve_stale_ttl` | integer | `259200` | How long expired records are kept for serve-stale, seconds (3 days). |
| `serve_stale_answer_ttl` | integer | `30` | TTL given to stale answers, seconds. |
| `serve_stale_reset_ttl` | integer | `30` | When refreshing a stale answer fails, its stale expiry is pushed out by this many seconds. |
| `serve_stale_max_wait_ms` | integer | `1800` | How long to wait for a fresh answer before serving stale data, milliseconds. |
| `prefetch` | boolean | `true` | Refresh popular records before they expire. |
| `prefetch_eligibility` | integer | `2` | Minimum original TTL, seconds, for an answer to be prefetched. |
| `prefetch_trigger` | integer | `9` | Prefetch when the remaining TTL drops to this many seconds. |
| `aggressive_nsec` | boolean | `true` | With DNSSEC validation on, answer NXDOMAIN/NODATA from validated NSEC/NSEC3 records already cached (RFC 8198). |
| `sizing_advice` | boolean | `true` | Estimate whether a larger or smaller cache would help (below). |
| `save` | boolean | `true` | Save the cache to `<data_dir>/cache.bin` on shutdown and load it at start. |

**Cache size advice.** With `sizing_advice` on, the Cache page shows a "Cache size" card and
`GET /api/v1/cache` (and the MCP tool `get_cache`) has a `sizing` object: whether
`maximum_entries` fits, and what a cache 25, 50 and 100 percent larger would have gained. One
cache key in 16 is followed after eviction: when such a key is looked up again and missed while
its answer would still have been servable, the number of entries evicted since says how much
larger the cache had to be to keep it. Those counts are scaled back up by 16 and are
cumulative over the sizes. The verdict is:

- `learning`: fewer than 10 000 lookups counted so far.
- `grow`: a larger size would have answered at least one percentage point more lookups from
  memory; the advice names the smallest size that does, and the doubling figure.
- `shrink`: nothing was ever evicted, at least 100 000 lookups were counted and the cache never
  held more than half of `maximum_entries`. The suggestion is 1.5 times the peak, at least
  1 000, rounded up to a multiple of 1 000.
- `ok`: the size fits.
- `unlimited`: `maximum_entries = 0`; the text quotes the peak.

These are estimates. The unit is entries, not bytes. Only lookups from clients count (not
prefetches or the resolver's own lookups), and only the main cache is tracked, not the caches of
groups' or clients' own upstreams. Entries cached per client network (ECS) are not sampled, a
cached CNAME is treated as answering any type, and eviction is only approximately
least-recently-used, so the figures are approximate. The counters start again at each restart;
flushing the cache forgets the evicted keys but keeps the counters. Tracking costs one flag
check and one atomic increment per lookup that hits, and a little work for sampled keys on
misses and during the periodic maintenance. `/metrics` has `netronym_cache_lookups_total{result}`,
`netronym_cache_evictions_total`, `netronym_cache_peak_entries`, `netronym_cache_maximum_entries`
and `netronym_cache_sizing_extra_hits_total{size}` (125, 150, 200) while it is on.

```toml
[cache]
maximum_entries = 10000
sizing_advice = true
serve_stale = true
prefetch = true
aggressive_nsec = true
save = true
```

## [ecs]

EDNS Client Subnet (RFC 7871) sent to name servers. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Send the client's subnet upstream. |
| `ipv4_prefix` | integer | `24` | Prefix length sent for IPv4 clients, 0 to 32. |
| `ipv6_prefix` | integer | `56` | Prefix length sent for IPv6 clients, 0 to 128. |
| `ipv4_override` | string | none | An IPv4 network sent instead of the client's (`"203.0.113.0/24"`). |
| `ipv6_override` | string | none | An IPv6 network sent instead of the client's. |

## [authoritative]

Settings for hosted zones. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `zone_transfer_allowed_networks` | list of networks | `[]` | Networks allowed to transfer every zone, regardless of zone settings. |
| `notify_allowed_networks` | list of networks | `[]` | Networks whose NOTIFY is accepted for any secondary zone. |
| `min_soa_refresh` | integer | `300` | Minimum seconds between refreshes of secondary and stub zones. |
| `min_soa_retry` | integer | `300` | Minimum seconds between retries of zone refreshes and NOTIFY. |
| `xfr_tls_ca` | string (path) | none | PEM file of CA certificates trusted for XFR-over-TLS primaries, in addition to the system roots. |
| `dnssec_timer_interval` | integer | `900` | Seconds between DNSSEC maintenance passes (key state changes, signature refresh). |
| `default_record_ttl` | integer | `3600` | TTL of records added without one. |
| `default_ns_record_ttl` | integer | `14400` | TTL of a new primary zone's NS record. |
| `default_soa_record_ttl` | integer | `900` | TTL and minimum of a new primary zone's SOA. |
| `responsible_person` | string | none | A new primary zone's SOA RNAME, as a mailbox (`hostmaster@example.com`) or domain. Unset: `hostadmin.<zone>`. |
| `soa_serial_date_scheme` | boolean | `false` | New primary zones number their SOA serials `YYYYMMDDnn`. |

```toml
[authoritative]
zone_transfer_allowed_networks = []
notify_allowed_networks = []
min_soa_refresh = 300
min_soa_retry = 300
xfr_tls_ca = "ca.pem"
dnssec_timer_interval = 900
responsible_person = "hostmaster@example.com"
soa_serial_date_scheme = false
```

## [[zone]]

Zones loaded from zone files as primary zones on every start; the file is never written back.
Zones managed at runtime (web UI, API, `netronymd zone ...`) live in the zone store
(`<data_dir>/zones`) instead, and `netronymd zone import` moves a zone file there. A zone may
not be both in the store and in a `[[zone]]`. Reload: needs a restart.

`name` and `file` are required. All other keys are zone options, set next to them; unset options
keep the zone's defaults (shown for primary zones). The same options can be set on store zones
with `netronymd zone set`. Options for secondary, stub and catalog zones are accepted here but
only matter for zones of that kind.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | The zone's name. |
| `file` | string (path) | required | The zone file (RFC 1035 master format). |
| `query_access` | string | `"allow"` | Who may query the zone: `deny`, `allow`, `allow-only-private-networks`, `allow-only-zone-name-servers`, `use-specified-network-acl`, `allow-zone-name-servers-and-use-specified-network-acl`. |
| `query_access_acl` | ACL | `[]` | The ACL for the `use-specified-network-acl` query access modes. |
| `zone_transfer` | string | `"allow-only-zone-name-servers"` | Who may transfer the zone: `deny`, `allow`, `allow-only-zone-name-servers`, `use-specified-network-acl`, `allow-zone-name-servers-and-use-specified-network-acl`. (Non-primary zones default to `deny`.) |
| `zone_transfer_acl` | ACL | `[]` | The ACL for the `use-specified-network-acl` transfer modes. |
| `zone_transfer_tsig_key_names` | list of strings | `[]` | When set, transfers must be signed by one of these `[[tsig_key]]` names. |
| `notify` | string | `"zone-name-servers"` | Where NOTIFY goes on change: `none`, `zone-name-servers`, `specified-name-servers`, `both-zone-and-specified-name-servers`, `separate-name-servers-for-catalog-and-member-zones` (catalog zones). (Non-primary zones default to `none`.) |
| `notify_name_servers` | list of IP addresses | `[]` | The servers for the `specified` notify modes. |
| `notify_secondary_catalog_name_servers` | list of IP addresses | `[]` | Catalog zones with `notify = "separate-name-servers-for-catalog-and-member-zones"`: where the catalog itself is announced. |
| `primary_name_servers` | list of strings | `[]` | Secondary and stub zones: primary addresses (`"192.0.2.1"`, `"ns1.example.com"`, `"192.0.2.1:5353"`). |
| `primary_zone_transfer_protocol` | string | `"tcp"` | Secondary zones: `tcp` or `tls` (XFR-over-TLS, RFC 9103). |
| `primary_zone_transfer_tsig_key_name` | string | none | Secondary zones: the TSIG key signing transfers from the primary; `""` for none. |
| `validate_zone` | boolean | `false` | Secondary zones: verify the ZONEMD digest (RFC 8976) after each transfer. |
| `publish_zonemd` | boolean | `false` | Primary zones: publish a ZONEMD digest (RFC 8976), updated with every change. |
| `catalog` | string | none | The catalog zone (RFC 9432) this zone is a member of; `""` to leave it. Members use the catalog's query access, zone transfer and notify settings unless overridden. |
| `override_catalog_query_access` | boolean | `false` | Keep the zone's own query access instead of the catalog's. |
| `override_catalog_zone_transfer` | boolean | `false` | Keep the zone's own zone transfer settings instead of the catalog's. |
| `override_catalog_notify` | boolean | `false` | Keep the zone's own notify settings instead of the catalog's. |
| `update` | string | `"deny"` | Who may send dynamic updates (RFC 2136); same values as `zone_transfer`. Secondary zones forward updates to the primary. |
| `update_acl` | ACL | `[]` | The ACL for the `use-specified-network-acl` update modes. |
| `update_policies` | table | `{}` | TSIG key name → domain (`host.example.com` or `*.example.com`) → allowed record types (`"ANY"` for all). With any policy set, updates must be signed by one of these keys. |

```toml
[[zone]]
name = "example.com"
file = "zones/example.com.zone"
zone_transfer = "use-specified-network-acl"
zone_transfer_acl = ["192.0.2.0/24"]
zone_transfer_tsig_key_names = ["xfr.example.com"]
notify = "specified-name-servers"
notify_name_servers = ["192.0.2.2"]
query_access = "allow"
update = "use-specified-network-acl"
update_acl = ["192.0.2.0/24"]
update_policies = { "xfr.example.com" = { "*.dyn.example.com" = ["A", "AAAA"] } }
publish_zonemd = true
```

## Built-in record types

Netronym has Technitium-compatible record types built in; nothing is installed and they always
run. In the record dialog each one is its own record type, chosen by name. Records are stored as
Technitium `APP` records (`appName`, `classPath`, `data`), so zone files, zone transfers, catalog
zones and imports keep them. The settings the types read live in `netronym.toml` (the sections
below), not in separate files.

| Record type (web UI) | Technitium app | Class | Answers |
| --- | --- | --- | --- |
| Failover address / CNAME | `Failover` | `Failover.Address`, `Failover.CNAME` | The healthy addresses (or the first healthy CNAME) of a list, judged by the [health checks](#health_checks). |
| Geo country address / CNAME | `Geo Country` | `GeoCountry.Address`, `GeoCountry.CNAME` | The answer for the client's country or AS number; see [`[geoip]`](#geoip). |
| Geo continent address / CNAME | `Geo Continent` | `GeoContinent.Address`, `GeoContinent.CNAME` | The same by continent. |
| Geo distance address / CNAME | `Geo Distance` | `GeoDistance.Address`, `GeoDistance.CNAME` | The address or CNAME nearest to the client. |
| Weighted round robin address / CNAME | `Weighted Round Robin` | `WeightedRoundRobin.Address`, `WeightedRoundRobin.CNAME` | One of the listed answers, by weight. |
| Wild IP | `Wild IP` | `WildIp.App` | The address written in the name (`10-0-0-1.name`). |
| What is my IP | `What Is My Dns` | `WhatIsMyDns.App` | The client's address. |
| No data | `NO DATA` | `NoData.App` | NODATA for the listed query types. |
| DNSBL | `DNS Block List (DNSBL)` | `DnsBlockList.App` | RFC 5782 DNSBL answers from the [`[dnsbl]`](#dnsbl) lists. |

The record's data holds what is particular to that record (addresses, weights, the health check
to use, ...); the settings sections hold what is shared. The dialog offers the names the record
data refers to (a health check, a DNSBL list, a Geo group). A record whose settings are missing
or not started answers SERVFAIL, and the dialog says what is wrong.

APP records of any other app name and class (Split Horizon, Auto PTR, and anything else Netronym
has no record type for) are kept exactly as stored, shown as "Technitium APP record (unknown)",
and answer SERVFAIL. Zone aliases are not records: see [`[zone_aliases]`](#zone_aliases).

Permissions: the record types and the Aliases and DNSBL lists tabs of the Zones page follow
**Zones**; the Health checks and GeoIP tabs of Settings follow **Settings**. There is no
separate permission for them.

### Upgrading from a version with apps

Older versions kept the settings of these record types in `<data_dir>/apps/<name>/dnsApp.config`.
Nothing reads that any more and nothing converts it: the settings sections below start empty
(Failover uses the built-in checks). APP records that depend on those settings do **not** keep
working until you enter them again:

- **Health checks:** Failover records that name a custom health check (for example `tcp8006` or
  a check named after a URL) fail with "No such health check", are treated as failed, and answer
  with their `serverDown` addresses. Create each check under Settings → Health checks with the
  same name the records use (the built-in `ping`, `tcp80`, `tcp443`, `http` and `https` exist
  without any setup), and the maintenance networks.
- **GeoIP:** upload the MaxMind databases again (Settings → GeoIP), and re-create the country and
  continent groups. Geo records answer SERVFAIL until the databases are there.
- **DNSBL:** re-add the lists and upload the list files (Zones page → DNSBL lists). DNSBL records
  fail until their lists exist.
- **Zone aliases:** re-add them (Zones page → Aliases).
- **Split Horizon and Auto PTR:** these apps are gone, and their APP records answer SERVFAIL.
  Replace them **before upgrading**: Split Horizon with group or client rewrites, Auto PTR with the automatic PTR option on the A and AAAA
  records.
- **Notifications:** turn on the `health_check_down` and `health_check_up` events and pick the
  channels, to get the alerts Failover used to send itself. The channels themselves are untouched.

To upgrade: install the new version and start it. On that first start the server logs one
warning, renames `<data_dir>/apps` to `apps.removed-<date>` (so you can read your old settings;
delete the folder when you are done), and drops the old `apps` permission from the roles it
finds in `auth.json`. The warning repeats the list above and, from a read-only look at the old
folder (nothing is converted), names the health checks found in `apps/Failover/dnsApp.config`
and says whether Geo databases, DNSBL lists or files, and zone aliases were there, and whether
Split Horizon or Auto PTR folders were, so you know what to enter again. Do that right after the
first start.

Backups made by these older versions still restore. Their `apps` section and `apps/...` files are
skipped (not an error, and nothing is written under `<data_dir>/apps`), and the restore result
carries a note saying so; enter the settings again as above.

## [health_checks]

The health checks Failover records use. Edit them under Settings → Health checks. Reload:
applies live (running checks keep their state).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `check` | list of tables | the five below | Without any `check` the built-in checks apply: `ping`, `tcp80`, `tcp443`, `http`, `https` (60 s interval, 3 retries, 10 s timeout). `check = []` means no checks. |
| `maintenance` | list of tables | `[]` | Networks whose addresses count as under maintenance. |

`[[health_checks.check]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Unique (case-insensitive); Failover records name it. |
| `type` | string | required | `ping`, `tcp`, `http` or `https`. |
| `interval` | integer | `60` | Seconds between checks, at least 1. |
| `retries` | integer | `3` | Failed tries before the address counts as failed, at least 1. |
| `timeout` | integer | `10` | Seconds, at least 1. |
| `port` | integer | `80` (tcp) | The TCP port. |
| `url` | string | none | http and https only (`http://` or `https://`). The URL's credentials and query are secrets: they show as `********` in the API and web UI, and sending that back keeps the saved value only while the host, port and path stay the same (otherwise enter them again). A cluster shares them with its secondaries. |
| `alerts` | boolean | `true` | Send `health_check_down` and `health_check_up` notifications for this check. |

`[[health_checks.maintenance]]`: `network` (an address or CIDR network) and `enabled` (default
`true`). The first network that holds an address decides.

Failover alerts go through [notification channels](#notifications): turn on the events
`health_check_down` ("A health check failed") and `health_check_up` ("A health check passed
again") and pick the channels. Entering maintenance, and leaving it for an address that works,
are only logged; leaving it for an address that is down sends `health_check_down`.

```toml
[[health_checks.check]]
name = "tcp443"
type = "tcp"
port = 443

[[health_checks.check]]
name = "site"
type = "https"
url = "https://www.example.com/health"
interval = 30

[[health_checks.maintenance]]
network = "10.1.1.0/24"
```

## [geoip]

The groups Geo country and Geo continent records pick from, and the MaxMind databases they read.
Edit them under Settings → GeoIP. Reload: applies live.

`[[geoip.country_group]]` and `[[geoip.continent_group]]`: `name` (unique within its list) and
`members` (country codes or AS numbers such as `"PL"` and `"AS1234"`; continent codes such as
`"NA"`). The first group that matches the client wins, in file order.

```toml
[[geoip.country_group]]
name = "europe-east"
members = ["PL", "CZ", "AS1234"]

[[geoip.continent_group]]
name = "americas"
members = ["NA", "SA"]
```

The databases are not shipped. Upload them under Settings → GeoIP (or
`PUT /api/v1/settings/geoip/files/{file}`); they go to `<data_dir>/geoip/`, and only these names
are accepted: `GeoLite2-Country.mmdb` or `GeoIP2-Country.mmdb` (country and continent records),
`GeoLite2-City.mmdb` or `GeoIP2-City.mmdb` (Geo distance), and optionally `GeoLite2-ASN.mmdb` or
`GeoIP2-ISP.mmdb` for AS numbers. The files are each server's own: upload them on every node of a
cluster. Without a database the Geo record types answer SERVFAIL.

## [dnsbl]

The lists DNSBL records answer from. Edit them on the Zones page, tab DNSBL lists. Reload:
applies live.

`[[dnsbl.list]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Unique; DNSBL records name it. |
| `type` | string | required | `ip` or `domain`. |
| `enabled` | boolean | `true` | |
| `response_a` | IPv4 address | `127.0.0.2` | The A answer for a listed entry. |
| `response_txt` | string | none | The TXT answer, up to 255 bytes; `{ip}` and `{domain}` are replaced. |
| `file` | string | required | A plain file name (letters, digits, `.`, `_`, `-`) in `<data_dir>/dnsbl/`. |

The files hold one entry per line (an address or network for `ip` lists, a domain for `domain`; `#` starts a comment line,
lines may add a response after the entry). Create, edit and delete them on the same tab (or with `/api/v1/dnsbl/files/{file}`). The
list settings are shared in a cluster; the files are each server's own.

```toml
[[dnsbl.list]]
name = "ipblocklist1"
type = "ip"
file = "ip-blocklist.txt"
response_txt = "https://example.com/dnsbl?ip={ip}"
```

## [zone_aliases]

Answers for another name with a zone's records. Edit them on the Zones page, tab Aliases.
Reload: applies live.

`[[zone_aliases.alias]]`: `name` (the alias; unique, case-insensitive), `zone` (the zone whose
records answer; hosted here or not) and `enabled` (default `true`). The alias must differ from the
zone.

```toml
[[zone_aliases.alias]]
name = "example.net"
zone = "example.com"
```

## [[tsig_key]]

TSIG keys (RFC 8945) for zone transfers, NOTIFY and dynamic updates. Generate one with
`netronymd tsig generate NAME [ALGORITHM]`. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | The key name, a domain name; must be unique (case-insensitive). |
| `algorithm` | string | required | `hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`, `hmac-sha512` or `hmac-sha512-256` (case-insensitive). |
| `secret` | string | required | The secret in base64; a value that is not valid base64 is used as UTF-8 text. Must not be empty. |

```toml
[[tsig_key]]
name = "xfr.example.com"
algorithm = "hmac-sha256"
secret = "c2VjcmV0LWtleS1mb3ItZXhhbXBsZQ=="
```

## Encrypted DNS listeners and [tls]

The listener lists are top-level keys. DoT, DoH, DoQ and DoH3 need a `[tls]` section. Reload: the
listeners and QUIC settings need a restart; changes to `[tls]` apply live (adding or removing
the section needs a restart), and renewed certificate files are picked up within a minute
without any reload.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dot_listen` | list of addresses | `[]` | DNS-over-TLS listeners (RFC 7858), usually port 853. |
| `doh_listen` | list of addresses | `[]` | DNS-over-HTTPS listeners (RFC 8484), path `/dns-query`, usually port 443. |
| `doq_listen` | list of addresses | `[]` | DNS-over-QUIC listeners (RFC 9250), UDP, usually port 853. |
| `doh3_listen` | list of addresses | `[]` | DoH over HTTP/3, UDP, usually port 443; advertised with `Alt-Svc`. |
| `doh_plain_listen` | list of addresses | `[]` | DoH over plain HTTP for a TLS-terminating reverse proxy listed in `trusted_proxies`. |
| `http_real_ip_header` | string | `"X-Real-IP"` | The header in which that reverse proxy names the client; `""` for none. |
| `proxy_listen` | list of addresses | `[]` | UDP and TCP listeners for a load balancer sending PROXY protocol v1/v2 headers; serves only `trusted_proxies`, which must then be set. |
| `quic_idle_timeout_ms` | integer | `60000` | Idle timeout of QUIC connections, milliseconds. |
| `quic_max_inbound_streams` | integer | `100` | Concurrent queries per QUIC connection. |

`[tls]`, the certificate of the encrypted listeners:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `certificate` | string (path) | required | PEM file: the certificate, then its chain. |
| `private_key` | string (path) | required | PEM private key: PKCS#8, PKCS#1 or SEC1. |
| `server_name` | string | none | The server name; ClientIDs are `<id>.<server_name>`. Unset: `server_domain`. |

A PKCS#12 (`.pfx`) file converts with `openssl pkcs12 -in cert.pfx -nodes`.

```toml
dot_listen = ["0.0.0.0:853"]
doh_listen = ["0.0.0.0:443"]
doq_listen = ["0.0.0.0:853"]
doh3_listen = ["0.0.0.0:443"]
quic_idle_timeout_ms = 60000
quic_max_inbound_streams = 100
doh_plain_listen = ["127.0.0.1:8054"]
http_real_ip_header = "X-Real-IP"
trusted_proxies = ["127.0.0.1"]

[tls]
certificate = "tls/fullchain.pem"
private_key = "tls/privkey.pem"
server_name = "dns.example.com"
```

With `[tls]` set, the server announces its encrypted listeners through Discovery of Designated
Resolvers (RFC 9462): SVCB records at `_dns.resolver.arpa` name `server_name` with the ALPN,
port and DoH path of each listener, so clients that support DDR (Windows 11, iOS, Android)
upgrade to encrypted DNS by themselves. The Encrypted DNS settings tab shows the certificates
in use and when they expire (`GET /api/v1/settings/tls-status`); the dashboard warns
`[probes] cert_warn_days` (14) days before a certificate that is not self-signed expires. The Setup guide page
(`GET /api/v1/setup-guide`) lists the addresses and names to give devices and downloads Apple
configuration profiles for DoH or DoT (`GET /api/v1/setup-guide/mobileconfig?protocol=doh&client_id=...`).

## [http]

The web UI and the HTTP API (`/api/v1`). Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `listen` | list of addresses | `["0.0.0.0:8053", "[::]:8053"]` | Plain HTTP listeners; `[]` turns plain HTTP off. |
| `base_path` | string | `""` | Serve the web UI and API under this path (`/netronym`) behind a reverse proxy that passes it on (`https://proxy/netronym/` → `http://netronym:8053/netronym/`). Requests without the prefix are served too, so a proxy that strips it also works. No trailing slash. |
| `https_listen` | list of addresses | `[]` | HTTPS listeners, usually `["0.0.0.0:8453", "[::]:8453"]`. |
| `certificate` | string (path) | none | PEM certificate chain for HTTPS; set together with `private_key`. Without both, the `[tls]` certificate is used, else a self-signed one is generated in `<data_dir>/web-tls/`. |
| `private_key` | string (path) | none | PEM private key for `certificate`. |
| `redirect_to_https` | boolean | `false` | Plain HTTP answers with a redirect to the first HTTPS listener; requests from trusted proxies are still served. Needs `https_listen`. |
| `trusted_proxies` | list of networks | `[]` | Reverse proxies whose `real_ip_header` names the client and whose `X-Forwarded-Proto: https` marks the request as secure. |
| `real_ip_header` | string | `"X-Forwarded-For"` | `X-Forwarded-For` (the rightmost address that is not a trusted proxy is used) or a header holding one address, such as `X-Real-IP`. |
| `acl` | list of networks | `[]` | Networks that may reach the web UI and API at all (checked on the client address after `trusted_proxies`); empty: everyone; `!` denies. Include the Prometheus server if it scrapes metrics. |
| `read_only` | boolean | `false` | Refuse every change through the API and the `netronymd` commands that use it (for configuration managed in files); logging in still works. |
| `frame_ancestors` | list of strings | `[]` | Pages allowed to embed the web UI in a frame (CSP `frame-ancestors` sources such as `https://homeassistant.lan:8123`); empty: none. |
| `headers` | table | `{}` | Extra response headers, `{ "Strict-Transport-Security" = "max-age=31536000" }`. |
| `login_attempts` | integer | `5` | Failed logins from an address (IPv6: its /64) before it is blocked; also the wrong one-time codes before a user's second factor is locked. |
| `login_block_secs` | integer | `300` | How long the block lasts. |
| `metrics_networks` | list of networks | `[]` | Networks that may read the Prometheus metrics (`GET /api/v1/metrics`) without logging in; `!` denies. Everyone else needs a session or an API token with Dashboard access (`Authorization: Bearer ...`, which Prometheus' `authorization` setting sends). |
| `mdns_advertise` | boolean | `true` | Advertise the web service over mDNS / DNS-SD as `_netronym._tcp` so Home Assistant and other tools find it (see [mDNS advertisement](#mdns-advertisement)). Linux only; a change needs a restart. `false` opts out. |

**Local files.** Filter lists and hosts files set through the API must be under the
configuration file's directory or the data directory (hosts files may also be `/etc/hosts`), so
a filtering editor cannot make the server read other files; write other paths into the
configuration file.

**Monitoring.** `GET /api/v1/metrics` gives queries by outcome, RCODE, protocol and type, a
response time histogram, cache entries, zones, loaded rules, DHCP leases, protection state and
uptime, counted whatever the query log and statistics settings are. `GET /api/v1/system` gives
the version, uptime, load, memory, disk space, listeners and sizes on disk;
`GET /api/v1/messages` lists what needs attention (failed list refreshes, settings waiting for
a restart, low disk or memory, rate-limited clients, queries not logged, failed trust anchor
refreshes), also shown on the dashboard and as a bell in the header.

```toml
[http]
metrics_networks = ["10.0.0.5"]   # the Prometheus server
```

To push the same metrics to an OpenTelemetry collector, see `[otlp]`; `[dnstap]` streams the DNS
messages themselves to a dnstap reader.

```toml
[http]
listen = ["0.0.0.0:8053", "[::]:8053"]
https_listen = ["0.0.0.0:8453"]
redirect_to_https = true
trusted_proxies = ["127.0.0.1"]
real_ip_header = "X-Forwarded-For"
```

### mDNS advertisement

With `mdns_advertise` on (the default) and a web listener, the server answers mDNS queries for
`_netronym._tcp.local.` and announces itself, so tools on the same network find it without an
address. It advertises the first HTTPS listener's port, else the first HTTP one's, on every
listener of that scheme with that port.

| | |
| --- | --- |
| Instance | `Netronym-<h8>._netronym._tcp.local.`, `<h8>` being the first 8 hex digits of the instance id (`instance_id` of `GET /api/v1/status`) |
| Host | `netronym-<h8>.local.`, so it never clashes with the machine's own `.local` name |
| Records | PTR (service and service type enumeration), SRV (port, host), TXT, and A and AAAA of the interface the query came in on |
| TXT | `instance_id`, `version`, `path` (the API's path, base path included), `scheme` (`https` or `http`), `name` (host name or server domain), and in a cluster `cluster_id` (the same on every node) |

Which addresses go out follows those listeners: `0.0.0.0` gives all of the interface's IPv4
addresses, `[::]` all its IPv6 addresses (the web listeners are IPv6-only, so the default
`0.0.0.0` with `[::]` gives both, and `[::]` alone only IPv6), and a listener bound to one
address gives that address, on the interface that has it. The records are
announced twice at start and again when the port, the cluster or an interface address changes
(addresses are read every minute), and withdrawn (TTL 0) on a clean shutdown. Queries are
answered as RFC 6762 asks: shared records after a short random delay, known answers
suppressed, legacy unicast queries answered directly.

Limits: IPv4 multicast transport only (the answers still carry AAAA records), Linux only (other
systems log once and do nothing), and no probing or conflict resolution, which the unique
names make unnecessary. In a container the server needs host networking for the multicast to
reach the LAN. Each cluster node advertises itself. The passive [mDNS](#mdns) listener ignores
these announcements.

Check it from another machine with `avahi-browse -rt _netronym._tcp`. The advertisement tells the
local network the server's version, instance id and web port (see [SECURITY](SECURITY.md));
`mdns_advertise = false` turns it off.

### Node views (API)

In a cluster, many read routes take `?node=NAME` to answer for another node (the request is sent
to that node on the user's behalf, who needs the same permission there), and some take
`node=cluster`. A name that isn't a node is `404`; a node that doesn't answer is `502`.
Outside a cluster `node=cluster` means this node and any other name is `404`.

| Route | `node=NAME` | `node=cluster` |
| --- | --- | --- |
| `GET /system`, `GET /filtering`, `GET /system/update` | that node's answer | `400`: these are per node |
| `POST /system/update/check` | checks on that node | `400` |
| `GET /messages` | that node's alerts | every node's alerts, each with its `node`; a node that doesn't answer is a `node_unreachable` warning |

The statistics, the query log, the visuals, the audit history and the anomalies take `node` as
well; their sections say what `cluster` does for each.

`GET /system` carries the node's lifetime counters ([Counters for
integrations](#counters-for-integrations)); they are never summed over a cluster, so an
integration reads them per node.

### [http.oidc]

Single sign-on with an OpenID Connect provider (Keycloak, Authentik, Entra ID, Google, dex
...). The login page gets a "Sign in with single sign-on" button. Register Netronym at the
provider as a confidential client with the redirect URI
`<address>[base_path]/api/v1/session/oidc/callback`. The authorization code flow with PKCE is
used; the ID token's signature (RS256/384/512, PS256/384/512, ES256/384, EdDSA), issuer,
audience, expiry and nonce are checked.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Offer single sign-on. |
| `issuer` | string | required | The provider's issuer URL (`https://`; `http://` only on loopback). |
| `client_id` | string | required | |
| `client_secret` | string | `""` | Shown as `********` in the settings API. |
| `client_secret_file` | string (path) | none | The secret's file instead (first line). |
| `metadata_url` | string | none | The discovery document, when not `<issuer>/.well-known/openid-configuration`. |
| `scopes` | list of strings | `["openid", "profile", "email"]` | Must include `openid`; add the provider's groups scope to get groups. |
| `username_claim` | string | `"preferred_username"` | The ID token claim that names the user (`email` works too). |
| `groups_claim` | string | `"groups"` | The claim listing the user's groups. |
| `allow_signup` | boolean | `false` | Create users at their first sign-in. |
| `signup_only_mapped` | boolean | `true` | Only users in a group of `group_map` may sign up. |
| `group_map` | table | `{}` | Provider group → role. With a map, a user's roles are set from it at every sign-in. |
| `public_url` | string | `""` | This server's address as browsers reach it (`https://dns.example.com`), for the redirect URI; empty: taken from each request. |
| `ca_file` | string (path) | none | CA certificates (PEM) trusted besides the system's. |

### [http.ldap]

Password logins checked against an LDAP directory (Active Directory, OpenLDAP, FreeIPA ...).
The search account (or an anonymous bind) finds the user with `user_filter`, then the user's
DN is bound with the password. Directory users have no password here; local users never
depend on the directory.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Check logins against the directory. |
| `server` | string | required | Host name or address. |
| `port` | integer | 636 with `ldaps`, else 389 | |
| `tls` | string | `"ldaps"` | `ldaps`, `starttls` or `none` (only on a trusted network). |
| `ignore_tls_errors` | boolean | `false` | Accept any server certificate (testing only). |
| `ca_file` | string (path) | none | CA certificates (PEM) trusted besides the system's. |
| `bind_dn` | string | `""` | The search account; empty: an anonymous search. |
| `bind_password` | string | `""` | Shown as `********` in the settings API. |
| `bind_password_file` | string (path) | none | The password's file instead (first line). |
| `search_base` | string | required | Where users are searched (subtree). |
| `user_filter` | string | `(&(objectClass=person)(\|(uid={username})(sAMAccountName={username})))` | `{username}` is replaced by the escaped login name; exactly one entry must match. |
| `group_attribute` | string | `"memberOf"` | The attribute listing the user's groups. |
| `display_name_attribute` | string | `"displayName"` | Else `cn`. |
| `allow_signup` | boolean | `false` | Create users at their first login. |
| `signup_only_mapped` | boolean | `true` | Only users in a group of `group_map` may sign up. |
| `group_map` | table | `{}` | Group (its DN, or its first RDN value such as `dns-admins`) → role. With a map, a user's roles are set from it at every login. |

```toml
[http.oidc]
enabled = true
issuer = "https://id.example.com/realms/lab"
client_id = "netronym"
client_secret_file = "/etc/netronym/oidc-secret"
scopes = ["openid", "profile", "email", "groups"]
allow_signup = true
group_map = { "dns-admins" = "Administrators", "helpdesk" = "Operators" }

[http.ldap]
enabled = true
server = "dc1.corp.example"
bind_dn = "CN=netronym,OU=Services,DC=corp,DC=example"
bind_password_file = "/etc/netronym/ldap-password"
search_base = "DC=corp,DC=example"
user_filter = "(sAMAccountName={username})"
allow_signup = true
group_map = { "DNS Admins" = "Administrators" }
```

## Live streams (API)

Two endpoints push instead of being polled, as server-sent events (`text/event-stream`):
`GET /api/v1/querylog/stream` (the query log as it is written) and `GET /api/v1/events` (what
happens on this node). They are read-only. Authenticate as for any other request: the
`netronym_session` cookie (the web UI's `EventSource`, which works under `[http] base_path`) or
`Authorization: Bearer <token>`. Tokens are never accepted in the URL.

- **Frames:** `id: <decimal>`, `event: <type>` and `data: <one-line JSON>`, ended by a blank line.
  Every `data` object has `type` (the event name) and `time` (RFC 3339 UTC, milliseconds). The
  first frame also carries `retry: 5000`. Timestamps inside payloads are RFC 3339 strings or
  `null`; Unix values keep the names and units of the REST API they mirror (`obtained` and
  `expires` in seconds, `first_seen_ms`).
- **Headers and keep-alive:** `Content-Type: text/event-stream`, `Cache-Control: no-cache` and
  `X-Accel-Buffering: no`, and a `:` comment every 15 seconds so idle streams are not closed.
- **Reverse proxies:** `X-Accel-Buffering: no` turns off response buffering in nginx (no
  `proxy_buffering off` needed); keep `proxy_read_timeout` above 15 seconds. HTTP/2 is fine.
- **Limits:** at most 8 open streams per user and 64 in all (both kinds together); more answer
  `429` with the code `too_many_streams`.
- **Sessions:** the request is authenticated when it connects. After that, every 30 seconds the
  stream checks the session again; it ends with `end {reason: "unauthorized"}` when the session
  is gone, expired or its user is disabled, and with `end {reason: "forbidden"}` when the
  permission it needs is gone (for `/events`: when none of its types is permitted any more;
  types that lose permission are dropped silently). The check counts as activity, so watching a
  live view keeps a login session alive. The command line's token and cluster-token requests are
  not rechecked. Reads write no change history entries.
- **Shutdown:** the server sends `end {reason: "shutdown"}` and closes every stream, so a restart
  does not wait for clients. `end` with `unauthorized` or `forbidden`: call `close()` and do not
  reconnect; after `shutdown` the client may retry later.

### `GET /api/v1/querylog/stream`

The stored query log, followed live (Logs view). It takes the filters of `GET /querylog`
(`client`, `group`, `name`, `qtype`, `rcode`, `kind`, `protocol`, `upstream`, `dnssec`, with the
same wildcards), `after` (a row id), `rate` (rows per second, 1 to 1000, default 100) and
optionally `node` (only this node's own name is accepted; `node=cluster` or another node answers
`400`: poll `GET /querylog?node=...` for those). `before`, `limit`, `since` and `until` are
ignored. The header `Last-Event-ID` overrides `after`.

The rows are the stored rows: the stats writer publishes them right after it commits a batch, so
they have the same ids as in `GET /querylog`, are anonymized when `anonymize_client_ip` is on,
leave out `ignored` names and clients whose policy turns the query log off, and nothing is sent
while `[query_log] enabled = false`. Latency is at most half a second.

| Event | `id` | `data` (besides `type`, `time`) |
| --- | --- | --- |
| `ready` | none | `enabled` (`[query_log] enabled`), `after` (the id it resumes after, or null), `rate` |
| `queries` | the newest row id considered, sent or skipped | `entries`: rows, oldest first, in the shape of `GET /querylog`'s entries; `skipped`: rows the rate cap dropped since the last frame; `gap`: older matching rows were not sent (the rate cap dropped some, or a resume or catch-up is cut at 1000 rows): browse `GET /querylog` for them |
| `cleared` | `0` | the query log was cleared (`DELETE /querylog`): drop the rows shown so far; row ids go on above the old ones, and a reconnect with `Last-Event-ID: 0` resumes from the start |
| `end` | none | `reason`: `unauthorized`, `forbidden` or `shutdown` |

A `queries` frame is sent for each batch the writer stores that has matching rows. Frames
without entries are not sent, except that a non-zero `skipped` or a `gap` is reported in the next
frame that is sent, or alone when nothing else follows within a second.

Resuming: with `after=<id>` or `Last-Event-ID`, up to 1000 stored matching rows newer than that id
are sent first (as one `queries` frame), then the live rows. A consumer that reads too slowly is
not cut off: it catches up from the database (up to 1000 rows), and only what is past that is
reported as `gap: true`. The rows sent when resuming or catching up are not rate limited (at most
1000 at once). Live rows are limited to `rate` per second: when a batch is over it, the newest
rows are sent, the older ones are counted in `skipped` and `gap` is `true`.

Row ids only grow: after the log is cleared (or pruned empty, or the server restarts) new rows
continue above the highest id ever stored.

### `GET /api/v1/events`

What happens on this node, for any authenticated user (`types` is a comma-separated list; the
default is every type the user may see, `403` when that is none). A type the user may not see,
named in `types`, answers `403`; an unknown type `400`. Events belong to one node: on a cluster
secondary they are that node's own, and a `filtering` event follows when it applies synced
configuration. `Last-Event-ID` replays the events a reconnecting client missed.

| Event | `id` | `data` (besides `type`, `time`) | Needs View on |
| --- | --- | --- | --- |
| `ready` | none | `instance_id`, `node` (cluster node name or null), `revision`, `last_event_id` (newest id or null), `types` (the effective list), `resumed` (`Last-Event-ID` was replayed) | none |
| `resync` | newest id | `reason`: `lagged` or `unknown_last_event_id`: refetch whatever you cache | none |
| `end` | none | `reason`: `unauthorized`, `forbidden` or `shutdown` | none |
| `protection` | yes | `protection` (the switch), `active`, `paused_until`, `revision`, `cause`: `switch`, `pause`, `resume` or `expired` | Filtering |
| `pause` | yes | `level`: `group` or `client`, `name`, `paused_until` (null when it ended), `revision`, `cause`: `pause`, `resume` or `expired` | Filtering |
| `filtering` | yes | `revision`: the filtering configuration changed, refetch groups, clients and global settings | Filtering |
| `message` | yes | `action`: `raised` or `cleared`, `level` (`error`, `warning`, `info`), `code`, `text`, `link` | Dashboard |
| `client` | yes | `action`: `appeared`, `ip`, `first_seen_ms` | Filtering |
| `dhcp_lease` | yes | `action`: `leased` or `released`, `scope`, `address`, `hardware_address` (as in `GET /dhcp/leases`: `AA-BB-...`), `host_name`, `obtained`, `expires`, `reserved`, `new_device` (leased: the scope never leased to this device before; released: false) | DHCP |

- A protection switch change through `PATCH /filtering` sends `protection` (`cause: "switch"`)
  and then `filtering`. Pause changes send `protection` or `pause` only; each carries the new
  `revision`, so a client can update its cached revision without refetching. A pause that ends by
  itself sends `cause: "expired"` (and raises the revision) when it ends.
- `client` is sent when an address queries that this node has not seen since it started or for seven
  days, so after a restart known devices appear again; dedupe on your side. Only `ip` and
  `first_seen_ms` are known then: the MAC address and name arrive seconds later through
  `GET /filtering/runtime-clients`.
- `dhcp_lease` is sent for a lease to a new address and for every lease that ends (released,
  expired, declined, replaced, scope removed); renewals are not sent.
- `message` is sent when a server message (`GET /messages`) appears or goes away; messages are
  compared every 15 seconds, and only while someone listens. Read `GET /messages` when `ready`
  arrives: the events are changes from then on.
- Event ids are one number per server process, starting at the startup time in milliseconds
  times 1000, plus one for each event. The last 256 events are kept: a `Last-Event-ID` inside
  them is replayed (`ready.resumed` is true), anything else (older, from an earlier process,
  malformed) gets `resync` with no replay.

## [rate_limit]

Queries per minute per client subnet, counted separately for UDP and TCP and averaged over
`sample_minutes`. A subnet over its limit gets its UDP queries truncated or dropped and its TCP
connections closed until the average falls below the limit. Loopback is never limited.
`ipv4 = []` and `ipv6 = []` turn limiting off. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `ipv4` | list of tables | `[{ prefix = 32, udp = 600, tcp = 600 }, { prefix = 24, udp = 6000, tcp = 6000 }]` | Limits for IPv4 subnets. Each entry has `prefix` (1 to 32), `udp` and `tcp` (queries per minute; 0 is no limit), all required. |
| `ipv6` | list of tables | `[{ prefix = 128, udp = 600, tcp = 600 }, { prefix = 64, udp = 1200, tcp = 1200 }, { prefix = 56, udp = 6000, tcp = 6000 }]` | Limits for IPv6 subnets; `prefix` 1 to 128. |
| `sample_minutes` | integer | `5` | The rate is the average over this many minutes, 1 to 60. |
| `udp_truncation_percent` | integer | `50` | Share of limited UDP queries answered with TC set (so the client retries over TCP); the rest are dropped. 0 to 100. |
| `bypass` | list of networks | `[]` | Clients never limited. |

```toml
[rate_limit]
ipv4 = [{ prefix = 32, udp = 600, tcp = 600 }, { prefix = 24, udp = 6000, tcp = 6000 }]
ipv6 = [{ prefix = 128, udp = 600, tcp = 600 }, { prefix = 64, udp = 1200, tcp = 1200 },
        { prefix = 56, udp = 6000, tcp = 6000 }]
sample_minutes = 5
udp_truncation_percent = 50
bypass = ["192.0.2.0/24"]
```

## [access]

Requests dropped by client or by question. Dropped requests get no response (TCP connections are
closed). Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `allowed_clients` | list of strings | `[]` | When not empty, requests from all other clients are dropped. Addresses, networks or ClientIDs. |
| `disallowed_clients` | list of strings | `[]` | Requests from these clients are dropped. Addresses, networks or ClientIDs. |
| `exempt_clients` | list of strings | `[]` | Never dropped by `disallowed_clients` or `blocked_questions`. |
| `drop_malformed` | boolean | `false` | Drop requests that do not parse or do not have exactly one question. |
| `blocked_questions` | list of tables | `[]` | Questions whose requests are dropped. Each entry: `name` (none: every name), `subdomains` (boolean, default `false`: also the name's subdomains), `type` (a record type; none: every type). |

```toml
[access]
disallowed_clients = ["192.0.2.0/24", "bad-device"]
exempt_clients = ["10.0.0.0/8"]
drop_malformed = false
blocked_questions = [
  { name = "example.com", subdomains = true },
  { type = "ANY" },
  { name = "a.example", type = "A" },
]
```

## [[default_records]]

Records that matching hosted zones answer when they have none of their own for a name and type.
Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | none | Optional label, used in error messages. |
| `enabled` | boolean | `true` | Whether the set applies. |
| `zones` | list of strings | required | `"example.org"` (that zone), `"*.net"` (zones under `net`), `"*"` (every zone). |
| `records` | list of strings | required | Zone file lines relative to the zone (`@` is its apex). |
| `ttl` | integer | `3600` | TTL of records written without one. |

```toml
[[default_records]]
zones = ["*", "*.net", "example.org"]
records = ["@ MX 10 mail.example.com.", "www CNAME @"]
ttl = 3600
enabled = true
```

## [filtering]

AdGuard-style allow and block lists, custom rules, rewrites, blocked services, safe search and
response features, set globally, per group and per client. Reload: applies live (lists not yet
downloaded are fetched at once). The web UI changes this section through its own API.

Order of decisions for a query: the DNS rewrite table, hosts files, then the rules (allowlists,
block lists, custom rules) when filtering is on; then blocked services and safe search when
protection is on.

### List settings

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `update_interval_hours` | integer | `24` | How often filter lists are checked for updates; 0 only on request. |
| `max_list_size_mb` | integer | `256` | Larger list downloads fail. |
| `stale_after_days` | integer | `30` | A downloaded list whose content hasn't changed for this many days raises the `filter_list_stale` message; 0 never. A list can override it; see "List health". |
| `hosts_files` | list of strings (paths) | none | Hosts files answered by the filter. Unset: `/etc/hosts`; `[]` for none. |
| `protection` | boolean | `true` | The global protection switch. When off, only `$dnsrewrite` rules, the rewrite table and hosts files apply. |
| `block_firefox_doh` | boolean | `false` | Answer Firefox's DoH canary (`use-application-dns.net`) NXDOMAIN, so Firefox keeps using this server. |
| `block_icloud_private_relay` | boolean | `false` | Answer `mask.icloud.com` and `mask-h2.icloud.com` NXDOMAIN, so Apple devices use this server instead of iCloud Private Relay. |
| `filter_list` | list of tables | `[]` | The filter lists, written as `[[filtering.filter_list]]`; see below. |
| `group` | list of tables | `[]` | Groups, written as `[[filtering.group]]`; see below. |
| `client` | list of tables | `[]` | Persistent clients, written as `[[filtering.client]]`; see below. |
| `catalog_mirrors` | boolean | `true` | A list without `mirrors` that is in the catalog is also fetched from the catalog's other address when its own fails; see [Mirrors](#mirrors). |
| `service` | list of tables | `[]` | Blocked services of your own, written as `[[filtering.service]]`; see [Your own blocked services](#your-own-blocked-services). |

Downloads are cleaned (comments dropped, HTML and binary data refused) and kept in
`<data_dir>/filters/`. A list that fails to refresh keeps its previous copy.

### Pauses

Protection can be paused for a while: for everyone (`POST /api/v1/filtering/pause`), for one
group or for one persistent client
(`POST /api/v1/filtering/{groups|clients}/{name}/pause` with `{"minutes": N}`). `0` resumes at
once (resuming something that is not paused is fine); at most 525600 minutes. All need Filtering
Modify; the web UI's Groups and Clients pages and the MCP tool `pause_protection` do the same.

- A pause turns off what the global pause turns off for the clients it covers: filter lists and
  custom rules, blocked services and safe search. `$dnsrewrite` rules, the rewrite table and
  hosts files keep answering, and so do the response features (DNS64, rebinding protection,
  AAAA filtering, NXDOMAIN override).
- A client is paused when its own pause, its group's pause or the pause for everyone is running.
  Its group is the one it names or, for a client without a group and for devices that are not
  configured, the group whose network the request comes from.
- Pauses are kept in `<data_dir>/pauses.json`, not in `netronym.toml`: pausing does not reload the
  rules or touch the configuration file. They **survive a restart** (the pause for everyone too),
  and end by themselves: the end time is compared with the clock at each query, nothing needs to
  call the API.
- Clients and groups show a running pause as the read-only `paused_until` (RFC 3339, UTC);
  it is ignored when sent back in a `PUT` or `PATCH` and when written in `netronym.toml`.
  `GET /api/v1/filtering/effective` has `paused`, `paused_until` and `paused_by` (`client`, `group`
  or `global`), and `GET /api/v1/filtering/check` answers `reason: "paused"` when a pause lets
  through a name that would be blocked (the query log still says "not filtered").
- Renaming a group or client keeps its pause; deleting it ends the pause.
- In a cluster the pauses are shared like the filtering settings: a pause sent to any node is
  saved on the primary and applied on every node. Each node compares with its own clock, so keep
  the clocks in sync (NTP).

### Ids (API)

Every group and client has a read-only `id`, a UUID the server generates (on creation, at start
and after `SIGHUP` for any without one) and stores in `netronym.toml`. Every `{name}` in the
`/filtering/groups/{name}` and `/filtering/clients/{name}` paths, `/pause` included, accepts the
id or the name; an id match wins, and names that look like an id are refused so a path is never
ambiguous. The `id` in a request body is ignored, a rename keeps the id, and the clients of a
renamed group follow it. In a cluster the primary assigns the ids and every node shows the same
ones. Restoring a backup taken before ids existed gives new ids. Pauses stay keyed by name.
`GET /filtering/runtime-clients` carries the ids of the `client` and `group` each address
matches (`client_id`, `group_id`).

### Concurrent changes (API)

`GET /api/v1/filtering/clients/{name}`, `/groups/{name}` and `/global` answer with an `ETag`
(it does not change when a pause starts or ends). `PUT` and `PATCH` on them accept `If-Match`:
when the object changed since that tag was read the answer is `412` and nothing changes; without
`If-Match` the change is made as before. `PATCH` takes a JSON merge patch (RFC 7386,
`application/merge-patch+json`): objects merge, `null` removes a setting, other values replace,
so `{"filtering": false}` changes one setting and nothing else. The web UI saves only what you
changed and warns when the same fields changed elsewhere in the meantime.

`GET /api/v1/filtering` and every answer that returns the protection status carry a `revision`:
a number of this node that changes whenever the filtering configuration or a pause changes
(including a pause ending), and starts at a new value after a restart. It is not persisted and
list refreshes do not change it; compare it for equality to know whether to refetch (the
`revision` of `GET /events` events is the same number).

`[[filtering.filter_list]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `id` | integer | required | Unique id, 1 to 1073741823; referenced by `lists` in policies. |
| `name` | string | none | Display name. |
| `url` | string | required | `http://` or `https://` URL, or a local file (plain path or `file://`, relative to the configuration file's directory), read on every refresh. Credentials (`https://user:pass@…`) and query strings are hidden (`********`) in the web UI, the API, messages, logs and the change history; logs name the list by id. Sending the hidden URL back keeps them while the scheme, host and port stay the same (another host needs them entered again). |
| `kind` | string | `"block"` | `block` or `allow`. |
| `mode` | string | `"enforce"` | `enforce` or `trial`. A trial ("shadow") block list never blocks: what it would have blocked is counted (Filter lists page, `GET /filtering/lists/trial`). Allowlists can't be trial lists. |
| `enabled` | boolean | `true` | Disabled lists keep their id valid but are not loaded. |
| `comment` | string | none | A note for administrators. |
| `stale_after_days` | integer | none | Overrides `[filtering] stale_after_days` for this list; 0 never. Only `http(s)` lists are checked. |
| `mirrors` | list of strings | none | Other `http(s)` addresses of the same list (at most 4, none equal to `url`), tried in order when `url` fails; see [Mirrors](#mirrors). Absent: the other address of the list's catalog entry, when there is one; `[]`: none. Credentials and query are hidden like `url`'s, and sending a hidden mirror back keeps it (matched by position). |

#### Mirrors

A list can be fetched from another address when its own `url` fails, so a list keeps updating
when GitHub, a CDN or the author's server is down or blocked.

- **Where the addresses come from.** The list's `mirrors`, when the key is present (`[]` means
  none). Otherwise, with `[filtering] catalog_mirrors` on (the default) and a block list, the
  other address of its catalog entry: the catalog has each list's `downloadUrl` (AdGuard's
  HostlistsRegistry copy) and the author's own address, and a list whose `url` is either has the
  other as its mirror (over `https` only). The catalog's index also lists *mirror families*: the
  addresses one author publishes the same files at, as `primary` (the author's own address and
  its other spellings: HaGeZi's GitHub and jsDelivr) and `mirrors` (GitLab and Codeberg). A list
  whose address, or whose catalog pair's address, starts with a prefix of a family also gets
  the family's addresses with the same path after the prefix, after the catalog pair: a list on
  a primary spelling tries the mirrors only; a list on a mirror tries the other mirrors, then
  the first primary. A path with a `.` or `..` segment (also percent-encoded) gets none. At most
  6 addresses come from the catalog. An allowlist has only the mirrors it names, and a local
  file has none.
- **When one is tried.** Only when `url` fails in a way another address could fix: a connection,
  TLS or timeout error, an HTTP status of 400 or more, or a body that is not a list (an HTML
  page, binary data, no rules). Never for `304 Not Modified`, a download over
  `max_list_size_mb`, a local file or a write error. A working `url` always takes the list
  back, and a list on a mirror asks `url` again every hour (it is `update_interval_hours`
  otherwise).
- **What a mirror's copy has to pass.** It must be a list with rules. It is refused when its
  header (`Last modified:`, `TimeUpdated:` or a date in `Version:`, in the first 100 lines) is
  more than 48 hours older than the copy in use; a missing date is not held against it. It is
  also refused when it has fewer than half, or (for lists of 1,000 rules or more) more than
  twice, the rules of the last copy from `url` (the AdGuard registry's copy is processed, so
  counts differ a little). A copy from an address you never typed (the catalog's other address
  or a family address) must also hold plain block rules only: hosts lines and bare domain names
  that answer `0.0.0.0` or a loopback address, and `||domain^` rules (anchored at both ends; a
  `*` only as one leading `*.` label before a domain of at least two labels). No exceptions,
  regular expressions, `$dnsrewrite` or other modifiers (`$denyallow` and `$dnstype` are fine),
  and no rule for all of `com`, `net`, `org` or `arpa`. "Update now" (`POST /filtering/lists/refresh` with `force`) takes a
  copy whose size is off; an older copy is never taken. The stored copy stays when a mirror's is
  refused, and the list's error says why.
- **Where it shows.** The Lists page (a "Mirror: host" badge, and an "Addresses" line with every
  address, its origin and the one in use), `GET /filtering/lists` (`addresses`, `served_from`,
  `served_since`, `url_error`), list health (`served_from`, `served_since`, `url_error`), and the
  server message `filter_list_on_mirror` (level info, link `/filtering/lists`, can send
  a notification). A list on a mirror is not counted as failed: blocking works, so no failure
  alert fires. The logs name the host only. Removing the mirror that serves a list from `mirrors`
  sends the list back to its own address at the next round. A cluster node downloads and judges on its own, so
  each node shows its own state.
- **Differences from TelltaleDNS.** A working `url` takes the list back at once, whatever it
  serves (Telltale waits before going back after a rollback).

#### Trial lists and over-blocking

A list with `mode = "trial"` is a way to judge a list before you enforce it. It is loaded like
any other, but its rules never block.

- **What counts.** A query counts for a trial list when the real answer would have been
  unfiltered (no allowlist or exception rule, rewrite, hosts file, `$dnsrewrite` rule, safe
  search, blocked service or block applies), filtering is on for the client and protection
  isn't paused or switched off for it, and one of the list's blocking rules (adblock-style or
  hosts-style) matches the question name. The list's own exception and `$dnsrewrite` rules are
  ignored. CNAME cloaking checks never use trial lists.
- **Selection.** Trial lists are selected like enforced ones: a client counts for the trial
  lists in its effective `lists` (by default every enabled list). A group or client that leaves
  a list out of `lists` never counts it. Counts are per list, not per client or group.
- **Overlap.** A rule that an enforced list the client uses also holds blocks the query and is
  not counted. A rule held only by trial lists counts once for each of them.
- **Counters** live in memory on each node (other cluster nodes count their own clients) and
  start at the server's start. Per list: queries, distinct devices (up to 4096, then
  `devices_capped`), the 20 most frequent names, the last hit and when counting began. They
  start again when the list's `url`, `kind`, `mode` or `enabled` changes or the list is deleted;
  name and comment edits and content refreshes keep them. Query log entries are unchanged: the
  Check page shows which trial lists would block a name.
- **Over-blocking suspects** (always on, with or without trial lists) come from real blocks by
  filter lists (not custom rules, blocked services or upstream blocks). A name is a suspect when
  one device is blocked for it 10 or more times within 60 seconds (a retry burst), or when the
  same device gets a normal answer for it within 10 minutes of a block (someone paused or
  allowed it). The thresholds are fixed. Memory is bounded: 8192 recent (device, name) blocks and
  512 suspects, each with at most 64 devices, 8 group names and 8 client names.
- **Privacy.** Devices are told apart by their real client address, which is only held in memory
  for the last 10 minutes (to match blocks with later answers). A trial list reports only how
  many devices it saw. A suspect also lists its devices (up to 64) by client address, or by
  network when `[query_log] anonymize_client_ip` is on: exactly as the query log stores it, so
  the links from a suspect into the query log still match, and the real address is not kept.
  A device is named (the persistent client's name, else the name learned from the hosts files,
  DHCP leases, sources or mDNS) unless its address is a network. Clients with
  `query_log = false` and names on `[query_log] ignored` are not observed at all.
- **API.** `GET /filtering/lists/trial` (Filtering view) returns the counters of each enabled
  trial list. `GET /filtering/suspects?limit=N` (view; default 50, at most 512) returns the
  suspects, each with `devices` (the count), `devices_capped` (more than 64 were seen) and
  `device_list` (`address` and, when known, `name`, in address order). `DELETE
  /filtering/suspects` (modify) clears this node's suspects; it is not forwarded to the cluster
  primary. Switch a list with `PUT /filtering/lists/{id}` (`mode`).

#### List health

The Filter lists page shows how each list is doing, and `GET /filtering/lists/health` returns it
for every list in one call (Filtering view).

- **Hits** are the queries a list decided in the window (24 hours, 7 or 30 days; `days` is 1 to
  90, default 7): blocked, allowed or answered by a `$dnsrewrite` rule that the list holds, where
  the list is one of the client's lists. Every list that holds the rule is credited, so a list
  that another list fully overlaps still shows its real hits. **Only here** (`sole_hits`) counts
  the hits where no other list of the client held the rule: removing the list would have changed
  exactly those answers. Hits are counted like the statistics: only with `[statistics]` enabled
  and for clients whose `statistics` policy counts them, per hour in the query log database
  (`list_hours`), and kept as long as the statistics (`[statistics] retention_days`). Counting
  starts when this feature first runs (or when the statistics are cleared); `counted_since` says
  when. Trial lists don't decide queries and show no hits; their counters are described above.
- **Rules, unique and shared.** `rules` are the distinct rules a list holds (a rule written twice
  counts once), `unique_rules` those no other list in the same engine holds (custom rules count as
  another list), and each `overlaps` entry gives the rules shared with one other list. A list is
  covered by another when at least 90% of its rules are in that list (`covered_by`). Pairs are
  counted only for rules held by at most 32 lists; a rule in more lists still counts as held.
  Allowlists are compared with allowlists, block and trial lists with each other.
- **No matches.** A list is idle (`idle`, the "No matches" badge and filter) when it is enabled,
  enforced and loaded, had no hits, and has been loaded and counted for the whole window. A
  freshly added list or a freshly started count is not idle. Trial lists are never idle.
- **Top rules.** `GET /filtering/lists/{id}/top-rules?days=&limit=` (default 20, at most 100)
  lists the rules of the list that decided the most queries. It is read from the query log
  (`[query_log]` on, its retention and its `ignored` names apply; the 5000 rules with the most
  decisions in the window are looked at), and a rule counts for every list that holds it, not only
  the one logged. A disabled list has none.
- **Stale lists.** A downloaded (`http(s)`) list is stale when its content, compared after
  cleaning (comments and `! Last modified` lines don't count), has not changed for
  `stale_after_days` at the last check. Local files are not checked, nor are disabled lists or
  lists whose last refresh failed (`filter_list_failed` covers those). The server message
  `filter_list_stale` (level info, link `/filtering/lists?stale=1`) names the list and the date
  its content last changed; it can send notifications like the other messages. Changing only
  `stale_after_days` (globally or per list) does not recompile the lists.
- **Cluster.** `node=cluster` (the web UI always asks so) adds up the hits and rule counts of every
  node and lists the nodes that did not answer in `unreachable_nodes`; `node=NAME` asks one node.
  Rules, overlap and staleness come from the answering node, as the configuration is the same.
- The first start with this feature builds an index on the query log (`queries_listed`), which
  takes a few seconds on a large log.

#### Previewing a change

Every filtering edit in the web UI has a **Preview** button next to Save (custom rules, the
list dialog and, for a trial list, "Preview enforcing", groups, clients, a new rewrite, blocked
services and the global settings). A preview, also called a dry run or a simulation, shows what
the change would have done to recent real queries, without saving or applying anything.

- **What it does.** It reads the logged queries the filter decided (kind `recursive`, `cached`,
  `blocked` or `rewritten`) from the last 1 hour to 7 days, newest first, and decides each one
  twice at the time it was asked: under the configuration the server runs now, and under the
  changed one. The recorded decision is never compared, so lists refreshed since, CNAME-cloaking
  blocks, blocked record types and pauses add no noise, and a change that changes nothing
  reports zeros. Pauses are left out (a pause is not a configuration change); the blocked
  services' schedule is evaluated at the time of each query.
- **What it reports.** Only the differences: *newly blocked* (not blocked before, blocked now),
  *newly allowed* (blocked before, not now) and *changed answer* (neither blocked, but resolved
  became answered by a rewrite, hosts file or safe search, or the answer differs). Being blocked
  by another list or rule is not a difference. For each class: queries, distinct names and
  clients (counted up to 20 000 names and 4 096 clients; `names_capped` and `clients_capped`
  say when more exist), the 20 most queried names with how they were decided before and after,
  the 20 busiest clients and the 20 newest example queries (with their query log entry id).
  The totals give the queries read, the distinct questions decided, queries decided alike, rows
  skipped, the time taken and `partial` when a limit stopped it.
- **Clients.** Both sides identify the client again from the logged address, plus the MAC address
  and host name the server knows for that address now (when a client uses them). When that finds
  no persistent client, the client the query was logged with (by name, so stale MAC addresses
  still work) is used if it exists in that configuration, but only when the log marks the name as
  a persistent client's (`persistent`): a name learned at run time is never taken for one. The
  ClientID a query arrived with is logged as `dns_client_id` and identifies it again exactly. A
  client renamed by the change is followed. A client that did not exist when the query was logged
  is identified like any other. With `[query_log] anonymize_client_ip` the log holds networks: the preview still
  runs, tells clients apart by network and says so in `notes` (`anonymized_clients`).
- **Reuse.** The candidate shares the serving block and allow engines and compiles only what
  changed into a small engine beside them: the custom rules of every level, and the lists that
  are new, have a new URL or kind, or were disabled. Their text comes from the stored copy (when
  it came from the same URL) or is fetched into memory with the usual download settings and size
  limit; nothing is written to the data directory. A mode change, disabling, removing or renaming
  a list needs no compiling. `$badfilter`, `$important`, exceptions and hosts rules work across
  both engines. Known difference from a full build: between equally ranked rules from different
  engines the rule named in the report may differ, and two conflicting `$dnsrewrite` rules from
  different engines may pick the other one; the decisions are otherwise equal. Memory is the
  serving engine, shared, plus the changed lists. A Save made during a preview keeps the old
  state alive until the preview ends.
- **Limits.** `hours` (default 24, 1 to 168), `max_rows` (default 500 000, 1 000 to 2 000 000)
  logged rows read, and `time_budget_secs` (default 20, 1 to 60) for the replay; what was read
  when a limit is hit is reported with `partial` set to `rows` or `time` (`cancelled` when the
  request was dropped). Fetching and compiling lists is bounded by the download timeouts instead.
  Decisions are remembered in a table of 100 000 pairs (cleared when full: only speed suffers).
  One preview runs at a time on a node: another gets `409 preview_busy`. Closing the dialog (or
  dropping the request) stops the replay within about a thousand rows.
- **Node-local.** A preview replays this node's query log against this node's serving state. In a
  cluster it is not forwarded to the primary, and the cluster's logs are not merged.
- **Permissions.** Filtering Modify (Filtering Delete for the `delete_*` changes, as their own
  endpoints) and Logs View. Nothing is audited or written. With the query log off it answers
  `409 query_log_off`.
- **API.** `POST /filtering/preview` takes `change`, one edit in the body its own endpoint takes
  and checked the same way (`options` for `PATCH /filtering`, `put_global`, `patch_global`,
  `put_rules`, `quick_rule`, `put_rewrites`, `add_rewrite`, `delete_rewrite`, `add_list`,
  `put_list` and `delete_list` with the list `id`, `add_group`, `put_group`, `patch_group` and
  `delete_group` with the group `name`, and the same four for clients), and optionally `hours`,
  `max_rows` and `time_budget_secs`. `If-Match` is not used.
- **What it cannot see.** Access lists, rate limiting, local zones, blocked record types, the
  CNAME-cloaking check of answers, trial counting, rebinding protection, AAAA filtering and DNS64
  are not replayed, and queries the log never held (clients with `query_log = false`, names in
  `[query_log] ignored`) cannot be previewed.

### Policy settings (global, group and client)

These keys can be set directly in `[filtering]` (the global policy), in each
`[[filtering.group]]` and in each `[[filtering.client]]`. Every one is optional at every level;
the default shown is the built-in value used when no level sets it.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `filtering` | boolean | `true` | Rule filtering (lists, custom rules, rewrites, hosts files) on or off. |
| `lists` | list of integers | every enabled list | The filter list ids (allow and block) that apply. Each id must exist. Trial lists listed here count instead of blocking. |
| `rules` | list of strings | `[]` | Custom rules in AdGuard syntax; added to the inherited ones. |
| `rewrites` | list of tables | `[]` | DNS rewrites `{ domain, answer, enabled }`, added to the inherited ones; see below. Exact (not wildcard) rewrites to an address also answer that address's PTR query. |
| `blocked_services` | table | none | `{ ids = [...], pause = schedule }`: service ids to block (from the service catalog, see [`[catalog]`](#catalog), or your own, see [`[[filtering.service]]`](#your-own-blocked-services); `netronymd filter services` lists both) and an optional weekly schedule during which they are not blocked. |
| `safe_search` | table | off | Safe search; see below. |
| `blocking_mode` | table | `{ mode = "default" }` | How blocked queries are answered; see below. |
| `blocked_response_ttl` | integer | `10` | TTL of blocked answers, seconds. |
| `extended_error` | boolean | `true` | Blocked answers carry the Extended DNS Error "Blocked" (RFC 8914). |
| `blocking_report` | boolean | `true` | Blocked answers say why: a TXT query gets the reason as a TXT record, and the Extended DNS Error carries it as text. |
| `upstreams` | list of name server addresses | none | Upstream servers used instead of the server's own resolution. Must not be empty when set. Entries accept `;weight=N` and `;backup` after an address and use the server's `[forwarding] strategy`. Entries of the form `[/example.com/other.example/]9.9.9.9 1.1.1.1` send those domains (and their subdomains) to those servers, the most specific domain winning; `[/lan/]` with no servers sends a domain to the server's own resolution. Without plain entries, names no domain entry covers use the server's own resolution. |
| `query_log` | boolean | `true` | Queries are written to the query log. |
| `statistics` | boolean | `true` | Queries count in the statistics. |
| `dns64` | table | off | DNS64 (RFC 6147); see below. |
| `rebinding_protection` | table | off | DNS rebinding protection; see below. |
| `filter_aaaa` | table | off | AAAA filtering; see below. |
| `nxdomain_override` | table | off | NXDOMAIN override; see below. |

**Inheritance.** For each setting a client's own value wins, then its group's, then the global
one, then the built-in default. Table settings (`safe_search`, `blocked_services`,
`blocking_mode`, `dns64`, ...) are inherited as a whole: the most specific level that sets one
decides it. `rules` and `rewrites` add up instead: a group's or client's entries come on top of
the inherited ones, and for rewrites the most specific level that names a domain decides it.

**How a request finds its settings.** A persistent client is matched, in this order, by its
ClientID (the `<id>` of `<id>.<server_name>` in DoT/DoQ, or of `/dns-query/<id>` in DoH), its
exact IP address, the most specific network, its MAC address, then its host name (both learned at
run time; see [`[runtime_clients]`](#runtime_clients)). A client that names a `group` uses that group. A client without a
`group`, or an address that matches no client at all, belongs to the group whose `networks`
hold the request's address most specifically; failing that, only the global settings apply.

`[[filtering.group]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `id` | string | generated | Stable id (a UUID; not `ids`, the identifiers), set by the server the first time it sees the group (at start, on reload and on creation) and kept across renames. Don't copy it to another group: a repeated or invalid id is replaced. Read-only in the API. |
| `name` | string | required | Unique name. |
| `networks` | list of strings | `[]` | Networks whose clients without a group of their own belong to the group. A network may belong to one group only. |
| `tags` | list of strings | `[]` | Tags for `$ctag` rules, given to every member (lowercase letters, digits, `_`). |
| `enabled` | boolean | `true` | A disabled group is ignored: its networks use the global settings and its clients keep only their own. |
| `device_classes` | list of strings | `[]` | Device kinds this group is suggested for (see [Device recognition](#device-recognition)): `phone`, `tablet`, `laptop`, `desktop`, `tv`, `streaming`, `speaker`, `console`, `camera`, `doorbell`, `plug`, `bulb`, `thermostat`, `hub`, `vacuum`, `printer`, `nas`, `network`, `appliance`, `wearable`, `car`, `other`. A suggestion only; nothing is moved, and it does not affect filtering. Among enabled groups a kind may be claimed by one group only. |
| `comment` | string | none | A note for administrators. |
| *policy keys* | | inherited | Any of the policy settings above, over the global ones. |

`[[filtering.client]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `id` | string | generated | Stable id (a UUID; not `ids`, the identifiers), set by the server the first time it sees the client (at start, on reload and on creation) and kept across renames. Don't copy it to another client: a repeated or invalid id is replaced. Read-only in the API. |
| `name` | string | required | Unique name; also what `$client` rules can name. |
| `ids` | list of strings | required | At least one: IP addresses, networks (`192.168.1.0/24`), MAC addresses (`aa:bb:cc:dd:ee:ff`), ClientIDs (1 to 63 letters, digits and hyphens) and host names (`host:laptop.home.arpa`, the name from the hosts files, a DHCP lease, a router or a reverse lookup; not mDNS). Each identifier may belong to one client only. |
| `group` | string | none | The group whose policy the client inherits; it must exist. |
| `tags` | list of strings | `[]` | Tags for `$ctag` rules, besides the group's. |
| `enabled` | boolean | `true` | A disabled client is ignored: its devices are unknown clients (they take the group of their network). |
| `kind` | string | none | What the device is, overriding the guess of [device recognition](#device-recognition): `phone`, `tablet`, `laptop`, `desktop`, `tv`, `streaming`, `speaker`, `console`, `camera`, `doorbell`, `plug`, `bulb`, `thermostat`, `hub`, `vacuum`, `printer`, `nas`, `network`, `appliance`, `wearable`, `car`, `other`; `unknown` means "don't guess". It does not affect filtering. |
| `comment` | string | none | A note for administrators. |
| *policy keys* | | inherited | Any of the policy settings above, over its group's. |

### Policy tables

`rewrites` entries:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `domain` | string | required | A name, or a wildcard `*.example.org` (matches names below it, not itself). |
| `answer` | string | required | An IPv4 or IPv6 address (answers A or AAAA), a host name (a CNAME, followed through further rewrites), or `A`/`AAAA` to exempt that type from the domain's other rewrites. |
| `enabled` | boolean | `true` | Whether the rewrite applies. |

`blocking_mode` is a table with a `mode` key:

| `mode` | Answer |
| --- | --- |
| `default` | Adblock-style rules: `0.0.0.0` or `::`, other types empty; hosts-style rules: the rule's address. |
| `refused` | REFUSED. |
| `nxdomain` | NXDOMAIN. |
| `null_ip` | `0.0.0.0` or `::`, other types empty, for every rule. |
| `custom_ip` | The addresses in `ipv4` and `ipv6` (both optional), other types empty. |

`safe_search` (unset keys take the default, so `{ enabled = true }` covers every engine):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Point search engines at their safe variants. |
| `bing`, `duckduckgo`, `ecosia`, `google`, `pixabay`, `yandex`, `youtube` | boolean | `true` | Which engines are covered when enabled. |

Schedules (`blocked_services.pause`):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `time_zone` | string | none | IANA time zone name; unset: the system's zone. |
| `sun`, `mon`, `tue`, `wed`, `thu`, `fri`, `sat` | list of strings | `[]` | Ranges `"HH:MM-HH:MM"` for that day; several allowed, a range may run past midnight, `"00:00-24:00"` is the whole day. |

`dns64`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | On when the table is present, unless set to `false`. |
| `prefix` | string | `"64:ff9b::/96"` | The NAT64 prefix: /32, /40, /48, /56, /64 or /96 (RFC 6052). |
| `exclude_ipv4` | list of strings | `[]` | IPv4 addresses and networks never mapped. |
| `exclude_ipv6` | list of strings | `["::ffff:0:0/96"]` | AAAA answers in these networks count as missing and are replaced by mapped ones. |

`rebinding_protection` (private addresses removed from answers for names resolved on the internet;
answers from conditional forwarders are never changed):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | On when the table is present, unless set to `false`. |
| `private_networks` | list of strings | `["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/128", "::1/128", "fc00::/7", "fe80::/10", "fec0::/10"]` | Addresses not accepted from the internet. `64:ff9b::/96` is not in the default: NAT64 answers carry public IPv4 addresses, and the prefix would strip every DNS64 answer (an address in it is judged by the IPv4 address it carries). |
| `private_domains` | list of strings | `["home.arpa", "internal"]` | Domains (with subdomains) that may resolve to private addresses. |

How the rules apply:

- An IPv6 address that carries an IPv4 one (IPv4-mapped, -compatible or -translated, `64:ff9b::/96`,
  6to4 `2002::/16`, and the policy's own DNS64 prefix) is judged by the IPv4 address (Teredo is
  not recognised).
- The exemption is by the **name asked**, not by the names in the answer: a public name whose CNAME
  leads into `home.arpa` is still checked. To let such a target through, add the asked name to
  `private_domains`.
- Names a policy's `upstreams` route with a `[/domain/]` entry are exempt, as are the names
  forwarded by conditional forwarders.
- HTTPS and SVCB records with a private `ipv4hint` or `ipv6hint` are removed (the client falls
  back to the A and AAAA records, which are judged on their own).
- DNS64 does not synthesize an AAAA record from an A record that the protection refuses.
- A list of `private_networks` spelled out in the file keeps its entries: add `fec0::/10` to it.

`filter_aaaa` (an AAAA query for a name that also has A records gets an empty answer):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | On when the table is present, unless set to `false`. |
| `ttl` | integer | `30` | TTL of the empty answer (and its SOA minimum), seconds. |
| `bypass_local_zones` | boolean | `false` | Leave answers from zones hosted here alone. |
| `bypass_domains` | list of strings | `[]` | Domains (with subdomains) never filtered. |
| `filter_domains` | list of strings | `[]` | When not empty, only these domains (with subdomains) are filtered. |

`nxdomain_override` (A and AAAA queries for names that do not exist get these addresses):

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | On when the table is present, unless set to `false`. |
| `ttl` | integer | `300` | TTL of the addresses given, seconds. |
| `rules` | list of tables | `[]` | Each `{ domain, addresses }`: `domain` is `example.com`, `*.example.com` (its subdomains) or `*` (every name), the most specific match applies; `addresses` is a list of IPv4 and IPv6 addresses. |

```toml
[filtering]
update_interval_hours = 24
max_list_size_mb = 256
hosts_files = ["/etc/hosts"]
protection = true
rules = ["||ads.example^"]
rewrites = [{ domain = "nas.lan", answer = "192.168.1.10" }]
blocking_mode = { mode = "default" }
rebinding_protection = { enabled = true }

[[filtering.filter_list]]
id = 1
name = "AdGuard DNS filter"
url = "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"
kind = "block"
enabled = true

[[filtering.group]]
name = "kids"
networks = ["192.168.50.0/24"]
safe_search = { enabled = true }
blocked_services = { ids = ["tiktok"], pause = { time_zone = "UTC", sat = ["10:00-12:00"] } }

[[filtering.client]]
name = "kids-tablet"
ids = ["192.168.50.20", "aa:bb:cc:dd:ee:ff", "kids-tablet"]
group = "kids"
blocking_mode = { mode = "custom_ip", ipv4 = "192.168.1.1" }
```

### Your own blocked services

`[[filtering.service]]` defines a blocked service of your own, or adds domains to (or replaces the
domains of) a service of the catalog. Policies name it by `id` in `blocked_services.ids`, like any
other service; the Blocked services page has a "Your services" editor. The section is shared in a
cluster. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `id` | string | required | Lowercase letters, digits and `_`, 1 to 64 characters; unique. An id that is not in the catalog is a service of your own; the id of a catalog service adds to it, or with `replace` replaces it. |
| `name` | string | the catalog's name, else the id | Display name, at most 64 characters. |
| `group` | string | the catalog's group, else `other` | Group in the picker: lowercase letters, digits and `_`. |
| `rules` | list of strings | required | The domains, at least one: `example.com` or `||example.com^`, both meaning the name and everything under it. |
| `replace` | boolean | `false` | For a catalog id: only your domains are blocked for it, not the catalog's. |

```toml
[[filtering.service]]
id = "myforum"
name = "My forum"
group = "social_network"
rules = ["forum.example", "||cdn.forum.example^"]

[[filtering.service]]
id = "youtube"            # adds to the catalog's YouTube
rules = ["youtube-nocookie.example"]
```

- **Rules.** A rule is a domain of at least two ASCII labels (write an internationalized name as
  `xn--`), with or without `||` and `^`. Exceptions (`@@`), `$` options, wildcards, regular
  expressions, hosts lines and IP addresses are refused: a definition can only block the names it
  spells out. Put anything else in a filter list or a custom rule. Limits: 256 definitions, 1,000
  rules each and 10,000 in all.
- **Ids that the catalog has.** Without `replace` your domains are added to the catalog's (and
  your `name` and `group`, when set, take over); with `replace = true` only yours are blocked.
  If a later catalog adds an id you already use, the two are combined (more is blocked, never
  less) unless `replace` is set. If the catalog drops a service you extend, it becomes a service
  of your own with your domains only.
- **Where it shows.** `GET /api/v1/filtering/services` (and the picker, and `netronymd filter
  services`) lists your services with `custom` set to `own`, `extends` or `replaces`. The query
  log keeps the service's id, so rows of a service you deleted show the bare id.
- **API.** `GET /api/v1/filtering/services/custom` lists the definitions, `PUT
  /api/v1/filtering/services/custom/{id}` (body: `name`, `group`, `rules`, `replace`) adds or
  replaces one, and `DELETE` removes it. Deleting a service of your own that the global
  settings, a group or a client still blocks is `409`; deleting an extension or a replacement
  always works, because the catalog's service stays. Each change goes through the same path as
  other filtering edits (audit, cluster sync).

## [catalog]

The catalogs behind "Browse lists" on the Filter lists page and the Blocked services picker. They
come from [Netronym/Catalog](https://github.com/Netronym/Catalog) on GitHub: a mirror of AdGuard's
HostlistsRegistry (kept up to date weekly there, entries AdGuard drops are kept and marked
deprecated) plus Netronym's own entries. A copy is compiled into the binary, so both pickers work
offline; this section lets the server download newer ones. Reload: applies live (the update task
looks at the section again at once).

- **Layering.** The downloaded catalog goes over the built-in one: its entries add to and replace
  built-in entries with the same key (a list's key is `<source>:<filterKey>`, a service's its id),
  so a download never removes a service. A downloaded copy is ignored when its index URL is not
  the configured one, when it is older than the built-in copy, when it is corrupt, and when
  `enabled = false` (the file stays).
- **Storage.** `<data_dir>/catalog/lists.json` and `services.json`, one file per catalog, written
  atomically. They are not part of backups (they can be downloaded again, and the built-in copy
  is the fallback).
- **Checks and limits.** An index is at most 64 KiB with 1 to 16 sources; a source document at
  most 4 MiB, with at most 10 000 entries. Entries that are invalid are skipped and counted, not
  fatal: lists need an http(s) download URL, services need an id, a name and rules; icons must be
  plain SVG (no scripts, links, styles, images or event handlers) or are left out. A download
  that fails any check, or fails to arrive, changes nothing: the previous copy stays and the
  Filter lists page shows the error. The catalogs are downloaded one after the other; one bad
  source fails its whole catalog.
- **Downloads.** Through the forwarders and `[proxy]`, like list downloads. The first download is
  60 seconds after start (at once for local paths), then every `update_interval_hours`; a failed
  download is retried after an hour. "Refresh" in the Browse lists dialog, or
  `POST /api/v1/filtering/catalog/refresh`, downloads now (400 when `enabled = false`).
  `GET /api/v1/filtering/catalog` shows where each catalog comes from and when it was made,
  and `GET /api/v1/filtering/catalog/lists` lists the lists to browse.
- **Local catalogs.** A URL may be an absolute path or `file://` URL, for tests and air-gapped
  use. Its sources are then relative to the index file, and its list entries may use absolute
  paths as their `downloadUrl`. A remote index may only name http(s) sources.
- **Cluster.** `[catalog]` is shared; each node downloads the catalogs itself.
- **Missing services.** A blocked service that is in neither copy blocks nothing; the server
  message `blocked_service_missing` names it (and the picker shows it with a remove button).
  Filtering keeps working. An edit through the API cannot introduce an id that neither the
  catalog nor a [service of your own](#your-own-blocked-services) has.
- **Failed downloads.** When a catalog's downloads have failed and its copy is more than 14 days
  old, the server message `catalog_failed` (level info, link `/filtering/lists`) names the
  catalog or catalogs; the text stays the same while the failure lasts, and the error is in
  `GET /api/v1/filtering/catalog`. Both messages can send notifications.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Download the catalogs. Off: only the built-in copy is used. |
| `lists_url` | string | `"https://raw.githubusercontent.com/Netronym/Catalog/main/lists.json"` | The list catalog's index. |
| `services_url` | string | `"https://raw.githubusercontent.com/Netronym/Catalog/main/services.json"` | The service catalog's index. |
| `update_interval_hours` | integer | `24` | Hours between downloads, 1 to 720. |

```toml
[catalog]
enabled = true
update_interval_hours = 12
```

## [runtime_clients]

What the server learns about the addresses querying it. MAC addresses come from the kernel's
neighbour table (Linux; in a container only with host networking), DHCP leases and the device
name sources below; names come from the hosts files, DHCP leases, the sources, what devices
announce over mDNS and reverse lookups of private addresses (RFC 1918, CGNAT, ULA, link-local,
loopback), asked of this server so local zones answer first. They let clients be identified by
MAC address or `host:` name (not an mDNS name), name unconfigured clients in the query log and statistics, and are
listed on the Clients page (`GET /api/v1/filtering/runtime-clients`, which says where each name
came from: `source`, and for a router or lease file `source_name` and `source_type`).

A name comes from the hosts files first, then this server's own DHCP leases, then the sources in
the order they are listed, then mDNS, then a reverse lookup. A MAC address comes from this
server's DHCP leases, then the neighbour table, then the sources.

An address not seen before is looked up in the background, so its first queries may miss its
MAC address or name; a missing MAC address is asked for again after 5 minutes, a failed reverse
lookup after 10 minutes, and names from reverse lookups are kept for an hour.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `neighbours` | boolean | `true` | Read the neighbour table for MAC addresses. |
| `rdns` | boolean | `true` | Look up the names of private addresses. |
| `mdns` | boolean | `true` | Use the names devices announce over mDNS (below). |
| `identify` | boolean | `true` | Guess what each device is (below). Local data only. |
| `identify_signatures` | path | none | A TOML file of device signatures added to the shipped ones (below); relative to the configuration file's directory. Empty: none. |
| `refresh_seconds` | integer | `60` | How often the neighbour table and DHCP leases are read (at least 5). |
| `[[runtime_clients.source]]` | list | none | Routers, DHCP servers and lease files that name devices (below). |

Applies on reload. Settings → Device names in the web UI edits them, tests a source and shows
each source's status (`GET /api/v1/settings/client-sources/status`,
`POST /api/v1/settings/client-sources/test`).

### Putting a device in a group (API)

`POST /api/v1/filtering/runtime-clients/{ip}/assign` with `{"group": "<name or id>", "name": "..."}`
(`name` optional) puts an address this node has seen into a group. The address must be in this
node's runtime list or in its query log of the last 7 days (`404` otherwise, as for an unknown
group; `400` for something that isn't an address). If the persistent client that the address
matches holds this very address or its MAC address in `ids`, that client gets the group (`200`,
the client, with its `ETag`). Otherwise, including when it matches only through a network, a
host name or a ClientID, a client is created (`201`) with `ids` of the address and its MAC
address when known, in the group, named `name`, else the device guess's suggested name, else the
first label of its name, else the address (a taken name gets ` (2)`, ` (3)`, ...). It needs
Filtering Modify. The lookup is per node, so the request must go to the node that saw the device;
the change itself is made like any other client change: in a cluster a secondary forwards it to
the primary, and the change history records the client's creation or update by the caller.

### mDNS

Phones, speakers, printers and NAS boxes announce names such as `Kitchen-HomePod.local`. With
`mdns = true` the server joins the mDNS groups (224.0.0.251 and ff02::fb, UDP port 5353) and reads
the A and AAAA records for `<name>.local` in the answers other devices send. It only listens:
it never sends an mDNS packet. It shares port 5353 with avahi or systemd-resolved (`SO_REUSEADDR`;
on Linux its sockets are bound to the group addresses, so unicast answers meant for the host's own
responder are left to it); if the port can't be shared (or no interface is up yet), it logs why, shows "Not listening"
in the settings, and tries again after 30 seconds, then after twice as long each time up to 10
minutes. It needs to be on the devices' network: a native install, or a container with host networking. At
most 4096 addresses are remembered (the oldest are dropped first); a goodbye (TTL 0) withdraws a
name, and a name not heard again within 24 hours is forgotten. An address record counts only when
it names the address the packet was sent from (a device can't name another device's address).
Anything on the network can still claim its own name, so mDNS names are for display (the query
log, statistics and Clients page): they are not matched by `host:` client identifiers, and they
don't identify a client by MAC address.

### Device recognition

With `identify = true` the server makes a scored guess of what each address on the network is
("Roku player, likely"). It uses three things: the MAC address vendor (the IEEE table), the names
the device announces (DHCP, router sources, mDNS, reverse DNS) and the catalog domains it asks for
(from the query log), and scores them against a catalog of signatures shipped in the program
(`crates/netronym-server/data/devices.toml`, 45 signatures). The score is
`0.60 × matched domain weight / total weight + 0.25 × vendor + 0.15 × name`; a known vendor that is not the
product's maker halves it, and a signature marked `vendor_required` scores 0 without a vendor
match. From 0.60 the guess is **likely**, from 0.35 **possibly**, below that there is none. A tie
with a signature of another kind is reported as possibly, and a runner-up within 0.10 is named.
Without a query log the best possible score is 0.40 ("possibly"): the vendor and the name are all
there is.

The guess is shown on the Clients page (a **Device** column, with a "Why?" popover that lists the
evidence) and in `GET /api/v1/filtering/runtime-clients`. **It never acts by itself.** It suggests
a client name and a group, which only pre-fill an editor until you save.

- **Bounds.** It runs on each node, in the background, off the query path: a first pass 30 seconds
  after the start, then every 10 minutes, and on demand with
  `POST /api/v1/filtering/runtime-clients/identify` (answers `{devices, identified, took_ms}`, and
  `signatures_error` when the signatures file is not in use; 409 when `identify = false`; a pass
  runs on its own, and requests that come while it runs or within 5 seconds of its end share its
  report, so a retry never starts a second scan). A pass looks at the 1024 most recently seen addresses. A device's
  domains are read from the query log of the last 24 hours (at most its 5000 latest queries) when
  they are older than an hour, for at most 128 devices per pass (the oldest first), on a
  read-only connection of their own; only catalog domains are kept (at most 32 per device), matched
  as domain suffixes (`a.b.roku.com` is `roku.com`; a query counts for every catalog domain it is
  under when the catalog has nested ones). A name pattern is tried on each announced name and on
  its first label, so `*Watch` matches `Pauls-Watch.local`. Results are kept in memory only: the query log
  is persisted, so the first pass after a restart rebuilds them.
- **Privacy.** Only local data is used and nothing is ever sent. With `[query_log]
  anonymize_client_ip = true` the log holds networks, not devices, so domains are not read and the
  guess uses the vendor and names only; clients that are kept out of the query log have no domains
  either. With `identify = false` no pass runs and no guess is made (a client's `kind` still
  shows).
- **Per node.** Each node guesses from its own tables and query log; the pass endpoint is not
  forwarded in a cluster. `kind` and `device_classes` are filtering configuration and are shared
  like the rest of it.
- **Your own signatures.** `identify_signatures` names a TOML file read on load and on reload,
  with the same `[[device]]` entries as the shipped catalog (see
  `crates/netronym-server/data/README.md`). An entry whose `id` matches a shipped one replaces it;
  `enabled = false` removes it; any other `id` is added. A file that is missing or does not
  parse never stops the server or a reload: the error is logged, the shipped signatures are used
  at the start and the previous ones stay after a reload, and the pass endpoint reports
  `signatures_error`. A settings save through the API that names a file that does not load is
  refused with a 400 that says why.

  ```toml
  [[device]]
  id = "our-roku"            # a new signature; reuse a shipped id to replace it
  name = "Roku player"
  class = "streaming"        # one of the classes listed under [[filtering.client]] `kind`
  vendors = ["Roku"]         # whole words in the MAC vendor
  hostname_patterns = ["Roku*", "*-Roku*"]    # globs on the names it announces
  domains = [{ name = "roku.com", weight = 1.0 }, { name = "rokutime.com", weight = 0.6 }]

  [[device]]
  id = "sonos-speaker"
  enabled = false            # removes the shipped signature
  ```
- **The `device` object.** Each row of `GET /api/v1/filtering/runtime-clients` has `device` (null
  when there is no guess): `class`, `product_id`, `product`, `confidence` (`likely`, `possibly` or
  `set` for a client's `kind`), `score` (0 to 1), `source` (`inferred` or `override`), `reasons`
  (`kind` domain, vendor, name or vendor_mismatch, with `value`, `points` and for a domain the
  `queries`), `runner_up`, `override_client`, `suggested_name`, `suggested_group` and
  `computed_ms`. `class`, `product_id`, `confidence` and `source` are stable identifiers for
  integrations such as Home Assistant; `product` and the text of the reasons may change between
  releases. `suggested_name` is set for addresses that are not clients (the first label of the
  name, else the product's, made unique); `suggested_group` is the enabled group whose
  `device_classes` contain the class, when the device is not in it already.

### [[runtime_clients.source]]

When another device hands out the addresses (a router, Technitium DNS Server, a dnsmasq on the
same host), its client list names the devices and gives their MAC addresses, so clients
identified by MAC address match. Each enabled source is read in the background every
`refresh_seconds`; a lease file also when it changes. A read that fails keeps the last good
list, is tried again after a minute, and after three failures in a row the server message
`client_source_failed` appears (it can send a notification, see [`[notifications]`](#notifications)).
Sources are read by each server for itself; a cluster doesn't share them.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Unique; shown with the names it gives ("UniFi (home)"). |
| `type` | string | required | `technitium`, `unifi`, `opnsense`, `mikrotik`, `fritzbox` or `lease_file`. |
| `enabled` | boolean | `true` | Read it. |
| `url` | string | required (not `lease_file`) | `http://` or `https://` address of the router or server (scheme, host, port, optional path; no query). |
| `api_key` | string (secret) | none | `unifi`: an API key; `opnsense`: the API key. |
| `api_secret` | string (secret) | none | `opnsense`: the API secret. |
| `username` | string | none | `unifi` (instead of an API key), `mikrotik` (required), `fritzbox` (optional). |
| `password` | string (secret) | none | With `username`. |
| `token` | string (secret) | none | `technitium`: an API token. |
| `site` | string | `"default"` | `unifi`: the site. |
| `dhcp` | string | `"auto"` | `opnsense`: `kea`, `isc`, `dnsmasq`, or `auto` (the first of them with leases). |
| `path` | string (path) | required (`lease_file`) | The lease file, relative to the configuration file's folder. |
| `format` | string | `"auto"` | `lease_file`: `dnsmasq`, `isc`, `kea`, or `auto` (told from the contents). |
| `networks` | list of networks | all | Only addresses in these networks are used. |
| `refresh_seconds` | integer | `300` | Seconds between reads (30 to 86400). |
| `tls_verify` | boolean | `true` | `https://`: check the certificate; `false` accepts any (anything on the network could then pose as the router). |
| `tls_ca` | string (path) | none | `https://`: a PEM file whose CA certificates are trusted; a router certificate that is an exact copy of one in it is accepted whatever its names and dates, so a self-signed router's own certificate works (`openssl s_client -connect 192.168.1.1:443 </dev/null \| openssl x509 > router.pem`). |

Only the keys a type takes are accepted. Secrets show as `********` in the settings API and
`netronymd diagnose`, and `********` sent back keeps the saved secret of the source with the same
name, as long as its `type`, the scheme (`http`/`https`), host and port of its `url`, `tls_verify`
and `tls_ca` are unchanged (otherwise type the secret again, so a saved secret is never sent to
another place or over a weaker connection). The settings API takes a `previous_name` on a source to keep the secrets of a source that
is renamed in the same request; it isn't a setting and is not written to the file. Error messages
and statuses never hold a secret or the query string of a URL. They are kept in `netronym.toml`, so keep that file readable by the service only.

**Technitium DNS Server**: its DHCP leases (`GET /api/dhcp/leases/list`). Create an API token
(Administration → Sessions → Create Token) for a user with the DHCP Server *view* permission.

```toml
[[runtime_clients.source]]
name = "tdns"
type = "technitium"
url = "http://192.168.1.2:5380"
token = "..."
```

**UniFi**: UniFi OS consoles (UDM, UCG, Cloud Key: `https://192.168.1.1`) and the classic
Network application (`https://controller:8443`). The connected clients, plus clients seen in
the last 30 days that are offline now (for addresses no connected client holds; they name the
address but give no MAC address), named by their UniFi alias, else their host name. Sign in with
an API key (Network 9+: Settings → Control Plane → Integrations) or a local read-only user
(`username`, `password`; a console's session cookie and CSRF token are handled). Consoles have a
self-signed certificate naming `unifi.local`: save it as `tls_ca`, or set `tls_verify = false`.

```toml
[[runtime_clients.source]]
name = "home"
type = "unifi"
url = "https://192.168.1.1"
api_key = "..."
# username = "netronym"   # or a local read-only user
# password = "..."
# site = "default"
tls_ca = "/etc/netronym/udm.pem"
```

**OPNsense**: the DHCP leases of Kea, ISC or Dnsmasq, named by the host name the device sent,
else the reservation's description. Create an API key and secret (System → Access → Users →
API keys) for a user allowed the DHCP lease pages (e.g. *Services: Kea DHCP: Leases*,
*Status: DHCP leases*, or *Services: Dnsmasq DNS/DHCP: Leases*).

```toml
[[runtime_clients.source]]
name = "fw"
type = "opnsense"
url = "https://192.168.1.1"
api_key = "..."
api_secret = "..."
dhcp = "kea"              # or isc, dnsmasq, auto
```

**MikroTik**: RouterOS 7.1+ REST API (`GET /rest/ip/dhcp-server/lease`; the `www-ssl` service,
or `www` from 7.9). Bound leases at their current address and static leases; named by the
lease's comment (first line), else the host name. A read-only user:
`/user group add name=netronym-read policy=read,api,rest-api`, then
`/user add name=netronym group=netronym-read password=...`.

```toml
[[runtime_clients.source]]
name = "rb"
type = "mikrotik"
url = "https://192.168.88.1"
username = "netronym"
password = "..."
tls_ca = "/etc/netronym/mikrotik-ca.pem"
```

**FRITZ!Box**: the active hosts of the TR-064 Hosts service (port 49000 over `http://`, 49443
over `https://` with a self-signed certificate). With a user of the box (System → FRITZ!Box
Users; HTTP Digest) the whole host list is read at once; without one, each host is read in
turn, which needs Home Network → Network → Network Settings → *Allow access for applications*.
In a Mesh, point it at the Mesh Master.

```toml
[[runtime_clients.source]]
name = "box"
type = "fritzbox"
url = "http://192.168.178.1:49000"
username = "netronym"
password = "..."
```

**Lease file**: a DHCP server's lease file on this host, read again when it changes:
dnsmasq (`/var/lib/misc/dnsmasq.leases`, OpenWrt `/tmp/dhcp.leases`), ISC dhcpd
(`/var/lib/dhcp/dhcpd.leases`; the last block of each address, active and not ended) or Kea's
memfile (`/var/lib/kea/kea-leases4.csv`; the last row of each address, assigned and not ended).
The service user must be able to read it.

```toml
[[runtime_clients.source]]
name = "dnsmasq"
type = "lease_file"
path = "/var/lib/misc/dnsmasq.leases"
format = "dnsmasq"
networks = ["192.168.1.0/24"]
```

## [block_page]

A small web server that shows a page to browsers sent to it by a blocking mode
(`blocking_mode = { mode = "custom_ip", ipv4 = "<this server>" }`). Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Run the block page server. |
| `listen` | list of addresses | `["0.0.0.0:80", "[::]:80"]` | HTTP listeners. |
| `https_listen` | list of addresses | `["0.0.0.0:443", "[::]:443"]` | HTTPS listeners. |
| `certificate` | string (path) | none | PEM certificate used for every name; set together with `private_key`. Without both, a local CA signs a certificate per name. |
| `private_key` | string (path) | none | PEM private key for `certificate`. |
| `title` | string | `"Website Blocked"` | Page title. |
| `heading` | string | `"Website Blocked"` | Page heading. |
| `message` | string | `"This website has been blocked by your network administrator."` | Page text. |
| `show_reason` | boolean | `true` | Say why the site was blocked, when the client's policy allows it (`blocking_report`). |
| `page` | string (path) | none | Your own HTML page, with placeholders `{TITLE}`, `{HEADING}`, `{MESSAGE}`, `{REASON}`. |

```toml
[block_page]
enabled = true
listen = ["0.0.0.0:80", "[::]:80"]
https_listen = ["0.0.0.0:443", "[::]:443"]
title = "Website Blocked"
show_reason = true
```

## [query_log]

The query log, stored in SQLite (`<data_dir>/querylog.db`). Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Record queries. |
| `retention_days` | integer | `30` | Days entries are kept; 0 keeps them until `max_entries`. |
| `max_entries` | integer | none | Maximum entries kept. |
| `ignored` | list of strings | `[]` | Names (with their subdomains) left out of the query log and the statistics. |
| `anonymize_client_ip` | boolean | `false` | Log and count clients by network only: IPv4 addresses become /24, IPv6 addresses /48. The log export (`[log_export]`, and OTLP logs) and dnstap keep full addresses. |

Each entry records the client, the question, the outcome (with the deciding rule), the answer,
the time taken, the server that answered a recursive query (`upstream`) and whether the answer
was DNSSEC-validated. An upstream answer that is itself a block (only `0.0.0.0`/`::`
addresses, or an Extended DNS Error 15 Blocked or 17 Filtered) is logged and counted as
blocked, with the reason `blocked_upstream`. The web UI and `GET /api/v1/querylog` filter on all of these (`client`: an address, a client's name or the ClientID the query arrived with, exactly or a pattern with `*` and `?`; `group`: a group's name, any case, or a pattern; `name`, `upstream`, `kind`, `qtype`, `rcode`, `protocol`, `dnssec`, `since`, `until`), also with `node=cluster` across a cluster;
`GET /api/v1/querylog/export` downloads the matches as CSV or JSON Lines (at most 100,000), and
`netronymd querylog tail [-f]` prints them on the server (`--client`, `--group`, `--name`, `--kind`).
`GET /api/v1/querylog/stream` follows the log live with the same filters (this node only; see
[Live streams](#live-streams-api)), and the web UI's Live switch uses it.

A row carries `client_name`, `persistent` and `dns_client_id`. `client_name` is the configured
client's name when `persistent` is true, else a name learned at run time (DHCP, hosts, router,
reverse lookup, mDNS) or absent. `dns_client_id` is the ClientID a DoT, DoH or DoQ query arrived
with (`<id>.server_name`, `/dns-query/<id>`), as sent; `anonymize_client_ip` hides the address
only, not the ClientID, which the operator chose. The web UI names a client by its persistent
name, else its ClientID, else its run-time name, else its address. The CSV export has the
columns `persistent` and `dns_client_id` at the end, and the JSON Lines export has the same
fields (`persistent` only when true, `dns_client_id` when set). An existing query log gets the
two columns when it is opened.

Per-client hourly totals (queries, blocked, first and last seen, the latest name) are kept beside
the log. They are trimmed with it (`retention_days`, `max_entries`) and cleared by
`DELETE /api/v1/querylog`, not by `DELETE /api/v1/stats`. They answer
`GET /api/v1/querylog/clients` and the 7-day part of `GET /api/v1/filtering/runtime-clients`
without reading the log, so both stay fast on a large log. An existing log has them built once
when this version first opens it, newest hours first and a few chunks at a time, so queries keep
being logged meanwhile; the client list lacks the older hours until it is done (about a second per
million entries; also after an older version wrote to the log). There is no setting for it.

## [statistics]

Per-minute counters for the last hour and per-hour counters for longer. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Keep statistics. |
| `retention_days` | integer | `90` | Days hourly statistics are kept. |

```toml
[query_log]
enabled = true
retention_days = 30
max_entries = 1000000
ignored = ["example.lan"]

[statistics]
enabled = true
retention_days = 90
```

### Counters for integrations

`GET /api/v1/system` carries `queries_total`, `blocked_total` and `counters_since`: the number of
queries this node has answered (every outcome) and of blocked ones, since `counters_since`, the
start of the process. They are the same numbers as Prometheus' `netronym_queries_total` (summed,
and with `outcome="blocked"`): they only grow while the server runs, go back to 0 at a restart
(`counters_since` then moves), and are not reset by `DELETE /api/v1/stats`. They count every
query, including those of clients with `statistics = false`, which the span counts of `/stats`
leave out. They are per node and never summed over a cluster: name a node with `?node=` (see
[Node views](#node-views-api)). An integration can treat them as a total that increases, with a
decrease as a reset.

### Per client and group

`GET /api/v1/stats/clients` (Dashboard View) gives the queries and blocked queries of every
persistent client and every group, zeros included: `{ since_ms, until_ms, clients: [{ id, name,
queries, blocked }], groups: [...] }`. The range is a `span` (`hour`, `day`, `week`, `month`,
`year`; default `day`, as in `/stats`), or `since` and `until` (RFC 3339 or Unix milliseconds;
per hour up to 7 days, else per day, at most a year). Queries are counted by the client's and
the group's [id](#ids-api), so a rename keeps the history, and a deleted client or group drops
out. A client's queries count for its group (its own, else the one its address puts it in). Queries
of clients whose policy sets `statistics = false` are not counted. Counts start at zero for the
hour in which the server was upgraded: older hours hold none. In a cluster `?node=NAME` asks one
node and `?node=cluster` adds the nodes up by id (`unreachable_nodes` lists the silent ones). The
web UI's Clients and Groups pages show the 24-hour counts.

### Visuals

The web UI's Visuals page (`/visuals`), a device's page (`/devices/<address or client name>`) and
the wall display (`/wall`) read four endpoints. All are `GET`; the first three need Dashboard
View and the last Logs View.

| Endpoint | Parameters | Shows |
| --- | --- | --- |
| `/api/v1/stats/heatmap` | `scope` (`network`, `client`, `name`), `key` (a client's name or address, or a name), `days` (1 to 31, default 7), `node` | Queries and blocked queries per UTC hour. |
| `/api/v1/stats/flow` | `span` (`hour`, `day`, `week`), `node` | Queries by client group, how they were answered, upstream and response code. |
| `/api/v1/stats/traffic` | `span` (`hour`, `day`), `by` (`name`, `site`, `service`), `limit` (1 to 200, default 40), `node` | The busiest names, sites or services, with the blocked share. |
| `/api/v1/querylog/timeline` | `client` (an address), `days` (1 to 7), `node` | What one device asked for, per domain and 15-minute (one day) or hourly bin: queries, blocked and slow ones (500 ms or more). |

**Where the data comes from.** The heatmap, the flow and the traffic map come from the statistics
(`[statistics]`, the hourly counters, plus the hour in progress; the last hour of the traffic map
from the per-minute counters), so they work with the query log off and are counts, not samples.
The flow is a joint counter of group, answer kind, upstream and response code kept with each
hour; hours stored before it existed have no flow. The device timeline reads the query log
(`[query_log] enabled`) on a connection of its own, at most the latest 200,000 queries of the
device (`truncated` and `covered_from_ms` say when it was cut), and the oldest logged query is
reported as `oldest_ms`. With statistics off these endpoints report `enabled: false` and no data;
with the query log off the timeline reports `log_enabled: false`.

**Approximations.**

- The top lists kept per hour are cut at 1,000 entries, so a client or name missing from a long
  list is unknown for that hour (shown blank, like hours with nothing recorded).
- "Site" is the registrable-domain approximation used by unusual activity (the last two labels,
  three under common second-level suffixes such as `co.uk`), not the public suffix list; the
  timeline's domains use it too.
- The service view matches the 500 busiest names against the blocked-services catalog (all
  traffic, not only blocked); the rest is `other`.
- For recursive resolution (no forwarders) the flow's upstream is the last authoritative server
  asked; the web UI shows the eight busiest upstreams and folds the rest.
- The heatmap is per UTC hour, placed in the browser's local days; in time zones offset by a
  half hour it is off by 30 minutes.

**Privacy.** With `anonymize_client_ip`, an address given as the heatmap `key` or the timeline
`client` is anonymized before the lookup (the report says `anonymized: true` and the address
actually read). Clients with `query_log = false` and ignored names are not in the data.

**Caching.** Results of this node are kept briefly per parameters (heatmap 60 s, flow 10 s,
traffic 15 s, timeline 30 s, at most 64 per endpoint) and dropped when the statistics or the
query log are deleted.

**Clusters.** `node=cluster` adds up the heatmap, flow and traffic map of all nodes; `node=NAME`
asks one node. The timeline is read from one node's query log (`node=cluster` is refused), and
the wall display's ticker follows the query log of the node serving the page.

**Wall display.** `/wall?panels=map,flow,rhythm,kpi&every=20&layout=auto&node=&motion=`:
`panels` chooses and orders the panels (default all four), `every` is the seconds per panel (5 to
300, default 20), `layout=grid` (or `auto` on a screen of at least 1800 x 1000) shows them all at
once, `node` picks a node or `cluster`, `motion=off` stops animation (the system's reduced-motion
setting does too). Keys: Space pauses, Left and Right move, `f` goes full screen, Esc leaves. A
ticker of the newest queries runs along the bottom for users with Logs View when the query log is
on. Rotation and the ticker stop while the tab is hidden. The wall uses the normal login session
(no token goes in the URL), and its polling keeps the session from idling out, so give a display
its own user, with Dashboard View (and Logs View for the ticker).

## [audit]

The change history: who changed what and when, with the difference. Every successful request
that changes something writes one entry, and so do changes made without a request (a reload, a
file edited by hand, the command line). Entries live in `<data_dir>/audit.db` (SQLite); nothing
edits or deletes them, only retention removes the oldest. Reload: applies live. In a cluster the
section is shared.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Record changes. A change to `[audit]` itself is always recorded, even the one that turns it off. |
| `retention_days` | integer | `365` | Entries older than this are deleted; `0` keeps them until `max_entries` is reached. |
| `max_entries` | integer | `100000` | 100 to 10000000; the oldest entries go beyond this. |
| `dns_updates` | boolean | `false` | Also record each applied DNS UPDATE message (RFC 2136): the TSIG key (or `unsigned`), the sender's address and the record difference. |

**What is recorded.** An entry names when, the actor (a user, with the API token's name when one
was used; the command line with the operating system user; a cluster node; a DNS UPDATE key; a
file edited outside the server; the server itself), how (`web`, `api`, `mcp`, `cli`, `cluster`,
`dns`, `file`, `startup`), the client address, the action (`zones.records.add`), the target, and
the differences the request caused:

| Change | What the entry holds |
| --- | --- |
| Settings, GeoIP and DNSBL settings, health checks, zone aliases, DHCP scopes, anomaly mutes, TSIG keys | Settings differences, path by path (`cache.maximum_entries`, before and after). |
| Filtering: clients, groups, lists, rules, rewrites, services, global settings | Filtering differences; arrays of plain values (custom rules, a client's groups) show what was added and removed. |
| Zone records | The record lines added and removed (master file text); the serial and DNSSEC records are left out. |
| Zone creation, options, disabling, DNSSEC state, conversion, deletion | The zone's kind, state and options, before and after. |
| Users, roles, zone access, API tokens, passwords, two-factor login | Differences of the users view; a password or second factor shows as changed, never its value. |
| Pauses, acknowledgements, DNSSEC actions, cluster actions | The action, its target and the masked request body (`details.request`). |
| Cache flush, clearing logs, restart, list refresh, catalog refresh | The action and its target. |
| Backups | `backup.download`, `backup.restore_staged`, `backup.applied` and the differences a restore made (`backup.restored`). |
| Logins | `session.login` (password, LDAP, single sign-on, after the second factor). |
| MCP tools | Normal entries, via `mcp`, with `details.tool`. |

A difference over 64 KiB is cut with a count of what was left out; a value over 16 KiB shows as
`(too large to show)`; at most 500 record lines per side.

A change that was made is recorded even when the request then failed (the entry's
`details.status` is the error status) or was cut off (`aborted`: the client went away while the
work still ran). The masked request body is kept only for a JSON body announced as 64 KiB or
less.

**What is never recorded:** logouts, failed logins (the server log and the login throttle cover
them), requests that failed without changing anything, previews and tests, reads (a backup download is the exception),
zone transfers and refreshes into secondary zones, record expiry, DNSSEC timers and re-signing,
filter list downloads, pause and session expiry, statistics.

**Secrets are never stored.** Every secret the settings API hides (`proxy.password`, TSIG
secrets, notification channel tokens and headers, LDAP and OIDC secrets, cookie secrets, health
check URL credentials, log export headers), the users' password hashes, second factors and token
hashes are compared before anything is written and recorded only as *changed*: both sides
read `********` and the difference carries `secret: true`. Request bodies are masked by key name
(`password`, `secret`, `token`, `totp`, `private`, `pem`, `key`, `code`).

**Reading it.** Administration → Change history in the web UI (filters for who, kind of change,
target and period; each row expands to the difference; a History button on every zone page;
CSV and JSON Lines export), `GET /api/v1/audit` and `GET /api/v1/audit/export?format=csv|jsonl`
(filters `actor`, `action` (a list: `zones.` is a prefix, `zones.records.*` a pattern), `target`,
`via`, `since`, `until`, `limit`, `before`, `node`), and the `list_changes` MCP tool. All need
Administration: View. In a cluster, each node records the changes it applied: a change made on a
secondary is applied on the primary, which records it with the secondary as `origin_node` and the
user's own address; a secondary also records what a sync applied (`cluster.sync`). `?node=NAME`
reads another node's history; `?node=cluster` merges every node's entries, newest first, without
the `cluster.sync` duplicates (`include_sync=true` shows them). Nothing is replicated. Entries
are ordered by time (then id), so entries a restore or a merge added later still sort by when
they happened, and retention removes the oldest by time. The export streams (at most 100,000
entries) and ends when a page adds nothing, so an unreachable node cannot stall it.

**Every entry is also one line in the server log** (target `netronym::audit`: who, how, action
and target, without the difference), so the history can be shipped off the machine with the
log; the file alone cannot prove it was not edited (see [SECURITY.md](SECURITY.md)).

**Backups.** The History section of a backup holds a consistent copy of `audit.db`. A restore
adds the backup's entries to this server's (an entry it already has stays once) and never rolls
the history back; the restore itself is recorded.
The key of the list URL fingerprints (`<data_dir>/audit.key`) is not part of any backup, and
neither is it in a support package: a server restored from a backup makes a new one, and each list
URL with credentials or a query then shows as changed once. A restore that brings entries from
0.3.0 shows their list URLs redacted, as every read does.

**Changes made outside the server.** The history keeps the last settings and users it saw
(secrets hidden). When the server starts, on SIGHUP and when `auth.json` changes on disk, a
difference is recorded as `settings.changed_outside`, `settings.reload` or `users.changed_outside`
(actor: the file), or as `backup.restored` right after a staged restore was applied. A hand
edit still waiting when a settings or filtering edit is made through the server is recorded first,
as its own entry, so the edit never takes it over. A secret
changed in `netronym.toml` outside the server is not noticed (the history keeps `********`); one
changed in `auth.json` is. `netronymd zone` commands that write record their own entry (actor:
the operating system user, `$SUDO_USER` first) with the record difference; `netronymd import-*`
record one summary entry. `netronymd` commands that talk to the running server (`filter`,
`cache`, `querylog clear`) are attributed to that operating system user.

```toml
[audit]
retention_days = 730
max_entries = 500000
dns_updates = true
```

## [anomalies]

Unusual activity per device. The server watches the queries of each device and reports what the
device does that it does not usually do, with the evidence. It never blocks or changes anything.
Reload: applies live. In a cluster the section (with its mutes) is shared; what each node
learned and its findings are its own (`?node=` reads and changes another node's).

| Kind | What it is |
| --- | --- |
| `rate_spike` | A device's queries in an hour far above its usual for that hour of the day (at least 300, and twice the usual), unless one domain explains it. |
| `domain_volume` | Queries from a device to one registrable domain in an hour far above that pair's usual (at least 200, and three times the usual). |
| `drift` | Many more new domains in a UTC day than the device usually meets (at least 20). |
| `beacon` | A domain asked at a regular interval (30 s to an hour, low jitter) for 4 hours in a row, which the device did not do while learning. |
| `nxdomain_storm` | In one minute, at least `nxdomain_per_minute` NXDOMAIN answers and `nxdomain_percent` of the device's queries. Reverse names (`*.arpa`) never count: a TV looking up its neighbours is not a storm. |
| `dga` | Two or more first-seen domains in an hour whose first label looks generated (`xjwqkzpvb`, `a8f3k2j9x1`). |

Each device is learned first: for `learning_days` (7) after it is first seen it only builds its
baselines (an exponentially weighted mean and deviation per hour of the day, per domain and per
day), and only storms can be reported. A storm needs no learning, and is reported as soon as both
bars are met inside the minute, at most once per device per UTC hour. A window over the bar is
not learned, so a new normal keeps being reported until you press Relearn on the device (it
forgets the usual rate, domain volumes and new domains per day; findings stay). `sensitivity`
sets how far over the usual is unusual (`low` 8, `normal` 6, `high` 4 times the spread, and how
random a name must look).

Findings of one device and kind (and domain) are aggregated while open: a repeat raises `count`
and moves `last_seen`. After you acknowledge a finding the next occurrence is a new finding.
At most 1000 findings are kept, none older than 30 days. A **mute** keeps its findings and lists
them (`muted`), but does not count them as open and never notifies; it applies to what happens
after it is made. A mute covers configured client names, networks and groups, optionally only
some kinds, optionally until a time.

**Privacy.** The device is the client address, or with `[query_log] anonymize_client_ip` its
network (/24, /48), so no device address is stored then. Clients whose policy turns the query log
off are not watched, and names in `[query_log] ignored` are left out. The watch runs on its own
thread, independent of `[query_log] enabled` and `[statistics] enabled`; it keeps state in
`<data_dir>/anomalies.json` (written every hour, after a change and at shutdown; a missing or
damaged file starts fresh), which a backup holds with the history.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Watch. |
| `sensitivity` | `low`, `normal`, `high` | `normal` | How far over the usual a window must be. |
| `learning_days` | integer | `7` | 1 to 60. Days before a device can raise findings other than storms. |
| `disabled_kinds` | list | `[]` | Kinds that make no finding: `rate_spike`, `domain_volume`, `drift`, `beacon`, `nxdomain_storm`, `dga`. |
| `nxdomain_per_minute` | integer | `30` | 5 to 10000. |
| `nxdomain_percent` | integer | `50` | 1 to 100. |
| `ignore_domains` | list | `[]` | Registrable domains such as `apple.com`, never reported for the domain kinds. |
| `max_devices` | integer | `1024` | 16 to 16384; the least recently seen device is forgotten first (counted). |

`[[anomalies.mute]]`: `name` (unique, 1 to 64 characters), `clients` (configured client names),
`networks` (addresses or CIDR), `groups` (at least one of these three), `kinds` (empty: every
kind), `until` (RFC 3339; later the mute stays but no longer matches) and `comment`.

Limits: names built from dictionary words and labels under 8 characters are not caught as
random-looking; the registrable domain is the last two labels (three under `co`, `com`, `net`,
`org`, `gov`, `ac`, `edu`, `ne`, `or` with a two-letter country code), with no Public Suffix List,
so subdomains of hosting providers count as one domain; hours and days are UTC.

```toml
[anomalies]
sensitivity = "normal"
learning_days = 7
ignore_domains = ["apple.com"]

[[anomalies.mute]]
name = "TV sweeps"
clients = ["Living room TV"]
kinds = ["nxdomain_storm"]
until = "2027-01-31T00:00:00Z"
```

The web UI lists findings under Unusual activity (with Why?, Acknowledge, Mute and Relearn);
`GET /api/v1/anomalies` and the `list_anomalies` MCP tool read them (the fields `id`, `kind`,
`device`, `open` and `acknowledged` are stable).

## [log_export]

Every logged query as one JSON object (with `client_name`, `persistent` and `dns_client_id`, as
in the query log), sent to a file, an HTTP endpoint and/or syslog. Queries
kept out of the query log are not exported. With `[otlp] logs = true` the same queries also go to
an OpenTelemetry collector. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `queue` | integer | `100000` | Entries waiting to be exported; when full, new ones are dropped. |
| `file` | table | none | Export to a file; see `[log_export.file]`. |
| `http` | table | none | Export over HTTP; see `[log_export.http]`. |
| `syslog` | table | none | Export to syslog; see `[log_export.syslog]`. |

Entries an HTTP or OTLP target drops because its queue is full are counted in
`netronym_log_export_dropped_total{target="http|otlp"}` (once such a target has started).

`[log_export.file]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `path` | string (path) | required | The file, written as JSON Lines. |
| `max_size_mb` | integer | `100` | Size at which the file is renamed to `.1` (older ones shift up). |
| `keep` | integer | `5` | Rotated files kept. |

`[log_export.http]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `url` | string | required | The endpoint; each batch is POSTed as a JSON array. |
| `headers` | table of strings | `{}` | Extra request headers. |
| `batch` | integer | `500` | Maximum entries per request. |

`[log_export.syslog]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `address` | string | `""` | `IP:port` of the syslog server for `udp` and `tcp`; `host:port` (a name the certificate must carry, or an address) for `tls`. |
| `protocol` | string | `"udp"` | `udp`, `tcp` (RFC 5424 with octet counting), `tls` (RFC 5425, usually port 6514) or `local` (`/dev/log`). |
| `ca_file` | string (path) | none | For `tls`: CA certificates (PEM) trusted besides the system's, for a syslog server with a private CA. |
| `facility` | string | `"local6"` | `kern`, `user`, `mail`, `daemon`, `auth`, `syslog`, `lpr`, `news`, `uucp`, `cron`, `authpriv`, `ftp`, `ntp`, `audit`, `alert`, `clock`, `local0` to `local7`. |

```toml
[log_export]
queue = 100000

[log_export.file]
path = "/var/log/netronym/queries.jsonl"
max_size_mb = 100
keep = 5

[log_export.http]
url = "https://collector.example/dns"
headers = { Authorization = "Bearer abc123" }
batch = 500

[log_export.syslog]
address = "127.0.0.1:514"
protocol = "udp"
facility = "local6"
```

## [dnstap]

DNS messages streamed to a [dnstap](https://dnstap.info) reader, the wire-level log of DNS
servers (BIND, Unbound and Knot can produce it too). Netronym connects to the reader, which
listens on a Unix socket or a TCP address, and speaks bidirectional Frame Streams
(`protobuf:dnstap.Dnstap`). Reload: applies live (dnstap is restarted when its settings change).
Each cluster node's own: it is not shared between nodes.

What is sent:

- `client = true`: `CLIENT_QUERY` for every request a client sent, as received, and
  `CLIENT_RESPONSE` with the response exactly as it went out (after UDP truncation). Both carry the
  socket family and protocol (UDP, TCP, DOT, DOH, DOQ), the client's address and port, Netronym's
  own address and port, and nanosecond timestamps; the response frame repeats the query time and
  message, as BIND does. A dropped request is sent as a `CLIENT_QUERY` only. For a zone transfer
  only the first message is sent. Every transport goes through the same place, so all are seen.
- `upstream = true`: `FORWARDER_QUERY` and `FORWARDER_RESPONSE` for queries to forwarders and
  custom upstreams, and `RESOLVER_QUERY` and `RESOLVER_RESPONSE` for the queries recursion sends
  to authoritative servers, with the server as the responder. Only answered queries are sent,
  not timeouts or errors. These messages are encoded again from the parsed message, so their
  bytes can differ from what went over the wire (name compression).
- The probes of `[probes]` are never sent.

**Privacy.** dnstap is an operator's tool, like tcpdump. It ignores `query_log = false` on
clients, `[query_log] ignored` and `anonymize_client_ip`: every client is sent, with its full
address, and the messages hold every name asked. Only point it at a reader you trust.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `socket` | string (path) | none | The Unix socket the reader listens on (relative: to the configuration file). |
| `address` | string | none | The reader's TCP address, `host:port`. Set `socket` or `address`, not both; with neither, dnstap is off. |
| `identity` | string | `server_domain` | The identity field of every message. |
| `version` | string | `"Netronym <version>"` | The version field of every message. |
| `client` | boolean | `true` | Send `CLIENT_QUERY` and `CLIENT_RESPONSE`. |
| `upstream` | boolean | `false` | Send `FORWARDER_*` and `RESOLVER_*`. |
| `sample_every` | integer | `1` | Send one exchange in N (client and upstream counted separately). |
| `queue` | integer | `10000` | Exchanges waiting for the writer (100 to 1000000). |

```toml
[dnstap]
socket = "/run/netronym/dnstap.sock"
upstream = true
```

```toml
[dnstap]
address = "127.0.0.1:6000"
sample_every = 10
```

The reader creates the socket, so start it first (or let Netronym keep retrying). Examples:

```sh
dnstap -u /run/netronym/dnstap.sock -y                  # golang-dnstap: print as YAML
dnstap -l 127.0.0.1:6000 -y                             # the same, for `address`
fstrm_capture -t protobuf:dnstap.Dnstap -u /run/netronym/dnstap.sock -w x.fstrm
dnstap-read x.fstrm                                     # read the capture (BIND's tool)
```

**Never slows queries.** A sampled exchange is copied into the queue with a non-blocking send; a
thread named `dnstap` writes it. When the queue is full, the reader is away or a write fails, the
copy is dropped and counted: DNS answers do not wait for the reader. Writes time out after 5
seconds. After a failure Netronym reconnects after 1 second, doubling up to 30 seconds, and logs
one warning per outage. On a reload or shutdown it sends STOP.

Metrics (only when dnstap is on): `netronym_dnstap_messages_total` (frames written),
`netronym_dnstap_dropped_total` (exchanges not delivered) and `netronym_dnstap_connected` (0 or
1).

This output is checked against golang-dnstap and the OpenTelemetry Collector by
`scripts/telemetry-interop.sh`.

## [otlp]

[OpenTelemetry](https://opentelemetry.io) export over OTLP/HTTP with binary protobuf
(`Content-Type: application/x-protobuf`), the format every receiver accepts (the OpenTelemetry
Collector, Prometheus' OTLP receiver, Grafana and others). There is no JSON mode. Reload:
applies live. Each cluster node's own: it is not shared between nodes.

- **Metrics**, on by default once `endpoint` is set: every `interval_secs`, everything `GET
  /api/v1/metrics` serves (queries, cache, upstreams, probes, watchdog, certificates, ...) is
  posted to `<endpoint>/v1/metrics`. Counters become cumulative monotonic sums, gauges stay
  gauges, histograms become cumulative histograms. The two exports match because the second
  is converted from the first.
- **Logs**, with `logs = true`: each query that `[log_export]` would export is posted to
  `<endpoint>/v1/logs` as a log record (body `A example.com from 192.0.2.1: cached`, and the
  attributes `dns.question.name`, `dns.question.type`, `dns.response_code`, `client.address`,
  `network.transport`, `client.name`, `client.persistent`, `client.dns_id`, `netronym.outcome`, `netronym.reason`, `netronym.rule`,
  `netronym.list`, `netronym.service`, `netronym.group`, `netronym.upstream`,
  `netronym.answer`, `netronym.elapsed_ms`, `netronym.dnssec`). They share the log export's
  queue (`[log_export] queue`), so they leave out queries of clients with `query_log = false` and
  `[query_log] ignored` names, and keep full client addresses (`anonymize_client_ip` does not
  apply). Logs alone also start the exporter.
- There are no traces.

The resource carries `service.name` (`netronym`), `service.version`, `host.name` and
`service.instance.id` (both `server_domain`), and `resource_attributes`, which can replace those
defaults.

`https://` endpoints are verified with the system roots and, with `ca_file`, the PEM
certificates in that file (for a private CA); client certificates are not supported. `headers`
are secret: shown as `********` in the API and in configuration copies, and kept when sent back
unchanged.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `endpoint` | string | none | The collector's base URL, `http://host:4318` or `https://...`; without it, nothing is sent. |
| `headers` | table of strings | `{}` | Extra request headers (secret), for example `Authorization`. |
| `resource_attributes` | table of strings | `{}` | Added to the resource. |
| `interval_secs` | integer | `60` | Seconds between metric exports (at least 5). |
| `timeout_secs` | integer | `10` | Seconds a request may take (1 to 60). |
| `ca_file` | string (path) | none | CA certificates (PEM) trusted besides the system's (relative: to the configuration file). |
| `metrics` | boolean | `true` | Send the metrics. |
| `logs` | boolean | `false` | Send query log records. |

```toml
[otlp]
endpoint = "https://collector.example:4318"
headers = { Authorization = "Bearer abc123" }
resource_attributes = { "deployment.environment" = "home" }
interval_secs = 30
logs = true
```

A collector that is down costs only that interval's points; one warning is logged until it works
again. `netronym_otlp_exports_total{signal,result}` counts the requests (when an endpoint is set).

## [update_check]

Once a day (first two minutes after start), Netronym asks GitHub for its latest release. When
it is newer than this build, the dashboard shows a message linking to the release; nothing is
downloaded or installed. The request goes through `[proxy]` like list downloads and sends only
the User-Agent with this version. The dashboard's System card shows the result, and "Check for
updates" (`POST /api/v1/system/update/check`) checks at once. Reload: applies live.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Check daily. `NETRONYM_UPDATE_CHECK=false` turns it off at the first start. |
| `url` | string | `"https://api.github.com/repos/Netronym/Netronym/releases/latest"` | A GitHub "latest release" API URL, or a server answering the same JSON (`tag_name`, `html_url`, `published_at`). Drafts and pre-releases are ignored. |

```toml
[update_check]
enabled = false
```

## [watchdog]

A server that stops answering writes a dump of why and restarts. One OS thread,
`netronym-watchdog`, outside the async runtime (a check that runs on what is stuck cannot see
it), makes two checks every 5 seconds: the runtime runs a task within 2 seconds, and the first
`listen` UDP address answers the probe name within 2 seconds (see [`[probes]`](#probes) for the
name). A check that has not passed for `stall_secs` means the server is stuck. The thread then
writes a dump and, with `action = "restart"`, exits the process with status **70** (`EX_SOFTWARE`)
so the supervisor starts it again: systemd (`Restart=on-failure` in the package unit) or the
container runtime's restart policy (`--restart unless-stopped`; the compose file has it). A stuck
runtime cannot shut down, so the exit is immediate: the query log can lose its last buffered
entries. Dumps are kept in `<data_dir>/watchdog/` (`dump-<unix time>.txt`, the newest 5): why,
version, uptime, process figures from `/proc`, the runtime's workers, tasks alive and global
queue, a table of every thread (name, state, kernel wait, system call, CPU ticks), and the last
200 log lines. Stacks are not captured; with `action = "log"` the dump says to run
`gdb -p PID -batch -ex 'thread apply all bt'`.

At most `max_restarts_per_hour` watchdog restarts happen in an hour (counted from
`<data_dir>/watchdog/restarts`). A stall that finds the limit used up gets the dump (its first
line says "restart cap reached; not restarting"), one error line, the same line once an hour
while it lasts, and one line when it ends by itself; the server is left running, not silent. The
dashboard shows the server messages `watchdog_restarted` (a restart in the last 24 hours) and
`watchdog_stalled` (a stall going on without a restart), and the next start logs a warning when
the previous run was restarted by the watchdog.

Under systemd the thread also answers the service watchdog: the package unit is `Type=notify`
with `WatchdogSec=120`, `READY=1` is sent once the DNS listeners, the web service and the block
page are up and `STOPPING=1` when the process is about to exit. A restart in place (the
web UI's or `POST /api/v1/server/restart`, the same process id re-executed) sends `RELOADING=1`
instead, which the new process's `READY=1` completes, so systemd never waits for an exit that does
not come. `WATCHDOG=1` goes out with every round
(so a process frozen altogether is stopped by systemd with a core dump). Without `NOTIFY_SOCKET`
(containers, a terminal) none of this happens. With `enabled = false` the thread only answers
systemd. The status is on the System page and in `GET /api/v1/system/operations`; metrics:
`netronym_watchdog_enabled`, `netronym_watchdog_check_age_seconds{check}`,
`netronym_watchdog_last_action_timestamp_seconds` and
`netronym_watchdog_restart_cap_reached_total`. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Run the checks. |
| `stall_secs` | integer | `60` | Seconds a check may go without passing (10 to 3600). |
| `action` | string | `"restart"` | `restart`: dump, then exit with status 70. `log`: dump and keep running. |
| `max_restarts_per_hour` | integer | `3` | Restarts the watchdog may make in an hour (0 to 100); 0 never restarts. |

```toml
[watchdog]
stall_secs = 30
action = "restart"
max_restarts_per_hour = 3
```

## [probes]

Every `interval_secs` (the first round 10 seconds after the listeners start) the server asks
each of its own DNS listeners a question through that listener's own protocol: UDP, TCP, DoT,
DoH (HTTPS, `/dns-query`), DoH3 and DoQ, at the addresses actually bound (a wildcard bind is
asked on loopback). A probe is a real client of the listener with a fresh connection each round
and certificate checks off (it connects by IP), so it proves the socket, TLS, HTTP/2 or QUIC and
the pipeline. Any well-formed response to its question counts. PROXY protocol listeners
(`proxy_listen`, which need a PROXY header) and plain-HTTP DoH (`doh_plain_listen`, behind a
reverse proxy: probe the proxy instead) are listed as skipped, with the reason. The web UI's
HTTPS is not probed (its certificate is still shown and warned about).

The probe name is `<16 random hex digits>.probe.netronym.invalid`: the label is made at each
start, so nobody else can send queries that skip the log. The pipeline answers it NXDOMAIN at
the very top, before access rules and rate limits, and it never reaches the query log, the
statistics, the metrics counters, the client list, unusual-activity detection or log export. Any
other name under `probe.netronym.invalid` is an ordinary query (the special-use `invalid` zone
answers NXDOMAIN) and is logged. The label is also written to `<data_dir>/probe.token` (mode
0600), which `netronymd healthcheck` reads, so the container health check does not appear in the
query log either (without the file it asks `localhost.`).

A target that fails 2 rounds in a row raises the server message `listener_probe_failed` (and
the notification event of that name); the System page lists every target with its status,
latency, last success and error, and "Probe now" runs a round at once
(`POST /api/v1/system/probes/run`; `GET /api/v1/system/operations` has the same data).
Metrics: `netronym_probe_up{protocol,address}`, `netronym_probe_duration_seconds{...}`,
`netronym_probe_failures_total{...}` and `netronym_certificate_expiry_timestamp_seconds{purpose}`.
The certificates themselves are read once, for the Encrypted DNS settings tab, the System page and
the messages `certificate_expiring` (closer than `cert_warn_days`, not for self-signed
certificates), `certificate_expired` and `certificate_unreadable`. Reload: applies live (read at
each round).

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `true` | Probe the listeners (the System page can still run a round). |
| `interval_secs` | integer | `60` | Seconds between rounds (10 to 86400). |
| `timeout_ms` | integer | `2000` | How long one probe waits (100 to 30000). |
| `cert_warn_days` | integer | `14` | Warn when a certificate expires in fewer days (1 to 365). |

```toml
[probes]
interval_secs = 30
cert_warn_days = 21
```

## [notifications]

Notification channels, used by DHCP scopes (`notify`, `notify_channels` in
[`[[dhcp.scope]]`](#dhcp)) and by the server messages (the dashboard's notifications). Sending
never holds up DHCP or anything else: each channel gets its own task with a 15 second limit, and
a failure is logged as a warning with the channel's name (never its secrets). HTTP channels use
the server's HTTP client like list downloads: host names are resolved through the forwarders and
`[proxy]` applies. E-mail connects to the mail server directly (the system resolver). Settings →
Notifications edits all of this and has a "Send test" button per channel
(`POST /api/v1/settings/notifications/test`). Secrets (`password`, `token`, `webhook_url`,
`bot_token`, webhook `headers` values) show as `********` in the API and web UI; sending
`********` back keeps the saved value of the channel with the same name. Reload: applies live.

`[[notifications.channel]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Unique (case-insensitive); events and scopes name it. |
| `type` | string | required | `smtp`, `gotify`, `ntfy`, `webhook`, `discord`, `slack`, `mattermost` or `telegram`. Only that type's keys below are accepted. |
| `enabled` | boolean | `true` | A disabled channel sends nothing (but can be tested). |
| `server` | string | required (smtp) | The mail server's host name or address. |
| `port` | integer | `587` (smtp) | `465` with `security = "tls"`, `25` with `"none"`. |
| `security` | string | `"starttls"` (smtp) | `starttls`, `tls` (from the start) or `none` (a trusted relay only). |
| `username`, `password` | strings | none | smtp: login; ntfy: basic authentication (instead of `token`); mattermost: `username` is the name posts show. |
| `from`, `from_name` | strings | `from` required (smtp) | The sender. |
| `to` | list of strings | required (smtp) | The recipients. |
| `url` | string | see description | gotify: the server (required); ntfy: the server (`https://ntfy.sh`); webhook: where to send (required); telegram: the Bot API (`https://api.telegram.org`). |
| `token` | string | none | gotify: the application token (required); ntfy: an access token. |
| `priority` | integer | `5` (gotify), `3` (ntfy) | gotify 0 to 10, ntfy 1 to 5. |
| `topic` | string | required (ntfy) | The ntfy topic. |
| `method` | string | `"POST"` | webhook: `POST` or `PUT`. |
| `headers` | table of strings | `{}` | webhook: extra request headers, such as `Authorization`. |
| `webhook_url` | string | required (discord, slack, mattermost) | The incoming webhook URL. |
| `channel`, `icon_url` | strings | none | mattermost: post in another channel, with this picture. |
| `bot_token`, `chat_id` | strings | required (telegram) | The bot's token and the chat (`-100...` or `@channel`) it writes to. |

What each sends (title, message and fields such as scope, host name, IP and MAC address):

- **smtp**: a plain-text e-mail, the title as subject, the message and the fields as text.
- **gotify**: `POST <url>/message` with `X-Gotify-Key: <token>` and JSON `{title, message, priority}`.
- **ntfy**: `POST <url>/<topic>` with `Title` and `Priority` headers (and `Authorization: Bearer` or basic), the text as body.
- **webhook**: JSON `{"event", "title", "message", "fields": {...}, "time"}` (`event`: `dhcp_lease`, `test` or the message code; `time` RFC 3339).
- **discord**: an embed with the title, the message, the fields and the time.
- **slack**: `{"text": "*title*\nmessage..."}`.
- **mattermost**: `text` with the title, the message and a table of the fields; `channel`, `username`, `icon_url` when set.
- **telegram**: `POST <url>/bot<token>/sendMessage` with `{chat_id, text}`.

`[notifications.events]` turns server messages into notifications, by message code: each
`{ enabled = true, channels = [...] }` (`channels` empty: every enabled channel). Codes:
`restart_needed`, `filter_list_failed`, `filter_list_on_mirror`, `filter_list_duplicates`, `filter_list_stale`,
`blocked_service_missing`, `catalog_failed`, `low_disk`, `low_memory`,
`rate_limited`, `queries_not_logged`, `certificate_expired`, `certificate_expiring`,
`certificate_unreadable`, `update_available`, `client_source_failed`, `trust_anchor_refresh_failed`,
`listener_probe_failed`, `watchdog_restarted`, `watchdog_stalled`, `upstream_disagrees`. The messages are
checked every minute and a notification goes out when one appears (numbers in its text, such as
free space, aside; a newer release is news). The messages present are remembered in
`<data_dir>/notified-messages.json`, so a restart does not announce them again.
Three more codes are sent by the service itself, not from the messages:
`health_check_down` (a Failover target failed) and `health_check_up` (it is healthy again), when
a [health check](#health_checks) changes state, and `device_anomaly` (a device shows unusual
activity), once for the first occurrence of each unmuted finding of [`[anomalies]`](#anomalies),
at most 10 an hour per node (the rest are counted and logged); the kind, the domain and the
device are in its text and fields.

`[notifications.templates]` words the DHCP lease notifications: `dhcp_title` (default
`"{KIND} in DHCP scope {SCOPE_NAME}"`) and `dhcp_body` (default `"{HOST_NAME}
({HARDWARE_ADDRESS}, {VENDOR}) got {IP_ADDRESS} until {LEASE_EXPIRES}."`), with the fields
`{SCOPE_NAME}`, `{HOST_NAME}`, `{IP_ADDRESS}`, `{HARDWARE_ADDRESS}`, `{VENDOR}` (from the MAC
address), `{LEASE_OBTAINED}`, `{LEASE_EXPIRES}`, `{COMMENTS}` and `{KIND}` (`New DHCP lease` or
`New device`). Importing Technitium's DHCP Lease Notification app keeps its templates.

```toml
[[notifications.channel]]
name = "Email"
type = "smtp"
server = "mail.example.com"
username = "dns@example.com"
password = "..."
from = "dns@example.com"
to = ["admin@example.com"]

[[notifications.channel]]
name = "Phone"
type = "ntfy"
topic = "netronym-alerts"

[notifications.events]
update_available = { enabled = true, channels = ["Email"] }
filter_list_failed = { enabled = true }

[[dhcp.scope]]
name = "lan"
range = ["192.168.1.100", "192.168.1.199"]
subnet_mask = "255.255.255.0"
notify = "new_device"
notify_channels = ["Phone"]
```

## [log]

The server's own log. It always goes to standard error (the journal under systemd); with `dir`,
also to one file per day there. Reload: needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `dir` | string (path) | none | Directory for daily files `netronym.YYYY-MM-DD.log`. |
| `max_files` | integer | `30` | Daily files kept; older ones are removed. |
| `level` | string | none (`info`) | A `tracing` filter: comma-separated `level` or `target=level`, levels `off`, `error`, `warn`, `info`, `debug`, `trace` (`"netronym_server=debug,info"`). The `NETRONYM_LOG` environment variable wins. |

```toml
[log]
dir = "/var/log/netronym"
max_files = 30
level = "info"
```

## [dhcp]

The DHCP server, on UDP port 67 (Linux only). Leases with a name in the scope's domain get an A
record in the hosted zone for that domain and a PTR record in the reverse zone (created as
primary zones when missing). Leases are saved in `<data_dir>/dhcp/leases.json`. Reload: scope
changes apply live; turning `enabled` on or off needs a restart.

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | `false` | Serve DHCP. Needs port 67 (root or `CAP_NET_BIND_SERVICE`), and `CAP_NET_RAW` for ping checks without unprivileged ping. |
| `scope` | list of tables | `[]` | Scopes, written as `[[dhcp.scope]]`. Names must be unique and ranges must not overlap. |

A request belongs to the scope whose network holds the relay agent's address or, for local
clients, an address of the interface it arrived on.

**Another DHCP server.** Two DHCP servers on one network hand out conflicting addresses. The
DHCP page's "Check for other servers" (`POST /api/v1/dhcp/scopes/{name}/probe`) broadcasts a
DISCOVER from this host on the scope's network and lists the servers that answer within six
seconds; dnsmasq, common on routers, pings an address for about three seconds before offering it
(needs port 68; this server's own answer is left out).

`[[dhcp.scope]]`:

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `name` | string | required | Unique, 1 to 64 characters. |
| `enabled` | boolean | `true` | Whether the scope serves. |
| `range` | list of 2 IPv4 addresses | required | First and last address handed out; inside one subnet, excluding its network and broadcast addresses. |
| `subnet_mask` | string (IPv4) | required | The subnet mask; at most /30. |
| `lease_hours` | integer | `24` | Lease time, hours. |
| `lease_minutes` | integer | `0` | Added to `lease_hours`; the total must be at least one minute. |
| `offer_delay_ms` | integer | `0` | Wait before offering, milliseconds (lets another server answer first). |
| `ping_check` | boolean | `false` | Ping an address before offering it. |
| `ping_timeout_ms` | integer | `1000` | Wait for a ping reply, milliseconds. |
| `ping_retries` | integer | `2` | Pings per address. |
| `domain_name` | string | none | Clients are named `<host>.<domain_name>` and, with `dns_updates`, registered in DNS. |
| `domain_search` | list of strings | `[]` | Domain search list (option 119). |
| `dns_updates` | boolean | `true` | Add A and PTR records for leases to zones hosted here. |
| `dns_overwrite` | boolean | `false` | A dynamic lease may take over a name another client registered. |
| `dns_ttl` | integer | `900` | TTL of the registered records, seconds. |
| `next_server` | string (IPv4) | none | `siaddr`, the next server for booting; unset: this server. |
| `server_host_name` | string | none | `sname`, the boot server's host name. |
| `boot_file_name` | string | none | `file`, the boot file name. |
| `router` | string (IPv4) | none | Default gateway (option 3). |
| `dns_servers` | list of IPv4 addresses | none | DNS servers (option 6). Unset: this server's address; `[]`: no DNS servers option. |
| `wins_servers` | list of IPv4 addresses | `[]` | NetBIOS name servers (option 44). |
| `ntp_servers` | list of IPv4 addresses | `[]` | NTP servers (option 42). |
| `static_routes` | list of tables | `[]` | Classless static routes (option 121), each `{ destination = "10.0.0.0/8", router = "192.168.1.254" }`. |
| `capwap_controllers` | list of IPv4 addresses | `[]` | CAPWAP access controllers (option 138). |
| `tftp_servers` | list of IPv4 addresses | `[]` | TFTP servers (option 150). |
| `vendor_info` | table of strings | `{}` | Vendor-specific information (option 43) by vendor class (option 60): key is the exact class, `""` for any, or `substring(vendor-class-identifier,START,LEN)=="VALUE"`; value in hex. |
| `options` | list of tables | `[]` | Other options, each `{ code, hex }`, sent when the client asks for that code. Codes 0, 50 to 59, 61 and 255 cannot be set. |
| `exclusions` | list of address pairs | `[]` | Ranges `[first, last]` never handed out. |
| `reservations` | list of tables | `[]` | Each `{ mac, address, host_name, comments, lease_hours }`: `mac` and `address` required, `host_name` overrides the client's own name, `lease_hours` replaces the scope's lease time for this client. |
| `allow_only_reserved` | boolean | `false` | Serve only clients with a reservation. |
| `block_locally_administered` | boolean | `false` | Refuse MAC addresses with the locally administered bit (randomized MACs). |
| `ignore_client_id` | boolean | `false` | Identify clients by MAC only, not by option 61. |
| `rapid_commit` | boolean | `false` | Answer a DISCOVER carrying Rapid Commit (option 80) with an ACK at once (RFC 4039). Such addresses are not ping checked first. |
| `notify` | string | `"off"` | Send a notification ([notifications](#notifications)) for leases: `"new_lease"` for every new dynamic lease (not renewals of the same address, not reservations), `"new_device"` only when a MAC address gets its first lease from this scope. The MAC addresses seen are kept in `<data_dir>/dhcp/seen-macs.json`, seeded at start with those of the current leases and reservations, so turning it on does not announce known devices. |
| `notify_channels` | list of strings | `[]` | The notification channels to use, by name; empty: every enabled channel. |

```toml
[dhcp]
enabled = true

[[dhcp.scope]]
name = "lan"
range = ["192.168.1.100", "192.168.1.199"]
subnet_mask = "255.255.255.0"
lease_hours = 24
router = "192.168.1.1"
domain_name = "home.arpa"
domain_search = ["home.arpa"]
exclusions = [["192.168.1.150", "192.168.1.159"]]
reservations = [{ mac = "aa:bb:cc:dd:ee:ff", address = "192.168.1.10", host_name = "nas" }]
static_routes = [{ destination = "10.0.0.0/8", router = "192.168.1.254" }]
```
