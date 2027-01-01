# Performance

## Cache size advice and upstream answer checks (2026-12-31)

**Cache size advice** (`[cache] sizing_advice`, on by default) adds little to a client
lookup: a lookup that hits does one flag check and one relaxed `fetch_add`. A miss for a key in
the 1-in-16 sample also hashes the key and takes a mutex for the ghost list; that happens only
where the query goes upstream anyway. Evicted entries are noted inside `remove_expired`, under
the write lock it already holds. Measured in-process with a throwaway release build (5,000
cached names, `query_with_prefetch` plus `note_lookup` per hit, best of 7 rounds, three runs
each way interleaved): 317–324 ns per hit with sizing off and 320–324 ns with it on, within the
noise of the machine (one run in each setting came out 400 ns slower). The ghost list holds at
most `(maximum_entries / 16) * 2 + 16` keys.

**Upstream answer checks** (`[upstream_check]`, off by default) cost nothing while off: the
forward path tests one `Option`. While on, a sampled question costs one counter increment for
every eligible forwarded answer, and one spawned task (a second upstream query) for one in
`sample_every`, at most 8 at a time. The per-upstream Extended DNS Error scan of each answer's
OPT record and the DNSSEC verdict count (one atomic add per validated answer) run on every
upstream answer; they are small next to the network round trip and are not measured.

## Forwarder health tracking (2026-12-30)

Forwarding gains one read-locked map lookup per client construction (health entries are
resolved when a client is built, not per query), one mutex lock per upstream attempt to record
the outcome, and the planning of the attempt order (a short sort over the upstreams). These
are expected to be negligible next to a network round trip. `examples/hotpath.rs` does not
cover forwarding, so this is not measured.

## Previewing a filtering change (2026-12-30)

A preview (`POST /filtering/preview`) reuses the serving block and allow engines and compiles
only the custom rules and the lists that changed into a small engine beside them, so it costs
memory for the changed lists only. Decisions are remembered in a table of 100 000 pairs and the
tallies are bounded (20 000 names and 4 096 clients per class, 16 clients per name), so the
memory left is small whatever the traffic. The default window is 24 hours, at most 500 000 logged
queries read newest first, within 20 seconds. Measured on a development workstation (release
build, in-process, no network; the Pi-class numbers are not measured yet): replaying 500 000 logged
queries from 199 clients for 20 000 names against a rule change took 0.35 s when the pairs repeat
(20 000 distinct decisions) and 0.94 s when every query is a distinct pair (500 000 decisions),
reading the query log's SQLite database included.

## On virtual machines (2026-12-26)

Rocky Linux 10 VM with 4 vCPUs (host CPU type, Xeon E5-2630 v3 host shared with other VMs) and
2 GiB, each server installed from its package with defaults, one at a time. dnsperf ran on an
Ubuntu VM with 4 vCPUs on the same VLAN (virtio, through the host's bridge). Workload: cached
answers for 10 names × 5 types (A, AAAA, MX, TXT, NS), warmed first; 8 clients, 4 threads,
500 outstanding queries, 15-second runs, median of three. The load generator bypasses both
servers' rate limit (600 queries a minute per address by default).

| | Netronym before | Netronym after | Technitium 15.6.2 |
| --- | ---: | ---: | ---: |
| Cached answers, QPS | 26,200 | 51,100 | 44,400 |
| Average latency | 12.9 ms | 9.4 ms | 7.5 ms |
| Lost queries per run | about 490 | about 20 | about 490 |
| Resident memory | 54 MiB | 98 MiB | 122 MiB |

Both servers use all four vCPUs at full load; the client had idle CPU. The LXC comparison
below predates these changes. On 2 vCPUs (Fedora 45, `scripts/vm-lab.sh perf`) resperf's
maximum is 21,500 QPS.

What changed, found with `perf` on the VM (futex calls per query fell from 1.75 to about 0.3):
- **The cache takes a read lock for lookups.** It was one mutex for everything, held while
  the whole response was built, so four workers queued on it and every hand-over was a futex
  call, which costs more in a VM (paravirtualized spinlocks). Lookups now share a read lock;
  an entry's last-use time (for evicting the least recently used) is an atomic. Only resetting
  stale entries' expiry after a failed refresh takes the write lock, as do inserts.
- **One lookup per cached answer.** The prefetch check repeated the lookup under a second
  lock; `query_with_prefetch` does both under one. The cache settings are copied out of an
  `RwLock` instead of a mutex.
- **mimalloc on every build.** glibc's allocator spent about a tenth of the CPU; the static
  musl build already used mimalloc. Memory stayed at 98 MiB (the growth from 54 MiB came with
  the read lock and the per-CPU sockets, measured before the allocator changed).
- **One UDP socket per CPU** on each DNS listener address, joined with `SO_REUSEPORT` (Linux),
  so a query is received, answered and sent on one worker thread.
- **The statistics writer wakes less often.** It pauses 5 ms after a busy spell, so queries
  queue for it instead of waking it once each.

## Netronym and Technitium DNS Server compared (2026-12-25)

Each server ran on the same 4-core LXC (Xeon E5-2630 v3, pinned to 4 hyperthreads, 2 GiB),
one at a time. dnsperf ran on another 4-core LXC on the same host, over a bridge with no
physical ports. The host was also running other VMs (load average about 14 on 32 threads), so
compare the servers with each other rather than read the numbers as absolute capacity.
Both servers ran their defaults, except:
- the load generator bypasses the rate limit: both default to 600 queries a minute per client
  address;
- the cache holds up to 100,000 entries.

| Scenario | Netronym QPS | Netronym latency | Technitium QPS | Technitium latency |
| --- | ---: | ---: | ---: | ---: |
| Authoritative answer (`auth`) | 102,600 | 4.8 ms | 50,400 | 9.9 ms |
| NXDOMAIN in a hosted zone (`nx`) | 101,700 | 4.8 ms | 50,400 | 9.9 ms |
| Cached answer from a forwarder (`cache`) | 88,400 | 5.4 ms | 56,500 | 8.8 ms |
| Half blocked, half cached (`block`) | 76,700 | 6.3 ms | 56,600 | 8.8 ms |

- dnsperf ran with 32 clients, 4 threads and 500 outstanding queries. Each figure is the median
  of three 15-second runs.
- Every server is CPU-bound at about 3.6–3.9 cores. No queries were lost by either.
- Netronym used 115–125 MiB of resident memory (with the query log on) against Technitium's
  138–155 MiB.
- Netronym's query log (SQLite, on by default) costs little throughput. With it off:
  96k–99k QPS on `auth`/`nx` (within noise), 93k on `cache` and 85k on `block`.
- Netronym answers blocked names from its block list with 0.0.0.0; Technitium answers
  NXDOMAIN with EDE 15 by default. Both are tiny answers.

## What changed for it

Measured with `crates/netronym-server/examples/hotpath.rs`. It runs the real pipeline
in-process: a 10,000-name zone, a 100,000-domain block list and the query log. dhat counts the
allocations.

| Per authoritative query | Before | After |
| --- | ---: | ---: |
| Allocations | 62 | 28 |
| Bytes allocated | 17,600 | 7,400 |
| Lab throughput (`auth`) | 76,200 QPS | 102,600 QPS |

- **The query's future shrank from 14.8 KB to 5.3 KB.** The client's own-upstream path
  (`resolve_custom`), dynamic UPDATE and NOTIFY were inline parts of every query's state
  machine. Only the queries that use them now box them.
- **Responses are encoded once.** Before, each was encoded once to check its size (needed
  only for IXFR) and again inside the truncation logic, which also copied the whole message
  when it fit.
- **Name compression allocates nothing.** The encoder kept a hash map keyed by an allocated,
  lowercased copy of every suffix of every name written. It now keeps the suffix offsets and
  compares against the bytes already written, giving the same output.
- **Fewer zone lookups.** A zone open to every client (the default) skips copying its options
  for the access check. Tree walks keep their path on the stack.
- **The query log entry** is built with fewer copies (answer text, query name, client key).
- **UDP buffers of 2048 KiB.** Netronym had used the OS default (208 KiB), so the
  kernel dropped about 0.07% of queries in bursts at full load (`RcvbufErrors`). It now drops
  none. `udp_receive_buffer_kb` and `udp_send_buffer_kb` set the sizes; 0 keeps the OS
  default, and Linux caps them at `net.core.rmem_max` and `wmem_max`.

## Running it

- **Profile:** `scripts/cargo.sh run --release -p netronym-server --example hotpath -- [auth|nx|blocked|all] [N]`.
  It prints allocations, bytes and time per query, and writes `dhat-heap.json` (open it in
  [dh_view](https://nnethercote.github.io/dh_view/dh_view.html)).
- **Lab:** `bench/run.sh` runs the benchmark on two Proxmox LXCs; the file's header lists what
  each container needs. `bench/gen.py` writes the zones, block list and query files.
  `bench/srv.sh` starts and stops each server, and `bench/load.sh` starts the upstream and the
  block-list web server. Results go to `bench/results/`.
