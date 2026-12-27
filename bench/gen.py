#!/usr/bin/env python3
"""Benchmark data, written into the current folder: the authoritative zone (bench.test), the
upstream zone the servers forward to for the cache scenario (up.test), a block list, and
dnsperf query files. Deterministic, so every run asks the same questions."""
import random

N_AUTH = 10_000
N_UP = 10_000
N_BLOCK = 100_000
rnd = random.Random(1)

def zone(name, n, path):
    with open(path, "w") as f:
        f.write(f"$ORIGIN {name}.\n$TTL 3600\n")
        f.write(f"@ IN SOA ns1 hostmaster 1 7200 3600 1209600 300\n@ IN NS ns1\nns1 IN A 192.0.2.53\n")
        for i in range(n):
            f.write(f"h{i} IN A 10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}\n")

zone("bench.test", N_AUTH, "bench.test.zone")
zone("up.test", N_UP, "up.test.zone")

with open("block.txt", "w") as f:
    for i in range(N_BLOCK):
        f.write(f"0.0.0.0 ad{i}.tracker{i % 977}.example\n")

def queries(path, names, qtype="A", count=200_000):
    with open(path, "w") as f:
        for _ in range(count):
            f.write(f"{rnd.choice(names)} {qtype}\n")

auth_names = [f"h{i}.bench.test" for i in range(N_AUTH)]
up_names = [f"h{i}.up.test" for i in range(N_UP)]
queries("q-auth.txt", auth_names)
# NXDOMAIN inside the zone: names that don't exist.
queries("q-nx.txt", [f"missing{i}.bench.test" for i in range(N_AUTH)])
queries("q-cache.txt", up_names)
with open("q-warm.txt", "w") as f:
    for n in up_names:
        f.write(f"{n} A\n")
# Filtering: half blocked names, half cached allowed ones.
blocked = [f"ad{i}.tracker{i % 977}.example" for i in range(0, N_BLOCK, 7)]
with open("q-block.txt", "w") as f:
    for _ in range(200_000):
        f.write(f"{rnd.choice(blocked)} A\n" if rnd.random() < 0.5 else f"{rnd.choice(up_names)} A\n")
print("ok")
