# Benchmarks

Measured with `make bench` (`demo/bench.sh`), following SPEC.md: 16 clients for 60
seconds. Each transaction **inserts a user and then selects it by email**. Through the
proxy, that means encrypting three values (PostgreSQL) or one (MongoDB), computing a blind
index, rewriting both statements, and decrypting the result for a `plaintext` caller.

Direct runs use the original schema, with the unique index on `email`, so both sides do an
indexed lookup. pgbench (simple protocol) and `tools/mongobench` run inside the Docker
network next to the databases.

## Results

### After the Phase 2–3 hardening (final beta code)

2026-12-13, fresh clone of the final code, same machine and settings as below.

| Target | TPS | p50 latency | p95 latency | Errors |
| --- | ---: | ---: | ---: | ---: |
| PostgreSQL direct | 25,761 | 0.57 ms | 0.94 ms | 0 |
| PostgreSQL through Hedgerow | 9,951 | 1.42 ms | 2.77 ms | 0 |
| MongoDB direct | 25,855 | 0.54 ms | 1.07 ms | 0 |
| MongoDB through Hedgerow | 13,542 | 0.99 ms | 2.36 ms | 0 |

Added p95 latency is **+1.8 ms** (PostgreSQL) and **+1.3 ms** (MongoDB). Throughput through
the proxy is 39% and 52% of direct, slightly below the M8 run: within run-to-run variation
here, but plausibly including the per-message read deadlines added in Phase 2.

### M8

2026-12-13, Apple M1 (8 cores, 16 GB), Docker via Colima 0.10.3 (4 vCPU, 6 GB),
PostgreSQL 17, MongoDB 8, everything on one machine.

| Target | TPS | p50 latency | p95 latency | Errors |
| --- | ---: | ---: | ---: | ---: |
| PostgreSQL direct | 24,963 | 0.59 ms | 0.99 ms | 0 |
| PostgreSQL through Hedgerow | 10,481 | 1.39 ms | 2.51 ms | 0 |
| MongoDB direct | 24,996 | 0.55 ms | 1.14 ms | 0 |
| MongoDB through Hedgerow | 13,904 | 1.00 ms | 2.09 ms | 0 |

Added p95 latency is **+1.5 ms** (PostgreSQL) and **+1.0 ms** (MongoDB), within the
prototype target of "a few milliseconds on localhost". Throughput through the proxy is 42%
(PostgreSQL) and 56% (MongoDB) of direct on this shared 4-vCPU VM, where the proxy competes
with the database and the load generator for the same cores.

## Reading these numbers

- This is a worst case for overhead: a tiny transaction on a local database, where the
  database itself costs well under a millisecond. On a real network with real queries, the
  extra hop and the cryptography are a much smaller share of the total.
- PostgreSQL statements that do not touch a protected table skip parsing (a cheap
  prefilter), and parsed statements are cached, so unprotected traffic costs mostly the
  extra hop.
- No tuning has been done yet. Profiling the proxy under load is on the roadmap.

## Reproducing

```sh
make bench                         # Docker stack; DURATION=60 CLIENTS=16 by default
DURATION=10 ./demo/bench.sh        # quicker
# your own servers (see the comments at the top of demo/bench.sh):
PG_DIRECT=... PG_PROXY=... MONGO_DIRECT=... MONGO_PROXY=... ./demo/bench.sh
```
