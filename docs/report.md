# Hedgerow: status report

2026-12-13, after milestones M0–M8, verification against SPEC.md (Phase 1), a hostile
security review (Phase 2), TLS with post-quantum key exchange (Phase 3, stretch milestone
S1) and rename readiness (Phase 4). The details are in [status.md](status.md),
[security-review.md](security-review.md), [tls.md](tls.md) and [rename.md](rename.md).

## What works

- **Transparent field encryption for PostgreSQL and MongoDB.** Applications change only
  their connection string. Protected fields are stored as AES-256-GCM `enc:v1:` envelopes,
  with keys derived per field by HKDF from one root key (local file or AWS KMS).
- **Exact-match lookups and uniqueness on encrypted fields** through HMAC blind indexes:
  `=`, `<>`, `IN`, `IS NULL` / `$eq`, `$ne`, `$in`, `$nin`, `null`, plus unique constraints
  and indexes.
- **Full read/write paths.** PostgreSQL: simple and extended protocol, all five pgx
  execution modes, transactions, `RETURNING`, `SELECT *`, query cancel. MongoDB: insert,
  update (`$set`, `$setOnInsert`, `$unset`, replacement, upsert), delete, find/getMore,
  findAndModify, and kind-1 document sequences.
- **Tested drivers:** pgx, psycopg 3 + SQLAlchemy, node-postgres, psql, the MongoDB Go
  driver, pymongo and the Node driver.
- **Fail closed.** Anything on a protected field that the proxy cannot handle is refused
  with a real database error (SQLSTATE `0A000`, MongoDB `BadValue`), and the session stays
  usable. Phase 2 extended this to views, rules, inheritance, `search_path`, dynamic SQL,
  cross-collection MongoDB commands and legacy opcodes.
- **Caller views.** Per database user, values come back as plaintext, masked
  (email/last4/initials/redact) or ciphertext. Decrypts are rate-limited per caller, with
  block or alert on the limit.
- **Canaries.** Decoy rows encrypted under a separate key. Reading one raises a webhook
  alert in well under a second (47 ms in the demo), and can close the connection.
- **Migration CLI:** `scan` (finds personal data and drafts a policy with no values in it),
  `prepare`, `backfill` (online, compare-and-swap, under concurrent writes), `verify`,
  `rollback` (restores types, values and unique constraints), and `decoy plant/list/remove`.
  Tested on 100,000 rows and 100,000 documents.
- **TLS on every hop.** X25519MLKEM768 hybrid post-quantum key exchange was negotiated by
  every tested client, by PostgreSQL 18 + OpenSSL 3.5, by MongoDB 9 and by AWS KMS. An
  optional `require_post_quantum` refuses classical-only clients.
- **Resource limits:** connection cap, handshake/message/idle timeouts, message size limits,
  and panic isolation per connection.
- **Audit log, leak test and demo.** `make demo` runs the whole story with Docker alone (19
  checks). The leak test seeds sentinel values and finds none in logs, the audit log,
  alerts, `pg_dump` or `mongodump`.
- **Verification:**
  - unit tests with the race detector, 12 packages;
  - 35 integration tests on real databases (testcontainers), none skipped;
  - 5 fuzz targets run for 10 minutes each;
  - govulncheck clean;
  - no secrets in the git history.

## Known limitations

The full list is in [limitations.md](limitations.md). The ones that matter most:

- **Exact match only.** No ranges, `LIKE`/regex, sorting, grouping or aggregates on
  protected fields. No MongoDB `aggregate`, `count` or `distinct` on protected collections.
- **Strings only**, and arrays of sub-documents that contain a protected path are not
  supported.
- **Blind indexes reveal equality and frequency** to anyone who can read the database.
  Ciphertexts can be swapped between rows of the same field (associated data binds field,
  not row).
- **The proxy only sees what goes through it.** Direct connections, server-side functions
  or triggers created outside the proxy, and relations created since the last catalog
  refresh (5 minutes) are outside its control. The README lock-down step is essential.
- **Observe mode stores new writes as plaintext** (as SPEC.md specifies). Use it only
  briefly.
- **One root key, no rotation command yet.** Key generations exist in the envelope format,
  but there is no re-encryption tool. Per-person keys (S2) are not built.
- **MongoDB:** standalone with `directConnection=true` is tested; replica sets and sharded
  clusters are not. Caller identity comes from SCRAM only.
- **PostgreSQL:** one database per proxy. No `COPY`, `MERGE`, SQL-level `PREPARE` or
  `= ANY($1)` arrays on protected tables.

## Benchmarks against direct connections

`make bench`, 16 clients for 60 seconds per target. Each transaction inserts a user and
then selects it by email: three encrypted values (PostgreSQL) or one (MongoDB), a blind
index, two rewritten statements, and a decrypted result. Measured on 2026-12-13 from a fresh
clone of the final code on an Apple M1, with Docker via Colima (4 vCPU, 6 GB), PostgreSQL 17
and MongoDB 8, everything on one machine.

| Target | TPS | p50 | p95 | Errors | Proxy vs direct |
| --- | ---: | ---: | ---: | ---: | --- |
| PostgreSQL direct | 25,761 | 0.57 ms | 0.94 ms | 0 | |
| PostgreSQL through Hedgerow | 9,951 | 1.42 ms | 2.77 ms | 0 | 39% of throughput, +1.8 ms p95 |
| MongoDB direct | 25,855 | 0.54 ms | 1.07 ms | 0 | |
| MongoDB through Hedgerow | 13,542 | 0.99 ms | 2.36 ms | 0 | 52% of throughput, +1.3 ms p95 |

This is a worst case for overhead: tiny transactions against local databases on a shared
4-vCPU VM, where the proxy competes with the databases and the load generators for the same
cores. Compared with the M8 measurement before the security hardening (10,481 and 13,904
TPS), proxied throughput is about 5% (PostgreSQL) and 3% (MongoDB) lower. That is within
run-to-run variation on this machine, but plausibly includes the cost of the new per-message
read deadlines. No profiling or tuning has been done yet. See [benchmarks.md](benchmarks.md).

## Top 5 risks

1. **Parser divergence is the main way the proxy can fail open.** Protection depends on the
   proxy understanding every statement exactly as the database will. Phase 2 found five
   high-severity gaps of this kind (views and inheritance, `search_path`, dynamic SQL,
   MongoDB cross-collection commands, legacy opcodes), all fixed. More almost certainly
   exist, in database features nobody has tried yet and in new server versions.
   *Mitigation:* the allowlist design for MongoDB commands, fuzzing, the lock-down guidance,
   and an independent review (S5) before 1.0.
2. **A misconfigured deployment silently protects nothing.** If applications or
   administrators can still reach the database directly, if application roles keep DDL
   rights, or if the proxy is left in observe mode, plaintext is written without any
   error. *Mitigation:* the README lock-down step and the observe-mode startup warning.
   Worth adding: a `hedgerow doctor` that checks grants, `pg_hba` and the mode.
3. **The root key is a single point of compromise and loss.** One 32-byte key (or one KMS
   data key) protects every field. It lives in the proxy's memory, and losing it loses the
   data. There is no rotation tool yet. *Mitigation:* use AWS KMS, restrict the host, and
   build rotation (next milestone).
4. **What blind indexes leak.** Equality and frequency of normalized values are visible to
   anyone with database read access. For low-entropy fields (status, country, small
   enumerations) the plaintext can be inferred. *Mitigation:* protect only high-entropy
   identifiers with blind indexes; documented in the threat model.
5. **Availability and performance in the data path.** The proxy is a new component every
   query passes through. On this test machine it adds about 1.3–1.8 ms at p95 and roughly
   halves the throughput of a tiny local transaction. It has no high-availability story
   yet, and replica sets, sharding and poolers such as PgBouncer are untested. *Mitigation:*
   run several stateless proxies behind a load balancer. Profiling and topology testing
   are on the roadmap.

## Next three milestones

| # | Milestone | Why next | Relative size |
| --- | --- | --- | --- |
| 1 | **Key rotation and re-encryption.** A `rotate` command that adds a key generation, re-encrypts in place (reusing the backfill compare-and-swap engine), switches blind indexes over, and retires the old generation. Policy-driven KMS key rotation. | Risk 3. Every production deployment will need it, and the envelope already carries the generation byte. | **M** (about 1× an existing milestone such as M4) |
| 2 | **Production topologies.** MongoDB replica sets and sharded clusters (topology discovery, `hello` rewriting, retryable writes), PostgreSQL behind PgBouncer and with read replicas, health checks, a Helm chart, and a profiling pass to recover throughput. | Risk 5. Most beta testers will not run a standalone MongoDB. | **L** (about 2–3× M6) |
| 3 | **Independent security review (S5) and differential testing.** An external audit, plus a harness that runs every statement both through the proxy and against a shadow database, and flags any plaintext that reaches a protected column. Continuous fuzzing in CI. | Risk 1. SPEC.md requires S5 before a public 1.0. Differential testing finds parser divergence systematically. | **M** for the tooling, plus the external review's own timeline |

Per-person keys (S2, crypto-shredding for erasure requests) is the strongest candidate
after these. It is large (**L**), because it touches key derivation, the policy schema and
every lookup.
