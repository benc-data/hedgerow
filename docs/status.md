# Status: verification against SPEC.md

Verified **2026-12-13** at commit `0ac4a84`, from a fresh `git clone` (with `npm ci` for the
Node driver tests), on an Apple M1 running macOS, with Docker provided by Colima 0.10.3.

| Run | Result |
| --- | --- |
| `make test` (race detector on) | pass, all 11 packages |
| `make lint` (golangci-lint v2) | 0 issues |
| `go test -tags integration ./test/integration/` on testcontainers (postgres:17, mongo:8, localstack:4) | 24/24 pass, none skipped |
| Same suite against native PostgreSQL 17 and MongoDB 9 servers | 23/23 pass (before the KMS test existed) |
| `make fuzz FUZZTIME=60s` (3 targets) | pass, no crash |
| `make demo` | 19/19 checks pass |
| Flake check: `TestMongoMigrationLifecycle` ×10, then the full suite ×3 | 13/13 pass |

## Acceptance checks

| # | Milestone | Check | Result | Evidence |
| --- | --- | --- | --- | --- |
| 1 | M0 | `make test lint` passes locally | ✅ pass | see the table above |
| 2 | M0 | `make test lint` passes in CI | ✅ pass | GitHub Actions run 49196297409 at `1422feb`: test, integration and demo jobs all succeeded. The first run (49195077817) failed only in the demo job: a 128 KB per-argument limit on Linux; fixed in demo.sh |
| 3 | M0 | `docker compose up` starts both databases | ✅ pass | demo step 1: `postgres` and `mongo` reach `healthy` via `up --wait` |
| 4 | M1 | Unit tests: round trips, tampering, AAD mismatch, canary detection, blind-index determinism and normalization, every mask | ✅ pass | `internal/crypto`: `TestRoundTrip`, `TestTamperingDetected`, `TestAADMismatch`, `TestCanaryDetection`, `TestBlindIndex`, `TestNormalize`, `TestMasks` |
| 5 | M1 | Every policy validation error is tested, naming the line and field | ✅ pass (fixed) | `TestValidationErrors` asserts path and line for every `v.fail` site; 7 cases added in Phase 1 (null table/field, empty columns/fields, missing listen/upstream) |
| 6 | M1 | Envelope fuzz runs 60 s without a crash | ✅ pass | `FuzzParseEnvelope` 60.3 s |
| 7 | M1 | Local key file with the 0600 check | ✅ pass | `TestLocalRejectsLoosePermissions` |
| 8 | M1 | AWS KMS against LocalStack | ✅ pass (new) | `TestKMSLocalStack`: keygen saves only the wrapped key (mode 0600); the policy-built provider unwraps the same 32-byte key; the wrong KMS key fails |
| 9 | M2 | psql, pgx, psycopg 3 and node-postgres connect with SCRAM and run queries | ✅ pass | `TestPGDriverMatrix` (psycopg3+SQLAlchemy, node-postgres, psql) and `TestPGCrudMatrix` (pgx, 5 exec modes) |
| 10 | M2 | `pgbench` runs 60 s through the proxy with no errors | ✅ pass | TPC-B, scale 10, 16 clients, 60 s: 214,372 transactions, **0 failed**, 3,574 TPS |
| 11 | M2 | Query cancel works | ✅ pass | `TestPGCancel` |
| 12 | M3 | Matrix: INSERT/SELECT/UPDATE/DELETE with literals and parameters, `=`, `<>`, `IN`, `RETURNING`, `SELECT *`, transactions | ✅ pass | `TestPGCrudMatrix` across all 5 pgx modes |
| 13 | M3 | Every rejected pattern returns `0A000` and the session stays usable | ✅ pass | `TestPGRejections` (5 modes) and `TestAnalyzeRejects` (40+ patterns) |
| 14 | M3 | A direct connection shows only ciphertext | ✅ pass | `TestPGCrudMatrix` direct check; demo step 4 `pg_dump` |
| 15 | M3 | The SQLAlchemy demo app works unchanged | ✅ pass | demo step 3: only `DATABASE_URL` and `MONGO_URL` change |
| 16 | M4 | 100,000 rows with concurrent writes: backfill finishes, verify passes, no lost updates, rollback restores values, types and constraints | ✅ pass | `TestPGMigrationLifecycle`: backfill 100,000 rows in 2.2 s with 3,474 concurrent updates |
| 17 | M4 | `scan` and `keygen` | ✅ pass | lifecycle test (scan findings, draft has no values); demo steps 1–2 |
| 18 | M5 | A canary read reaches the alert sink in under 1 s with no value in the payload | ✅ pass | `TestPGCanaryAlertAndLimit`, `TestMongoCanary`; demo: **47 ms** |
| 19 | M5 | The analytics user sees masked values | ✅ pass | `TestPGCallerViews`, `TestMongoCallerViews`; demo step 6 |
| 20 | M5 | Exceeding the limit blocks | ✅ pass | `TestPGCanaryAlertAndLimit`; demo: SQLSTATE 53400 plus a `decrypt_rate_limit` alert |
| 21 | M5 | Leak test passes | ✅ pass | `TestLeakPostgres`, `TestLeakMongo`: sentinel absent from proxy logs, audit log, alerts, `pg_dump` and `mongodump` |
| 22 | M6 | Go, Python and Node drivers with `directConnection=true`: `insertOne`, `insertMany`, `find`+`getMore`, `updateOne` `$set`, `findOneAndUpdate`, `deleteOne` | ✅ pass | `TestMongoCrud` (Go), `TestMongoDriverMatrix` (pymongo, Node) |
| 23 | M6 | Rejected operations return `ok: 0` | ✅ pass | `TestMongoRejections`: 14 patterns, code 2 `BadValue`, session usable after each |
| 24 | M6 | `mongodump` shows only ciphertext | ✅ pass | `TestLeakMongo`; demo step 4 |
| 25 | M7 | M4 checks on 100,000 documents | ✅ pass | `TestMongoMigrationLifecycle`: backfill 100,000 documents in 5.5 s with 14,184 concurrent updates; unique index restored on rollback |
| 26 | M7 | M5 checks on MongoDB (decoys, alert, masking, limits) | ✅ pass | lifecycle test (plant/list/remove, alert < 1 s), `TestMongoCanary`, `TestMongoCallerViews`, `TestLeakMongo` |
| 27 | M8 | Someone with only Docker can run `make demo` and see all five outcomes | ✅ pass | 19/19 checks from a fresh clone (see the note on Colima below) |
| 28 | M8 | README quick start including the lock-down step; threat model, limitations, benchmarks | ✅ pass | `README.md` §6 "Enforce, and lock down"; `docs/*.md` |
| 29 | Tests | Fuzz tests for the envelope parser, the OP_MSG parser and statement handling | ✅ pass | `FuzzParseEnvelope`, `FuzzParseOpMsg`, `FuzzAnalyze`, 60 s each |
| 30 | Bench | pgbench and a MongoDB load generator, 16 clients × 60 s, recorded in docs/benchmarks.md | ✅ pass | added p95: +1.5 ms (PostgreSQL), +1.0 ms (MongoDB) |

## Failures found during verification, and fixes

| Found by | Problem | Fix | Regression test |
| --- | --- | --- | --- |
| `make fuzz` (FuzzAnalyze, 2 s) | `$0` in a statement on a protected table panicked the connection (index −1); a huge `$N` would have sized the parameter plan to N entries | Refuse parameter numbers outside 1..65535 | `TestAnalyzeRejects` (3 cases) and the crasher kept as a fuzz seed |
| Testcontainers run | `TestLeakMongo`: mongodump failed authentication (the URI had no `authSource`, and `--db` changes the default) | Test adds `authSource=admin` and reports mongodump's stderr | The test itself |
| Validation coverage audit | 2 validation errors had no test (null table, null field options) | 7 cases added | `TestValidationErrors` |
| Fresh clone outside `$HOME` | With Colima, bind mounts from outside the home directory are empty, so the demo failed with a confusing database error | `demo.sh` checks the mounts first and explains | Manual: verified the message appears |
| Missing check | AWS KMS against LocalStack had never run | New integration test | `TestKMSLocalStack` |

Fixed earlier, during M6–M8 (before Phase 1):

| Problem | Fix | Test |
| --- | --- | --- |
| MongoDB blind-index lookups scanned the whole collection, because the partial filter `{$type: "string"}` can't be proven from an equality match (19 TPS at 800 ms p50 in the benchmark) | Use `{$exists: true}` | `TestMongoMigrationLifecycle` asserts IXSCAN on `fv_email_bidx` |
| MongoDB backfill and rollback paged with `_id > last`, which MongoDB brackets by type, so documents with ObjectId ids were only reached by extra passes | Restart the paging when a pass runs dry; stop when a pass from the start finds nothing | Lifecycle test asserts rollback needs one pass over mixed int/ObjectId ids |
| MongoDB backfill finished silently after 50 passes while writers bypassed the proxy | Return the same error as PostgreSQL | |
| One unexplained failure of `TestMongoMigrationLifecycle`, seen once (the output was truncated) | Not reproduced in 29 later runs | Recorded here as an open item |

## Deviations from SPEC.md

1. **Name.** CloakQL (a working name) is now **Hedgerow** everywhere except SPEC.md's history.
   The ciphertext prefix `enc:v1:` is unchanged. The PostgreSQL bookkeeping table is
   `field_protection_meta` (MongoDB: a collection of the same name), so it holds no brand.
2. **Demo step 2.** The load script talks to the databases **through the proxy** while
   backfill runs. If it wrote directly, backfill would chase plaintext indefinitely. The app
   itself is repointed in step 3, as specified.
3. **Demo step 5.** The canary is read through the app's `GET /users/{id}`, not the
   search-by-email endpoint, because canary emails are secret (`decoy list` prints keys
   only).
4. **Demo additions.** The demo also checks: that the draft policy holds no values, that a
   user created through the proxy is findable, that a `decrypt_rate_limit` alert arrives,
   that the unique constraint is restored, and that canaries are removed by rollback.
5. **Benchmarks.** Direct runs use the original schema (before `prepare`), so both sides do
   an indexed lookup. pgbench uses the simple protocol, because the protected value must be
   a literal or a bind parameter, not an expression.
6. **MongoDB version.** Docker uses `mongo:8` as specified; native runs also covered
   MongoDB 9.0.
7. **Rollback deletes canaries** unless `--keep-decoys` is given (the spec does not say).
8. **Additions beyond the spec:** `.env.example` (required by ground rule 5 but missing until
   M8), `SECURITY.md`, `CONTRIBUTING.md`, a tag-triggered release workflow (multi-arch image
   to GHCR plus a GitHub release), `tools/mongobench`, and `internal/brand`.

## Open items

- **Colima users** must clone inside their home directory. Docker Desktop shares `/tmp` and
  `/private` and is unaffected. The demo now detects this and says so.
- The single unexplained `TestMongoMigrationLifecycle` failure (above).
- Everything in [limitations.md](limitations.md).
