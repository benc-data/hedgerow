# Security review (Phase 2)

An internal, adversarial review of the whole codebase, not just recent changes, carried
out on 2026-12-13 after milestones M0–M8. It is **not** an independent audit (SPEC.md
stretch milestone S5). Every finding below was fixed and has a regression test, unless
marked otherwise. Before each fix, the integration tests were run against the previous
code to confirm they reproduce the problem.

Severity reflects impact on Hedgerow's purpose:

- **High:** plaintext reaches a protected field, or a protected value is disclosed.
- **Medium:** the proxy is easy to take down, or a protected value or secret can reach a
  log or terminal in an error.
- **Low:** defence in depth, or a weakness that needs other access first.

## Findings

| # | Issue | Severity | Fix | Regression test |
| --- | --- | --- | --- | --- |
| 1 | **Views, rules and inheritance children reach a protected table under another name.** `INSERT INTO users_v ...` (a view created directly on the server), an inheritance child or partition, or a table with a rule that copies rows into `users`, stored plaintext in the protected column: the analyzer only knew the protected table's own name. The test reproduced 4 plaintext rows. | High | The catalog now lists every relation that depends on a protected table (views, transitively, via `pg_depend`/`pg_rewrite`; inheritance children and partitions via `pg_inherits`) at startup and on each refresh. Statements naming one are refused with `0A000`. | `TestAnalyzeDependents`, `TestPGHardeningDependents` |
| 2 | **`search_path` could resolve an unqualified name to a protected table outside `public`.** With `crm.contacts` protected and `SET search_path = crm`, `INSERT INTO contacts ...` was treated as `public.contacts` and forwarded in plaintext. | High | An unqualified name that matches a protected table in another schema is refused ("qualify the name"). | `TestAnalyzeSchemaAmbiguity`, `TestPGHardeningSearchPath` |
| 3 | **Dynamic SQL in `DO` blocks and functions.** `DO $$BEGIN EXECUTE 'INSERT INTO us' \|\| 'ers ...'; END$$` never mentions `users`, so the cheap prefilter skipped it unparsed and the plaintext was stored. | High | Statements containing `DO`, `FUNCTION` or `PROCEDURE` are always parsed. Bodies that run dynamic SQL (`EXECUTE`, `dblink*`, `query_to_xml*`, `pg_background*`) are refused while any table is protected. | `TestAnalyzeDynamicSQL`, `TestPGHardeningDynamicSQL` |
| 4 | **MongoDB commands that write into a protected collection from elsewhere.** `$merge: "customers"` (string form), `$out` naming another database, `mapReduce` with `out`, `renameCollection` (either direction), `applyOps`, `cloneCollectionAsCapped`, `create` with `viewOn`, and `explain` on a protected collection were forwarded. | High | Matching on the protected collection's bare name (any database) or full namespace, under every key that names a target. Applied to `aggregate`, `bulkWrite`, `explain`, `mapReduce`, `renameCollection`, `applyOps`, `cloneCollectionAsCapped` and `create`. `explain` on a protected collection is refused. | `TestMentionsCollection`, `TestMongoHardeningRejections` |
| 5 | **Legacy MongoDB opcodes bypassed the rewriter.** `OP_QUERY` commands other than the handshake, and `OP_INSERT`/`OP_UPDATE`/`OP_DELETE`, were forwarded unchanged. MongoDB 6.0+ rejects them itself, but 5.0 and older execute them. | High (≤ 5.0), Low (≥ 6.0) | Only `OP_MSG` and an `OP_QUERY` `hello`/`isMaster` are forwarded; anything else closes the connection. | `TestLegacyQueryOnlyHandshake`, `FuzzLegacyQuery`, `TestMongoHardeningLegacyOpcodes` |
| 6 | **No resource limits on client connections.** No connection cap, no read deadlines (one silent TCP connection held a goroutine and an upstream slot indefinitely), and PostgreSQL message buffers sized from the 4-byte length header up to 1 GiB before any data arrived. A few hundred connections announcing large messages could exhaust memory. | Medium | New `internal/netguard`: per-listener connection cap; handshake, per-message and optional idle deadlines; buffers grow as data arrives; size cap (64 MiB default, 1 MiB during the handshake). Configurable in the optional `limits:` policy section. | `internal/netguard` tests, `TestReadMsgLimits`, `TestPGHardeningLimits`, `TestMongoHardeningLegacyOpcodes` (oversized message) |
| 7 | **A panic in a server-to-client goroutine would crash the proxy.** Recovery covered only the client-side goroutine of each session. | Medium | Both goroutines of every session recover, close that connection only, and log the panic's type, never its value. | `TestRecover` |
| 8 | **CLI errors could print plaintext.** During `rollback`, MongoDB duplicate-key errors quote the key (`dup key: { email: "..." }`), and PostgreSQL data exceptions quote the input (`invalid input syntax for type date: "..."`). These errors reached the terminal. | Medium | `migrate.Scrub` replaces such server messages with the error code before the CLI prints them, keeping the surrounding context. | `TestScrubMongoDuplicateKey`, `TestScrubPostgres` |
| 9 | **The policy reference said observe mode encrypts new writes.** It does not: observe forwards statements unchanged, as SPEC.md specifies, so an operator could store plaintext while believing it protected. | Medium (documentation) | Corrected the policy reference and limitations; the proxy now logs a warning at startup in observe mode. | Doc review |
| 10 | **Webhook URL in logs.** Delivery errors from Go's HTTP client repeat the full URL, which often carries a token. | Low | Errors keep the cause and drop the URL. | `TestWebhookErrorOmitsURL` |
| 11 | **Predictable canary values.** The decoy generator was seeded from the clock. Knowing roughly when decoys were planted, an attacker could regenerate their emails, find those rows' ids by blind-index lookup without decrypting anything (so no alert), and leave them out of an exfiltration. | Low | Seeded from `crypto/rand`. | `TestGeneratorsAreUnpredictable` |
| 12 | **Two protected fields could share keys.** Keys and associated data derive from `<namespace>.<field>`, and MongoDB names may contain dots, so `app.customers`+`address.street` and `app.customers.address`+`street` (or a PostgreSQL table and MongoDB collection both named `public.users`) derive the same keys. | Low | Policy validation refuses such policies (no envelope change). | `TestValidationErrors/key_collision` |
| 13 | **Cached analyses outlived catalog changes.** `INSERT` without a column list is expanded from the catalog. After DDL that reorders columns, a cached expansion could pair values with the wrong columns until restart. | Low | The analysis cache is keyed by catalog generation, so a catalog reload invalidates it. | `TestAnalyzeDependents` (generation change) |
| 14 | **Out-of-range parameter in a blind-index copy** (`UPDATE users SET email = $0`). The Phase 1 fix refused it but left the blind-index path indexing the parameter list at −1 (a recovered panic), or marking the wrong use. Found by `FuzzAnalyze` during this review. | Low | `useParam` returns the recorded use, or nil. | `TestAnalyzeRejects` (2 cases), fuzz seed `8a2d134e05b24e3c` |
| 15 | **Duplicate keys in a MongoDB command.** The rewriter reads the first occurrence of a key such as `u`. MongoDB 9 rejects duplicates itself (`IDLDuplicateField`), but the proxy should not depend on that. | Low | Commands and update/delete statements on protected collections with duplicate keys are refused. | `TestDupKey`, `TestMongoHardeningRejections` |
| 16 | **`$query`-wrapped legacy handshake kept `compression`.** The stripped document was written back after marshalling. The connection failed closed later (on `OP_COMPRESSED`). | Low | Write back before marshalling. | `TestLegacyQueryOnlyHandshake` |

## Reviewed with no change needed

- **Nonces.** 96-bit nonces from `crypto/rand` for every encryption (`crypto.seal`); none are derived, counted or reused. The ~2^32-per-key bound is in limitations.md.
- **Associated data.** `<namespace>.<field>`, so moving a value between fields or tables fails authentication. Swapping between rows of one field is a documented non-goal (threat-model.md). Name collisions are now refused (finding 12).
- **HKDF.** SHA-256, 32-byte uniformly random root key, no salt (RFC 5869 §3.1 allows it for a uniform key). The info strings `enc:v1:<gen>:…`, `canary:v1:<gen>:…` and `bidx:v1:<gen>:…` separate purpose, version and generation.
- **Constant-time comparison.** Blind indexes are compared with `hmac.Equal` (`crypto.BlindIndexEqual`). AES-GCM checks tags in constant time. Canary detection is a second AEAD open, not a comparison. Lookups by blind index happen in the database.
- **Key handling.** The root key is zeroed after derivation. Key files must be mode 0600 and are created with `O_EXCL`. The CLI and proxy print key ids and file paths only.
- **Logs, errors, alerts, metrics.** The proxy logs statement fingerprints (pg_query fingerprints, or `<command> <namespace>` for MongoDB), column names and counts. Rejection reasons name columns and parameter numbers, never values. Metrics are two counters with no labels. Alerts carry no values. The leak tests (`TestLeakPostgres`, `TestLeakMongo`) still pass.
- **Statement and portal caches.** If a row plan is evicted or unknown, the proxy injects its own `Describe` before `Execute`, so results are still decoded. The per-session description cache is capped at 1,000 entries. Rejected statements bind to a server-side statement that raises the error.
- **Mode switches and reconnects.** The mode is fixed per process. Each client connection has its own upstream connection, and a lost upstream closes the client connection. Nothing is retried in plaintext.
- **Indirect writes the analyzer can see.** Multi-statement simple queries, writable CTEs, `INSERT … SELECT`, `ON CONFLICT DO UPDATE`, `MERGE`, SQL `PREPARE`, `COPY`, `CREATE TABLE AS`, rules, views and triggers created through the proxy are all rewritten or refused (`TestAnalyzeIndirectWrites`).

## Residual risks (not fixed)

- **Clients with DDL rights** can route plaintext into a protected table in ways the proxy cannot see, for example with a trigger function created directly on the server. The README's lock-down step removes those rights from application roles.
- **Relations created after the last catalog refresh** (every 5 minutes) are not yet known (finding 1). Restart the proxy after DDL that adds views or partitions.
- **No TLS** on either side yet (Phase 3).
- **Slow-reading clients.** Fixed after the external review (2026-12-14): each write to a client must complete within `limits.message_timeout`, so a client that stops reading loses its connection (`TestGuardWriteDeadline`).

## Automated checks

| Check | Result |
| --- | --- |
| `go test -race ./...` (`make test`) | pass, all 12 packages |
| `golangci-lint` (`make lint`) | 0 issues |
| Integration suite (native PostgreSQL 17 and MongoDB 9) | 29/29 pass (the KMS test needs Docker; it passed on testcontainers in Phase 1) |
| `govulncheck ./...` (golang.org/x/vuln v1.11.0) | No vulnerabilities found |
| Secrets scan of all git history | No secrets found (see below) |
| Fuzzing, 10 minutes per target | 5 targets, no crash after fixing finding 14 (see below) |

### Secrets scan

gitleaks could not be run in this environment, so the scan used `git log --all -p` with
patterns for AWS access keys, private key blocks, GitHub, Slack and Google tokens,
base64 strings of key length, and password/secret/token assignments. It also listed every
file ever committed with a key-like name (`*.key`, `*.pem`, `.env`, `secret`,
`credential`, `id_rsa`). There were no matches apart from commit hashes. Commits carried
the author's personal email address, which was rewritten to a GitHub no-reply address
before publishing. Run `gitleaks git .` as well before a production release.

### Fuzzing

Each target ran for 10 minutes (`-fuzztime 10m`, 2 workers each, all five at once on an
Apple M1). Two targets are new in this phase.

| Target | What it exercises | Executions | Result |
| --- | --- | --- | --- |
| `FuzzParseEnvelope` | `enc:v1:` envelope parser | 34,831,245 | no crash |
| `FuzzParseOpMsg` | OP_MSG parse, re-encode and filter rewrite | 8,592,034 | no crash |
| `FuzzLegacyQuery` (new) | OP_QUERY handshake filter: only hello/isMaster may pass | 10,025,672 | no crash |
| `FuzzPGWire` (new) | startup packet, message framing and size limits, pgproto3 decoders | 4,814,546 | no crash |
| `FuzzAnalyze` | SQL analysis and rewrite | 5,658,697 | **crash after 24 s** (finding 14); no crash in 10 minutes after the fix |

The crasher is kept in `internal/pg/testdata/fuzz/FuzzAnalyze/` and runs with every
`make test`.

## Automated second review (2026-12-14)

A second code review (25 items) was produced by an AI coding agent and arrived with PR #1,
which was merged: it moved demo and test SSNs to the never-issued 900 area and hardened
`.gitignore`/`.dockerignore`. Like the review above, it is not an independent audit.
Each review item was checked against the code, with a test that failed before the fix where
one could be written.

| # | Item | Verdict | Outcome |
| --- | --- | --- | --- |
| 1 | Fail-open if the parser diverges | Partly right | Statement types the walker did not model were forwarded. Now default deny: an unmodelled statement naming a protected table is refused (`TestAnalyzeDefaultDeny`, `TestPGDefaultDeny`), with an allowlist for locks, indexes, grants, `TRUNCATE`, `DROP` and maintenance. `ALTER TABLE` and renames that touch protected columns are refused. |
| 2 | MongoDB caller identity from unauthenticated fields | **Confirmed, high** | A client authenticated as `analytics` could claim `app_rw` in `hello.saslSupportedMechs` (or an unfinished `saslStart`) and read plaintext. Identity is now taken only from a SCRAM conversation the server reports as done, and a second login as a different user closes the connection (`TestMongoCallerSpoofing`, `TestAuthConversation`). |
| 3 | CTE / subquery / `UNION ALL` results skip decryption | Partly right | CTEs, subqueries, `LATERAL` and aliases were decrypted. `UNION ALL` and whole-row references (`SELECT u FROM users u`, `to_json(u)`) returned envelopes to plaintext callers, skipping canary alerts, the limit and audit. Both are now refused (`TestPGDerivedResults`). |
| 4, 22 | TLS off by default; lock-down omits TLS | Right | README lock-down now requires TLS beyond localhost. The proxy warns at startup when a listener or upstream leaves the machine without TLS. |
| 5 | Observe mode stores plaintext | Right (by design, SPEC.md) | The startup warning already existed. README now says so prominently. |
| 6 | Webhook URL with token in the policy file | Right | New optional `alerts.webhook_url_env` (additive; `webhook_url` unchanged). |
| 7 | Webhook follows redirects; body not drained | Right | Redirects are not followed; up to 64 KiB of the body is drained (`TestWebhookDoesNotFollowRedirects`). |
| 8 | Rate limit does not abort the transaction | Right | Documented in limitations. |
| 9 | `SET ROLE` ignored | Right, fails safe | The proxy view stays that of the login user, so a role switch never widens it. Documented in the threat model. |
| 10 | Catalog refresh every 5 minutes | Right (already documented) | README lock-down now covers DDL rights and refresh timing. |
| 11 | Prefilter is substring based | Partly right | A miss needs an object created outside the proxy since the last refresh. Documented. |
| 12 | Unbounded limiter map; cache size | Half wrong | The limiter is keyed by policy rule name, so it is bounded. The analysis cache now skips statements over 64 KiB (`TestAnalyzeCacheSkipsLargeStatements`). |
| 13 | Catalog rows not closed | Right | `defer rows.Close()`. |
| 14 | No write deadlines | Right | Client writes are bounded by `limits.message_timeout` (`TestGuardWriteDeadline`). |
| 15 | testcontainers in the main module | Cosmetic | Not in any built binary; no change. |
| 16 | Webhook may target link-local addresses | Not a vulnerability | The URL is operator configuration, not client input. |
| 17 | No copyright line | Right | `NOTICE` added; the license text is unchanged. |
| 18 | `cmd/*` untested | Partly | The new address helpers have tests; `run()` exits the process on any listener error. |
| 19 | Demo alert sink binds all interfaces | Right | Defaults to `127.0.0.1:8080`; compose passes `0.0.0.0` inside the container. |
| 20 | Demo app has no auth | Right (demo only) | README says not to expose it. |
| 21 | `GenerateLocal` leaves the key in memory | Right (minor) | Buffers are cleared after writing. |
| 23 | No `govulncheck` in CI | Right | CI job added. |
| 24 | Old protobuf | Right | Updated to v1.36.12; parser tests pass. |
| 25 | `alert_and_block` retry storms | Right (documented) | Limitations now say to expect an alert burst. |

A code of conduct was added (item 22).
