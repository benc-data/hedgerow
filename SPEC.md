# Database protection proxy: prototype build plan

Dec 13, 2026 · @Benjamin Cunningham

## Overview and prototype scope

Build **Fieldveil**, an open-source proxy that sits between apps and PostgreSQL or MongoDB. It encrypts configured fields, keeps exact-match lookups working, and alerts when a decoy record is read. The prototype is done when `make demo` runs the scenario below end to end.

Fieldveil is a working name. It appears only in the Go module path, binary names and docs; the ciphertext prefix is name-neutral, so a rename never touches stored data.

How to use this plan: export this doc as Markdown, save it as `SPEC.md` in an empty Git repository, and open Claude Code there. The last section has the prompts to give it.

### The demo the prototype must pass

1. A sample web app creates users and looks them up by email through the proxy, on PostgreSQL and on MongoDB, with no Fieldveil-specific code.
2. A `pg_dump` and a `mongodump` taken directly from the databases show only ciphertext in protected fields.
3. The migration CLI converts an existing plaintext table and collection while the app keeps running, and `rollback` restores the plaintext.
4. Reading a canary record sends a webhook alert within one second. An analytics user sees masked values, and bulk decryption above a set limit is blocked.
5. An audit log records every decryption without ever containing a protected value.

### In scope

- PostgreSQL 16 and 17 over the simple and extended query protocols, tested with psql, pgx, psycopg 3 (including SQLAlchemy) and node-postgres.
- MongoDB 7 and 8, standalone or with `directConnection=true`, over OP\_MSG, tested with the official Go, Python and Node drivers.
- Protection of text and string fields only.
- Field encryption, blind-index equality lookups, masking, per-caller rules, canary records, webhook alerts, an audit log and the migration CLI.
- A local key file, plus AWS KMS behind the same interface.

### Out of scope for the prototype

When a query needs something below on a protected field, the proxy rejects it with a clear error and never forwards it unprotected.

- TLS termination (plain TCP on a private Docker network; stretch milestone S1).
- MySQL, DynamoDB, SQL Server and Redis.
- `LIKE`, ranges, `ORDER BY`, `GROUP BY`, joins, arithmetic and functions on protected fields.
- Protected fields that aren't text: dates, numbers and JSON.
- MongoDB aggregation pipelines and change streams on protected collections, and replica-set host discovery.
- Honeywords, per-person keys, splitting values across locations, high availability and an admin UI.

## Architecture and tech stack

Two Go binaries share one set of internal packages: `fieldveil-proxy` handles live traffic, and `fieldveil` (the CLI) handles scanning, migration and decoys. Both read the same policy file and key provider.

```text
  app (unchanged) ──SQL / OP_MSG──► fieldveil-proxy ──► PostgreSQL or MongoDB
                                       │   │   │          (stores ciphertext + __bidx)
             key provider ◄── root key ─┘   │   └──► audit log (JSON lines, no values)
             (local file or AWS KMS)         └──────► alert sink (webhook, Slack-compatible)

  fieldveil CLI ── scan | prepare | backfill | verify | rollback | decoy | keygen ──► databases (direct)
```

The proxy keeps one upstream connection per client connection. It is stateless apart from in-memory caches: the catalog map, parsed-statement cache and prepared-statement plans.

| Component | Choice | Why |
| --- | --- | --- |
| Language | Go, current stable release | Single static binary, strong networking and crypto in the standard library |
| PostgreSQL wire protocol | `github.com/jackc/pgx/v5/pgproto3` | Encodes and decodes every frontend and backend message |
| SQL parsing and rewriting | `github.com/pganalyze/pg_query_go`, latest major version | PostgreSQL's own parser, with AST deparse and query fingerprints; needs cgo |
| MongoDB wire protocol | OP\_MSG framing written in-house, BSON from `go.mongodb.org/mongo-driver/v2/bson` | OP\_MSG is small; FerretDB's Apache 2.0 wire code is a reference for edge cases |
| Cryptography | Go standard library (`crypto/aes`, `crypto/cipher` GCM, `crypto/hmac`, `crypto/sha256`, `crypto/rand`) and `golang.org/x/crypto/hkdf` | No custom primitives |
| AWS KMS | `github.com/aws/aws-sdk-go-v2/service/kms`, tested against LocalStack | First real key-manager integration |
| Config | `gopkg.in/yaml.v3` plus validation in code | Readable policy file with clear errors |
| CLI | `github.com/spf13/cobra` | Subcommands and help text |
| Fake data for canaries | `github.com/brianvoe/gofakeit` (MIT) | Plausible names and addresses |
| Logging | `log/slog` with JSON output | Structured, easy to scrub |
| Tests | Go `testing`, fuzzing, `github.com/testcontainers/testcontainers-go` | Real PostgreSQL and MongoDB in tests |
| Demo app | Python FastAPI with SQLAlchemy (psycopg 3) and pymongo | Proves common ORMs and drivers work unchanged |

## Repository layout and ground rules

Use this layout so each milestone lands in predictable places.

```text
fieldveil/
  cmd/
    fieldveil-proxy/main.go     # proxy entry point
    fieldveil/main.go           # CLI: scan, prepare, backfill, verify, rollback, decoy, keygen
  internal/
    policy/                   # policy.yaml types, loading, validation
    crypto/                   # envelope, key derivation, blind index, masking
    keys/                     # KeyProvider interface: local file, AWS KMS
    pg/                       # PostgreSQL proxy: session, catalog, rewrite, results
    mongo/                    # MongoDB proxy: OP_MSG, handshake, rewrite, results
    access/                   # per-caller rules and rate limits
    decoy/                    # canary generation and detection
    alert/                    # webhook and log alert sinks
    audit/                    # JSON-lines audit writer
    migrate/                  # scan, prepare, backfill, verify, rollback (pg + mongo)
  deploy/docker-compose.yml   # postgres, mongo, proxy, alert sink, demo app
  demo/                       # FastAPI app, seed data, demo.sh
  test/integration/           # testcontainers tests and the driver matrix
  docs/                       # threat-model.md, policy-reference.md, limitations.md, benchmarks.md
  CLAUDE.md  SPEC.md  README.md  LICENSE (Apache-2.0)  Makefile  .github/workflows/ci.yml
```

### Ground rules (copy into CLAUDE.md)

1. **No plaintext or keys in output.** Never log, print, return in an error, or put in an alert any protected value, key material or blind-index key. Log table, column and row counts only.
2. **No home-made cryptography.** Use the Go standard library and `golang.org/x/crypto`. Nonces come from `crypto/rand`; key comparisons use `hmac.Equal`.
3. **Fail closed.** If a query touches a protected field in a way the proxy can't handle, return a proper database error to the client and keep the session usable. Never forward it unprotected.
4. **Tests with every change.** Unit tests for each package. Any protocol or rewrite change also gets an integration test against a real database through testcontainers.
5. **No secrets in the repo.** Commit `.env.example` only; `make keygen` creates a local key outside version control.
6. **One milestone at a time.** Finish its acceptance checks, update `docs/limitations.md` with anything found, then stop.
7. **Before calling a task done**, run `make test lint` and the milestone's acceptance checks, and paste the results.
8. **Keep the proxy stateless.** Configuration lives in the policy file; caches stay in memory.

## Policy file

One YAML file drives the proxy and the CLI. Validate it fully at startup and refuse to start on any error, naming the line and field.

```yaml
version: 1
mode: enforce            # observe = forward everything, log what enforce would reject; enforce = protect

keys:
  provider: local        # local | aws-kms
  local:
    root_key_file: ./secrets/root.key      # 32 random bytes, base64; file mode must be 0600
  aws_kms:
    key_id: alias/fieldveil-root
    wrapped_root_key_file: ./secrets/root.key.wrapped

alerts:
  webhook_url: http://alert-sink:8080/hook   # Slack-compatible JSON {"text": ...}
  on_canary: alert         # alert | alert_and_block

audit:
  path: /var/log/fieldveil/audit.jsonl

canary:
  email_domain: canary.example.org   # a domain you control; never a real person's address

callers:                   # keyed by database user name
  app_rw:      { default: plaintext, max_decrypts_per_minute: 6000, on_limit: block }
  analytics:   { default: masked, fields: { public.users.ssn: ciphertext } }
  "*":         { default: ciphertext }

postgres:
  listen: 0.0.0.0:6432
  upstream: postgres:5432
  catalog_dsn_env: FIELDVEIL_PG_CATALOG_DSN    # read-only login used to load table metadata
  tables:
    public.users:
      primary_key: id
      columns:
        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:       { encrypt: true, mask: last4 }
        full_name: { encrypt: true, mask: initials }

mongo:
  listen: 0.0.0.0:27018
  upstream: mongo:27017
  collections:
    app.customers:
      fields:
        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        address.street: { encrypt: true, mask: redact }
```

| Field option | Values | Effect |
| --- | --- | --- |
| `encrypt` | `true` | Store the value as an envelope string; decrypt on read |
| `blind_index` | `true` or `false` | Maintain `<field>__bidx` so `=`, `<>` and `IN` lookups work; uniqueness moves to this column |
| `normalize` | `none`, `lower_trim`, `digits_only` | Applied before hashing so `A@B.com` and ` a@b.com  ` match |
| `mask` | `email`, `last4`, `initials`, `redact` | What callers with a `masked` rule see |
| Caller `default` | `plaintext`, `masked`, `ciphertext` | Per-caller view, overridable per field |
| `max_decrypts_per_minute` and `on_limit` | integer; `block` or `alert` | Token bucket per caller across all connections |

## Cryptography and keys

One 256-bit root key comes from the key provider. Every other key is derived from it with HKDF-SHA256, so the prototype stores no per-column key material.

### Key derivation

| Key | HKDF info string | Used for |
| --- | --- | --- |
| Field key | `enc:v1:<gen>:<namespace>.<field>` | AES-256-GCM encryption of one field |
| Canary key | `canary:v1:<gen>:<namespace>.<field>` | Encrypting canary values, so they look identical at rest |
| Blind-index key | `bidx:v1:<gen>:<namespace>.<field>` | HMAC-SHA256 for equality lookups |

`<namespace>` is `schema.table` for PostgreSQL and `db.collection` for MongoDB. `<gen>` is the key generation, 1 for the prototype; rotation later adds generation 2 and re-encrypts.

### Envelope format

```text
enc:v1:<base64url( gen [1 byte] | nonce [12 bytes] | ciphertext + GCM tag )>
```

- AAD is the UTF-8 string `<namespace>.<field>`, so a ciphertext copied into another column fails to decrypt.
- The envelope does not say whether it is a canary. To decrypt, try the field key; if authentication fails, try the canary key. Success there is a canary hit. Failure with both is a tamper error: return an error, never garbage.
- A value without the `enc:v1:` prefix is plaintext still waiting for backfill. Pass it through unchanged and count it in metrics.
- Random 96-bit nonces are fine for the prototype's volumes because every field has its own key. Record the per-key limit in `docs/limitations.md`.

### Blind index

`<field>__bidx` = lowercase hex of the first 16 bytes of HMAC-SHA256(blind-index key, normalize(value)). Canary rows use the normal blind-index key so nothing distinguishes them at rest. Equal values produce equal indexes, which reveals how often a value repeats; document this in `docs/threat-model.md`.

### Key providers

```go
type KeyProvider interface {
    RootKey(ctx context.Context) ([]byte, error) // called once at startup; result held in memory only
}
```

- **local:** reads a base64 file and refuses to start unless the file mode is 0600. `fieldveil keygen` writes it.
- **aws-kms:** `fieldveil keygen --provider aws-kms` calls `GenerateDataKey` and saves only the wrapped key; the proxy calls `Decrypt` at startup. Test against LocalStack.

### Masking

| Mask | Example input | Output |
| --- | --- | --- |
| `email` | `jane.doe@example.com` | `j***@example.com` |
| `last4` | `123-45-6789` | `***-**-6789` |
| `initials` | `Jane Doe` | `J. D.` |
| `redact` | anything | `[redacted]` |

## PostgreSQL proxy design

The proxy relays bytes untouched until authentication finishes, then decodes every message with `pgproto3`. It rewrites statements that touch protected columns and decrypts results using the column identity PostgreSQL already sends.

### Connection lifecycle

1. Accept TCP. If the first packet is `SSLRequest`, answer `N` (no TLS in the prototype; libpq clients using `sslmode=prefer` then continue in plain text). If it is `CancelRequest`, forward it on a new upstream connection and close.
2. Forward the `StartupMessage` and record its `user` and `database` parameters. The `user` selects the caller rule.
3. Relay authentication messages byte for byte until the first `ReadyForQuery`. SCRAM works through a plain relay because channel binding needs TLS.
4. From then on, read client messages with `pgproto3.Backend` and server messages with `pgproto3.Frontend`, transforming them as below.

### Catalog

At startup, and every 5 minutes, log in with the read-only catalog login and build a map from (table OID, column number) to policy field, for both protected columns and their `__bidx` columns. Refuse to start if a policy column is missing or a `__bidx` column doesn't exist while `mode: enforce`.

### Reading results

- On `RowDescription`, mark each field whose table OID and column number match a protected column, and each `__bidx` column.
- On every `DataRow`, decrypt marked fields (text format, or binary format for text types) and apply the caller's rule: plaintext, masked or ciphertext. Values without the envelope prefix pass through.
- Remove `__bidx` fields from both `RowDescription` and `DataRow`, so `SELECT *` looks the same to the app as before.
- A result field with table OID 0 that was computed from a protected column, such as `lower(email)`, can't be decrypted. Statement analysis must reject it before it runs.
- Count decrypted values per statement for the audit log and the caller's rate limit.

### Rewriting statements

Parse each statement with `pg_query_go` and walk the AST. Cache the result by SQL text (an LRU of 10,000 entries), because ORMs repeat the same statements.

| Pattern on a protected column | Action |
| --- | --- |
| `INSERT ... VALUES` (literal or parameter) | Encrypt the value; add the `__bidx` column and its value |
| `UPDATE ... SET col = value` | Encrypt; also set `__bidx` |
| `WHERE col = v`, `col <> v`, `col IN (...)`, `col IS NULL` | Rewrite to the `__bidx` column with HMAC values (`IS NULL` unchanged) |
| Column in the `SELECT` list or `RETURNING` | Leave it; results are decrypted on the way back |
| `LIKE`, `<`, `>`, `BETWEEN`, `ORDER BY`, `GROUP BY`, `DISTINCT`, joins, function arguments, `COPY` | Reject with SQLSTATE `0A000` and a message naming the column |

Deparse the edited AST and forward the new SQL. In `mode: observe`, forward the original SQL unchanged and log what `enforce` would have done.

### Extended protocol details

- On `Parse`, rewrite the SQL and store a parameter plan under the statement name, including the unnamed statement: for each `$n`, either encrypt for field X, compute the blind index for field X, or leave it alone.
- A blind-index value for an inserted parameter needs a new parameter. Rewrite `VALUES ($1)` to `VALUES ($1, $2)` with `$2` feeding `__bidx`. On `Bind`, append the computed value. On `ParameterDescription` replies, drop the added parameters so the client sees the counts it expects.
- On `Bind`, apply the plan to parameter values. Reject binary-format parameters for protected fields unless the type is text.
- Pass `Describe`, `Execute`, `Close`, `Flush` and `Sync` through, keeping per-connection maps of statements and portals.

### Errors the proxy raises itself

Let PostgreSQL raise the error itself, so the transaction state seen by the client and the server never drifts apart. Replace a rejected statement with `DO $$BEGIN RAISE EXCEPTION USING ERRCODE = '0A000', MESSAGE = 'fieldveil: <reason naming the column>'; END$$` and forward that. The server then sends the `ErrorResponse`, marks any open transaction as failed and sends the correct `ReadyForQuery`.

- Simple query: substitute the statement text.
- Extended query: substitute it in `Parse` and send the server a `Bind` with zero parameters in place of the client's. Answer the client's `Describe` with its original parameter count, so drivers don't fail on a count mismatch before the real error arrives.

## MongoDB proxy design

The MongoDB proxy parses OP\_MSG commands, rewrites those that touch protected collections, and decrypts cursor batches on the way back. Commands on other collections pass through untouched.

### Connection and handshake

1. Accept TCP and open one upstream connection. Read the 16-byte message header, then the body.
2. Handle opcode 2013 (OP\_MSG). Pass legacy OP\_QUERY handshakes through, applying the same `hello` edits. If opcode 2012 (OP\_COMPRESSED) ever appears, close the connection with a logged error.
3. On `hello` or `isMaster`, delete the `compression` field from the request so the server never agrees to compress.
4. Pass `saslStart`, `saslContinue` and `speculativeAuthenticate` through untouched. Read the user name from the SCRAM client-first message (`n=<user>`) to pick the caller rule.
5. Document that clients must connect to a standalone server or use `directConnection=true`. Otherwise drivers discover replica-set members and connect to them directly, bypassing the proxy.

### OP\_MSG parsing

An OP\_MSG has flag bits, one kind-0 section (the command document) and any number of kind-1 sections (document sequences such as `documents` or `updates`). Drivers use kind-1 sequences for bulk writes, so treat them exactly like the matching array field. Preserve `requestID` and set `responseTo` on replies. If `moreToCome` is set on a write to a protected collection, reject it: an unacknowledged write can't report an error.

### Commands on protected collections

| Command | Handling |
| --- | --- |
| `insert` | Encrypt protected paths in each document; add `<path>__bidx` siblings |
| `update` | Rewrite the filter; encrypt values under `$set` and `$setOnInsert`; `$unset` also unsets `__bidx`; transform replacement documents |
| `delete` | Rewrite the filter |
| `find` | Rewrite the filter; reject a `sort` on a protected path; decrypt `cursor.firstBatch` and remember the cursor ID's namespace |
| `getMore` | Decrypt `cursor.nextBatch` using the remembered namespace |
| `findAndModify` | Rewrite query and update; decrypt `value` |
| `count`, `distinct`, `aggregate` | Reject when the collection has protected fields (prototype) |

### Filter rewriting

- `{f: v}`, `{f: {$eq: v}}` and `{f: {$ne: v}}` become the same shapes on `f__bidx` with the HMAC of `v`.
- `{f: {$in: [...]}}` maps every element; `$and`, `$or` and `$nor` are rewritten recursively.
- Any other operator on a protected path, such as `$regex`, `$gt` or `$exists`, is rejected.
- Protected values must be strings. Dotted paths into sub-documents are supported; arrays of sub-documents are not, so reject them.

### Results and errors

In every returned document, decrypt protected paths, apply the caller's rule and remove `__bidx` fields. The proxy's own errors are an OP\_MSG reply of `{ok: 0, errmsg: "<reason naming the field>", code: 2, codeName: "BadValue"}`.

## Migration CLI

The `fieldveil` CLI converts a live database in place and can always undo it. It connects directly to the database with the same key provider as the proxy. Every command is idempotent and resumable, and none ever prints a sampled or protected value.

| Command | PostgreSQL | MongoDB |
| --- | --- | --- |
| `keygen` | Writes the local root key (mode 0600) or a KMS-wrapped key | Same |
| `scan --sample 1000 --out policy.yaml` | Samples text columns and flags emails, US SSNs, phone numbers, card numbers (Luhn-checked) and name-like column names; writes a draft policy with match rates as comments | Samples string fields across documents, same detectors |
| `prepare` | Records original types and constraints in a `fieldveil_meta` table; widens protected columns to `text`; adds `<col>__bidx text`; builds bidx indexes `CONCURRENTLY`; moves any unique constraint from the column to its bidx index | Creates an index on each `__bidx` path, unique where the original index was |
| `backfill --batch 500 --pause 50ms` | Loops over rows whose value lacks the `enc:v1:` prefix, in primary-key order; each update applies only if the value still equals what was read | Same, by `_id`, with the old value in the update filter |
| `verify` | Counts remaining plaintext (must be 0); decrypts a random sample and checks each bidx matches | Same |
| `rollback` | Decrypts everything, drops bidx columns and indexes, restores types and constraints from `fieldveil_meta` | Decrypts everything, drops `__bidx` fields and indexes |
| `decoy plant / list / remove` | Inserts or removes canary rows (next section) | Same for documents |

Long-running commands print progress as rows done, rows remaining and rate, so a long backfill can be watched.

### Order on a live system

1. Run `scan`, review the draft policy, and start the proxy with `mode: observe`. Point the app's connection string at the proxy.
2. Watch the log for a few days of normal traffic: it lists every query `enforce` would reject. Fix or accept each one.
3. Run `prepare`, then switch to `mode: enforce`. New writes are encrypted; reads handle a mix of plaintext and ciphertext.
4. Run `backfill`, then `verify`.
5. Lock down by hand: remove the app's direct database credentials so only the proxy can connect. The README must walk through this step.

## Decoys, alerts, audit log and access rules

Decoys exist to detect theft, not to hide real data, so a handful per table is enough. Every decoy must be one whose use you can see.

### Canary records

- `fieldveil decoy plant --table public.users --count 5` (or `--collection app.customers`) inserts realistic fake rows. Non-protected required columns get plausible values from gofakeit.
- Protected values are encrypted with the **canary key**; blind indexes use the normal key. In a dump, canary rows are indistinguishable from real ones.
- Generated values must never belong to a real person: emails on the policy's `canary.email_domain`, phone numbers in the 555-0100 to 555-0199 range reserved for fiction, and SSN-shaped values with an area number the SSA never issues, such as 666.
- Nothing records which rows are canaries. The proxy recognises them only because they decrypt with the canary key.

### Alerts

- When a value opens only with the canary key, emit an event with the time, caller, client address, namespace, field and the statement's fingerprint (from `pg_query` for SQL; the command name and namespace for MongoDB). Never include values.
- Send it to the webhook as Slack-compatible JSON (`{"text": "..."}`) and to the log, without blocking the query path: use a buffered channel with a background sender and retries.
- `on_canary: alert` returns the decrypted fake value so an intruder isn't tipped off; `alert_and_block` also closes the connection.

### Audit log

Write one JSON line per statement that decrypted anything: time, caller, client address, database, namespace, fields, values decrypted, canary hits and statement fingerprint. Never write values. Leave rotation to the log shipper.

### Per-caller rules and rate limits

- Rules are keyed by database user name, taken from the startup message or SCRAM user. Unknown users fall back to the `"*"` rule, which defaults to ciphertext.
- `max_decrypts_per_minute` is a token bucket per caller across all their connections. On `block`, the proxy returns an error for the statement and logs it; on `alert`, it serves the data and sends an alert.

### Not in the prototype: honeywords

Honeywords need the app's login code to check a password against several stored hashes, so they can't be fully drop-in. Note them as a later milestone in `docs/limitations.md`.

## Milestones

Build in this order; each milestone ends with its acceptance checks passing in CI. Sizes are relative (S, M, L), not time estimates. PostgreSQL comes first because it is the largest audience and the hardest protocol work.

### M0. Scaffold (S)

- [ ] Go module, `Makefile` targets `build`, `test`, `lint`, `keygen`, `demo`; `golangci-lint`; GitHub Actions CI.
- [ ] `deploy/docker-compose.yml` with PostgreSQL 17, MongoDB 8 (standalone), a tiny alert-sink web server that prints what it receives, and placeholders for the proxy and demo app.
- [ ] `CLAUDE.md` from the ground rules, `LICENSE` (Apache-2.0), empty `docs/` files.

Acceptance: `make test lint` passes locally and in CI; `docker compose up` starts both databases.

### M1. Crypto, keys and policy (M)

- [ ] Envelope encrypt and decrypt, HKDF key derivation, canary trial decryption, blind index with normalizers, masks.
- [ ] Policy loading and validation with errors that name the line and field.
- [ ] Key providers: local file (with the 0600 check) and AWS KMS against LocalStack.

Acceptance: unit tests cover round trips, tampering, AAD mismatch, canary detection, bidx determinism and normalization, every mask and every validation error; a fuzz test on envelope parsing runs 60 seconds without a crash.

### M2. PostgreSQL pass-through (M)

- [ ] Listener, `SSLRequest` and `CancelRequest` handling, auth relay, message decoding with `pgproto3`, structured logging of message types (never contents).

Acceptance: psql, pgx, psycopg 3 and node-postgres connect with SCRAM through the proxy and run queries; `pgbench` runs 60 seconds with no errors; query cancel works.

### M3. PostgreSQL protection (L)

- [ ] Catalog map, result decryption and `__bidx` removal, caller rules.
- [ ] Statement analysis and rewriting for simple and extended protocols, the parameter plans, and the error state machine.
- [ ] `observe` and `enforce` modes.

Acceptance: an integration test matrix covers `INSERT`, `SELECT`, `UPDATE` and `DELETE` with literals and parameters, `=`, `<>`, `IN`, `RETURNING`, `SELECT *`, transactions, and every rejected pattern (SQLSTATE `0A000`, session still usable afterwards). A direct connection shows only ciphertext in protected columns. The SQLAlchemy demo app works unchanged.

### M4. PostgreSQL migration CLI (M)

- [ ] `scan`, `prepare`, `backfill`, `verify`, `rollback`, `keygen`.

Acceptance: on a seeded 100,000-row table with the demo app writing at the same time, backfill finishes, `verify` passes, no concurrent update is lost, and `rollback` restores every original value, type and constraint.

### M5. Decoys, alerts, audit and limits (M)

- [ ] `decoy plant/list/remove`, canary detection, webhook sender, audit writer, token-bucket limits.

Acceptance: reading a canary row reaches the alert sink within one second with no protected value in the payload; the analytics user sees masked values; exceeding the limit blocks; the leak test (next section) passes.

### M6. MongoDB proxy and protection (L)

- [ ] OP\_MSG framing, handshake edits, SCRAM user capture, the command table, filter rewriting, cursor tracking, errors.

Acceptance: the Go, Python and Node drivers work with `directConnection=true` for `insertOne`, `insertMany`, `find` with `getMore`, `updateOne` with `$set`, `findOneAndUpdate` and `deleteOne`; rejected operations return `ok: 0`; `mongodump` shows only ciphertext.

### M7. MongoDB migration and decoys (M)

- [ ] Every CLI command and decoy feature for MongoDB.

Acceptance: the same checks as M4 and M5, on a 100,000-document collection.

### M8. Demo, docs and benchmarks (S)

- [ ] `make demo` (next section), README quick start including the lock-down step, `docs/threat-model.md`, `docs/limitations.md`, `docs/benchmarks.md`.

Acceptance: someone with only Docker installed can run `make demo` and see all five demo outcomes.

### Stretch milestones

- [ ] S1: TLS toward clients (certificate in config) and `verify-full` TLS to the database.
- [ ] S2: Per-person data keys, so deleting one key erases one person's data.
- [ ] S3: Honeywords for password-hash columns.
- [ ] S4: MySQL protocol support.
- [ ] S5: An independent security review before any public 1.0.

## Testing, demo, benchmarks and Claude Code prompts

The single most important test is the leak test: no protected value may appear anywhere it shouldn't.

### Tests

- **Unit tests** in every package; **fuzz tests** for the envelope parser, the OP\_MSG parser and `pgproto3` message handling.
- **Integration tests** with testcontainers for every rewrite pattern and every rejected pattern, on both databases.
- **Driver matrix**, run in CI from the demo container: psycopg 3 with SQLAlchemy, node-postgres, pgx, pymongo, the Node MongoDB driver and the Go MongoDB driver.
- **Leak test:** seed sentinel strings such as `LEAKCHECK-7f3a` into protected fields, run the whole suite, then search the proxy logs, audit log, alert payloads and direct database dumps. Any sentinel found fails the build.

### `make demo`

1. Start PostgreSQL, MongoDB, the alert sink and the demo app pointed directly at the databases; seed 1,000 users.
2. Run `scan`, `prepare`, `backfill` and `verify` while a load script keeps creating and reading users.
3. Repoint the app to the proxy by changing only `DATABASE_URL` and `MONGO_URL`; show that lookups by email still work.
4. Run `pg_dump` and `mongodump` and print a protected column: ciphertext only.
5. Plant canaries, read one through the app's search endpoint, and show the alert arriving at the sink.
6. Query as the `analytics` user (masked values), then exceed `app_rw`'s limit (blocked).
7. Run `rollback` and show plaintext restored.

### Benchmarks

Use `pgbench` with a custom script (insert a user; select by email) at 16 clients for 60 seconds, through the proxy and directly. Do the same for MongoDB with a small Go load generator. Record TPS and p50 and p95 latency in `docs/benchmarks.md`. Measure first; treat a few milliseconds of added p95 latency on localhost as the prototype's target, not a promise.

### Prompts for Claude Code

**Kickoff** (first session):

```text
Read SPEC.md. Create CLAUDE.md from the "Ground rules" section, then complete milestone M0 only.
Run its acceptance checks, show me the output, and stop.
```

**Each milestone** (one fresh session per milestone, using plan mode first):

```text
Implement milestone M<n> from SPEC.md.
1. Write a short plan: files to add or change, tests to write, open questions. Wait for my OK.
2. Implement with tests. Follow CLAUDE.md strictly.
3. Run `make test lint` and every M<n> acceptance check; paste the results.
4. Add any new limitation to docs/limitations.md. Do not start the next milestone.
```

**Security review** (after each milestone):

```text
Review this milestone's diff as a hostile security reviewer. Look for: protected values or keys in logs,
errors or alerts; any path that forwards a query touching a protected field without protection; nonce
or key reuse; protocol state bugs after errors; panics on malformed input. Fix what you find, add a test
for each, and list the findings.
```

**When a driver breaks:**

```text
<driver> fails through the proxy with: <error>. Capture the message sequence with debug logging
(message types only), compare it with a direct connection, find the first divergence, fix it, and add
the case to the driver matrix.
```

Commit after every milestone so any session can be rolled back.
