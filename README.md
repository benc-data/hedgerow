# Hedgerow

**Field-level encryption for PostgreSQL and MongoDB, without changing your app.**

Hedgerow is an open-source (Apache-2.0) proxy, written in Go, that sits between your
applications and PostgreSQL or MongoDB.
It encrypts the fields you choose (emails, SSNs, names, addresses) before they reach
the database, decrypts them on the way back for callers allowed to see them, and keeps
exact-match lookups working through blind indexes. Your app keeps its driver and its SQL or
queries. Only the connection string changes.

Website: [hedgerowdb.com](https://hedgerowdb.com) ·
[How it compares with Acra, CipherStash, MongoDB CSFLE and pgcrypto](docs/comparison.md) ·
[Limitations](docs/limitations.md) ·
[What it can and can't hide (dev.to)](https://dev.to/benc-data/what-a-field-encryption-proxy-can-and-cant-hide-from-your-database-15ac)

- **Dumps and backups show only ciphertext.** `pg_dump`, `mongodump`, replicas and disk
  images never see protected plaintext.
- **Lookups still work.** `WHERE email = $1` and `find({email})` are rewritten to blind
  indexes, and unique constraints carry over.
- **Per-caller views.** The app sees plaintext, analysts see `j***@example.com`, and anyone
  else sees ciphertext.
- **Canaries.** Plant decoy records; reading one through the proxy sends a webhook alert within a second.
- **Limits and audit.** Per-caller decrypt rate limits stop bulk exfiltration, and a JSON
  audit log records who decrypted which fields (names and counts, never values).
- **Migration CLI.** `scan`, `prepare`, `backfill`, `verify` and `rollback` move a live
  database in and out of protection without downtime.

> **Beta.** Hedgerow is a prototype under active development and has not had an independent
> security review. Read [docs/limitations.md](docs/limitations.md) and
> [docs/threat-model.md](docs/threat-model.md) before you use it with real data. Please
> [report issues](https://github.com/benc-data/hedgerow/issues).

Built alongside Claude Code; humans review and own every change.

## Is Hedgerow a fit?

**Good fit:**

- You keep personal data (emails, SSNs, names, addresses) in PostgreSQL or MongoDB and want
  dumps, backups, replicas and database admins to see only ciphertext.
- Several services or an ORM touch that data, and adding encryption code to each one is
  more change than you want.
- Your queries on those fields are exact-match lookups (`=`, `IN`, `find({email})`).
- You want an alert when someone reads planted decoy rows, and masked values for analysts.

**Not a fit (yet):**

- You need ranges, `LIKE`/regex, sorting or aggregates on the protected fields.
- You rely on `COPY`, MongoDB aggregation pipelines, replica sets or sharded clusters for
  protected tables and collections.
- You need software that has had an independent security review.
- Your threat is a compromised application or proxy host: the proxy holds the key.

## Quick start: the demo

You need **Docker** (with the compose plugin). That's all.

```sh
git clone https://github.com/benc-data/hedgerow.git
cd hedgerow
make demo
```

In about a minute (longer on the first run, while images build), the demo:

1. starts PostgreSQL 17, MongoDB 8, an alert sink and a small FastAPI app, and seeds
   1,000 users;
2. runs `scan`, `prepare`, `backfill` and `verify` while a load script creates and reads
   users through the proxy;
3. repoints the app at the proxy by changing only `DATABASE_URL` and `MONGO_URL`, and
   looks users up by email;
4. shows that `pg_dump` and `mongodump` contain only ciphertext;
5. plants canaries, reads one through the app, and shows the alert arriving;
6. queries as an `analytics` user (masked values), then shows bulk decryption blocked by
   the rate limit;
7. shows that the audit log holds no values, then rolls everything back to plaintext.

With Colima, clone inside your home directory: Colima shares only that directory with
containers, and the demo stops with an explanation if it can't see its files.

Each step prints `PASS` or `FAIL`. Run with `KEEP=1 make demo` to leave the stack running
and explore it: the app is at http://127.0.0.1:8000/docs, the alert sink at
http://127.0.0.1:8080/events, the PostgreSQL proxy on `127.0.0.1:6432` and the MongoDB
proxy on `127.0.0.1:27018`. Stop it with `make compose-down`. The demo app and alert sink
have no authentication: they are published on 127.0.0.1 only, so don't expose them.

## Using Hedgerow with your own database

### Install

```sh
# Prebuilt Docker image (linux/amd64 and arm64) with the proxy, CLI and alert sink
docker pull ghcr.io/benc-data/hedgerow:0.1.0-beta.2
docker run --rm --entrypoint hedgerow ghcr.io/benc-data/hedgerow:0.1.0-beta.2 --help

# or build the image yourself
docker build -t hedgerow .

# or from source: Go 1.27+ and a C compiler (pg_query_go uses cgo)
make build        # bin/hedgerow-proxy, bin/hedgerow, bin/alert-sink
```

### 1. Create a key

```sh
hedgerow keygen --provider local --out secrets/root.key     # mode 0600; never commit it
# or wrap it with AWS KMS:
hedgerow keygen --provider aws-kms --key-id <arn> --region <region> --out secrets/root.key.kms
```

Back the key up somewhere safe. **If you lose it, the encrypted data is gone.**

### 2. Find the personal data

```sh
export HEDGEROW_PG_DSN='postgres://admin:...@db:5432/app'      # direct, not via the proxy
export HEDGEROW_MONGO_URI='mongodb://admin:...@mongo:27017/?authSource=admin'
hedgerow scan --sample 1000 --out hedgerow.yaml
```

Review `hedgerow.yaml`. `scan` flags emails, dashed SSNs, phone numbers and card numbers
from sampled values, and names, street addresses, SSNs, driver's licence and passport
numbers from column names (`first`, `last_name`, `address`, `ssn`, `passport`, ...). Add `callers` rules for each database user. See
[docs/policy-reference.md](docs/policy-reference.md).

### 3. Prepare the schema

```sh
hedgerow prepare        # adds <field>__bidx and its index; moves unique constraints onto it
```

### 4. Start the proxy in observe mode and repoint your apps

```sh
export HEDGEROW_PG_CATALOG_DSN='postgres://catalog_reader:...@db:5432/app'
hedgerow-proxy -policy hedgerow.yaml
```

Change your apps' connection strings to the proxy (port 6432 for PostgreSQL, 27018 for
MongoDB, with `directConnection=true`). In observe mode nothing is refused, so watch the
log for `enforce would reject` and fix or exempt those queries.

> **Observe mode does not encrypt anything.** Writes pass through unchanged and are stored
> as plaintext, and reads are not decrypted. Use it only briefly, before `backfill`, and
> switch to `enforce` as soon as the log is quiet.

### 5. Encrypt existing data

```sh
hedgerow backfill       # batches, compare-and-swap, safe alongside live traffic
hedgerow verify         # no plaintext left; a sample decrypts and matches its blind index
```

### 6. Enforce, and lock down

Set `mode: enforce` and restart the proxy. Then make sure **applications can reach the
database only through the proxy**: firewall the database port, restrict `pg_hba.conf`
or MongoDB's `bindIp`, and keep admin access to a separate, audited path. A client that
bypasses the proxy writes plaintext, and lookups will not find those rows.

Also:

- **Turn on TLS for anything beyond localhost.** Without the policy's `tls:` and
  `upstream_tls:` sections, credentials and field values cross the network in the clear on
  both hops. The proxy warns at startup when it listens beyond loopback without TLS. See
  [docs/tls.md](docs/tls.md).
- **Take DDL rights away from application roles.** The proxy refuses DDL on protected tables
  that it cannot model (triggers, renames, schema moves), but changes made directly on the
  database are invisible to it. After schema changes, restart the proxy or wait for the next
  catalog refresh (5 minutes) before relying on new views or partitions being recognised.
- **Keep webhook tokens out of the policy file:** use `alerts.webhook_url_env`.

### 7. Plant canaries

```sh
hedgerow decoy plant --table public.users --count 5
hedgerow decoy plant --collection app.customers --count 5
hedgerow decoy list  --table public.users
```

Canaries look like real rows, even at rest. Anyone who reads one through the
proxy triggers a `canary_read` alert.

### Undo

```sh
hedgerow rollback       # decrypts everything, drops blind indexes, restores types and constraints
```

Stop writers, or switch the proxy to observe mode, before rolling back.

## What works, and what doesn't

| | PostgreSQL | MongoDB |
| --- | --- | --- |
| Insert / update / delete with protected fields | ✅ simple and extended protocol, all pgx modes | ✅ insert, update (`$set`, `$setOnInsert`, `$unset`, replacement), delete, findAndModify, upsert |
| Exact-match lookups | ✅ `=`, `<>`, `IN`, `IS NULL` | ✅ `$eq`, `$ne`, `$in`, `$nin`, `null` |
| Unique constraints | ✅ via the blind index | ✅ via the blind index |
| Ranges, `LIKE`/regex, sort, aggregates on protected fields | ❌ refused | ❌ refused |
| Tested drivers | pgx, psycopg 3 + SQLAlchemy, node-postgres, psql | Go driver, pymongo, Node driver |
| TLS with post-quantum key exchange (X25519MLKEM768) | ✅ clients and PostgreSQL 18 + OpenSSL 3.5 | ✅ clients and MongoDB 9 (MongoDB 8: classical) |

The full list is in [docs/limitations.md](docs/limitations.md).

## How it compares

| | Hedgerow | [Acra](https://github.com/cossacklabs/acra) | [CipherStash Proxy](https://github.com/cipherstash/proxy) | MongoDB CSFLE / Queryable Encryption | pgcrypto |
| --- | --- | --- | --- | --- | --- |
| License | Apache-2.0 | Apache-2.0 (Community Edition) | PolyForm Internal Use (source-available) | Driver feature; automatic encryption needs Enterprise or Atlas | PostgreSQL License |
| Databases | PostgreSQL, MongoDB | PostgreSQL, MySQL (proxy); others through its API | PostgreSQL | MongoDB | PostgreSQL |
| Where encryption happens | Proxy, on the wire | Proxy, or in the app with its SDK | Proxy | Client driver | Inside the database server |
| App code changes | Connection string only | Connection string only in proxy mode | Connection string, plus encrypted column types | Schema map; on Community Server, explicit encrypt calls | Every query that reads or writes the field |
| Key service | Local key file or AWS KMS | Its own key store; KMS options vary by edition | CipherStash ZeroKMS (account needed) | Local, KMIP or cloud KMS | Keys passed to the server in SQL |
| Decoy records that alert | Yes (canaries) | Yes (poison records) | No | No | No |

Hedgerow's niche is an OSI-licensed wire proxy that covers both PostgreSQL and MongoDB
Community Server, with canaries and per-caller views. Acra and CipherStash are more mature,
and CipherStash supports richer queries on encrypted data; check their docs if you need
ranges or text search.

More detail, including when to choose each tool, is in [docs/comparison.md](docs/comparison.md).

## Documentation

- [Policy reference](docs/policy-reference.md)
- [TLS and post-quantum key exchange](docs/tls.md)
- [Threat model](docs/threat-model.md): what is protected, and what the database can
  still learn
- [Security review](docs/security-review.md)
- [Limitations](docs/limitations.md)
- [Comparison with other tools](docs/comparison.md)
- [Benchmarks](docs/benchmarks.md)
- [Real-world test](docs/realworld-test.md): Synthea patient records with a web app, pgweb
  and warehouse queries ([run it yourself](examples/synthea/))
- [SPEC.md](SPEC.md): the build plan
- [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md)

## Development

```sh
make test lint            # unit tests with the race detector, golangci-lint
make integration          # needs Docker (testcontainers), or set HEDGEROW_TEST_PG_DSN / HEDGEROW_TEST_MONGO_URI
make leaktest             # seeds sentinel values and searches logs, audit, alerts and dumps for them
make fuzz FUZZTIME=60s
make bench                # pgbench and a MongoDB load generator, direct versus through the proxy
```

## License

Apache 2.0. See [LICENSE](LICENSE).
