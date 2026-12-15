# How Hedgerow compares

Several tools encrypt individual database fields so that dumps, backups and database
admins see only ciphertext. They differ in which databases they cover, where encryption
happens, their license and how much application code has to change. This page sets them
side by side, including where another tool is the better choice.

Facts about other tools come from their own documentation, read on 2026-12-15 (sources at
the end). If something is out of date, please [open an issue](https://github.com/benc-data/hedgerow/issues).

## At a glance

| | Hedgerow | Acra | CipherStash Proxy | MongoDB CSFLE / Queryable Encryption | pgcrypto |
| --- | --- | --- | --- | --- | --- |
| License | Apache-2.0 | Apache-2.0 (Community Edition) | PolyForm Internal Use 1.0.0 (source-available, not OSI) | Driver feature; automatic encryption needs Enterprise or Atlas | PostgreSQL License |
| Databases | PostgreSQL, MongoDB | PostgreSQL, MySQL and compatibles (proxy); MongoDB through its API service | PostgreSQL | MongoDB | PostgreSQL |
| Where encryption happens | Proxy, on the wire | Proxy, or through its API service | Proxy | Client driver | Inside the database server |
| App code changes | Connection string only | Connection string only in proxy mode | Connection string, plus encrypted column types | Schema map; explicit encrypt calls on Community Server | Every query that reads or writes the field |
| Key service | Local key file or AWS KMS | Its own key storage; KMS support in Enterprise | CipherStash ZeroKMS (workspace needed) | Local, KMIP or cloud KMS | Keys passed to the server in SQL |
| Queries on encrypted fields | Exact match | Exact match (searchable encryption) | Exact, range, ordering, token text match, JSON | Equality, range, prefix, suffix, substring (Queryable Encryption) | Anything, after decrypting in SQL |
| Decoy records that alert | Yes (canaries) | Yes (poison records) | No | No | No |
| Maturity | Beta, no independent review | Mature, with an Enterprise edition | Commercial product | Part of MongoDB | Part of PostgreSQL |

## Acra

Acra from Cossack Labs is the closest tool to Hedgerow. AcraServer is a proxy for
PostgreSQL and MySQL with searchable encryption for exact queries, masking, tokenization,
an SQL firewall and poison records, and it is far more mature. MongoDB goes through the
AcraTranslator API, so the application calls Acra instead of connecting through a wire
proxy. KMS support, key rotation without re-encryption and its SDKs are in the Enterprise
edition.

- **Choose Acra** if you use MySQL, want a mature tool, or want commercial support.
- **Choose Hedgerow** if you want one wire proxy for both PostgreSQL and MongoDB, with
  per-caller views and decrypt rate limits, and can accept beta software.

## CipherStash Proxy

CipherStash Proxy speaks the PostgreSQL wire protocol and supports richer queries on
encrypted data through EQL: equality, ranges, ordering, token-based text match and JSON,
though not `LIKE`. It uses encrypted column types, manages keys with CipherStash ZeroKMS,
which needs a CipherStash workspace, and is licensed under the PolyForm Internal Use
License 1.0.0.

- **Choose CipherStash** if you need range, ordering or text queries on encrypted
  PostgreSQL columns.
- **Choose Hedgerow** if you also need MongoDB, want an OSI license, or want keys to stay in
  your own file or AWS KMS.

## MongoDB CSFLE and Queryable Encryption

MongoDB's drivers encrypt fields on the client. Explicit encryption works on every
edition, but automatic encryption needs MongoDB Enterprise Advanced or Atlas; Community
Server gets automatic decryption only, so you call the encryption library wherever a
field is written or queried. Queryable Encryption supports equality, range, prefix, suffix
and substring queries.

- **Choose MongoDB's encryption** if you run Atlas or Enterprise, because it needs no extra
  service and encrypts before data leaves the app.
- **Choose Hedgerow** if you run Community Server and want automatic encryption without code
  changes, or want canaries and masked views.

## pgcrypto and PostgreSQL Anonymizer

`pgcrypto` adds encryption functions to PostgreSQL. Every query that reads or writes a
protected column has to call them, and the key travels to the server inside the SQL, so
the server sees both the key and the plaintext. PostgreSQL Anonymizer masks data inside
the database in a similar way.

- **Choose pgcrypto** for a few values in one app where you control every query.
- **Choose Hedgerow** when several services or an ORM touch the data and the database should
  never see plaintext or keys.

## What Hedgerow gives up

Exact-match lookups only, no aggregation pipelines or `COPY` on protected data, untested
replica sets and sharded clusters, and no independent security review yet. See
[limitations.md](limitations.md) and [threat-model.md](threat-model.md).

## Sources

- Acra: <https://github.com/cossacklabs/acra> and
  <https://docs.cossacklabs.com/acra/getting-started/availability/>
- CipherStash Proxy: <https://cipherstash.com/docs/proxy/about>,
  <https://cipherstash.com/docs/reference/eql> and
  <https://github.com/cipherstash/proxy/blob/main/LICENSE.md>
- MongoDB: <https://www.mongodb.com/docs/v8.2/core/queryable-encryption/fundamentals/manual-encryption/>
  and <https://www.mongodb.com/docs/manual/core/queryable-encryption/>
