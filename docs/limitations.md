# Known limitations

Hedgerow is a **beta prototype**. It has not had an independent security review
(SPEC.md stretch milestone S5). Everything below is a deliberate gap. In every case the
proxy fails closed: it refuses the statement with a database error rather than
forwarding a protected value unprotected.

## Both databases

- **Exact match only.** A protected field supports `=`, `<>`, `IN` and `IS [NOT] NULL`
  (PostgreSQL) or `$eq`, `$ne`, `$in`, `$nin` and `null` (MongoDB), and only when it has a
  blind index. Ranges, `LIKE`/`$regex`, sorting, grouping, `DISTINCT`, aggregates and
  functions on protected fields are rejected.
- **Strings only.** Protected values must be text (PostgreSQL columns become `text` after
  `prepare`) or BSON strings.
- **Blind indexes reveal equality.** Rows with the same normalized value share a blind index,
  so anyone who can read the database can see which rows are equal and how often each
  value occurs. See [threat-model.md](threat-model.md).
- **Normalized lookups change query semantics.** With `normalize: lower_trim`,
  `WHERE last = '  SMITH '` matches `Smith` through the proxy, but not on the database
  directly; `digits_only` makes `123456789` match `123-45-6789`.
- **Lookups miss rows that are still waiting for backfill.** Between `prepare` and the end of
  `backfill`, a row written directly to the database (not through the proxy) has no blind
  index yet, so an equality lookup through the proxy will not find it. Repoint writers at
  the proxy before running `backfill`, as the demo does.
- **Uniqueness gap during migration.** `prepare` moves a unique constraint from the column
  to its blind index. Until `backfill` finishes, two plaintext rows that bypass the proxy can
  hold the same value.
- **Roll back with writers stopped**, or with the proxy in observe mode. Rollback uses
  compare-and-swap and retries rows that change underneath it, but a writer that keeps
  encrypting new rows through an enforcing proxy will keep it busy.
- **Random nonces.** AES-GCM uses 96-bit random nonces from `crypto/rand`. Stay well below
  about 2^32 encryptions per field key; rotate the key generation before that.
- **Observe mode still applies caller views.** It reports would-be rejections instead of
  blocking them, but responses are still decrypted, masked or left as ciphertext per caller.
- **Mid-result rate limits.** When a caller exceeds `max_decrypts_per_minute` with
  `on_limit: block`, the client gets an error part-way through the result. On PostgreSQL
  the server-side transaction is not aborted by that error, so statements already run in it
  (including writes) can still be committed. No further protected values are returned
  until the bucket refills.
- **Observe mode writes plaintext.** Observe forwards statements unchanged (SPEC.md), so new
  writes to protected fields are stored unencrypted until you switch to enforce.
- **Clients with DDL rights.** Through the proxy, statement types it does not model are
  refused when they name a protected table (`CREATE TRIGGER`, `ALTER TABLE ... SET SCHEMA`,
  renames, `SET DEFAULT` or `TYPE` on a protected column, `CREATE POLICY`, ...), while locks,
  indexes, grants, `TRUNCATE`, `VACUUM` and `DROP` are allowed. A client that changes the
  schema directly on the server can still route plaintext into a protected table in ways the
  proxy cannot see. The lock-down step in the README removes those rights from application
  roles.
- **The parse prefilter is by name.** To keep ordinary traffic fast, a statement is parsed
  only if its text contains the name of a protected table, of a view or child table that
  depends on one (as of the last catalog refresh), `u&`, or the words `DO`, `FUNCTION` or
  `PROCEDURE`. A statement can only reach a protected table without naming it through an
  object the proxy has not seen yet: one created directly on the server since the last
  refresh, or a function created without going through the proxy.
- **TLS is optional and off by default.** Configure `tls:` and `upstream_tls:`
  ([tls.md](tls.md)); without them the proxy listens and connects in plaintext.
  Certificates are read at startup (restart to rotate), client certificates (mTLS) are
  not supported, and post-quantum key exchange to MongoDB needs a server built with
  OpenSSL 3.5 or newer (MongoDB 9 images).
- **Single root key per proxy.** Key generations are supported in the envelope, but there is
  no rotation command yet, and there are no per-person keys (S2).
- **Honeywords for password hashes** are not implemented (S3).

## PostgreSQL

- **One database per proxy.** The proxy serves only the database its catalog DSN points at;
  connecting to any other database is refused with SQLSTATE `3D000`.
- **Unqualified table names resolve to `public`.** A `search_path` that puts another schema
  first is not modelled. An unqualified name that matches a protected table in another
  schema is refused; qualify it (`crm.contacts`).
- **Views, rules and inheritance.** Relations that reach a protected table through a view,
  a rule or inheritance (including partitions) are found in the catalog at startup and on
  each refresh (every 5 minutes) and refused. One created after the last refresh is not
  known until the next one; restart the proxy after such DDL.
- **Not supported on protected tables:** `COPY`, `MERGE`, `CREATE TABLE AS`, views and
  rules over protected tables, `PREPARE`/`EXECUTE` SQL commands (protocol-level prepared
  statements are fine), `INSERT ... SELECT`, SQLAlchemy's `insertmanyvalues` sentinel form,
  and `= ANY($1)` with an array parameter. `UNION`, `INTERSECT` and `EXCEPT` (with or
  without `ALL`) are refused when they output a protected column, and so are whole-row
  references (`SELECT u FROM users u`, `to_json(u)`): PostgreSQL reports no source column for
  those results, so the proxy could not decrypt them. Subqueries and CTEs are fine. `COPY` is refused even when it reads only
  unprotected columns, so tools that scan tables with `COPY ... (FORMAT binary)`, such as
  DuckDB's `postgres` extension, cannot read protected tables at all (they can still read
  unprotected tables and use pass-through queries).
- **Functions and DO blocks.** A `DO` block or function body that names a protected table, or
  that runs dynamic SQL (`EXECUTE`, `dblink`, `query_to_xml`), is rejected. Create such code
  directly on the database. A function created directly on the server (not through the proxy) that reads a
  protected table runs unchecked and returns ciphertext, or plaintext for rows not yet
  backfilled.
- **Multi-column unique constraints** that include a protected column compare ciphertext, so
  they no longer enforce uniqueness of the plaintext. `prepare` reports them.

## MongoDB

- **Not supported on protected collections:** `aggregate` (and so `countDocuments`, change
  streams and `$lookup`/`$unionWith`/`$out`/`$merge` that reference a protected collection),
  `count`, `distinct`, `mapReduce`, `explain`, the cross-collection `bulkWrite` command,
  pipeline updates, and update operators other than `$set`, `$setOnInsert` and `$unset` on
  protected paths. Commands addressed to another collection that name a protected one
  (`$merge`, `$out`, `mapReduce` output, `renameCollection`, `applyOps`,
  `cloneCollectionAsCapped`, a view's `viewOn`) are refused, in any database. Because
  matching is by name, a collection elsewhere that shares a protected collection's name
  is refused in those positions too.
- **Arrays of sub-documents** that contain a protected path are rejected, as are positional
  paths such as `address.0.street`.
- **Unacknowledged writes** (`w: 0`) to a protected collection are dropped, because there is
  no way to report an error to the client. Use acknowledged writes.
- **Wire compression is turned off** (the proxy removes `compression` from the handshake),
  exhaust cursors are disabled on protected collections, and legacy `OP_QUERY` is only
  accepted for the initial `hello`/`isMaster`. Any other legacy opcode (`OP_INSERT`,
  `OP_UPDATE`, `OP_DELETE`, ...) closes the connection.
- **Caller identity comes from SCRAM.** x.509, LDAP and OIDC users are not recognised and
  get the `"*"` rule, as does a connection before its SCRAM login succeeds.
- **`alert_and_block` and retryable reads.** Closing the connection after a canary read makes
  drivers retry on a new connection, which hits the canary again, until the client's timeout
  expires (about 10 seconds with default settings). Each retry raises another alert. Expect
  a burst of `canary_read` alerts for one incident, and disable retryable reads in clients
  that should stop at the first block.
- **Replica sets and sharded clusters** are untested; the proxy is tested against a
  standalone server with `directConnection=true`.

## Operations

- The demo uses passwords equal to user names and a local key file. Use your own
  credentials and, for anything beyond a trial, the AWS KMS key provider.
- `scan` samples values and can miss personal data that is rare or oddly formatted; review
  the draft policy by hand. Values without a pattern (names, addresses, licence numbers)
  are found only by column name, so a column called `notes` or `col7` holding names is
  missed. An undashed 9-digit number counts as an SSN only in an SSN-named column, since
  medical codes and ZIP+4 codes look the same. Dates of birth and other non-text columns
  are not scanned (only strings can be protected).
