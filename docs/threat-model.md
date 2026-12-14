# Threat model

## What Hedgerow protects

Hedgerow keeps configured fields (emails, SSNs, names, addresses) encrypted **at rest and in
the database's own view of the world**. The database never sees a protected plaintext value
written through the proxy, and a protected value never leaves the proxy except decrypted for
a caller whose policy allows it.

| Threat | Protected? | How |
| --- | --- | --- |
| Stolen backup, `pg_dump`, `mongodump`, disk image or replica | Yes | Values are AES-256-GCM ciphertext; keys never reach the database. |
| A database administrator or a compromised DB account reading tables directly | Yes | Same: they see ciphertext and blind indexes. |
| SQL/NoSQL injection through the app that dumps a table | Partly | The query runs as the app's caller, which normally sees plaintext. Rate limits (`max_decrypts_per_minute`) stop bulk decryption, and canary rows raise an alert. |
| Analysts or BI tools that should not see raw values | Yes | Per-caller views: `masked` or `ciphertext`. |
| An insider quietly reading many records | Detected | Canary reads alert within a second; the audit log records who decrypted which fields, and how many. |
| Swapping a ciphertext between columns or tables | Yes | The field's namespace and name are bound as AES-GCM associated data. Moving a value fails authentication and alerts `tampered_ciphertext`. |
| Swapping ciphertexts between rows of the same column | **No** | Associated data does not include the row key, so row A's value decrypts in row B. |
| Compromise of the proxy host or its memory | **No** | The proxy holds the root key (or a KMS-unwrapped copy) in memory. |
| Network attacker between app and proxy, or proxy and database | Yes, with `tls:` and `upstream_tls:` | TLS 1.2+ with full certificate verification upstream; hybrid post-quantum X25519MLKEM768 where both ends support it, or required with `require_post_quantum`. Without TLS configured, run the proxy next to the app or on a trusted network. See [tls.md](tls.md). |

## What the database can still learn

- **Equality and frequency.** A blind index is HMAC-SHA256 (truncated to 128 bits) of the
  normalized value under a per-field key. Equal values produce equal blind indexes, so a
  reader of the database can count how often each value occurs and join rows on it. For
  low-cardinality fields (such as a state or a yes/no flag), frequency analysis can reveal the
  values. Only add `blind_index: true` where you need lookups, and never on low-cardinality
  fields.
- **Length.** Ciphertext length tracks plaintext length.
- **Access patterns.** The database sees which rows each query touches.
- **Unprotected fields.** Everything not in the policy stays plaintext.

## Keys

- One 256-bit root key. Per-field keys are derived with HKDF-SHA256 using distinct info
  strings for encryption (`enc:v1:<gen>:<ns>.<field>`), canaries (`canary:v1:...`) and blind
  indexes (`bidx:v1:...`), so no key is used for two purposes.
- Key providers: `local` (a mode-0600 file, refused if group or world readable) or `aws-kms`
  (the root key is stored wrapped by a KMS key and unwrapped at startup).
- Every envelope carries a key generation byte, so a future rotation can tell old and new
  ciphertext apart.
- Canaries are encrypted with the canary key. The proxy recognises a canary by trial
  decryption, so canaries are indistinguishable from real rows at rest.

## Trust boundaries and assumptions

- Applications reach the database **only** through the proxy. Lock this down with network
  rules or `pg_hba.conf` / MongoDB bind settings. If an app can bypass the proxy, it writes
  plaintext, and lookups through the proxy will not find those rows.
- Caller identity is the database user name from the startup message (PostgreSQL), which the
  server then authenticates, or the user of a SCRAM conversation that the server confirmed
  succeeded (MongoDB). Until a MongoDB connection has authenticated it gets the `"*"` view;
  names the client merely claims (`saslSupportedMechs`, an unfinished `saslStart`) are
  ignored, and a second successful login as a different user closes the connection. The
  proxy relays the exchange without seeing passwords in a usable form.
- PostgreSQL `SET ROLE` and `SET SESSION AUTHORIZATION` change the database's privileges but
  not the proxy's view, which stays that of the login user. A role switch therefore never
  widens what a caller sees through the proxy.
- The proxy never logs, returns in an error, or alerts on a protected value, a key or a blind
  index key. This is enforced by the leak tests in `test/integration/leak_test.go`.
