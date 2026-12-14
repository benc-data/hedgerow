# Policy reference

The policy is one YAML file, read by both `hedgerow-proxy -policy <file>` and the
`hedgerow` CLI (`--policy`, or the `HEDGEROW_POLICY` environment variable). Unknown keys are
errors, and every validation error names the file, line and key.

`hedgerow scan` writes a starting point (`policy.draft.yaml`) in observe mode.

```yaml
version: 1                 # required; must be 1
mode: observe              # observe | enforce

keys:
  provider: local          # local | aws-kms
  local:
    root_key_file: ./secrets/root.key      # base64 32-byte key, mode 0600
  # aws_kms:
  #   key_id: arn:aws:kms:...               # KMS key that wraps the root key
  #   wrapped_root_key_file: ./secrets/root.key.kms
  #   region: us-east-1
  #   endpoint: ""                          # optional, e.g. LocalStack

alerts:
  webhook_url: https://hooks.example.com/hedgerow   # optional; http(s) only
  on_canary: alert         # alert | alert_and_block (close the connection)

audit:
  path: ./audit.jsonl      # JSON lines; "-" for stderr; empty disables

canary:
  email_domain: canary.example.org   # required; a domain you control

callers:                   # keyed by database user name
  app_rw:
    default: plaintext     # plaintext | masked | ciphertext
    max_decrypts_per_minute: 1500    # 0 or absent = unlimited
    on_limit: block        # block | alert (default block when a limit is set)
  analytics:
    default: masked
    fields:                # per-field overrides: <namespace>.<field>
      public.users.ssn: ciphertext
  "*":                     # everyone else; defaults to ciphertext if omitted
    default: ciphertext

postgres:
  listen: 0.0.0.0:6432
  upstream: db.internal:5432
  catalog_dsn_env: HEDGEROW_PG_CATALOG_DSN   # env var holding a DSN for catalog reads
  tables:
    public.users:          # schema.table, lower-case identifiers
      primary_key: id      # used by backfill, verify and rollback
      columns:
        email:     { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        ssn:       { encrypt: true, mask: last4 }
        full_name: { encrypt: true, mask: initials }

mongo:
  listen: 0.0.0.0:27018
  upstream: mongo.internal:27017
  collections:
    app.customers:         # db.collection
      fields:
        email:          { encrypt: true, blind_index: true, normalize: lower_trim, mask: email }
        address.street: { encrypt: true, mask: redact }   # dotted paths into sub-documents
```

## Fields

| Key | Values | Meaning |
| --- | --- | --- |
| `encrypt` | `true` | Required. Values are stored as `enc:v1:...` envelopes. |
| `blind_index` | `true` / `false` | Adds `<field>__bidx` so exact-match lookups and uniqueness work. Leave it off unless you query by the field. |
| `normalize` | `none` (default), `lower_trim`, `digits_only` | Applied before blind indexing, so `Jane@X.com ` matches `jane@x.com`. Only valid with `blind_index`. The stored value keeps its original form. |
| `mask` | `redact` (default), `email`, `last4`, `initials` | What `masked` callers see: `[redacted]`, `j***@example.com`, `***-**-6789`, `J. D.` |

## Callers and views

A caller is the database user that connects through the proxy. Its rule picks a view per
field: `plaintext`, `masked`, or `ciphertext` (the stored envelope). Users without a rule
get `"*"`, which defaults to `ciphertext`.

`max_decrypts_per_minute` is a token bucket per caller, counted in decrypted values. With
`on_limit: block` the statement fails with SQLSTATE `53400` (PostgreSQL) or a `BadValue`
error (MongoDB); with `alert` the values are served and an alert is sent.

## Modes

- **observe**: nothing is rejected. Statements that enforce mode would refuse are logged
  (`enforce would reject`). New writes are still encrypted, and reads still follow each
  caller's view. Use it while you repoint applications and before `backfill`.
- **enforce**: unsupported statements on protected fields are refused with a database error
  (SQLSTATE `0A000`, or MongoDB code 2 `BadValue`), and the session stays usable.

## Alerts

Webhook payloads are JSON objects `{"text": "...", "event": {...}}`. Events carry `kind`
(`canary_read`, `decrypt_rate_limit` or `tampered_ciphertext`), caller, user, client address,
namespace, field, statement fingerprint and action. They never carry a value.
