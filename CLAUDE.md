# CLAUDE.md

Fieldveil is a field-encrypting proxy for PostgreSQL and MongoDB. `SPEC.md` is the build plan and the
source of truth for behaviour; read the relevant section before changing a package.

## Ground rules

1. **No plaintext or keys in output.** Never log, print, return in an error, or put in an alert any protected value, key material or blind-index key. Log table, column and row counts only.
2. **No home-made cryptography.** Use the Go standard library and `golang.org/x/crypto`. Nonces come from `crypto/rand`; key comparisons use `hmac.Equal`.
3. **Fail closed.** If a query touches a protected field in a way the proxy can't handle, return a proper database error to the client and keep the session usable. Never forward it unprotected.
4. **Tests with every change.** Unit tests for each package. Any protocol or rewrite change also gets an integration test against a real database through testcontainers.
5. **No secrets in the repo.** Commit `.env.example` only; `make keygen` creates a local key outside version control.
6. **One milestone at a time.** Finish its acceptance checks, update `docs/limitations.md` with anything found, then stop.
7. **Before calling a task done**, run `make test lint` and the milestone's acceptance checks, and paste the results.
8. **Keep the proxy stateless.** Configuration lives in the policy file; caches stay in memory.

## Layout

- `cmd/fieldveil-proxy` proxy entry point; `cmd/fieldveil` CLI; `cmd/alert-sink` demo webhook receiver.
- `internal/policy` policy file; `internal/crypto` envelope, HKDF, blind index, masks; `internal/keys` key providers.
- `internal/protect` shared per-statement decrypt/view/canary/rate-limit logic used by both proxies.
- `internal/pg`, `internal/mongo` wire-protocol proxies; `internal/migrate` CLI commands; `internal/decoy` canaries.
- `internal/access`, `internal/alert`, `internal/audit` caller rules, alert sinks, audit log.

## Running tests

- `make test` runs unit tests. Integration tests live in `test/integration` behind the `integration` build tag:
  `make integration`. They use testcontainers, or an existing server when `FIELDVEIL_TEST_PG_DSN` /
  `FIELDVEIL_TEST_MONGO_URI` is set (superuser DSN / URI with credentials).
- `pg_query_go` needs cgo; keep `CGO_ENABLED=1`.
